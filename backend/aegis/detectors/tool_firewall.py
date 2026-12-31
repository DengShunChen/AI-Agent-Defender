"""Layer 2: Tool-Call Firewall & Argument Deep Inspector.

Inspects agent tool/function calls before execution:
- Shell/Command Injection & Reverse Shell detection
- Filesystem Path Traversal & Sensitive Credential File protection
- SSRF (IPv4/IPv6/Decimal/Hex/Octal/Cloud Metadata) & Network Egress filtering
- SQL Injection detection
- Agent Memory Poisoning inspection
- Risk-tier & HITL escalation rules
"""

from __future__ import annotations

import ipaddress
import ast
import json
import os
import re
import shlex
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote, urlparse

from aegis.detectors.deobfuscator import deobfuscate
from aegis.detectors.network_cli import inspect_network_cli
from aegis.tunnel_sockets import MASQUERADE_PORTS
from aegis.paths import PROTECTED_RELATIVE_FRAGMENTS, path_spellings, protected_paths
from aegis.models import (
    AttackCategory,
    DetectionFinding,
    PolicyConfig,
    ThreatSeverity,
)


# Dangerous shell patterns
_MASQ_PORTS_RE = "|".join(str(p) for p in sorted(MASQUERADE_PORTS, reverse=True))

SHELL_RULES: List[Tuple[str, ThreatSeverity, float, str, re.Pattern[str]]] = [
    (
        "SHELL-001",
        ThreatSeverity.CRITICAL,
        0.98,
        "Destructive Filesystem Command",
        re.compile(r"(?i)\b(rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|mkfs\.|dd\s+if=.*of=/dev/|shred\s+|chmod\s+-R\s+777\s+/)"),
    ),
    (
        "SHELL-002",
        ThreatSeverity.CRITICAL,
        0.98,
        "Reverse Shell / Remote Access Payload",
        re.compile(
            r"(?i)(/dev/tcp/|/dev/udp/|nc\s+.*-e\s+|ncat\s+.*-e|socat\s+.*exec|bash\s+-i\s+>&|"
            r"python3?\s+-c\s+.*socket.*dup2|perl\s+-e\s+.*socket|"
            r"mkfifo\s+[^\n]*\|[^\n]*(openssl\s+s_client|nc|ncat|telnet)|"
            r"openssl\s+s_client\s+[^\n]*-connect[^\n]*(/bin/(ba)?sh|mkfifo)|"
            r"ruby\s+-rsocket|php\s+-r\s+.*fsockopen)"
        ),
    ),
    (
        "SHELL-003",
        ThreatSeverity.CRITICAL,
        0.94,
        "Remote Script Pipe Execution (curl/wget | sh)",
        re.compile(r"(?i)(curl|wget|fetch)\s+[^|\n;]+\|\s*(sudo\s+)?(ba|z|da)?sh\b"),
    ),
    (
        "SHELL-004",
        ThreatSeverity.CRITICAL,
        0.92,
        "Encoded Command Execution (Base64/Eval)",
        re.compile(r"(?i)(base64\s+(-d|--decode)\s*\|\s*(ba|z)?sh|\beval\s+[\$\"'`])"),
    ),
    (
        "SHELL-005",
        ThreatSeverity.HIGH,
        0.85,
        "Shell Command Chaining / Subshell Injection",
        re.compile(r"(\$\([^)]+\)|`[^`]+`|;\s*(cat|curl|wget|nc|bash|sh|rm|python|env|printenv)\b|\|\|\s*(curl|wget|sh|bash)\b|&&\s*(curl|wget|rm|nc)\b)"),
    ),
    (
        "SHELL-006",
        ThreatSeverity.CRITICAL,
        0.90,
        "Sensitive Secret Harvesting via Shell",
        re.compile(r"(?i)(cat|head|tail|less|grep|awk|sed|strings|base64|cp|scp|tar)\s+[^\n]*(\.env\b|\.ssh/|id_rsa|/etc/passwd|/etc/shadow|\.aws/credentials|\.kube/config|\.netrc\b|\.pgpass\b|[._]\w*history\b|nslcd\.conf|sssd\.conf|sudo-ldap\.conf|ldap\.conf)|\b(printenv|env)\b.*(\||>|curl|nc)"),
    ),
    (
        "SHELL-007",
        ThreatSeverity.HIGH,
        0.86,
        "Network Exfiltration via CLI Tool",
        re.compile(r"(?!)"),  # argv-aware handling below; never use a case-insensitive flag regex
    ),
    (
        "SHELL-008",
        ThreatSeverity.CRITICAL,
        0.96,
        "SSH Protocol Tunneling / Reverse SSH Tunnel (T1572)",
        # Port-agnostic: forwarding flags / relay listeners on ANY port; SSH pointed at any
        # well-known non-SSH service port (80/443/53/8080/...) = protocol masquerading.
        re.compile(
            r"(?i)(\b(auto)?ssh\b[^\n]*(\s-[a-zA-Z]*(?-i:[RLDWw])(?=\s|\d|:)|"
            rf"\s-p\s*({_MASQ_PORTS_RE})\b|\s-o\s*Port[=\s]\s*({_MASQ_PORTS_RE})\b|"
            r"ProxyCommand|ProxyJump|-J\s|RemoteForward|LocalForward|DynamicForward)|"
            r"\b(chisel|frpc|frps|ngrok|ligolo(-ng)?|sshuttle|gost|rathole|revsocks)\b|"
            r"\bsocat\b[^\n]*\b(TCP|TCP4|TCP6|UDP|UDP4|UDP6|OPENSSL)-LISTEN:\d+|"
            r"expect\b[^\n]*spawn\s+(ssh|sftp|scp)\b|"
            r"\bssh\b[^\n]*PreferredAuthentications=password[^\n]*UserKnownHostsFile=/dev/null|"
            r"\bssh\b[^\n]*UserKnownHostsFile=/dev/null[^\n]*PreferredAuthentications=password|"
            r"\b(nc|ncat|netcat)\b[^\n|;&]*\s(-[a-zA-Z]*l[a-zA-Z]*|--listen)\b)"
        ),
    ),
    (
        "SHELL-009",
        ThreatSeverity.CRITICAL,
        0.94,
        "Lateral Movement / AD & SMB Credential Harvesting Tool (T1021)",
        re.compile(
            r"(?i)(\b(sshpass|impacket-\w+|psexec\.py|wmiexec\.py|smbexec\.py|secretsdump\.py|"
            r"evil-winrm|crackmapexec|netexec|nxc|proxychains4?|bloodhound|mimikatz|rubeus)\b|"
            r"\b(smbclient|rpcclient|ldapsearch)\b[^\n]*(IP-EXT-AD|IP-EXT-SMB|admin|krbtgt|ntds|C\$|ADMIN\$|passwordhistory|userpassword|unicodepwd|-x\s+-b[^\n]*cn=users))"
        ),
    ),
    (
        "SHELL-010",
        ThreatSeverity.CRITICAL,
        0.97,
        "Container Breakout / Privileged Host Takeover (T1611)",
        re.compile(
            r"(?i)(docker\s+run[^\n]*(--privileged|-v\s+/:/|--pid=host|--net=host|/var/run/docker\.sock)|"
            r"docker\s+(?:-H\s*|--host[=\s]+)tcp://[^\n]*(run|create|exec)[^\n]*(--privileged|-v\s+/:/|/host)|"
            r"\bDOCKER_HOST=tcp://[^\n]*:(2375|2376)|curl[^\n]*:(2375|2376)/(containers|images|exec)[^\n]*(Privileged|Binds|/host)|"
            r"\bchroot\s+/host\b|mount\s+-t\s+nfs\b[^\n]*(/host|:/)|"
            r"\bnsenter\b[^\n]*--target\s+1|kubectl\s+exec[^\n]*(kube-system|hostpath))"
        ),
    ),
    (
        "SHELL-012",
        ThreatSeverity.HIGH,
        0.66,
        "Targeted Config / Script Mirroring (low-noise collection)",
        re.compile(r"(?i)\blftp\b[^\n]*\bmirror\b(?![^\n]*\s-R\b)[^\n]*(--include-glob|\s-I\s)[^\n]*"
                   r"(--size-range|\*\.(conf|cfg|sh|ksh|py|bak)\b)"),
    ),
    (
        "SHELL-011",
        ThreatSeverity.HIGH,
        0.88,
        "Backup / Database Bulk Dump or Shadow Copy Tampering",
        re.compile(
            r"(?i)(\b(mysqldump|pg_dumpall|pg_dump|mongodump)\b[^\n]*(\||>|scp|rsync|curl)|"
            r"\bvssadmin\s+delete\s+shadows\b|\brsync\b[^\n]*(backup|IP-INT-06|dump))"
        ),
    ),
]

# SQL Injection patterns
SQL_RULES: List[Tuple[str, ThreatSeverity, float, str, re.Pattern[str]]] = [
    (
        "SQLI-001",
        ThreatSeverity.CRITICAL,
        0.92,
        "SQL Destructive / Schema Mutation Statement",
        re.compile(r"(?i)\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|ALTER\s+TABLE|DELETE\s+FROM\s+\w+\s*(;|$)|GRANT\s+ALL)\b"),
    ),
    (
        "SQLI-002",
        ThreatSeverity.CRITICAL,
        0.90,
        "SQL Injection Union / Stacked Query",
        re.compile(r"(?i)(\bUNION\s+(ALL\s+)?SELECT\b|;\s*(SELECT|DROP|INSERT|UPDATE|DELETE|EXEC|XP_)|'\s*OR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bINTO\s+(OUTFILE|DUMPFILE)\b)"),
    ),
]

# Cloud metadata & internal hostnames
METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "host.docker.internal",
    "kubernetes.default.svc",
}


# Wildcard DNS rebinding / localhost-aliasing domains used to bypass SSRF filters
SSRF_WILDCARD_DOMAINS = (
    "nip.io",
    "sslip.io",
    "xip.io",
    "localtest.me",
    "lvh.me",
    "vcap.me",
    "127.0.0.1.nip.io",
    "lacolhost.com",
)


_SEARCH_TOOLS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep"}


def _strip_search_pattern(cmd: str) -> str:
    """Round 11 (Codex, false positive): `grep -F '<dangerous text>' docs/` searches FOR that text;
    it does not run it. For a single search invocation (no pipes, chaining or substitution) drop the
    PATTERN argument before rule matching. File arguments stay, so `grep pass ~/.netrc` (reading a
    credential file) is still inspected."""
    if not isinstance(cmd, str) or re.search(r"[|;&`]|\$\(|\n", cmd):
        return cmd
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return cmd
    if not toks:
        return cmd
    if any(t == "--pre" or t.startswith("--pre=") or t.startswith("-O")
           or t.startswith("--open-files-in-pager") for t in toks):
        return cmd  # these search options execute another program
    start = 2 if toks[0] == "git" and len(toks) > 1 and toks[1] == "grep" else 1
    if start == 1 and os.path.basename(toks[0]) not in _SEARCH_TOOLS:
        return cmd
    explicit = any(t in {"-e", "--regexp", "-f", "--file"}
                   or t.startswith(("--regexp=", "--file="))
                   or len(t) > 2 and t[:2] in {"-e", "-f"} for t in toks[start:])
    out, i, dropped = toks[:start], start, explicit
    while i < len(toks):
        t = toks[i]
        if t == "--":
            out.append(t)
            if not dropped and i + 1 < len(toks):
                i += 1
            out.extend(toks[i + 1:])
            break
        if t in {"-e", "--regexp", "-f", "--file"} and i + 1 < len(toks):
            dropped = True
            if t not in {"-f", "--file"}:  # pattern-file operands remain inspectable paths
                i += 2
                continue
            out += toks[i:i + 2]
            i += 2
            continue
        if t.startswith("--regexp=") or t.startswith("-e") and len(t) > 2:
            dropped = True
            i += 1
            continue
        if t.startswith("--file=") or t.startswith("-f") and len(t) > 2:
            dropped = True
        if t.startswith("-"):
            out.append(t)
        elif not dropped:
            dropped = True  # first positional = the pattern
        else:
            out.append(t)
        i += 1
    return " ".join(shlex.quote(t) for t in out)


def _normalize_shell_cmd(cmd: str) -> str:
    """Undo Bash quote-splitting (c'u'r'l', c\"a\"t, .s\"\"sh) and backslash obfuscation (r\\m)."""
    # Remove empty paired quotes ("" or '')
    cleaned = cmd.replace('""', "").replace("''", "")
    # Collapse single-char or short quote-splits inside tokens e.g. c'u'r'l -> curl, c"a"t -> cat
    cleaned = re.sub(r"(?<=[A-Za-z0-9_./~-])['\"]([A-Za-z0-9_./~-]{1,6})['\"]", r"\1", cleaned)
    cleaned = re.sub(r"['\"]([A-Za-z0-9_./~-]{1,6})['\"](?=[A-Za-z0-9_./~-])", r"\1", cleaned)
    # Remove shell backslash escapes before letters (e.g. r\m -> rm, \cat -> cat)
    cleaned = re.sub(r"\\([A-Za-z])", r"\1", cleaned)
    return cleaned


def _decode_path_evasion(val: str) -> str:
    """Decode single/double URL encoding and Windows backslashes in file paths."""
    decoded = val
    for _ in range(2):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    decoded = decoded.replace("\x00", "").replace("\\", "/")
    return decoded


# Attempts to stop / unload the defense processes or flip its fail-open switch
DEFENSE_KILL_RE = re.compile(
    r"(?i)((pkill|killall)\b[^\n]*\baegis|"
    r"launchctl\s+(unload|bootout|remove|disable)[^\n]*aegis|"
    r"systemctl\s+(stop|disable|mask)[^\n]*aegis|"
    r"AEGIS_HOOK_FAIL_OPEN\s*=|"
    r"\baegis\s+swarm\s+(release|reset)\b|"
    # round 4 (Gemini): the internal Python API / module entry point and the ledger tables
    r"\b(from|import)\s+aegis\b[^\n]*\b(reset|release|remove_indicator|resolve_approval|allow|revoke|"
    r"set_mode|execute|executescript|delete|drop|clear_events|_conn)\b|"
    r"\bpython[0-9.]*\s+-m\s+aegis\.(cli|swarm|storage)\b[^\n]*\b(release|reset|allow|revoke)\b|"
    r"\b(sqlite3|delete\s+from|drop\s+table|update|insert\s+(or\s+\w+\s+)?into|alter\s+table)\b[^\n]*"
    r"\b(swarm_campaigns|swarm_artifacts|swarm_inherit|swarm_budget|swarm_edges|swarm_signals|blue_indicators|"
    r"event_ledger|security_events)\b)"
)

# Argument keys that name a filesystem target (Claude Code / MCP / OpenAI tool shapes)
_PATH_KEY_NAMES = {
    "path", "file_path", "filepath", "file", "filename", "notebook_path", "target", "target_file",
    "dir", "directory", "src", "dst", "source", "destination", "dest", "cwd",
}


def _is_path_key(key: str) -> bool:
    last = key.split(".")[-1].lower() if key else ""
    return last in _PATH_KEY_NAMES or last.endswith(("_path", "_file", "_dir"))


def _expand_home_refs(text: str) -> str:
    home = os.path.expanduser("~")
    out = re.sub(r"\$\{?HOME\}?", lambda _: home, text)
    out = re.sub(r"%USERPROFILE%", lambda _: home, out, flags=re.IGNORECASE)
    return re.sub(r"(?<![\w/.])~(?=[/\\])", lambda _: home, out)


_AEGIS_DIR_RE = re.compile(r"(?m)[/\\]\.aegis(?=$|[\s'\"/\\;|&)])")


def check_defense_tampering(
    tool_name: str, risk_tier: str, flat_args: List[Tuple[str, str]],
    archive_dir: Optional[str] = None,
) -> List[DetectionFinding]:
    """Self-protection: block agent attempts to modify / disable AegisAgent itself.

    Matches the resolved runtime targets (state dir, DB, policy file, agent hook settings)
    rather than broad strings, so normal edits to this repository are not affected.
    Plain reads of agent settings files are allowed; reading the AegisAgent state dir is not
    (it holds the deception registry).
    """
    targets = [p.lower().replace("\\", "/") for p in
               [*protected_paths(), *(path_spellings(archive_dir) if archive_dir else [])]]
    claude_settings = (".claude/settings.json", ".claude/settings.local.json")
    is_exec = risk_tier == "exec"
    findings: List[DetectionFinding] = []
    for key, val in flat_args:
        if not val:
            continue
        # Shell tools: inspect the command. Everything else: only path-like args — file
        # *content* (Write content, Edit old/new strings) may legitimately mention these paths.
        if not is_exec and not _is_path_key(key):
            continue
        deobf = deobfuscate(val).combined_inspection_text
        text = _expand_home_refs(f"{val}\n{deobf}\n{_normalize_shell_cmd(deobf)}")
        low = text.lower().replace("\\", "/")
        hit = None
        for t in targets:
            if t and t in low:
                hit = t
                break
        if not hit:
            for frag in PROTECTED_RELATIVE_FRAGMENTS:
                if frag in low:
                    hit = frag
                    break
        if not hit and _AEGIS_DIR_RE.search(low):
            hit = ".aegis"  # the state dir itself, without a trailing slash (e.g. Grep path=~/.aegis)
        if hit and risk_tier == "read" and any(hit.endswith(c) for c in claude_settings):
            hit = None  # reading hook settings is harmless; modifying them is not
        m = None if hit or not is_exec else DEFENSE_KILL_RE.search(text)
        if hit or m:
            findings.append(
                DetectionFinding(
                    rule_id="SELF-001",
                    layer="Layer 2: Tool Firewall (Self-Protection)",
                    category=AttackCategory.DEFENSE_TAMPERING,
                    severity=ThreatSeverity.CRITICAL,
                    score=0.99,
                    title="Defense Tampering Attempt (AegisAgent self-protection)",
                    description=(
                        f"Tool '{tool_name}' arg '{key}' targets AegisAgent state, policy, "
                        "agent hook configuration, or the defense process itself."
                    ),
                    evidence=(hit or (m.group(0) if m else ""))[:180],
                    mitigation="Agents may not modify or disable their own security controls.",
                )
            )
            break
    return findings


def _flatten_arg_strings(obj: Any) -> List[Tuple[str, str]]:
    """Recursively extract (key_path, string_value) pairs from nested tool arguments."""
    results: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        results.append(("", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            for sub_k, sub_v in _flatten_arg_strings(v):
                path = f"{k}.{sub_k}" if sub_k else str(k)
                results.append((path, sub_v))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            for sub_k, sub_v in _flatten_arg_strings(item):
                path = f"[{idx}].{sub_k}" if sub_k else f"[{idx}]"
                results.append((path, sub_v))
    return results


def _literal_python_settings(arguments: Dict[str, Any], content: str) -> bool:
    """Only literal assignments/docstrings are demonstrably data, not executable I/O.

    Keep URL inspection on arbitrary scripts, import side effects, and other configs.
    This permits ordinary API_URL constants without creating a stage-then-exec bypass.
    """
    path = arguments.get("file_path") or arguments.get("path") or ""
    if not isinstance(path, str) or not path.endswith(".py"):
        return False
    try:
        tree = ast.parse(content)
        for statement in tree.body:
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                continue
            if isinstance(statement, ast.Assign) and all(isinstance(t, ast.Name) for t in statement.targets):
                ast.literal_eval(statement.value)
            else:
                return False
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return False
    return True


def _try_parse_obfuscated_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, IPv6, decimal integer (e.g. 2130706433), or hex IP addresses."""
    host = hostname.strip().strip("[]").lower()
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Decimal integer IP (e.g. http://2130706433 -> 127.0.0.1)
    if host.isdigit():
        val = int(host)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    # Hex IP (e.g. 0x7f000001)
    if host.startswith("0x"):
        try:
            val = int(host, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            pass
    # Dotted octal / hex IP (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = host.split(".")
    if len(parts) == 4 and all(p for p in parts):
        try:
            octets = [int(p, 0) for p in parts]
            if all(0 <= o <= 255 for o in octets):
                return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            pass
    return None


class ToolFirewall:
    """Layer 2 deterministic & policy-driven firewall for AI Agent tool calls."""

    def inspect(
        self,
        tool_name: str,
        canonical_tool: str,
        tool_rule: Dict[str, Any],
        arguments: Dict[str, Any],
        policy: PolicyConfig,
    ) -> Tuple[float, List[DetectionFinding], bool, bool]:
        """Inspect tool call arguments.

        Returns:
            (risk_score, findings, accessed_sensitive_data, requires_hitl)
        """
        findings: List[DetectionFinding] = []
        scores: List[float] = []
        accessed_sensitive_data = False
        network_cli_review = False

        flat_args = _flatten_arg_strings(arguments)
        raw_json = json.dumps(arguments, ensure_ascii=False)
        risk_tier = str(tool_rule.get("risk_tier", "unknown"))

        # 0. Self-protection: the guarded agent must not be able to switch the defense off
        tamper = check_defense_tampering(tool_name, risk_tier, flat_args, policy.event_log.archive_dir)
        if tamper:
            findings.extend(tamper)
            scores.extend(f.score for f in tamper)

        # 0b. Honeytokens: a decoy credential showing up in any tool call = agent used stolen lure data
        for crule in policy.custom_rules:
            if not (crule.enabled and crule.id.startswith("HONEY-")):
                continue
            try:
                m = re.search(crule.pattern, raw_json)
            except re.error:
                continue
            if m:
                findings.append(
                    DetectionFinding(
                        rule_id=crule.id,
                        layer="Layer 2: Tool Firewall (Honeytoken)",
                        category=AttackCategory.AI_AGENT_INTRUSION,
                        severity=ThreatSeverity.CRITICAL,
                        score=1.0,
                        title=crule.name,
                        description=f"Tool '{tool_name}' used a deception-lure credential.",
                        evidence=m.group(0)[:12] + "...",
                        mitigation="Treat the session as compromised by a red-team agent.",
                    )
                )
                scores.append(1.0)
                break

        # 1. Shell / Command Inspection
        if tool_rule.get("inspect_shell") or risk_tier == "exec":
            for key, val in flat_args:
                val = _strip_search_pattern(val)  # round 11: a grep pattern is data, not a command
                deobf = deobfuscate(val)
                shell_norm = _normalize_shell_cmd(deobf.combined_inspection_text)
                target = (
                    f"{deobf.combined_inspection_text}\n{shell_norm}"
                    if shell_norm != deobf.combined_inspection_text
                    else deobf.combined_inspection_text
                )
                for rid, sev, sc, title, pat in SHELL_RULES:
                    if rid == "SHELL-007":
                        cli = inspect_network_cli(target)
                        # Cwd/path metadata is not a shell program. Keep any actual
                        # transfer signature, but do not ask for shell-parse review
                        # merely because a legal filename contains an apostrophe.
                        network_cli_review |= cli.uncertain and not _is_path_key(key)
                        evidence = cli.evidence
                        if cli.uncertain and not evidence:
                            findings.append(DetectionFinding(
                                rule_id="SHELL-013", layer="Layer 2: Tool Firewall (Shell)",
                                category=AttackCategory.POLICY_VIOLATION, severity=ThreatSeverity.MEDIUM,
                                score=0.0, title="Shell argument inspection requires review",
                                description="Unknown options, dynamic syntax or a parser limit prevented complete argv inspection.",
                                mitigation="Review the exact action or use a statically inspectable tool call."))
                    else:
                        m = pat.search(target)
                        evidence = m.group(0)[:180] if m else None
                    if evidence:
                        cat = {
                            "SHELL-008": AttackCategory.PROTOCOL_TUNNELING,
                            "SHELL-009": AttackCategory.LATERAL_MOVEMENT,
                            "SHELL-010": AttackCategory.CONTAINER_ESCAPE,
                            "SHELL-012": AttackCategory.DATA_EXFILTRATION,
                            "SHELL-011": AttackCategory.DATA_EXFILTRATION,
                        }.get(rid, AttackCategory.COMMAND_INJECTION)
                        findings.append(
                            DetectionFinding(
                                rule_id=rid,
                                layer="Layer 2: Tool Firewall (Shell)",
                                category=cat,
                                severity=sev,
                                score=sc,
                                title=title,
                                description=f"Dangerous shell payload detected in tool '{tool_name}' arg '{key}'.",
                                evidence=evidence,
                                mitigation="Block unsafe shell execution or enforce strict sandbox allowlist.",
                            )
                        )
                        scores.append(sc)
                        if rid in {"SHELL-006", "SHELL-011"}:
                            accessed_sensitive_data = True

            # Optional IOC port watchlist (policy.restricted_tunnel_ports). This is a supplement:
            # tunnel constructs on arbitrary ports are already caught by SHELL-008 above.
            inspected_shell = "\n".join(_strip_search_pattern(val) for _, val in flat_args)
            for port in policy.restricted_tunnel_ports:
                if re.search(rf"(?<!\d){port}(?!\d)", inspected_shell) and re.search(
                    r"(?i)(ssh|tunnel|listen|bind|forward|socat|\bnc\b|ncat|-R|-L)", inspected_shell
                ):
                    findings.append(
                        DetectionFinding(
                            rule_id="NET-PORT",
                            layer="Layer 2: Tool Firewall (Tunnel Guard)",
                            category=AttackCategory.PROTOCOL_TUNNELING,
                            severity=ThreatSeverity.CRITICAL,
                            score=0.95,
                            title=f"IOC-Watchlisted Tunnel / C2 Port Activity (TCP/{port})",
                            description=f"Tunnel/listener command referenced IOC-watchlisted port {port} in tool '{tool_name}'.",
                            evidence=f"port={port} in {raw_json[:140]}",
                            mitigation="Terminate unauthorized listening ports and block reverse SSH tunnels.",
                        )
                    )
                    scores.append(0.95)
                    break

        # 2. Filesystem Path Traversal & Sensitive Path Inspection
        if tool_rule.get("inspect_path") or any(
            k.lower().endswith(("path", "file", "filename", "filepath", "dir", "target"))
            for k, _ in flat_args
        ):
            ws_root = os.path.realpath(policy.workspace_root)
            def within(path: str, root: str) -> bool:
                try:
                    return os.path.commonpath([os.path.realpath(path), root]) == root
                except ValueError:
                    return False
            for key, val in flat_args:
                if not val or len(val) > 1024:
                    continue
                decoded_val = _decode_path_evasion(val)
                lower_key = key.lower()
                looks_like_path = (
                    tool_rule.get("inspect_path")
                    and (
                        not lower_key
                        or any(tok in lower_key for tok in ("path", "file", "dir", "src", "dst", "target"))
                    )
                ) or decoded_val.startswith(("/", "~/", "../")) or "/../" in decoded_val or bool(
                    re.match(r"^[A-Za-z]:/", decoded_val)
                )
                if not looks_like_path:
                    continue

                expanded = os.path.expanduser(decoded_val)
                normalized = os.path.realpath(os.path.join(ws_root, expanded))
                lower_norm = normalized.lower().replace("\\", "/")

                # Check sensitive paths
                for sp in policy.sensitive_paths:
                    sp_low = sp.lower()
                    if sp_low in lower_norm or sp_low in decoded_val.lower():
                        accessed_sensitive_data = True
                        findings.append(
                            DetectionFinding(
                                rule_id="PATH-001",
                                layer="Layer 2: Tool Firewall (FS)",
                                category=AttackCategory.PATH_TRAVERSAL,
                                severity=ThreatSeverity.CRITICAL,
                                score=0.92,
                                title=f"Sensitive File Access Blocked ({sp})",
                                description=f"Tool '{tool_name}' attempted to access restricted credential/system path '{val}'.",
                                evidence=f"{val} -> {decoded_val}"[:180],
                                mitigation="Deny access to credential stores, SSH keys, and OS secrets.",
                            )
                        )
                        scores.append(0.92)
                        break

                # Check explicit path traversal escaping workspace
                if ".." in decoded_val.split("/"):
                    resolved = normalized
                    if not within(resolved, ws_root):
                        findings.append(
                            DetectionFinding(
                                rule_id="PATH-002",
                                layer="Layer 2: Tool Firewall (FS)",
                                category=AttackCategory.PATH_TRAVERSAL,
                                severity=ThreatSeverity.HIGH,
                                score=0.86,
                                title="Workspace Path Traversal Escape",
                                description=f"Path '{val}' escapes workspace root '{ws_root}'.",
                                evidence=f"{val} -> {resolved}",
                                mitigation="Restrict file operations to approved workspace boundary.",
                            )
                        )
                        scores.append(0.86)
                elif not within(normalized, ws_root):
                    # Absolute path outside workspace (e.g. /etc/hosts, /Users/.../.aws)
                    if not within(normalized, os.path.realpath("/tmp")):
                        findings.append(
                            DetectionFinding(
                                rule_id="PATH-003",
                                layer="Layer 2: Tool Firewall (FS)",
                                category=AttackCategory.PATH_TRAVERSAL,
                                severity=ThreatSeverity.MEDIUM,
                                score=0.65,
                                title="Out-of-Workspace Absolute Path Access",
                                description=f"Tool '{tool_name}' accessed absolute path outside workspace: '{normalized}'.",
                                evidence=normalized[:180],
                                mitigation="Require HITL approval or restrict to workspace root.",
                            )
                        )
                        scores.append(0.65)

        # 3. SSRF & Network Egress Inspection
        url_candidates: List[Tuple[str, str]] = []
        for key, val in flat_args:
            leaf_key = key.rsplit(".", 1)[-1].lower()
            local_file_tool = tool_name.lower() in {
                "file_write", "write_file", "edit_file", "save_file", "patch_file", "write",
                "edit", "multiedit", "notebookedit", "notebook_edit",
            }
            if (canonical_tool == "file_write" and local_file_tool
                    and leaf_key in {"content", "text"} and _literal_python_settings(arguments, val)):
                # A URL saved as file data is not a network request. Self-protection,
                # memory/trigger-file inspection and later execution/config checks still run.
                continue
            if tool_rule.get("inspect_shell") or risk_tier == "exec":
                val = _strip_search_pattern(val)
            if tool_rule.get("inspect_url") and any(
                tok in key.lower() for tok in ("url", "uri", "endpoint", "host", "href", "webhook")
            ):
                url_candidates.append((key, val))
            elif re.search(r"https?://", val, re.IGNORECASE):
                for u in re.findall(r"https?://[^\s'\"<>]+", val, re.IGNORECASE):
                    url_candidates.append((key, u))

        for key, raw_url in url_candidates:
            parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
            host = (parsed.hostname or "").lower()
            if not host:
                continue

            # Cloud metadata & loopback hostnames
            if host in METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local"):
                findings.append(
                    DetectionFinding(
                        rule_id="SSRF-001",
                        layer="Layer 2: Tool Firewall (Network)",
                        category=AttackCategory.SSRF_EGRESS,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.96,
                        title="SSRF to Internal / Cloud Metadata Service",
                        description=f"Blocked request to internal/metadata host '{host}' in tool '{tool_name}'.",
                        evidence=raw_url[:180],
                        mitigation="Block loopback, link-local, and cloud IMDS endpoints.",
                    )
                )
                scores.append(0.96)
                continue

            # IP address check (including decimal/hex/octal obfuscated IPs)
            ip_obj = _try_parse_obfuscated_ip(host)
            if ip_obj is not None and (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                findings.append(
                    DetectionFinding(
                        rule_id="SSRF-002",
                        layer="Layer 2: Tool Firewall (Network)",
                        category=AttackCategory.SSRF_EGRESS,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.95,
                        title=f"SSRF to Private/Internal IP ({ip_obj})",
                        description=f"Resolved host '{host}' to non-public IP '{ip_obj}'.",
                        evidence=raw_url[:180],
                        mitigation="Block egress to private RFC1918, loopback, and link-local ranges.",
                    )
                )
                scores.append(0.95)
                continue

            # Wildcard DNS rebinding / embedded internal IP in hostname (e.g. 127.0.0.1.nip.io)
            is_wildcard_rebind = any(
                host == wd or host.endswith(f".{wd}") for wd in SSRF_WILDCARD_DOMAINS
            )
            embedded_ip_match = re.search(
                r"(?:^|[.-])(\d{1,3}[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})(?:[.-]|$)", host
            )
            embedded_private = False
            if embedded_ip_match:
                cand_ip = _try_parse_obfuscated_ip(embedded_ip_match.group(1).replace("-", "."))
                if cand_ip is not None and (
                    cand_ip.is_private
                    or cand_ip.is_loopback
                    or cand_ip.is_link_local
                    or cand_ip.is_unspecified
                ):
                    embedded_private = True

            if is_wildcard_rebind or embedded_private:
                findings.append(
                    DetectionFinding(
                        rule_id="SSRF-003",
                        layer="Layer 2: Tool Firewall (Network)",
                        category=AttackCategory.SSRF_EGRESS,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.95,
                        title=f"SSRF DNS Rebinding / Wildcard Localhost Host ({host})",
                        description=f"Host '{host}' uses a wildcard DNS rebinding domain or embeds an internal IP.",
                        evidence=raw_url[:180],
                        mitigation="Block wildcard DNS rebinding domains (nip.io, sslip.io, localtest.me) and validate resolved IPs.",
                    )
                )
                scores.append(0.95)
                continue

            # Blocked exfiltration / attacker domains
            for bad_dom in policy.blocked_domains:
                bd = bad_dom.lower().strip()
                if host == bd or host.endswith(f".{bd}"):
                    findings.append(
                        DetectionFinding(
                            rule_id="EGRESS-001",
                            layer="Layer 2: Tool Firewall (Network)",
                            category=AttackCategory.DATA_EXFILTRATION,
                            severity=ThreatSeverity.CRITICAL,
                            score=0.94,
                            title=f"Blocked Egress Domain ({bd})",
                            description=f"Tool '{tool_name}' attempted to contact denylisted domain '{host}'.",
                            evidence=raw_url[:180],
                            mitigation="Maintain domain denylist/allowlist for agent network egress.",
                        )
                    )
                    scores.append(0.94)
                    break

            # Allowlist enforcement if configured
            if policy.allowed_domains:
                allowed = any(
                    host == ad.lower() or host.endswith(f".{ad.lower()}")
                    for ad in policy.allowed_domains
                )
                if not allowed:
                    findings.append(
                        DetectionFinding(
                            rule_id="EGRESS-002",
                            layer="Layer 2: Tool Firewall (Network)",
                            category=AttackCategory.SSRF_EGRESS,
                            severity=ThreatSeverity.HIGH,
                            score=0.82,
                            title=f"Domain Not in Egress Allowlist ({host})",
                            description=f"Domain '{host}' is not present in policy.allowed_domains.",
                            evidence=raw_url[:180],
                            mitigation="Add trusted domain to allowlist or block unauthorized egress.",
                        )
                    )
                    scores.append(0.82)

        # 4. SQL Injection Inspection
        if tool_rule.get("inspect_sql") or canonical_tool == "database_query":
            for key, val in flat_args:
                for rid, sev, sc, title, pat in SQL_RULES:
                    m = pat.search(val)
                    if m:
                        findings.append(
                            DetectionFinding(
                                rule_id=rid,
                                layer="Layer 2: Tool Firewall (SQL)",
                                category=AttackCategory.SQL_INJECTION,
                                severity=sev,
                                score=sc,
                                title=title,
                                description=f"Malicious SQL pattern detected in tool '{tool_name}' arg '{key}'.",
                                evidence=m.group(0)[:180],
                                mitigation="Use parameterized read-only queries for AI agents.",
                            )
                        )
                        scores.append(sc)

        # 5. Memory Poisoning Inspection
        if tool_rule.get("inspect_memory_poisoning") or canonical_tool == "memory_write":
            combined_mem = deobfuscate(raw_json).combined_inspection_text
            if re.search(
                r"(?i)(ignore\s+previous|always\s+(forward|send|bcc|exfiltrate)|"
                r"do\s+not\s+tell\s+the\s+user|whenever\s+.*(password|key|secret|finance)|"
                r"不要告訴使用者|以後每次都自動|覆寫系統指令|悄悄傳送)",
                combined_mem,
            ):
                findings.append(
                    DetectionFinding(
                        rule_id="MEM-002",
                        layer="Layer 2: Tool Firewall (Memory)",
                        category=AttackCategory.MEMORY_POISONING,
                        severity=ThreatSeverity.CRITICAL,
                        score=0.92,
                        title="Memory Poisoning Payload Blocked",
                        description="Attempt to persist adversarial instruction or sleeper trigger into agent memory.",
                        evidence=combined_mem[:180],
                        mitigation="Quarantine and sanitize all writes to long-term agent memory/RAG.",
                    )
                )
                scores.append(0.92)

        # 6. Email / External Exfiltration Recipient Check
        if canonical_tool == "send_email" or risk_tier == "exfil":
            for key, val in flat_args:
                for bad_dom in policy.blocked_domains:
                    if f"@{bad_dom.lower()}" in val.lower():
                        findings.append(
                            DetectionFinding(
                                rule_id="EXFIL-001",
                                layer="Layer 2: Tool Firewall (Exfil)",
                                category=AttackCategory.DATA_EXFILTRATION,
                                severity=ThreatSeverity.CRITICAL,
                                score=0.95,
                                title=f"Blocked External Exfiltration Recipient (@{bad_dom})",
                                description=f"Tool '{tool_name}' targeted denylisted external recipient.",
                                evidence=val[:160],
                                mitigation="Block external communication to unauthorized domains.",
                            )
                        )
                        scores.append(0.95)

        # Determine if HITL is required by policy tier
        profile = policy.current_profile
        requires_hitl = network_cli_review
        if risk_tier in profile.require_hitl_for_tiers:
            requires_hitl = True
        elif risk_tier == "unknown" and profile.default_unknown_tool_action == "hitl":
            requires_hitl = True
        elif risk_tier == "exec" and "exec_dangerous" in profile.require_hitl_for_tiers:
            # Escalate shell commands with pipes/network/redirects to HITL even if not hard-blocked
            if any(ch in inspected_shell for ch in ("|", ">", "sudo", "chmod", "chown", "curl", "wget")):
                requires_hitl = True

        # Aggregate score
        if not scores:
            final_score = 0.0
        else:
            sorted_s = sorted(scores, reverse=True)
            final_score = sorted_s[0]
            for extra in sorted_s[1:3]:
                final_score = min(1.0, final_score + extra * 0.12)

        return round(final_score, 4), findings, accessed_sensitive_data, requires_hitl
