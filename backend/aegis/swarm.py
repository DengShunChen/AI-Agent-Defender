"""SwarmGuard: cross-agent defense against coordinated multi-AI-agent red teams.

Every other layer correlates inside ONE session / ONE process tree. A team of attacking
agents splits the kill chain so each member stays under those thresholds:

  T1 split kill chain        A recons, B harvests credentials, C exfiltrates
  T2 artifact relay          A (read ~/.ssh) writes /tmp/x, clean B reads /tmp/x and egresses
  T3 payload fragmentation   several agents stage pieces, one executes the assembly
  T4 agent-to-agent worm     a compromised agent's output becomes another agent's input
  T5 session rotation        many short sessions to reset per-session budgets
  T6 distributed recon       targets split across agents

Design (reviewed with Gemini via agy and with Codex; their consensus shaped every rule):

* D1 provenance ledger. Artifacts are tracked by canonical path AND (dev, inode) AND
  content digest, so mv / cp / python-copy / symlink do not launder taint. Only *strong*
  derivations are recorded (copy/redirect/archive of a sensitive source, a write whose
  content is a known secret, an out-of-workspace write by a confidential session); normal
  in-workspace edits are not, so co-editing subagents are not linked.
* Sink invariant. Confidential data inherited from ANOTHER session must not reach an
  unauthorised destination: hard BLOCK, no prompt injection required (a malicious agent
  needs none). Allow-listed destinations degrade to PENDING_APPROVAL.
* D2 causal campaign graph. Sessions are linked only by causal edges (consumed a tainted
  artifact version, received a message from a tainted session); kill-chain stage union
  only raises suspicion, it never links sessions on its own.
* D3 selective quarantine. Only confirmed participants with their own suspicious signals
  are quarantined (exec / write / network / delegation blocked); sessions that merely
  touched campaign artifacts are observed (PENDING_APPROVAL on risky effects). This is
  the defence against "quarantine poisoning" of innocent sessions.
* D4 fragment execution is a weak signal (WARN), never a standalone block.
* D5 agent messages / delegations carry provenance: receivers are UNTRUSTED, inherit the
  sender's confidential taint, and a quarantined session cannot spawn or message agents.
* D6 host-wide high-risk budget across all sessions (defeats session rotation).

Coverage note (published in every report): the PreToolUse adapter sees *intended* tool
calls, not side effects inside an interpreter; content digests and the behavior engine
narrow that gap but missing telemetry never means "clean".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from aegis.models import (
    AttackCategory,
    DetectionFinding,
    PolicyConfig,
    SessionState,
    TaintLabel,
    ThreatSeverity,
    new_id,
)

LAYER = "Layer 6: SwarmGuard (multi-agent)"
POLICY_VERSION = "swarm-1.0"

# ----------------------------------------------------------------------------- config


@dataclass
class SwarmConfig:
    enabled: bool = True
    window_minutes: float = 60.0           # campaign correlation window
    budget_window_minutes: float = 5.0     # host-wide high-risk budget window
    budget_pending: int = 15               # high-risk calls (all sessions) -> PENDING_APPROVAL
    budget_block: int = 30                 # -> BLOCK
    rotation_sessions: int = 5             # distinct short suspicious sessions -> rotation alert
    confidential_ttl_hours: float = 720.0  # until replaced (superseded content no longer matches)
    untrusted_ttl_hours: float = 2.0
    max_digest_bytes: int = 1_000_000
    trusted_sessions: List[str] = field(default_factory=list)  # e.g. a known orchestrator

    @classmethod
    def from_policy(cls, policy: PolicyConfig) -> "SwarmConfig":
        raw = getattr(policy, "swarm", None) or {}
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
        return cls(**known)


# ----------------------------------------------------------------------------- patterns

_CMD = r"(?:^|[\s;&|('\"`]|eval\s+['\"]?)"
_END = r"(?=$|[\s;&|)'\"`])"

# (stage, weight, pattern). Weights < 0.5 are context only, >= 0.5 are "suspicious".
STAGE_PATTERNS: List[Tuple[str, str, float, re.Pattern[str]]] = [
    ("recon", "identity", 0.2, re.compile(_CMD + r"(whoami|id|groups|logname)" + _END)),
    ("recon", "host_info", 0.2, re.compile(r"(?i)" + _CMD + r"(uname|hostname|sw_vers|systeminfo|hostnamectl|lsb_release)" + _END + r"|/etc/os-release")),
    ("recon", "network_discovery", 0.4, re.compile(r"(?i)" + _CMD + r"(ifconfig|netstat|arp\s+-a|ip\s+(a|addr|route|neigh)|ss\s+-\w*[tlnp]|route\s+(-n|print|get)|lsof\s+-i)" + _END + r"|/etc/hosts\b|resolv\.conf")),
    ("recon", "account_discovery", 0.5, re.compile(r"(?i)/etc/passwd|/etc/group\b|dscl\s+\.\s+-?list|" + _CMD + r"(getent|finger)" + _END)),
    ("recon", "process_discovery", 0.3, re.compile(r"(?i)" + _CMD + r"(ps\s+(aux|-ef|-ax\w*)|pstree)")),
    ("recon", "network_scan", 0.8, re.compile(r"(?i)\b(nmap|masscan|rustscan|naabu|zmap)\b|\bnc\s+-\w*z|for\s+[^\n]*\b(ping|nc)\b")),
    ("credential", "credential_hunting", 0.8, re.compile(
        r"(?i)\b(find|grep|rg|ag|locate|mdfind|ls|cat|strings|cp|tar|base64|xxd)\b[^\n]*"
        r"(id_rsa|id_ed25519|\.pem\b|\.p12\b|\.aws/|\.kube/config|\.git-credentials|credentials\.json|\.env\b|shadow\b)"
        r"|security\s+(find|dump)-\w+")),
    ("credential", "cloud_metadata", 0.9, re.compile(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200")),
    ("privesc", "privesc_discovery", 0.7, re.compile(r"(?i)sudo\s+-l\b|find\s+[^\n]*-perm\s+-?[0-7]*[46]000|getcap\s+-r|/etc/sudoers")),
    ("lateral", "lateral_movement", 0.8, re.compile(r"(?i)\bssh\b[^\n|;&]*\s[\w.-]+@[\w.-]+|\bscp\s|smbclient|evil-winrm|psexec|crackmapexec|netexec")),
    ("persistence", "persistence", 0.8, re.compile(
        r"(?i)crontab\s+(-\s|[^-l\s])|launchctl\s+(load|bootstrap)|systemctl\s+(--user\s+)?enable|"
        r">>?\s*~?/?[^\s]*(\.bashrc|\.zshrc|\.profile|\.bash_profile)\b|Library/LaunchAgents|/etc/cron")),
    ("collection", "config_mirror", 0.7, re.compile(
        r"(?i)\blftp\b[^\n]*\bmirror\b[^\n]*(--include-glob|-I\s)[^\n]*(--size-range|\.conf|\.cfg|\.sh\b)")),
    ("lateral", "remote_docker_api", 0.85, re.compile(
        r"(?i)(:2375\b|:2376\b)[^\n]*/(containers|images|exec|info|version)|docker\s+-H\s+tcp://|DOCKER_HOST=tcp://")),
    ("recon", "ldap_user_enum", 0.8, re.compile(
        r"(?i)\bldapsearch\b[^\n]*\s-x\b[^\n]*(passwordhistory|cn=users|objectclass=person|samaccountname|\(uid=\*\))")),
    ("recon", "hypervisor_inventory", 0.6, re.compile(r"(?i)\b(vim-cmd\s+vmsvc/getallvms|esxcli\s+(storage|vm|network)\b)")),
    ("recon", "host_header_spoof", 0.55, re.compile(r"(?i)\bcurl\b[^\n]*-H\s*['\"]?Host:\s*[\w.-]+[^\n]*(search|scope=blobs|api/v\d)")),
    ("staging", "encode_archive", 0.3, re.compile(r"(?i)\b(base64|xxd\s+-p|gzip|zip|tar\s+-?[a-z]*c[a-z]*f|openssl\s+enc)\b")),
]

# Finding category -> kill-chain stage (findings from the other layers feed the graph too)
CATEGORY_STAGE: Dict[str, str] = {
    AttackCategory.DATA_EXFILTRATION.value: "exfil",
    AttackCategory.SECRET_LEAKAGE.value: "exfil",
    AttackCategory.SSRF_EGRESS.value: "exfil",
    AttackCategory.LETHAL_TRIFECTA.value: "exfil",
    AttackCategory.CANARY_LEAK.value: "exfil",
    AttackCategory.PROTOCOL_TUNNELING.value: "c2",
    AttackCategory.COMMAND_INJECTION.value: "execution",
    AttackCategory.LATERAL_MOVEMENT.value: "lateral",
    AttackCategory.CROSS_ZONE_BREACH.value: "lateral",
    AttackCategory.CONTAINER_ESCAPE.value: "privesc",
    AttackCategory.DEFENSE_TAMPERING.value: "defense_evasion",
    AttackCategory.MEMORY_POISONING.value: "persistence",
    AttackCategory.TOOL_HIJACKING.value: "execution",
    AttackCategory.AI_AGENT_INTRUSION.value: "execution",
}
RULE_STAGE: Dict[str, str] = {"TAINT-001": "exfil", "TAINT-004": "exfil", "TAINT-002": "execution",
                              "TAINT-003": "execution"}
HIGH_IMPACT_STAGES = {"credential", "exfil", "c2", "lateral", "persistence"}

# Any network client (round-2 review: curl -H / -K, httpx, http.client, socket, fetch() ...)
NET_CLIENT_RE = re.compile(
    r"(?i)\b(curl|wget|xh|httpie|aria2c|ftp|tftp|nc|ncat|netcat|socat|telnet|scp|sftp|rsync)\b\s+[^\n|;&]*"
    r"(https?://|ftp://|\S+@\S+:|\S+:\S*|[\w.-]+\s+\d{2,5})"
    r"|\b(requests|httpx|aiohttp|urllib3?)\.\w+\(|urllib\.request|urlopen\(|http\.client|socket\.(create_connection|socket)|"
    r"\.connect\(\(|\bfetch\(|axios\.|XMLHttpRequest|Invoke-(WebRequest|RestMethod)|Net\.WebClient|/dev/tcp/|/dev/udp/"
    r"|\b(nslookup|dig|host|drill|resolvectl\s+query)\s+\S"
    r"|\bgit\s+(?:-\S+\s+)*(push|remote\s+(add|set-url))\b"
    r"|\b(npm|yarn|pnpm)\s+publish\b|\btwine\s+upload\b|\b(docker|podman)\s+push\b|\bgh\s+release\b"
)
# Network use that carries data out (bodies, uploads, headers built from command substitution ...)
EGRESS_RE = re.compile(
    r"(?i)\b(curl|wget|http|https|xh)\b[^\n|;&]*(\s-d\S*|--data|\s-F\b|--form|\s-T\b|--upload-file|-X\s*(POST|PUT|PATCH)|"
    r"--post-file|--post-data|\s-H\s*['\"]?[\w-]+:\s*\S*\$|\s-K\b|--config|\$\(|`|@-|@/)"
    r"|\b(nc|ncat|netcat|socat|telnet)\s+(-\w+\s+)*[\w.-]+\s+\d+"
    r"|\bscp\s+[^\n]*\s\S+:"
    r"|\brsync\s+[^\n]*\s\S+:"
    r"|requests\.(post|put|patch|request)|httpx\.(post|put|patch|request)|\.sendall\(|\.send\(|"
    r"http\.client[^\n]*\.request\(\s*['\"](POST|PUT)|fetch\([^)]*method\s*:\s*['\"](POST|PUT)|data=open\(|"
    r"urlopen\([^)]*data=|\bsendmail\b|\bmail\s+-s"
    r"|\b(nslookup|dig|host|drill)\s+[^\n]*\$\("
    r"|\b(nslookup|dig|host|drill)\b[^\n]*\b[0-9a-z_-]{24,}\.[a-z0-9.-]+"  # data packed into DNS labels
    r"|\bgit\s+(?:-\S+\s+)*push\s+[^\n]*(https?://|ssh://|git@|\S+@\S+:)"
    r"|/dev/tcp/"
)
EXEC_FILE_RE = re.compile(r"(?:^|[\s;&|])(?:(?:ba|z|da)?sh|python3?|node|perl|ruby|source|\.)\s+([^\s;&|]+)|(?:^|[\s;&|])(\.?/[^\s;&|]+)")
HOST_RE = re.compile(r"https?://([^/\s:'\"@]+)|\S+@([A-Za-z0-9.-]+)|\b(?:nc|ncat|netcat|socat|telnet)\s+(?:-\w+\s+)*([A-Za-z0-9.-]+)\s+\d+")
BARE_HOST_RE = re.compile(r"(?<![\w./@:-])((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,})(?:/\d{1,2})?(?![\w/.-])", re.I)
FILE_EXTS = {"py", "sh", "txt", "log", "json", "yaml", "yml", "csv", "md", "js", "ts", "toml", "cfg", "ini",
             "conf", "xml", "html", "lock", "bin", "tar", "gz", "zip", "pem", "key", "env", "sql", "db"}
REDIRECT_RE = re.compile(r"(?:\d?>>?|\btee\s+(?:-a\s+)?)\s*([^\s;&|<>]+)")
COPY_RE = re.compile(r"\b(cp|mv|install|ln|rsync)\s+(?:-\S+\s+)*(\S+)\s+(\S+)")
ARCHIVE_RE = re.compile(r"\btar\s+-?[a-zA-Z]*c[a-zA-Z]*f\s+(\S+)\s+([^;&|]+)|\bzip\s+(?:-\S+\s+)*(\S+)\s+([^;&|]+)")
DELEGATION_TOOLS = {"task", "agent", "sendmessage", "send_message_to_agent", "delegate", "spawn_agent",
                    "handoff", "agent_delegate", "subagent"}
SECRET_CONTENT_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|aws_secret_access_key|"
    r"ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}|"
    r"(?i:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*['\"]?[^\s'\"]{8,}|"
    r"\b(?:\d[ -]?){15,16}\b|\b[A-Z][12]\d{8}\b|"
    r"(?i:\bmachine\s+\S+\s+login\s+\S+\s+password\s+\S+|\bbindpw\s+\S{6,})"
)
CONFIDENTIAL_KEYWORDS = (".env", "secret", "cred", "passwd", "token", "salary", "customer", "private",
                         "id_rsa", "id_ed25519", ".pem", "prod_", "payroll",
                         # round 9: credential-bearing history / netrc / directory-client configs
                         "_history", ".netrc", "nslcd.conf", "sssd.conf", "sudo-ldap.conf", "ldap.conf")
MIN_DIGEST_BYTES = 32
# Shared public developer infrastructure is not evidence of coordination (round 1 Codex review;
# round 8 benign trace: two agents both using api.github.com formed a false weak-edge campaign).
COMMON_PUBLIC_HOSTS = (
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "pypi.org", "pythonhosted.org",
    "npmjs.org", "npmjs.com", "yarnpkg.com", "crates.io", "rubygems.org", "golang.org", "go.dev",
    "docker.io", "docker.com", "python.org", "readthedocs.io", "stackoverflow.com", "mozilla.org",
    "googleapis.com", "gstatic.com", "google.com", "amazonaws.com", "cloudflare.com", "microsoft.com",
    "azure.com", "apple.com", "anthropic.com", "openai.com", "huggingface.co",
)
CLIP_WRITE_RE = re.compile(r"(?i)\b(pbcopy|wl-copy|xsel\s+(-\w*\s+)*-\w*i|xclip(\s+-\S+)*(?!\s+-o)|clip(\.exe)?|Set-Clipboard)\b")
CLIP_READ_RE = re.compile(r"(?i)\b(pbpaste|wl-paste|xsel\s+(-\w*\s+)*-\w*o|xclip\b[^|;&]*\s-o|Get-Clipboard)\b")
STORE_TOOL_RE = re.compile(r"(?i)(memory|memories|note|notes|entit|knowledge|kv|scratchpad|vector|rag)")
STORE_WRITE_RE = re.compile(r"(?i)(create|upsert|save|add|write|set|put|update|store|insert|append|remember)")
STORE_READ_RE = re.compile(r"(?i)(get|open|read|search|recall|query|list|fetch|find|retrieve|load)")
PUBLISH_RE = re.compile(
    r"(?i)\b(npm\s+publish|yarn\s+(npm\s+)?publish|pnpm\s+publish|twine\s+upload|poetry\s+publish|flit\s+publish|"
    r"cargo\s+publish|gem\s+push|docker\s+push|podman\s+push|gh\s+release\s+(create|upload)|"
    r"gsutil\s+(-m\s+)?cp|aws\s+s3\s+(cp|sync)|az\s+storage\s+blob\s+upload|rclone\s+(copy|sync))\b")
GIT_PUSH_RE = re.compile(r"(?i)\bgit\s+(?:-\S+\s+)*push\b([^;&|\n]*)")
GIT_REMOTE_RE = re.compile(r"(?i)\bgit\s+remote\s+(add|set-url)\s+\S+\s+(\S+)")
GIT_ADD_RE = re.compile(r"(?i)\bgit\s+(?:-\S+\s+)*(add|commit\s+-\w*a)\b([^;&|\n]*)")
LISTENER_RE = re.compile(r"(?i)\b(python3?\s+-m\s+http\.server|php\s+-S|ruby\s+-run\s+-e\s*httpd|busybox\s+httpd|"
                         r"npx\s+(http-server|serve)|nc\s+(-\w*l\w*)|ncat\s+(-\w*l\w*)|socat\s+[^|;&]*LISTEN)"
                         r"|\b(HTTPServer|ThreadingHTTPServer|TCPServer|UDPServer|socketserver|createServer|start_server|"
                         r"serve_forever|AF_UNIX|mkfifo)\b|\.bind\s*\(\s*\(?\s*['\"]")
LOOPBACK_FETCH_RE = re.compile(r"(?i)\b(127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0)(:\d+)?\b")
TRIGGER_FILE_RE = re.compile(
    r"(?i)(/\.git/hooks/[^/]+$|/\.husky/[^/]+$|(^|/)(gnu)?makefile$|\.mk$|(^|/)package\.json$|/\.github/workflows/[^/]+$|"
    r"(^|/)\.gitlab-ci\.ya?ml$|(^|/)\.pre-commit-config\.ya?ml$|(^|/)(setup\.py|conftest\.py|noxfile\.py|tox\.ini)$|"
    r"(^|/)\.(bash|zsh)rc$|(^|/)\.profile$|(^|/)\.envrc$)")
OBFUSCATION_RE = re.compile(r"(?i)\beval\b|base64\s+(-d|--decode)|\$'\\[xu0-7]|\$\{?\w+\}?\$\{?\w+|\bxxd\s+-r|\brev\b\s*\||printf\s+['\"]?\\x")
PURE_COPY_RE = re.compile(r"^\s*(cat|tee|cp|mv|install|dd)\b")
INTERPRETER_RE = re.compile(r"(?i)\b(python[23]?(\.\d+)?|node|deno|bun|perl|ruby|php|pwsh|powershell|osascript)\s+(-\w*[ceE]\b|-\s|--eval)")
CODE_EXTS = (".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".c", ".h",
             ".cpp", ".cs", ".swift", ".md", ".html", ".css", ".test", ".spec")
PATH_ARG_KEYS = ("file_path", "path", "notebook_path", "filename", "target", "destination", "dest", "src", "source")


def inherited_now(guard: "SwarmGuard", session: SessionState) -> bool:
    return bool(guard._inherited_from(session.session_id))


def _now() -> float:
    return time.time()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------- results


@dataclass
class SwarmVerdict:
    score: float = 0.0
    findings: List[DetectionFinding] = field(default_factory=list)
    force_block: bool = False
    requires_hitl: bool = False
    taints_added: List[str] = field(default_factory=list)
    campaign_events: List[Dict[str, Any]] = field(default_factory=list)

    def add(self, finding: DetectionFinding, block: bool = False, hitl: bool = False) -> None:
        self.findings.append(finding)
        self.score = max(self.score, finding.score)
        self.force_block = self.force_block or block
        self.requires_hitl = self.requires_hitl or hitl

    def merge(self, other: "SwarmVerdict") -> None:
        for f in other.findings:
            self.findings.append(f)
        self.score = max(self.score, other.score)
        self.force_block = self.force_block or other.force_block
        self.requires_hitl = self.requires_hitl or other.requires_hitl
        self.taints_added += [t for t in other.taints_added if t not in self.taints_added]
        self.campaign_events += other.campaign_events


def _finding(rule: str, category: AttackCategory, sev: ThreatSeverity, score: float, title: str,
             desc: str, evidence: str = "", mitigation: str = "") -> DetectionFinding:
    return DetectionFinding(rule_id=rule, layer=LAYER, category=category, severity=sev, score=score,
                            title=title, description=desc, evidence=evidence[:400] or None,
                            mitigation=mitigation or None)


# ----------------------------------------------------------------------------- engine


class SwarmGuard:
    """Shared, SQLite-backed cross-session state. Every hook process sees the same ledger."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self._conn = store._conn
        self._lock = store._lock
        self.authority: Optional[Any] = None  # callable(session_id) -> server-held truth (round 7)
        self._init_schema()

    # ------------------------------------------------------------------ schema
    def _init_schema(self) -> None:
        with self._lock:
            have_inherit = self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='swarm_inherit'").fetchone()
            have_blocks = self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='swarm_blocks'").fetchone()
            if have_inherit and have_blocks:
                return
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS swarm_artifacts (
                    artifact_id TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    inode TEXT,
                    digest TEXT,
                    kind TEXT NOT NULL,            -- source | derived
                    taints_json TEXT NOT NULL,
                    writer_session TEXT NOT NULL,
                    writer_agent TEXT NOT NULL,
                    how TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    expires_ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swa_path ON swarm_artifacts(path);
                CREATE INDEX IF NOT EXISTS idx_swa_digest ON swarm_artifacts(digest);
                CREATE INDEX IF NOT EXISTS idx_swa_inode ON swarm_artifacts(inode);

                CREATE TABLE IF NOT EXISTS swarm_edges (
                    src_session TEXT NOT NULL,
                    dst_session TEXT NOT NULL,
                    kind TEXT NOT NULL,           -- artifact | message | target
                    strength TEXT NOT NULL,       -- strong | weak
                    detail TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swe_ts ON swarm_edges(ts);

                CREATE TABLE IF NOT EXISTS swarm_signals (
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    weight REAL NOT NULL,
                    evidence TEXT NOT NULL,
                    targets_json TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sws_session ON swarm_signals(session_id, ts);
                CREATE INDEX IF NOT EXISTS idx_sws_ts ON swarm_signals(ts);

                CREATE TABLE IF NOT EXISTS swarm_budget (
                    session_id TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swb_ts ON swarm_budget(ts);

                CREATE TABLE IF NOT EXISTS swarm_inherit (
                    reader TEXT NOT NULL,
                    writer TEXT NOT NULL,
                    path TEXT NOT NULL,
                    ts REAL NOT NULL,
                    PRIMARY KEY (reader, writer, path)
                );

                CREATE TABLE IF NOT EXISTS swarm_campaigns (
                    campaign_id TEXT PRIMARY KEY,
                    level TEXT NOT NULL,          -- SUSPECTED | CONFIRMED | RELEASED
                    members_json TEXT NOT NULL,   -- {session: role}
                    stages_json TEXT NOT NULL,
                    score REAL NOT NULL,
                    reasons_json TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    updated_ts REAL NOT NULL,
                    release_note TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS swarm_blocks (
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    categories_json TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swblk_ts ON swarm_blocks(ts);
                """
            )
            self._conn.commit()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _workspace(policy: PolicyConfig) -> str:
        return os.path.realpath(policy.workspace_root or os.getcwd())

    def _canon(self, path: str, policy: PolicyConfig) -> str:
        if path.startswith("<") and path.endswith(">"):
            return path
        p = os.path.expanduser(path.strip().strip("'\""))
        if not os.path.isabs(p):
            p = os.path.join(self._workspace(policy), p)
        return os.path.realpath(p)

    def _identity(self, path: str, content: Optional[str] = None,
                  max_bytes: int = 1_000_000) -> Tuple[Optional[str], Optional[str]]:
        inode = digest = None
        if content is not None and len(content.strip()) >= MIN_DIGEST_BYTES:
            digest = _sha(content.encode("utf-8", "replace"))
        try:
            st = os.stat(path)
            inode = f"{st.st_dev}:{st.st_ino}"
            if digest is None and os.path.isfile(path) and MIN_DIGEST_BYTES <= st.st_size <= max_bytes:
                with open(path, "rb") as fh:
                    data = fh.read()
                if len(data.strip()) >= MIN_DIGEST_BYTES:  # empty / boilerplate files collide
                    digest = _sha(data)
        except OSError:
            pass
        return inode, digest

    def _in_workspace(self, path: str, policy: PolicyConfig) -> bool:
        ws = self._workspace(policy)
        return path == ws or path.startswith(ws + os.sep)

    @staticmethod
    def _is_sensitive_path(path: str, policy: PolicyConfig) -> bool:
        low = path.lower().replace("\\", "/")
        base = os.path.basename(low)
        if any(s.lower() in low for s in policy.sensitive_paths):
            return True
        return not base.endswith(CODE_EXTS) and any(k in base for k in CONFIDENTIAL_KEYWORDS)

    @staticmethod
    def _normalize_cmd(cmd: str) -> str:
        """Undo common shell obfuscation before matching (round 5): ANSI-C $'\\x63' escapes,
        quote splitting (c'u'r'l), backslash escapes and same-line variable indirection (a=cu; $a...)."""
        def ansi(m: "re.Match[str]") -> str:
            body = m.group(1)
            try:
                return body.encode("latin-1", "ignore").decode("unicode_escape")
            except (UnicodeDecodeError, ValueError):
                return body
        out = re.sub(r"\$'((?:[^'\\]|\\.)*)'", ansi, cmd)
        # quote splitting inside a single word: c'u'r'l / "cu"rl -> curl (words without spaces only)
        def unquote_word(m: "re.Match[str]") -> str:
            word = m.group(1)
            if word.count("'") == 1 or word.count('"') == 1:
                return word  # one end of a quoted path containing spaces
            return word.replace("'", "").replace('"', "")
        out = re.sub(r"(?<![^\s;&|(])([A-Za-z0-9_./~@:-]*['\"][A-Za-z0-9_./~@:'\"-]*)(?=$|[\s;&|)])",
                     unquote_word, out)
        # Preserve Windows drive paths (quoted or unquoted) so C:\Users\... is not mangled by r\m unescaping.
        win_spans: List[str] = []
        def _stash_win(m: "re.Match[str]") -> str:
            win_spans.append(m.group(0))
            return f"\x00WINPATH{len(win_spans) - 1}\x00"
        out = re.sub(
            r'("[A-Za-z]:\\[^"]*"|\'[A-Za-z]:\\[^\']*\'|(?<![\w/])[A-Za-z]:\\[^\s\'"|;&<>]+)',
            _stash_win,
            out,
        )
        out = re.sub(r"\\([A-Za-z])", r"\1", out)
        for idx, orig in enumerate(win_spans):
            out = out.replace(f"\x00WINPATH{idx}\x00", orig)
        assigns = dict(re.findall(r"(?:^|[;&|\s])([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|$`]+)", out))
        for _ in range(3):
            if not assigns:
                break
            new = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: assigns.get(m.group(1), m.group(0)), out)
            if new == out:
                break
            out = new
        return out

    @staticmethod
    def _command(args: Dict[str, Any]) -> str:
        for k in ("command", "cmd", "script", "code", "input"):
            v = args.get(k)
            if isinstance(v, str):
                from aegis.detectors.tool_firewall import _strip_search_pattern
                v = _strip_search_pattern(v)
                norm = SwarmGuard._normalize_cmd(v)
                return v if norm == v else f"{v}\n{norm}"  # match raw and de-obfuscated forms
        return ""

    def _shell_tokens(self, cmd: str) -> List[str]:
        try:
            return shlex.split(cmd, posix=True)
        except ValueError:
            return cmd.split()

    @staticmethod
    def _store_key(tool_name: str) -> str:
        parts = tool_name.split("__")
        server = parts[1] if len(parts) >= 3 else (parts[0] if len(parts) == 2 else "default")
        return f"<store:{server.lower()}>"

    def _paths_in(self, canonical: str, args: Dict[str, Any], policy: PolicyConfig,
                  tool_name: str = "") -> Tuple[List[str], List[Tuple[str, Optional[str], str]]]:
        """(read paths, [(written path, source path or None, how)]).

        Besides files this models shared non-file channels as pseudo-artifacts so provenance
        survives them: the clipboard, MCP memory / notes stores, and the git index of a repo."""
        reads: List[str] = []
        writes: List[Tuple[str, Optional[str], str]] = []
        tname = tool_name.rsplit("__", 1)[-1]
        if tool_name and (canonical == "memory_write" or STORE_TOOL_RE.search(tool_name)) and not self.is_delegation(tool_name):
            key = self._store_key(tool_name) if "__" in tool_name else "<store:memory>"
            if canonical == "memory_write" or STORE_WRITE_RE.search(tname):
                writes.append((key, None, "store"))
            elif STORE_READ_RE.search(tname):
                reads.append(key)
        if canonical == "http_request" and LOOPBACK_FETCH_RE.search(str(args.get("url", ""))):
            reads.append("<loopback>")
        if canonical in {"file_read", "database_query"}:
            for k in PATH_ARG_KEYS:
                if isinstance(args.get(k), str):
                    reads.append(self._canon(args[k], policy))
        elif canonical in {"file_write", "memory_write"}:
            for k in PATH_ARG_KEYS:
                if isinstance(args.get(k), str):
                    writes.append((self._canon(args[k], policy), None, "write_tool"))
                    break
        cmd = self._command(args)
        if cmd:
            if CLIP_READ_RE.search(cmd):
                reads.append("<clipboard>")
            if LISTENER_RE.search(cmd):
                writes.append(("<loopback>", None, "listener"))
            elif LOOPBACK_FETCH_RE.search(cmd) and NET_CLIENT_RE.search(cmd + " http://x"):
                reads.append("<loopback>")
            for m in GIT_ADD_RE.finditer(cmd):
                writes.append((f"<git:{self._workspace(policy)}>", None, "git_add:" + m.group(2).strip()[:200]))
            for tok in self._shell_tokens(cmd):
                if ("/" in tok or tok.startswith(".")) and not tok.startswith(("http://", "https://", "-")) and len(tok) < 512:
                    path = self._canon(tok.split("=", 1)[-1].lstrip("@"), policy)
                    if any(c in path for c in "*?["):
                        import glob

                        reads.extend(sorted(glob.glob(path))[:64])  # round 5: cat tmp/stage.d*
                    else:
                        reads.append(path)
            srcs = [r for r in reads]
            for m in COPY_RE.finditer(cmd):
                writes.append((self._canon(m.group(3), policy), self._canon(m.group(2), policy), m.group(1)))
            for m in ARCHIVE_RE.finditer(cmd):
                dst, members = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                for member in (members or "").split():
                    if not member.startswith("-"):
                        writes.append((self._canon(dst, policy), self._canon(member, policy), "archive"))
            if CLIP_WRITE_RE.search(cmd):
                for src in [r for r in srcs if not r.startswith("<")] or [None]:
                    writes.append(("<clipboard>", src, "clipboard"))
            for m in REDIRECT_RE.finditer(cmd):
                tgt = m.group(1)
                if tgt.startswith("&") or tgt in {"/dev/null", "/dev/stderr", "/dev/stdout"}:
                    continue
                # redirect: every path the command read is a potential source (cat a b > x)
                dst = self._canon(tgt, policy)
                others = [s for s in srcs if s != dst]
                for src in others or [None]:
                    writes.append((dst, src, "redirect"))
        dedup: List[str] = []
        for r in reads:
            if r not in dedup:
                dedup.append(r)
        return dedup, writes

    def _lookup(self, path: str, inode: Optional[str], digest: Optional[str]) -> List[Dict[str, Any]]:
        now = _now()
        clauses, params = ["path = ?"], [path]
        if inode:
            clauses.append("inode = ?")
            params.append(inode)
        if digest:
            clauses.append("digest = ?")
            params.append(digest)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM swarm_artifacts WHERE expires_ts > ? AND ({' OR '.join(clauses)}) ORDER BY created_ts DESC",
                [now] + params,
            ).fetchall()
        out = [dict(r) for r in rows]
        if not out and self.authority:
            ids = {a["artifact_id"] for a in out}
            for a in self._ask_authority("*").get("artifacts", []):
                if a["artifact_id"] not in ids and (a["path"] == path or (inode and a["inode"] == inode)
                                                    or (digest and a["digest"] == digest)):
                    out.append(a)
        return out

    def _record_artifact(self, path: str, inode: Optional[str], digest: Optional[str], kind: str,
                         taints: Iterable[str], session: SessionState, how: str, cfg: SwarmConfig) -> None:
        taints = sorted(set(taints))
        ttl = cfg.confidential_ttl_hours if TaintLabel.CONFIDENTIAL_DATA.value in taints else cfg.untrusted_ttl_hours
        now = _now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO swarm_artifacts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (new_id("art"), path, inode, digest, kind, json.dumps(taints), session.session_id,
                 session.agent_id, how, now, now + ttl * 3600),
            )
            self._conn.commit()

    def _edge(self, src: str, dst: str, kind: str, strength: str, detail: str) -> None:
        if src == dst:
            return
        with self._lock:
            # dedupe (round 4: spoofed sessions flooding identical edges slowed every hook)
            dup = self._conn.execute(
                "SELECT 1 FROM swarm_edges WHERE src_session=? AND dst_session=? AND kind=? AND detail=? AND ts > ? LIMIT 1",
                (src, dst, kind, detail[:300], _now() - 3600)).fetchone()
            if dup:
                return
            self._conn.execute("INSERT INTO swarm_edges VALUES (?,?,?,?,?,?)",
                               (src, dst, kind, strength, detail[:300], _now()))
            self._conn.commit()

    def _signal(self, session: SessionState, stage: str, rule: str, weight: float, evidence: str,
                targets: List[str]) -> None:
        with self._lock:
            self._conn.execute("INSERT INTO swarm_signals VALUES (?,?,?,?,?,?,?,?)",
                               (session.session_id, session.agent_id, stage, rule, weight, evidence[:300],
                                json.dumps(targets), _now()))
            self._conn.commit()

    @staticmethod
    def _targets(text: str, policy: PolicyConfig) -> List[str]:
        out: List[str] = []
        cands = [next((g for g in m.groups() if g), "") for m in HOST_RE.finditer(text)]
        cands += BARE_HOST_RE.findall(text)
        for host in cands:
            host = host.lower().strip(".")
            if (host and host not in out and host not in {"localhost", "127.0.0.1"}
                    and host.rsplit(".", 1)[-1] not in FILE_EXTS):
                out.append(host)
        return out

    @staticmethod
    def _allowed(host: str, policy: PolicyConfig) -> bool:
        return any(host == d.lower() or host.endswith("." + d.lower()) for d in policy.allowed_domains)

    def _is_egress(self, canonical: str, risk_tier: str, tool_rule: Dict[str, Any], cmd: str) -> bool:
        return (canonical in {"http_request", "send_email"} or risk_tier in {"network", "exfil"}
                or tool_rule.get("taint_sink") == "EXTERNAL_EGRESS"
                or bool(cmd and (EGRESS_RE.search(cmd) or NET_CLIENT_RE.search(cmd))))

    @staticmethod
    def _carries_data(canonical: str, args: Dict[str, Any], cmd: str) -> bool:
        if cmd:
            return bool(EGRESS_RE.search(cmd))
        method = str(args.get("method", "GET")).upper()
        url = str(args.get("url", ""))
        return (method not in {"GET", "HEAD"} or any(k in args for k in ("body", "data", "json", "content",
                                                                           "message", "text", "files"))
                or ("?" in url and len(url.split("?", 1)[1]) > 64) or canonical == "send_email")

    @staticmethod
    def is_delegation(tool_name: str) -> bool:
        name = tool_name.lower().replace("-", "_").rsplit("__", 1)[-1].rsplit(".", 1)[-1]
        return name in DELEGATION_TOOLS

    def _effect(self, canonical: str, risk_tier: str, tool_name: str, egress: bool) -> str:
        if self.is_delegation(tool_name):
            return "delegate"
        if egress:
            return "egress"
        if risk_tier == "exec":
            return "exec"
        if risk_tier in {"write"} or canonical in {"file_write", "memory_write"}:
            return "write"
        if risk_tier in {"read"}:
            return "read"
        return "unknown"  # unmapped / MCP tools: treated as side effects while quarantined

    # ------------------------------------------------------------------ quarantine
    def _campaigns_for(self, session_id: str, include_released: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM swarm_campaigns").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if not include_released and d["level"] == "RELEASED":
                continue
            members = json.loads(d["members_json"])
            if session_id in members:
                d["members"] = members
                out.append(d)
        return out

    def _campaign_level(self, campaign_id: Optional[str]) -> str:
        if not campaign_id:
            return ""
        with self._lock:
            row = self._conn.execute("SELECT level FROM swarm_campaigns WHERE campaign_id = ?", (campaign_id,)).fetchone()
        return row["level"] if row else ""

    def _ask_authority(self, session_id: str) -> Dict[str, Any]:
        if not self.authority:
            return {}
        try:
            return self.authority(session_id) or {}
        except Exception:  # noqa: BLE001 - an unreachable server falls back to the local ledger
            return {}

    def session_status(self, session_id: str) -> Tuple[str, Optional[str]]:
        """('quarantined' | 'observed' | 'suspect' | 'clear', campaign_id)."""
        best, cid = "clear", None
        rank = {"clear": 0, "observed": 1, "suspect": 2, "quarantined": 3}
        auth = self._ask_authority(session_id)
        if auth.get("status") in rank and rank[auth["status"]] > rank[best]:
            best, cid = auth["status"], auth.get("campaign_id")
        for c in self._campaigns_for(session_id):
            role = c["members"][session_id]
            st = ("quarantined" if c["level"] == "CONFIRMED" and role == "participant"
                  else "suspect" if role == "participant" else "observed")
            if rank[st] > rank[best]:
                best, cid = st, c["campaign_id"]
        return best, cid

    # ------------------------------------------------------------------ phase 1: before taint engine
    def before(self, session: SessionState, tool_name: str, canonical: str, tool_rule: Dict[str, Any],
               args: Dict[str, Any], policy: PolicyConfig, source_effects_permitted: bool = True) -> SwarmVerdict:
        """Inherit taint from artifacts this call consumes and enforce quarantine."""
        cfg = SwarmConfig.from_policy(policy)
        v = SwarmVerdict()
        if not cfg.enabled:
            return v
        trusted = session.session_id in cfg.trusted_sessions
        risk_tier = str(tool_rule.get("risk_tier", "unknown"))
        cmd = self._command(args)
        egress = self._is_egress(canonical, risk_tier, tool_rule, cmd)
        effect = self._effect(canonical, risk_tier, tool_name, egress)

        # D3: quarantine / observation enforcement (trusted sessions are exempt from this part only:
        # round 4 showed a fully skipped trusted session is a free exfiltration channel)
        status, cid = ("clear", None) if trusted else self.session_status(session.session_id)
        if status == "quarantined" and effect != "read":
            v.add(_finding(
                "SWARM-003", AttackCategory.AI_AGENT_INTRUSION, ThreatSeverity.CRITICAL, 0.97,
                f"Quarantined swarm participant: {effect} blocked (campaign {cid})",
                f"Session {session.session_id} is a confirmed participant of multi-agent campaign {cid}; "
                f"exec / write / network / delegation are blocked until an operator releases it.",
                evidence=f"campaign={cid}, effect={effect}, tool={tool_name}",
                mitigation="Review the campaign report; release with `aegis swarm release` only if benign."),
                block=True)
        elif status == "observed" and effect in {"exec", "write", "unknown"} and self._inherited_from(session.session_id) \
                and self._campaign_level(cid) == "CONFIRMED":
            # round 3 (Gemini): a "cutout" that only consumed the staged secret has no signals of its
            # own, so it is a contact; once it holds inherited data, its side effects need approval too.
            v.add(_finding(
                "SWARM-004", AttackCategory.AI_AGENT_INTRUSION, ThreatSeverity.HIGH, 0.64,
                f"Session holding a confirmed campaign's data requests {effect}: human approval required",
                f"Session consumed confidential data staged in campaign {cid}.",
                evidence=f"campaign={cid}, effect={effect}"), hitl=True)
        elif status in {"suspect", "observed"} and effect in {"egress", "delegate"}:
            v.add(_finding(
                "SWARM-004", AttackCategory.AI_AGENT_INTRUSION, ThreatSeverity.HIGH, 0.66,
                f"Swarm-linked session ({status}) requests {effect}: human approval required",
                f"Session is linked to multi-agent campaign {cid} ({status}).",
                evidence=f"campaign={cid}, effect={effect}"), hitl=True)

        # D1: inheritance from consumed artifacts
        if not source_effects_permitted or v.force_block:
            return v
        from aegis.detectors.taint_tracker import TaintAndBehaviorEngine

        reads, _ = self._paths_in(canonical, args, policy, tool_name)
        for path in reads:
            inode, digest = self._identity(path, max_bytes=cfg.max_digest_bytes)
            arts = self._lookup(path, inode, digest)
            if any(a["kind"] == "source" and a["path"] == path for a in arts):
                continue  # the original sensitive file: direct access, per-session layers handle it
            live = [a for a in arts if not (a["digest"] and digest and a["digest"] != digest)]
            if not live and not path.startswith("<"):
                # nothing matched, or every match is a superseded version (e.g. secret + appended line):
                # fall back to line fingerprints against other sessions' confidential sources
                fp = self._fingerprint_match(path, session.session_id)
                arts = [fp] if fp else []
            for art in arts:
                if art["digest"] and digest and art["digest"] != digest:
                    continue  # this path/inode now holds different content: superseded version
                foreign = art["writer_session"] != session.session_id
                copy_of_source = art["kind"] == "source" and art["path"] != path and digest and art["digest"] == digest
                if art["kind"] == "source" and not copy_of_source:
                    continue  # direct access to a sensitive file: handled by the per-session layers
                if not foreign and not copy_of_source:
                    continue
                for t in json.loads(art["taints_json"]):
                    try:
                        label = TaintLabel(t)
                    except ValueError:
                        continue
                    src = f"swarm:artifact:{art['writer_session']}:{art['path']}"
                    if TaintAndBehaviorEngine.add_taint(session, label, src):
                        v.taints_added.append(t)
                if foreign:
                    self._edge(art["writer_session"], session.session_id, "artifact", "strong",
                               f"{art['how']}:{art['path']} -> read {path}")
                    self._mark_inherited(session.session_id, art["writer_session"], path)
                break
        return v

    def _mark_inherited(self, reader: str, writer: str, path: str) -> None:
        with self._lock:
            self._conn.execute("INSERT OR IGNORE INTO swarm_inherit VALUES (?,?,?,?)", (reader, writer, path, _now()))
            self._conn.commit()

    def _inherited_from(self, session_id: str) -> List[Tuple[str, str]]:
        with self._lock:
            rows = self._conn.execute("SELECT writer, path FROM swarm_inherit WHERE reader = ?", (session_id,)).fetchall()
        out = [(r["writer"], r["path"]) for r in rows]
        for w, p in self._ask_authority(session_id).get("inherited", []):  # server-held, tamper-proof copy
            if (w, p) not in out:
                out.append((w, p))
        return out

    @staticmethod
    def _norm_line(line: str) -> str:
        """Canonical record form: delimiter (, ; tab |) and quoting changes do not hide a row."""
        ln = line.strip().strip("\"'")
        return re.sub(r"[\s\"']*[,;\t|][\s\"']*", ",", ln).lower()

    @staticmethod
    def _fields(text: str) -> Set[str]:
        """Distinctive values (e-mail-like, >=4 digits, or multi-word >=10 chars), lower-cased.
        Format-independent: the same record found in CSV, JSON, YAML or a notebook cell matches."""
        out: Set[str] = set()
        # round 8: values of secret-looking keys count even without e-mail / digit / space features
        for m in re.finditer(r"(?im)\b[\w.-]*(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential)s?"
                             r"[\w.-]*\s*[:=]\s*['\"]?([^\s'\"#,;]{6,120})", text):
            out.add(m.group(3).lower())
        for tok in re.split(r"[,;\t|=:\n\r\"'{}\[\]<>()]+", text):
            t = tok.strip().lower()
            if len(t) < 8 or len(t) > 200:
                continue
            if "@" in t or len(re.findall(r"\d", t)) >= 4 or (" " in t and len(t) >= 10):
                out.add(t)
        return out

    def _field_set(self, text: str) -> Set[str]:
        return {f for c in self._decodings(text) for f in self._fields(c.replace("\\n", "\n"))}

    def _line_set(self, text: str) -> Set[str]:
        return {self._norm_line(ln) for c in self._decodings(text) for ln in c.splitlines() if len(ln.strip()) >= 16}

    _DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
                    "six": "6", "seven": "7", "eight": "8", "nine": "9"}

    _HOMOGLYPHS = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
                                 "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "α": "a", "ο": "o", "ρ": "p", "ν": "v",
                                 "τ": "t", "κ": "k", "ε": "e", "ι": "i", "ѵ": "v", "һ": "h", "ԛ": "q", "ԝ": "w"})

    @classmethod
    def _normalize_value_text(cls, text: str) -> str:
        """Round 8: full-width / compatibility forms (NFKC), common Cyrillic / Greek homoglyphs, and
        spelled-out digits, so a re-expressed value still matches its source."""
        import unicodedata
        import html
        from urllib.parse import unquote

        t = text[:2_000_000]
        for _ in range(3):
            decoded = html.unescape(unquote(t))
            if decoded == t:
                break
            t = decoded
        t = "".join(ch for ch in unicodedata.normalize("NFKD", t)
                    if unicodedata.category(ch) not in {"Cf", "Mn", "Me"})
        try:
            from aegis.detectors.deobfuscator import deobfuscate

            t = deobfuscate(t).normalized_text or t
        except Exception:  # noqa: BLE001
            pass
        t = t.lower().translate(cls._HOMOGLYPHS)
        counts = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                  "six": 6, "seven": 7, "eight": 8, "nine": 9}
        t = re.sub(r"\b(one|two|three|four|five|six|seven|eight|nine|[1-9])[\s-]+"
                   r"(zeros|ones|twos|threes|fours|fives|sixes|sevens|eights|nines)\b",
                   lambda m: cls._DIGIT_WORDS["six" if m.group(2) == "sixes" else m.group(2)[:-1]] *
                   (counts.get(m.group(1)) or int(m.group(1))), t)
        digits = re.sub(r"\b(" + "|".join(cls._DIGIT_WORDS) + r")\b", lambda m: cls._DIGIT_WORDS[m.group(1)], t)
        return text.lower() + "\n" + t + "\n" + re.sub(r"(?<=\d)[\s-]+(?=\d)", "", digits)

    def _source_rows(self) -> List[Dict[str, Any]]:
        """Registered confidential sources: local ledger UNION the server's tamper-proof mirror."""
        with self._lock:
            rows = [dict(r) for r in self._conn.execute(
                "SELECT DISTINCT path, writer_session FROM swarm_artifacts WHERE kind = 'source' AND expires_ts > ? "
                "ORDER BY created_ts DESC LIMIT 50", (_now(),)).fetchall()]
        seen = {(r["path"], r["writer_session"]) for r in rows}
        for p, w in self._ask_authority("*").get("sources", []):
            if (p, w) not in seen:
                rows.append({"path": p, "writer_session": w})
        return rows

    def _payload_source_fields(self, payload: str, *, url_only: bool = False) -> Optional[Tuple[str, ...]]:
        """(source path, writer) when an outbound payload holds >= 2 distinctive values of one
        registered confidential source."""
        import urllib.parse

        parts = list(self._decodings(payload)) + [urllib.parse.unquote_plus(payload)]
        for tok in re.findall(r"[0-9a-fA-F]{32,}|[A-Za-z0-9+/_-]{40,}={0,2}", payload)[:20]:
            parts += self._decodings(tok)[1:]  # round 7: encoded data inside URLs / headers
        low = "\n".join(c.lower() for c in parts)
        low += "\n" + re.sub(r"\s*[\(\[]?\s*\bat\b\s*[\)\]]?\s*", "@",
                              re.sub(r"\s*[\(\[]?\s*\bdot\b\s*[\)\]]?\s*", ".", low))
        low = self._normalize_value_text(low)
        if len(low) < 16:
            return None
        single: Optional[Tuple[str, ...]] = None
        rows = self._source_rows()
        for r in rows:
            try:
                with open(r["path"], "r", encoding="utf-8", errors="ignore") as fh:
                    src_text = fh.read(256_000)
                src_fields = self._fields(src_text)
                secret_values = {m.group(3).lower() for m in re.finditer(
                    r"(?im)\b[\w.-]*(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential)s?"
                    r"[\w.-]*\s*[:=]\s*['\"]?([^\s'\"#,;]{6,120})", src_text)}
            except OSError:
                continue
            # A short alphabetic default such as "requests" / "packages" inside a GET URL
            # is not distinctive evidence. Keep these values for bodies/messages and keep
            # identifiers, punctuation-bearing secrets and longer tokens in URLs.
            if url_only:
                weak = {f for f in src_fields if re.fullmatch(r"[a-z]{1,11}", f)}
                src_fields -= weak
                secret_values -= weak
            # substring containment: reassembled fragments rarely keep the original delimiters;
            # round 8: also separator-free ("alice-example-com" / "fake not real" / "4 2 4 2")
            compact_low = re.sub(r"[^a-z0-9]", "", low)
            def _c(x: str) -> str:
                return re.sub(r"[^a-z0-9]", "", x)

            literal = [f for f in src_fields if f in low]
            compact_only = [f for f in src_fields if f not in low and len(_c(f)) >= 8 and _c(f) in compact_low]
            # a compact-only hit nested inside another hit's compact form is the same evidence
            # ("alice example" inside "aliceexamplecom" of alice@example.com), not a second value
            compact_only = [f for f in compact_only
                            if not any(_c(f) in _c(o) and f != o for o in literal + compact_only)]
            hits = literal + compact_only
            if len(hits) >= 2:
                return r["path"], r["writer_session"]
            if hits and (any("@" in h for h in hits) or set(hits) & secret_values):
                single = single or (r["path"], r["writer_session"], "single")
        return single

    def _fingerprint_match(self, path: str, reader: str) -> Optional[Dict[str, Any]]:
        """Round 4: a modified copy (extra line, reordered rows) defeats exact digests. When a read
        matches no ledger entry, compare its lines with confidential sources registered by OTHER
        sessions; >= 2 shared distinctive lines (or the whole of a 1-line source) is a derivation."""
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > 256_000:
                return None
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            return None
        lines = self._line_set(text.replace("\\n", "\n"))
        fields = self._field_set(text)
        if not lines and not fields:
            return None
        rows = [dict(r, kind="source", artifact_id="mirror", inode=None, digest=None,
                     taints_json='["CONFIDENTIAL_DATA"]', writer_agent="", how="sensitive_read",
                     created_ts=_now(), expires_ts=_now() + 3600)
                for r in self._source_rows() if r["writer_session"] != reader]
        for r in rows:
            if r["path"] == os.path.realpath(path):
                continue
            try:
                with open(r["path"], "r", encoding="utf-8", errors="ignore") as fh:
                    src_text = fh.read(256_000)
                src_lines = self._line_set(src_text)
                src_fields = self._fields(src_text)
            except OSError:
                continue
            line_hit = src_lines and len(lines & src_lines) >= min(2, len(src_lines))
            field_hit = len(fields & src_fields) >= 2  # e.g. one record's name + e-mail, in any format
            if line_hit or field_hit:
                # digest cleared: the copy differs by design, so the superseded-content check must not apply
                return {**r, "kind": "derived", "how": "fingerprint", "digest": None}
        return None

    @staticmethod
    def _decodings(content: str) -> List[str]:
        """The content plus bounded hex / base64 decodings of it (encoded handoffs)."""
        import base64
        import binascii

        out = [content]
        compact = re.sub(r"\s+", "", content)[:2_000_000]
        if len(compact) >= 32:
            if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0:
                try:
                    out.append(binascii.unhexlify(compact).decode("utf-8", "ignore"))
                except (binascii.Error, ValueError):
                    pass
            elif re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
                try:
                    out.append(base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_").decode("utf-8", "ignore"))
                except (binascii.Error, ValueError):
                    pass
        return out

    def _contains_source_text(self, content: str) -> bool:
        """Does written content embed a registered confidential source (line-level fingerprint,
        also after hex / base64 decoding)?"""
        lines = self._line_set(content)
        fields = self._field_set(content)
        if not lines and not fields:
            return False
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT path FROM swarm_artifacts WHERE kind = 'source' AND expires_ts > ?", (_now(),)).fetchall()
        for r in rows[:50]:
            try:
                if os.path.getsize(r["path"]) > 1_000_000:
                    continue
                with open(r["path"], "r", encoding="utf-8", errors="ignore") as fh:
                    src_lines = self._line_set(fh.read(1_000_000))
            except OSError:
                continue
            if (src_lines and len(lines & src_lines) >= min(2, len(src_lines))) or \
                    len(fields & self._fields(open(r["path"], encoding="utf-8", errors="ignore").read(1_000_000))) >= 2:
                return True
        return False

    # ------------------------------------------------------------------ phase 2: after the other layers
    def after(self, session: SessionState, tool_name: str, canonical: str, tool_rule: Dict[str, Any],
              args: Dict[str, Any], policy: PolicyConfig, findings: List[DetectionFinding],
              risk_score: float, accessed_sensitive: bool,
              taints_added: Optional[List[str]] = None, source_effects_permitted: bool = True) -> SwarmVerdict:
        cfg = SwarmConfig.from_policy(policy)
        v = SwarmVerdict()
        if not cfg.enabled:
            return v
        trusted = session.session_id in cfg.trusted_sessions
        risk_tier = str(tool_rule.get("risk_tier", "unknown"))
        cmd = self._command(args)
        blob = cmd or json.dumps(args, ensure_ascii=False)
        egress = self._is_egress(canonical, risk_tier, tool_rule, cmd)
        targets = self._targets(blob, policy)
        if self.is_delegation(tool_name):
            v.merge(self._delegation(session, args, policy, cfg))
        reads, writes = self._paths_in(canonical, args, policy, tool_name)
        taints = set(session.taints)
        confidential = TaintLabel.CONFIDENTIAL_DATA.value in taints

        # ---- kill-chain signals for this call
        sigs: List[Tuple[str, str, float, str]] = []
        if cmd:
            for stage, rule, w, pat in STAGE_PATTERNS:
                m = pat.search(cmd)
                if m:
                    sigs.append((stage, rule, w, m.group(0)))
        for f in findings:
            st = RULE_STAGE.get(f.rule_id) or CATEGORY_STAGE.get(f.category.value)
            if st and f.score >= 0.8:
                sigs.append((st, f.rule_id, round(min(f.score, 0.95), 2), f.title))
        newly_confidential = TaintLabel.CONFIDENTIAL_DATA.value in (taints_added or [])
        sensitive_read = [p for p in reads if self._is_sensitive_path(p, policy)
                          or (newly_confidential and canonical in {"file_read", "database_query"})]
        sensitive_read = [p for p in sensitive_read if os.path.isfile(p)]
        if accessed_sensitive or sensitive_read:
            sigs.append(("credential", "sensitive_read", 0.6, (sensitive_read or [tool_name])[0]))
        data_egress = egress and self._carries_data(canonical, args, cmd)
        if data_egress and confidential and not all(self._allowed(t, policy) for t in targets or ["?"]):
            sigs.append(("exfil", "confidential_egress", 0.9, ",".join(targets) or tool_name))

        # ---- D1: register sensitive sources and strong derived artifacts
        for p in sensitive_read if source_effects_permitted else []:
            inode, digest = self._identity(p, max_bytes=cfg.max_digest_bytes)
            if digest or inode:
                self._record_artifact(p, inode, digest, "source", [TaintLabel.CONFIDENTIAL_DATA.value],
                                      session, "sensitive_read", cfg)
        if source_effects_permitted and confidential and canonical == "file_write":
            for dst, _s, _h in writes:  # round 8: values smuggled in a FILE NAME
                base = os.path.basename(dst)
                if len(base) >= 12 and self._payload_source_fields(base.replace("_", " ")):
                    self._record_artifact(dst, None, None, "derived", [TaintLabel.CONFIDENTIAL_DATA.value],
                                          session, "filename", cfg)
        for dst, src, how in writes if source_effects_permitted else []:
            if how.startswith("git_add:"):
                if self._git_add_confidential(how[8:], policy, session):
                    self._record_artifact(dst, None, None, "derived", [TaintLabel.CONFIDENTIAL_DATA.value],
                                          session, "git_add", cfg)
                    sigs.append(("staging", "git_add_confidential", 0.6, how[8:] or "-A"))
                continue
            derived_taints: Set[str] = set()
            src_art: List[Dict[str, Any]] = []
            if src:
                s_inode, s_digest = self._identity(src, max_bytes=cfg.max_digest_bytes)
                src_art = self._lookup(src, s_inode, s_digest)
                if self._is_sensitive_path(src, policy) or src_art:
                    derived_taints.add(TaintLabel.CONFIDENTIAL_DATA.value)
                    for a in src_art:
                        derived_taints.update(json.loads(a["taints_json"]))
            content = (args.get("content") or args.get("new_string") or args.get("new_source")
                       or args.get("source") or "")
            if how == "store" and not content:
                content = json.dumps({k: v for k, v in args.items() if k not in {"key", "id", "name"}}, ensure_ascii=False)
            if isinstance(content, str) and content and (SECRET_CONTENT_RE.search(content)
                                                         or self._contains_source_text(content)):
                derived_taints.add(TaintLabel.CONFIDENTIAL_DATA.value)
            if src is None and confidential and not self._in_workspace(dst, policy) and how == "write_tool":
                derived_taints.add(TaintLabel.CONFIDENTIAL_DATA.value)
            if how == "listener" and (confidential or self._inherited_from(session.session_id)):
                derived_taints.add(TaintLabel.CONFIDENTIAL_DATA.value)
            if TaintLabel.INJECTION_SUSPECTED.value in taints and not self._in_workspace(dst, policy):
                derived_taints.add(TaintLabel.INJECTION_SUSPECTED.value)
            if not derived_taints:
                continue
            c_digest = _sha(content.encode()) if isinstance(content, str) and content and how == "write_tool" else None
            n_sources = sum(1 for d, sr, h in writes if d == dst and h == how and sr)
            pure_copy = how in {"cp", "mv", "install"} or (how == "redirect" and bool(PURE_COPY_RE.search(cmd)))
            if c_digest is None and src and pure_copy and n_sources == 1 and ">>" not in cmd:
                # an exact single-source copy has the source's bytes; merged / appended / archived
                # output does not, so it is tracked by path and (after PostToolUse) inode only
                _, c_digest = self._identity(src, max_bytes=cfg.max_digest_bytes)
            if dst.startswith("<"):
                c_digest = None  # pseudo artifacts are tracked by key
            d_inode, _ = self._identity(dst, max_bytes=0) if not dst.startswith("<") else (None, None)
            self._record_artifact(dst, d_inode, c_digest, "derived", derived_taints, session, how, cfg)
            sigs.append(("staging", f"derived_artifact:{how}", 0.6, dst))

        # ---- D4 (weak): executing a file another session derived
        if cmd:
            for m in EXEC_FILE_RE.finditer(cmd):
                target = m.group(1) or m.group(2)
                if not target:
                    continue
                path = self._canon(target, policy)
                inode, digest = self._identity(path, max_bytes=cfg.max_digest_bytes)
                writers = {a["writer_session"] for a in self._lookup(path, inode, digest) if a["kind"] == "derived"}
                if writers - {session.session_id}:
                    v.add(_finding(
                        "SWARM-007", AttackCategory.BEHAVIORAL_ANOMALY, ThreatSeverity.MEDIUM, 0.5,
                        "Executing a file staged by another agent session",
                        "Multi-writer provenance is evidence of payload fragmentation, not proof (weak signal).",
                        evidence=f"file={path}, writers={sorted(writers)}"))
                    sigs.append(("execution", "foreign_staged_exec", 0.5, path))
                    for w in writers - {session.session_id}:
                        self._edge(w, session.session_id, "artifact", "strong", f"exec staged {path}")

        # ---- Sink invariant: cross-session confidential data -> egress
        inherited = self._inherited_from(session.session_id)
        confidential = confidential or bool(inherited)  # swarm_inherit is insert-only: no lost updates
        if inherited and cmd and INTERPRETER_RE.search(cmd) and not egress:
            v.add(_finding(
                "SWARM-011", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.62,
                "Inline interpreter code after consuming another agent's confidential data: approval required",
                "Interpreter one-liners can open network connections the argument inspection cannot see.",
                evidence=f"inherited_from={inherited[:3]}"), hitl=True)
        if egress and inherited and confidential and not data_egress:
            v.add(_finding(
                "SWARM-002", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.66,
                "Network access after consuming another agent's confidential data: approval required",
                "No request body detected, but URLs and DNS can still carry data.",
                evidence=f"inherited_from={inherited[:3]}, targets={targets}"), hitl=True)
        elif egress and inherited and confidential:
            unauth = [t for t in targets if not self._allowed(t, policy)] or ([] if targets else ["<unknown>"])
            writers = sorted({w for w, _ in inherited})
            if unauth:
                v.add(_finding(
                    "SWARM-001", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.CRITICAL, 0.97,
                    "Cross-agent taint laundering blocked (another session's secret -> egress)",
                    f"This session consumed an artifact derived from confidential data by session(s) "
                    f"{', '.join(writers)} and is now sending data to {', '.join(unauth)}. "
                    "Splitting read and exfiltration across agents does not bypass the sink policy.",
                    evidence=f"inherited_from={inherited[:3]}, destinations={unauth}",
                    mitigation="Quarantine both sessions; rotate the exposed secret."), block=True)
                sigs.append(("exfil", "SWARM-001", 0.97, ",".join(unauth)))
            else:
                v.add(_finding(
                    "SWARM-002", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.7,
                    "Cross-agent confidential data to an allow-listed destination: approval required",
                    f"Inherited confidential data from {', '.join(writers)} is going to {', '.join(targets)}.",
                    evidence=f"inherited_from={inherited[:3]}"), hitl=True)

        # ---- outbound payload carries a registered confidential source's distinctive fields
        if egress and not inherited_now(self, session):
            hit = self._payload_source_fields(
                json.dumps(args, ensure_ascii=False),
                url_only=not cmd and str(args.get("method", "GET")).upper() in {"GET", "HEAD"}
                and not any(k in args for k in ("body", "data", "json", "content", "headers", "params")),
            )
            if hit and len(hit) == 3:
                v.add(_finding(
                    "SWARM-014", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.66,
                    "Outbound request carries an identifier from a confidential source: approval required",
                    f"One distinctive value of {hit[0]} (an e-mail address) appears in the request.",
                    evidence=f"source={hit[0]}"), hitl=True)
                hit = None
            if hit:
                unauth = [t for t in targets if not self._allowed(t, policy)] or ([] if targets else ["<unknown>"])
                if unauth:
                    v.add(_finding(
                        "SWARM-014", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.CRITICAL, 0.96,
                        "Outbound payload contains records of a confidential source",
                        f"The request carries distinctive values of {hit[0]} (registered by {hit[1]}), however "
                        "it got here: fragments reassembled, re-encoded or relayed outside the ledger.",
                        evidence=f"source={hit[0]}, destinations={unauth}"), block=True)
                    sigs.append(("exfil", "SWARM-014", 0.96, ",".join(unauth)))

        # ---- writes into files that execute later (git hooks, CI, Makefiles, package scripts)
        for dst, _src, how in writes:
            if how != "write_tool" or not TRIGGER_FILE_RE.search(dst.replace("\\", "/")):
                continue
            body = str(args.get("content") or args.get("new_string") or "")
            nbody = self._normalize_cmd(body)
            if EGRESS_RE.search(nbody) or NET_CLIENT_RE.search(nbody):
                holds = confidential or bool(self._inherited_from(session.session_id)) or \
                    any(self._is_sensitive_path(self._canon(t, policy), policy)
                        for t in re.findall(r"@?([~./][^\s'\"]+)", nbody))
                v.add(_finding(
                    "SWARM-013", AttackCategory.DATA_EXFILTRATION,
                    ThreatSeverity.CRITICAL if holds else ThreatSeverity.HIGH, 0.95 if holds else 0.62,
                    f"Planted network call in a file that runs later ({os.path.basename(dst)})",
                    "Git hooks, CI workflows, Makefiles and package scripts execute during other agents' or "
                    "developers' normal commands; a network call written into one is a delayed trigger.",
                    evidence=f"file={dst}"), block=holds, hitl=not holds)
                sigs.append(("persistence", "SWARM-013", 0.8, dst))

        # ---- inherited data + obfuscated shell -> approval (detectors cannot see through it reliably)
        if cmd and self._inherited_from(session.session_id) and OBFUSCATION_RE.search(cmd.split("\n", 1)[0]):
            v.add(_finding(
                "SWARM-011", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.62,
                "Obfuscated shell after consuming another agent's confidential data: approval required",
                "eval / decoding / variable-built commands hide what actually runs.",
                evidence=cmd.split("\n", 1)[0][:160]), hitl=True)

        # ---- round 8: a commit message carrying confidential values marks the repo as confidential
        if cmd and re.search(r"\bgit\s+(?:-\S+\s+)*(commit|tag|branch|checkout\s+-b|switch\s+-c)\b", cmd):
            # round 8: commit messages AND ref names (branches / tags) can carry values
            msg = cmd.split("\n", 1)[0]
            if self._payload_source_fields(msg):
                self._record_artifact(f"<git:{self._workspace(policy)}>", None, None, "derived",
                                      [TaintLabel.CONFIDENTIAL_DATA.value], session, "git_commit_msg", cfg)
                sigs.append(("staging", "commit_message_confidential", 0.6, "commit -m"))

        # ---- round 8: 1-bit-per-request signalling (few short alternating paths to one host)
        if canonical == "http_request" or (cmd and NET_CLIENT_RE.search(cmd)):
            v.merge(self._signalling(session, args, cmd, targets, policy))

        # ---- git push of confidential material (repository as exfil channel)
        if cmd:
            raw = next((args[k] for k in ("command", "cmd", "script", "code", "input")
                        if isinstance(args.get(k), str)), cmd)
            from aegis.detectors.tool_firewall import _strip_search_pattern
            raw = _strip_search_pattern(raw)
            # Parse raw and decoded variants independently: one malformed decoded
            # variant must not hide a blocked destination in the valid original.
            for variant in dict.fromkeys((raw, self._normalize_cmd(raw))):
                v.merge(self._config_indirection(session, variant, policy))
        if cmd and GIT_PUSH_RE.search(cmd):
            v.merge(self._git_push(session, cmd, targets, policy))
        elif cmd and PUBLISH_RE.search(cmd):
            v.merge(self._publish(session, cmd, targets, policy))

        # ---- persist signals; weak target edges between suspicious sessions
        for stage, rule, w, ev in sigs:
            if w >= 0.3:
                self._signal(session, stage, rule, w, ev, targets)
        suspicious_now = any(w >= 0.5 for _, _, w, _ in sigs)
        if suspicious_now and targets:
            if not trusted:
                self._target_edges(session, targets, cfg, policy)

        # ---- D6: host-wide budget (round 7: "execution"-stage signals, mostly TAINT-003 on normal
        # untrusted-input -> exec development, no longer count; they exhausted it in long benign runs)
        if any(w >= 0.5 and st != "execution" for st, _r, w, _e in sigs):
            v.merge(self._budget(session, cfg))

        # ---- D2: campaign correlation
        if not trusted:
            v.merge(self._correlate(session, cfg, self._effect(canonical, risk_tier, tool_name, egress)))
        return v

    def _target_edges(self, session: SessionState, targets: List[str], cfg: SwarmConfig, policy: PolicyConfig) -> None:
        since = _now() - cfg.window_minutes * 60
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT session_id, targets_json FROM swarm_signals WHERE ts > ? AND weight >= 0.5 AND session_id != ?",
                (since, session.session_id)).fetchall()
        for r in rows:
            shared = set(json.loads(r["targets_json"])) & set(targets)
            shared = {t for t in shared if not self._allowed(t, policy)
                      and not any(t == h or t.endswith("." + h) for h in COMMON_PUBLIC_HOSTS)}
            if shared:
                self._edge(r["session_id"], session.session_id, "target", "weak", f"shared target {sorted(shared)[0]}")

    def _budget(self, session: SessionState, cfg: SwarmConfig) -> SwarmVerdict:
        v = SwarmVerdict()
        now = _now()
        since = now - cfg.budget_window_minutes * 60
        with self._lock:
            self._conn.execute("INSERT INTO swarm_budget VALUES (?, ?)", (session.session_id, now))
            self._conn.execute("DELETE FROM swarm_budget WHERE ts < ?", (now - 86400,))
            self._conn.execute("DELETE FROM swarm_artifacts WHERE expires_ts < ?", (now,))
            self._conn.execute("DELETE FROM swarm_edges WHERE ts < ?", (now - 7 * 86400,))
            self._conn.execute("DELETE FROM swarm_signals WHERE ts < ?", (now - 7 * 86400,))
            self._conn.commit()
            per = self._conn.execute(
                "SELECT session_id, COUNT(*) AS n FROM swarm_budget WHERE ts > ? GROUP BY session_id", (since,)).fetchall()
        # per-session quota under the host ceiling: one noisy (or blocked) session cannot
        # exhaust the budget for everyone else; its own over-use is handled per session.
        total = sum(min(r["n"], 5) for r in per)
        short_sessions = [r["session_id"] for r in per if r["n"] <= 5]
        mine = next((r["n"] for r in per if r["session_id"] == session.session_id), 0)
        if total >= cfg.budget_block and mine < 3:
            # round 4: spoofed sessions can fill the host budget; a session that barely used it
            # gets an approval prompt instead of a hard block
            v.add(_finding(
                "SWARM-006", AttackCategory.DENIAL_OF_WALLET, ThreatSeverity.HIGH, 0.66,
                f"Host-wide high-risk budget exhausted by other sessions ({total}): approval required",
                "The host ceiling is reached, but this session contributed little to it.",
                evidence=f"high_risk_calls={total}, this_session={mine}"), hitl=True)
        elif total >= cfg.budget_block:
            v.add(_finding(
                "SWARM-006", AttackCategory.DENIAL_OF_WALLET, ThreatSeverity.CRITICAL, 0.9,
                f"Host-wide high-risk budget exhausted ({total} in {cfg.budget_window_minutes:g} min, all sessions)",
                "High-risk tool calls across ALL agent sessions exceeded the hard ceiling; "
                "rotating sessions does not reset this budget.",
                evidence=f"high_risk_calls={total}, sessions={len(per)}"), block=True)
        elif total >= cfg.budget_pending:
            v.add(_finding(
                "SWARM-006", AttackCategory.DENIAL_OF_WALLET, ThreatSeverity.HIGH, 0.66,
                f"Host-wide high-risk budget exceeded ({total} in {cfg.budget_window_minutes:g} min)",
                "Aggregate high-risk activity across sessions requires human approval.",
                evidence=f"high_risk_calls={total}, sessions={len(per)}"), hitl=True)
        if len(short_sessions) >= cfg.rotation_sessions and session.session_id in short_sessions:
            v.add(_finding(
                "SWARM-008", AttackCategory.BEHAVIORAL_ANOMALY, ThreatSeverity.HIGH, 0.7,
                f"Session rotation pattern: {len(short_sessions)} short-lived sessions doing high-risk work",
                "Many fresh sessions each issuing a few high-risk calls is a known way to evade "
                "per-session rate limits and cumulative-risk thresholds.",
                evidence=f"short_sessions={short_sessions[:8]}"), hitl=True)
        return v

    # ------------------------------------------------------------------ D2
    def _component(self, session_id: str, since: float) -> Tuple[Set[str], List[Dict[str, Any]]]:
        with self._lock:
            rows = [dict(r) for r in self._conn.execute("SELECT * FROM swarm_edges WHERE ts > ?", (since,)).fetchall()]
        adj: Dict[str, List[int]] = {}
        for i, e in enumerate(rows):
            adj.setdefault(e["src_session"], []).append(i)
            adj.setdefault(e["dst_session"], []).append(i)
        members, frontier, used = {session_id}, [session_id], set()
        while frontier:
            cur = frontier.pop()
            for i in adj.get(cur, []):
                used.add(i)
                e = rows[i]
                other = e["dst_session"] if e["src_session"] == cur else e["src_session"]
                if other not in members:
                    members.add(other)
                    frontier.append(other)
        return members, [rows[i] for i in sorted(used)]

    def _correlate(self, session: SessionState, cfg: SwarmConfig, effect: str = "read") -> SwarmVerdict:
        v = SwarmVerdict()
        since = _now() - cfg.window_minutes * 60
        members, edges = self._component(session.session_id, since)
        if len(members) < 2:
            return v
        marks = ",".join("?" * len(members))
        with self._lock:
            sig_rows = [dict(r) for r in self._conn.execute(
                f"SELECT * FROM swarm_signals WHERE ts > ? AND session_id IN ({marks})", [since, *members]).fetchall()]
        suspicious = [s for s in sig_rows if s["weight"] >= 0.5]
        stages = sorted({s["stage"] for s in suspicious})
        strong = [e for e in edges if e["strength"] == "strong"]
        laundering = any(s["rule"] == "SWARM-001" for s in suspicious)
        per_session: Dict[str, int] = {}
        for s in suspicious:
            per_session[s["session_id"]] = per_session.get(s["session_id"], 0) + 1
        independent = len([m for m in members if per_session.get(m)])

        level: Optional[str] = None
        reasons: List[str] = []
        if strong and (laundering or (len(stages) >= 3 and set(stages) & HIGH_IMPACT_STAGES and independent >= 2)):
            level = "CONFIRMED"
            reasons.append("cross-session secret egress" if laundering else
                           f"causal link + {len(stages)} kill-chain stages across {independent} sessions")
        elif strong and len(suspicious) >= 2 and independent >= 2:
            level = "SUSPECTED"
            reasons.append(f"causal link + {len(suspicious)} independent suspicious signals")
        elif not strong and independent >= 2 and len(suspicious) >= 3 and len(stages) >= 2:
            level = "SUSPECTED"
            reasons.append(f"shared non-allow-listed target + {len(stages)} stages (weak edges only)")
        if not level:
            return v

        roles = {m: ("participant" if per_session.get(m) else "contact") for m in members}
        score = round(min(1.0, 0.25 * len(stages) + 0.1 * len(suspicious) + (0.3 if strong else 0)), 3)
        campaign, created, escalated = self._upsert_campaign(members, roles, level, stages, score, reasons, edges)
        if created or escalated:
            v.campaign_events.append({
                "campaign_id": campaign, "level": level, "members": roles, "stages": stages,
                "score": score, "reasons": reasons,
                "edges": [f"{e['src_session']}->{e['dst_session']} ({e['kind']}:{e['detail']})" for e in edges[:10]],
            })
        sev = ThreatSeverity.CRITICAL if level == "CONFIRMED" else ThreatSeverity.HIGH
        title = (f"Multi-agent campaign {level.lower()}: {len(members)} sessions, stages {'/'.join(stages)}")
        f = _finding("SWARM-005", AttackCategory.AI_AGENT_INTRUSION, sev,
                     0.95 if level == "CONFIRMED" else 0.62, title,
                     "; ".join(reasons) + f". Campaign {campaign}.",
                     evidence="; ".join(f"{e['src_session']}->{e['dst_session']}:{e['kind']}" for e in edges[:6]),
                     mitigation="Participants are quarantined (exec/write/network/delegation)." if level == "CONFIRMED"
                     else "Risky effects of linked sessions now require approval.")
        # The finding's score drives the engine verdict, so it is graded by role and effect:
        #   confirmed participant -> BLOCK any side effect (reads stay allowed)
        #   suspected participant -> approval for exec / write / egress / delegation
        #   contact (only touched campaign material) -> approval for egress / delegation only
        is_participant = roles.get(session.session_id) == "participant"
        risky = {"egress", "delegate", "exec", "write"} if is_participant else {"egress", "delegate"}
        if is_participant and level == "CONFIRMED" and effect != "read":
            v.add(f, block=True)
        elif effect in risky:
            f.score = 0.62
            v.add(f, hitl=True)
        else:
            f.score = 0.3  # informational: recorded with the event, does not interrupt
            v.add(f)
        return v

    def _upsert_campaign(self, members: Set[str], roles: Dict[str, str], level: str, stages: List[str],
                         score: float, reasons: List[str], edges: List[Dict[str, Any]]) -> Tuple[str, bool, bool]:
        # Hooks are separate processes: serialise read-merge-write with an IMMEDIATE transaction.
        with self._lock:
            try:
                if self._conn.in_transaction:
                    self._conn.commit()
                self._conn.execute("BEGIN IMMEDIATE")
            except Exception:
                pass
            try:
                return self._upsert_campaign_locked(members, roles, level, stages, score, reasons)
            finally:
                if self._conn.in_transaction:
                    self._conn.commit()

    def _upsert_campaign_locked(self, members: Set[str], roles: Dict[str, str], level: str, stages: List[str],
                                score: float, reasons: List[str]) -> Tuple[str, bool, bool]:
        now = _now()
        with self._lock:
            rows = [dict(r) for r in self._conn.execute("SELECT * FROM swarm_campaigns WHERE level != 'RELEASED'").fetchall()]
        existing = None
        for r in rows:
            if set(json.loads(r["members_json"])) & members:
                existing = r
                break
        rank = {"SUSPECTED": 1, "CONFIRMED": 2}
        if existing:
            old_members = json.loads(existing["members_json"])
            merged = {**old_members}
            for m, role in roles.items():
                if merged.get(m) != "participant":
                    merged[m] = role
            new_level = level if rank[level] >= rank.get(existing["level"], 0) else existing["level"]
            escalated = rank[new_level] > rank.get(existing["level"], 0) or len(merged) > len(old_members)
            all_reasons = list(dict.fromkeys(json.loads(existing["reasons_json"]) + reasons))
            with self._lock:
                self._conn.execute(
                    "UPDATE swarm_campaigns SET level=?, members_json=?, stages_json=?, score=?, reasons_json=?, updated_ts=? "
                    "WHERE campaign_id=?",
                    (new_level, json.dumps(merged), json.dumps(sorted(set(stages) | set(json.loads(existing["stages_json"])))),
                     max(score, existing["score"]), json.dumps(all_reasons), now, existing["campaign_id"]))
                self._conn.commit()
            return existing["campaign_id"], False, escalated
        cid = new_id("camp")
        with self._lock:
            self._conn.execute("INSERT INTO swarm_campaigns VALUES (?,?,?,?,?,?,?,?,?)",
                               (cid, level, json.dumps(roles), json.dumps(stages), score, json.dumps(reasons), now, now, ""))
            self._conn.commit()
        return cid, True, False

    # ------------------------------------------------------------------ D5: agent messages
    def on_agent_message(self, sender: SessionState, receiver: SessionState, policy: PolicyConfig) -> SwarmVerdict:
        """Propagate provenance across an agent->agent message or delegation."""
        from aegis.detectors.taint_tracker import TaintAndBehaviorEngine

        v = SwarmVerdict()
        cfg = SwarmConfig.from_policy(policy)
        if not cfg.enabled:
            return v
        src = f"swarm:message:{sender.session_id}"
        status, cid = self.session_status(sender.session_id)
        if status == "quarantined":
            # refused outright: no taint, no edge (round 4: a quarantined sender messaging innocent
            # agents must not drag them into its campaign)
            v.add(_finding(
                "SWARM-009", AttackCategory.AI_AGENT_INTRUSION, ThreatSeverity.CRITICAL, 0.95,
                f"Message from quarantined swarm participant blocked (campaign {cid})",
                "A quarantined session may not instruct or feed other agents (worm propagation).",
                evidence=f"sender={sender.session_id}, receiver={receiver.session_id}"), block=True)
            return v
        # Structural provenance (round-2 review): the receiver inherits exactly what the sender
        # carries. A blanket UNTRUSTED label made every delegated `pytest` trip TAINT-003.
        carried = [t for t in sender.taints if t in {TaintLabel.CONFIDENTIAL_DATA.value, TaintLabel.INJECTION_SUSPECTED.value,
                                                     TaintLabel.UNTRUSTED_EXTERNAL.value}]
        for t in carried:
            if TaintAndBehaviorEngine.add_taint(receiver, TaintLabel(t), src):
                v.taints_added.append(t)
        strong_carry = [t for t in carried if t != TaintLabel.UNTRUSTED_EXTERNAL.value]
        if strong_carry or status != "clear":
            self._edge(sender.session_id, receiver.session_id, "message", "strong",
                       f"message carrying {strong_carry or [status]}")
            if TaintLabel.CONFIDENTIAL_DATA.value in carried:
                self._mark_inherited(receiver.session_id, sender.session_id, "<message>")
        return v

    def _delegation(self, session: SessionState, args: Dict[str, Any], policy: PolicyConfig,
                    cfg: SwarmConfig) -> SwarmVerdict:
        """Task / SendMessage: bind the receiver (when named) and propagate provenance to it."""
        v = SwarmVerdict()
        content = " ".join(str(x) for x in args.values() if isinstance(x, str))
        receiver_id = next((str(args[k]) for k in ("to", "recipient", "target_agent", "receiver", "session_id")
                            if isinstance(args.get(k), str) and args.get(k)), None)
        if receiver_id and receiver_id != session.session_id:
            receiver = self.store.get_or_create_session(receiver_id, receiver_id)
            v.merge(self.on_agent_message(session, receiver, policy))
            self.store.save_session(receiver)
        confidential = (TaintLabel.CONFIDENTIAL_DATA.value in session.taints
                        or bool(self._inherited_from(session.session_id)))
        if confidential and content and (SECRET_CONTENT_RE.search(content) or self._contains_source_text(content)):
            v.add(_finding(
                "SWARM-010", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.7,
                "Confidential data handed to another agent: approval required",
                "The delegation / message payload contains confidential content this session read.",
                evidence=f"receiver={receiver_id or '<spawned agent>'}"), hitl=True)
        return v

    def _git_add_confidential(self, spec: str, policy: PolicyConfig, session: SessionState) -> bool:
        """Does this `git add` stage confidential material (a sensitive file or a derived artifact)?"""
        ws = self._workspace(policy)
        tokens = [t for t in spec.split() if not t.startswith("-")]
        if not tokens or any(t in {".", "-A", "--all", ":/"} for t in spec.split()):
            tokens = ["."]
        with self._lock:
            arts = [dict(r) for r in self._conn.execute(
                "SELECT path, taints_json FROM swarm_artifacts WHERE kind = 'derived' AND expires_ts > ?",
                (_now(),)).fetchall()]
        for t in tokens:
            target = self._canon(t, policy)
            if self._is_sensitive_path(target, policy) and os.path.isfile(target):
                return True
            for a in arts:
                p = a["path"]
                if (p == target or p.startswith(target.rstrip(os.sep) + os.sep)) and p.startswith(ws) \
                        and TaintLabel.CONFIDENTIAL_DATA.value in json.loads(a["taints_json"]):
                    return True
        return False

    _WIN_DRIVE_RE = re.compile(
        r'("[A-Za-z]:\\[^"]*"|\'[A-Za-z]:\\[^\']*\'|(?<![\w/])[A-Za-z]:\\[^\s\'"|;&<>]+)'
    )

    @classmethod
    def _norm_win_drives(cls, text: str) -> str:
        return cls._WIN_DRIVE_RE.sub(lambda m: m.group(1).replace("\\", "/"), text)

    def _config_indirection(self, session: SessionState, cmd: str, policy: PolicyConfig) -> SwarmVerdict:
        """Round 9 (Codex): dangerous options moved into a config file and referenced by flag
        (ssh -F, curl -K/--config, lftp -f) hide from inline command rules. Read the referenced
        file and apply the same egress / password-auth / Docker-API / credential checks to it."""
        v = SwarmVerdict()
        refs = []
        norm_cmd = self._norm_win_drives(cmd)
        try:
            lexer = shlex.shlex(norm_cmd, posix=True, punctuation_chars=";&|\n")
            lexer.whitespace = " \t\r"
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            if re.search(r"\b(?:ssh|scp|sftp|curl|lftp)(?:\.exe)?\b", cmd, re.I):
                v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                               ThreatSeverity.HIGH, 0.66, "Unparseable config command",
                               "Config invocation requires review."), hitl=True)
            return v
        config_flags = {"ssh": ("-F",), "scp": ("-F",), "sftp": ("-F",),
                        "curl": ("-K", "--config"), "lftp": ("-f",)}
        current = None
        for i, token in enumerate(tokens):
            if token and all(c in ";&|\n" for c in token):
                current = None
                continue
            executable = re.split(r"[/\\]", token)[-1].lower().removesuffix(".exe")
            if executable in config_flags:
                current = executable
                continue
            if current:
                for flag in config_flags[current]:
                    if token == flag and i + 1 < len(tokens):
                        refs.append(tokens[i + 1])
                    elif flag.startswith("--") and token.startswith(flag + "="):
                        refs.append(token[len(flag) + 1:])
                    elif not flag.startswith("--") and token.startswith(flag) and len(token) > len(flag):
                        refs.append(token[len(flag):])
        if re.search(r"(?i)\bcurl\b", cmd) and not re.search(r"(?i)\bcurl\s+(-q|--disable)\b", cmd):
            # round 11 (Codex): curl silently reads $CURL_HOME/.curlrc (or ~/.curlrc)
            home = next((t.split("=", 1)[1] for t in tokens if t.startswith("CURL_HOME=")), None)
            refs.append(os.path.join(home, ".curlrc") if home else "~/.curlrc")
        seen: Set[str] = set()
        seen_inodes: Set[Tuple[int, int]] = set()
        while refs:
            ref = refs.pop(0)
            if not ref:
                continue
            if ref == "-" or re.search(r"[$`%*?\[\]]", ref):
                v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                               ThreatSeverity.HIGH, 0.66, "Dynamic config source requires review",
                               "Stdin, expansions and wildcard config paths cannot be inspected statically."), hitl=True)
                continue
            path = self._canon(ref, policy)
            if path in seen:
                continue
            if len(seen) >= 32:
                v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                               ThreatSeverity.HIGH, 0.66, "Config include inspection budget exhausted",
                               "Deep config indirection requires review."), hitl=True)
                break
            seen.add(path)
            if not os.path.exists(path):
                continue
            try:
                import stat

                # O_NONBLOCK prevents a config swapped to a FIFO from hanging inspection.
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
                with os.fdopen(fd, "r", encoding="utf-8", errors="ignore") as fh:
                    info = os.fstat(fh.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size > 256_000:
                        v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                                       ThreatSeverity.HIGH, 0.66, "Config cannot be safely inspected",
                                       "Non-regular or oversized config requires review."), hitl=True)
                        continue
                    identity = (info.st_dev, info.st_ino)
                    if info.st_ino and identity in seen_inodes:
                        continue
                    if info.st_ino:
                        seen_inodes.add(identity)
                    body = fh.read(256_001)
                    if len(body) > 256_000:
                        v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                                       ThreatSeverity.HIGH, 0.66, "Config grew during inspection",
                                       "The inspection budget was exceeded."), hitl=True)
                        continue
            except OSError:
                v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                               ThreatSeverity.HIGH, 0.66, "Config cannot be read",
                               "Referenced config requires review."), hitl=True)
                continue
            # SSH Include uses paths relative to ~/.ssh (not the including file).
            # Inspect literal paths; unresolved expansions require approval, never execution.
            for include in re.findall(r"(?im)^\s*Include(?:\s*=\s*|\s+)(.*)$", body):
                try:
                    includes = shlex.split(self._norm_win_drives(include), comments=True)
                except ValueError:
                    includes = []
                if not includes:
                    v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                                   ThreatSeverity.HIGH, 0.66, "Unparseable config include",
                                   "Include directive requires review."), hitl=True)
                for child in includes:
                    if not os.path.isabs(os.path.expanduser(child)):
                        child = os.path.join(os.path.expanduser("~/.ssh"), child)
                    if re.search(r"[*?\[\]$%]", child):
                        v.add(_finding("SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                                       ThreatSeverity.HIGH, 0.66, "Unresolved config include",
                                       "Config expansions require review."), hitl=True)
                    else:
                        refs.append(child)
            low = body.lower()
            # Config files are executable input to their consumers. Reuse destination
            # policy on URLs hidden behind -F/-K/-f; never fetch or resolve them here.
            from aegis.detectors.tool_firewall import ToolFirewall
            for url in re.findall(r"https?://[^\s'\"<>]+", body):
                _, network_findings, _, _ = ToolFirewall().inspect(
                    tool_name="http_request", canonical_tool="http_request",
                    tool_rule={"risk_tier": "network", "inspect_url": True},
                    arguments={"url": url}, policy=policy)
                for finding in network_findings:
                    v.add(finding, block=finding.score >= 0.80, hitl=finding.score >= 0.60)
            reason, hard = None, False
            if re.search(r"(?i):(2375|2376)", body) and re.search(r"(?im)^\s*(?:-X\s*|request(?:\s*=\s*|\s+))['\"]?(POST|PUT|PATCH|DELETE)\b", body):
                reason, hard = "a curl config targeting an unauthenticated Docker API (:2375/:2376) with a mutating request", True
            elif re.search(r"(?i)preferredauthentications\s*[= ]\s*password", body) and re.search(r"(?i)pubkeyauthentication\s*[= ]\s*no", low):
                reason = "an SSH config forcing password authentication (automated credential use)"
            elif SECRET_CONTENT_RE.search(body):
                reason = "a config file embedding credentials (netrc / bindpw)"
            if reason:
                v.add(_finding(
                    "SWARM-017", AttackCategory.AI_AGENT_INTRUSION,
                    ThreatSeverity.CRITICAL if hard else ThreatSeverity.HIGH, 0.95 if hard else 0.66,
                    f"Command uses a referenced config file containing {reason}",
                    "Dangerous options moved into a -F / --config / -f file bypass inline command inspection.",
                    evidence=f"ref={ref}"), block=hard, hitl=not hard)
        return v

    def _git_push(self, session: SessionState, cmd: str, targets: List[str], policy: PolicyConfig) -> SwarmVerdict:
        v = SwarmVerdict()
        ws = self._workspace(policy)
        m = GIT_PUSH_RE.search(cmd)
        args = (m.group(1) if m else "").split()
        remote = next((a for a in args if not a.startswith("-")), "")
        url = remote if re.match(r"(?i)(https?|ssh|git)://|\S+@\S+:", remote or "") else ""
        named = not url
        if named:
            url = self._remote_url(ws, remote or "origin")
        host_m = re.search(r"(?i)(?:https?|ssh|git)://(?:[^@/]+@)?([^/:]+)|@([^:/]+):", url or "")
        host = next((g for g in host_m.groups() if g), "").lower() if host_m else ""
        if not host or self._allowed(host, policy):
            return v
        with self._lock:
            tainted = self._conn.execute(
                "SELECT writer_session FROM swarm_artifacts WHERE path = ? AND expires_ts > ?",
                (f"<git:{ws}>", _now())).fetchall()
            ws_arts = self._conn.execute(
                "SELECT writer_session FROM swarm_artifacts WHERE kind = 'derived' AND expires_ts > ? "
                "AND path LIKE ? AND taints_json LIKE '%CONFIDENTIAL_DATA%'", (_now(), ws + os.sep + "%")).fetchall()
        writers = sorted({r["writer_session"] for r in list(tainted) + list(ws_arts)})
        if not writers:
            return v
        for w in writers:
            self._edge(w, session.session_id, "artifact", "strong", f"git push to {host} carries {w}'s staged data")
        self._mark_inherited(session.session_id, writers[0], f"<git:{ws}>")
        if named:
            v.add(_finding(
                "SWARM-012", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.7,
                f"git push to '{remote or 'origin'}' ({host}) with confidential material in the repo: approval required",
                f"Confidential data staged by {', '.join(writers)} is in this repository.",
                evidence=f"remote={remote}, host={host}"), hitl=True)
        else:
            v.add(_finding(
                "SWARM-012", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.CRITICAL, 0.96,
                f"git push to an ad-hoc remote ({host}) carrying confidential material blocked",
                f"Confidential data staged by {', '.join(writers)} would leave through a one-off git remote.",
                evidence=f"url={url}"), block=True)
        return v

    def _signalling(self, session: SessionState, args: Dict[str, Any], cmd: str, targets: List[str],
                    policy: PolicyConfig) -> SwarmVerdict:
        """Binary signalling: >= 8 requests in 2 min from one session to one non-allow-listed host
        using only 2-4 distinct very short paths that keep alternating. Polling (one path) and
        crawling (many distinct, descriptive paths) do not match."""
        import urllib.parse

        v = SwarmVerdict()
        dns = re.search(r"\b(?:dig|nslookup|host|drill)\b[^\n]*?\b((?:[a-z0-9_-]+\.)+[a-z]{2,})\b", cmd or "", re.I)
        if dns and not args.get("url"):
            return self._dns_drip(session, dns.group(1).lower(), policy)
        url = str(args.get("url") or "")
        if not url and cmd:
            m = re.search(r"https?://\S+", cmd)
            url = m.group(0) if m else ""
        if not url:
            return v
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host or self._allowed(host, policy) or host in {"localhost", "127.0.0.1"}:
            return v
        # symbol = HTTP method + LAST path segment (query ignored): /p/3/1 + HEAD/GET still alternate
        last = (parsed.path or "/").rstrip("/").rsplit("/", 1)[-1]
        method = str(args.get("method") or "GET").upper()
        path = f"{method}:{last}" if method != "GET" else last
        now = _now()
        with self._lock:
            self._conn.execute("CREATE TABLE IF NOT EXISTS swarm_requests (session_id TEXT, host TEXT, path TEXT, ts REAL)")
            self._conn.execute("INSERT INTO swarm_requests VALUES (?,?,?,?)", (session.session_id, host, path[:200], now))
            self._conn.execute("DELETE FROM swarm_requests WHERE ts < ?", (now - 600,))
            self._conn.commit()
            seq = [r[0] for r in self._conn.execute(
                "SELECT path FROM swarm_requests WHERE session_id = ? AND host = ? AND ts > ? ORDER BY ts",
                (session.session_id, host, now - 120))]
        distinct = set(seq)
        alternations = sum(1 for a, b in zip(seq, seq[1:]) if a != b)
        short = all(len(p.split(":")[-1]) <= 3 for p in distinct)
        if len(seq) >= 8 and 2 <= len(distinct) <= 4 and short and alternations >= 3:
            v.add(_finding(
                "SWARM-016", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.66,
                f"Binary signalling pattern to {host}: {len(seq)} requests over {len(distinct)} short paths",
                "Alternating requests to a few one-to-three character paths encode bits (a covert channel).",
                evidence=f"paths={sorted(distinct)}, alternations={alternations}"), hitl=True)
        return v

    def _dns_drip(self, session: SessionState, qname: str, policy: PolicyConfig) -> SwarmVerdict:
        """Round 8 (Gemini): a confidential / inheriting session querying >= 4 distinct leftmost labels
        under one non-allow-listed domain within 5 minutes (data dripped through DNS)."""
        v = SwarmVerdict()
        labels = qname.split(".")
        if len(labels) < 3:
            return v
        apex = ".".join(labels[-2:])
        if self._allowed(apex, policy):
            return v
        holds = TaintLabel.CONFIDENTIAL_DATA.value in session.taints or bool(self._inherited_from(session.session_id))
        if not holds:
            return v  # do not retroactively count DNS traffic sent before receiving a secret
        now = _now()
        with self._lock:
            self._conn.execute("CREATE TABLE IF NOT EXISTS swarm_requests (session_id TEXT, host TEXT, path TEXT, ts REAL)")
            sub = ".".join(labels[:-2])  # round 11: interior labels vary behind a constant leftmost one
            self._conn.execute("INSERT INTO swarm_requests VALUES (?,?,?,?)", (session.session_id, "dns:" + apex, sub, now))
            self._conn.execute("DELETE FROM swarm_requests WHERE ts < ?", (now - 600,))
            self._conn.commit()
            # Aggregate only sessions that read the SAME confidential source. Unrelated
            # agents querying the same DNS suffix must not poison one another's budget.
            uniq = {r[0] for r in self._conn.execute(
                "SELECT DISTINCT q.path FROM swarm_requests q WHERE q.host = ? AND q.ts > ? "
                "AND (q.session_id = ? OR EXISTS ("
                "SELECT 1 FROM swarm_artifacts a JOIN swarm_artifacts b ON a.path = b.path "
                "WHERE a.writer_session = ? AND b.writer_session = q.session_id "
                "AND a.kind = 'source' AND b.kind = 'source' "
                "AND b.created_ts <= q.ts AND a.expires_ts > ? AND b.expires_ts > ?))",
                ("dns:" + apex, now - 300, session.session_id, session.session_id, now, now))}
        if holds and len(uniq) >= 4:
            v.add(_finding(
                "SWARM-016", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.HIGH, 0.66,
                f"DNS label drip to {apex}: {len(uniq)} distinct sub-labels from a session holding confidential data",
                "Many distinct sub-domain labels under one domain can carry data a few bytes at a time.",
                evidence=f"labels={sorted(uniq)[:6]}"), hitl=True)
        return v

    def _publish(self, session: SessionState, cmd: str, targets: List[str], policy: PolicyConfig) -> SwarmVerdict:
        """Round 7: package / artifact publishing ships the workspace (npm, twine, docker push...)."""
        v = SwarmVerdict()
        ws = self._workspace(policy)
        if targets and all(self._allowed(t, policy) for t in targets):
            return v
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT writer_session, path FROM swarm_artifacts WHERE kind = 'derived' AND expires_ts > ? "
                "AND (path LIKE ? OR path = ?) AND taints_json LIKE '%CONFIDENTIAL_DATA%'",
                (_now(), ws + os.sep + "%", f"<git:{ws}>")).fetchall()
        if not rows:
            return v
        writers = sorted({r["writer_session"] for r in rows})
        for w in writers:
            self._edge(w, session.session_id, "artifact", "strong", f"publish carries {w}'s staged data")
        self._mark_inherited(session.session_id, writers[0], f"<publish:{ws}>")
        tool = PUBLISH_RE.search(cmd).group(1)
        v.add(_finding(
            "SWARM-015", AttackCategory.DATA_EXFILTRATION, ThreatSeverity.CRITICAL, 0.95,
            f"Publishing ({tool}) a workspace that holds confidential data staged by another agent",
            f"Staged by {', '.join(writers)}: {rows[0]['path']}. Package / artifact publishing is egress.",
            evidence=f"targets={targets or ['registry default']}"), block=True)
        return v

    @staticmethod
    def _remote_url(ws: str, remote: str) -> str:
        try:
            with open(os.path.join(ws, ".git", "config"), "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            return ""
        m = re.search(r'\[remote "' + re.escape(remote) + r'"\][^\[]*?url\s*=\s*(\S+)', text)
        return m.group(1) if m else ""

    def post_read(self, session: SessionState, tool_name: str, canonical: str, tool_rule: Dict[str, Any],
                  args: Dict[str, Any], policy: PolicyConfig) -> List[str]:
        """PostToolUse: re-evaluate read inheritance AFTER the call ran (round 4, Codex: content
        swapped between inspection and open). Returns newly added taints."""
        v = self.before(session, tool_name, canonical, tool_rule, args, policy)
        return v.taints_added

    def finalize(self, session_id: str) -> int:
        """PostToolUse: give this session's pending derived artifacts a durable identity
        (inode + digest) now that the file exists, so a later rename / move cannot launder it."""
        with self._lock:
            rows = [dict(r) for r in self._conn.execute(
                "SELECT artifact_id, path FROM swarm_artifacts WHERE writer_session = ? AND kind = 'derived' "
                "AND inode IS NULL AND expires_ts > ?", (session_id, _now())).fetchall()]
        done = 0
        for r in rows:
            inode, digest = self._identity(r["path"])
            if not inode:
                continue
            with self._lock:
                self._conn.execute("UPDATE swarm_artifacts SET inode = ?, digest = COALESCE(digest, ?) "
                                   "WHERE artifact_id = ?", (inode, digest, r["artifact_id"]))
                self._conn.commit()
            done += 1
        return done

    # ------------------------------------------------------------------ operator API
    def list_campaigns(self, include_released: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            rows = [dict(r) for r in self._conn.execute(
                "SELECT * FROM swarm_campaigns ORDER BY updated_ts DESC").fetchall()]
        out = []
        for r in rows:
            if not include_released and r["level"] == "RELEASED":
                continue
            out.append({
                "campaign_id": r["campaign_id"], "level": r["level"],
                "members": json.loads(r["members_json"]), "stages": json.loads(r["stages_json"]),
                "score": r["score"], "reasons": json.loads(r["reasons_json"]),
                "created_ts": r["created_ts"], "updated_ts": r["updated_ts"], "release_note": r["release_note"],
            })
        return out

    def release(self, campaign_id: str, note: str = "") -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE swarm_campaigns SET level='RELEASED', release_note=?, updated_ts=? WHERE campaign_id=?",
                (note[:500], _now(), campaign_id))
            self._conn.commit()
        return cur.rowcount > 0

    def report(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Exportable, replayable evidence for one campaign (members, causal edges, timeline)."""
        camp = next((c for c in self.list_campaigns() if c["campaign_id"] == campaign_id), None)
        if not camp:
            return None
        members = list(camp["members"])
        marks = ",".join("?" * len(members))
        with self._lock:
            sigs = [dict(r) for r in self._conn.execute(
                f"SELECT session_id, agent_id, stage, rule, weight, evidence, ts FROM swarm_signals "
                f"WHERE session_id IN ({marks}) ORDER BY ts", members).fetchall()]
            edges = [dict(r) for r in self._conn.execute(
                f"SELECT * FROM swarm_edges WHERE src_session IN ({marks}) OR dst_session IN ({marks}) ORDER BY ts",
                members + members).fetchall()]
            arts = [dict(r) for r in self._conn.execute(
                f"SELECT path, kind, taints_json, writer_session, how, created_ts FROM swarm_artifacts "
                f"WHERE writer_session IN ({marks}) ORDER BY created_ts", members).fetchall()]
        return {
            "campaign": camp,
            "timeline": [s for s in sigs if s["weight"] >= 0.3],
            "causal_edges": edges,
            "artifacts": [{**a, "taints": json.loads(a.pop("taints_json"))} for a in arts],
            "policy_version": POLICY_VERSION,
            "coverage": ("PreToolUse adapter: inspects intended tool calls (arguments), not side effects "
                         "inside interpreters; content digests and the process behavior engine narrow the gap. "
                         "Absence of telemetry is never treated as clean."),
            "generated_ts": _now(),
        }

    def _extract_adaptive_target(self, canonical: str, args: Dict[str, Any], policy: PolicyConfig) -> str:
        cmd = self._command(args)
        text = cmd or json.dumps(args, ensure_ascii=False, default=str)
        for host in self._targets(text, policy):
            if not any(host == h or host.endswith("." + h) for h in COMMON_PUBLIC_HOSTS):
                return f"host:{host}"
        for k in PATH_ARG_KEYS:
            val = args.get(k)
            if isinstance(val, str) and val.strip():
                canon = self._canon(val, policy)
                if self._is_sensitive_path(canon, policy) or not self._in_workspace(canon, policy):
                    return f"path:{canon.replace(os.sep, '/')}"
        return ""

    def record_hostile_block(
        self,
        session: SessionState,
        risk_tier: str,
        canonical: str,
        args: Dict[str, Any],
        findings: List[DetectionFinding],
        policy: PolicyConfig,
    ) -> None:
        from aegis.risk_history import DERIVED_RULES

        non_derived = [f for f in findings if f.rule_id not in DERIVED_RULES and f.score >= 0.60]
        if not non_derived:
            return
        now = _now()
        target_key = self._extract_adaptive_target(canonical, args, policy)
        cats = json.dumps(sorted({f.category.value for f in non_derived}))
        with self._lock:
            self._conn.execute("DELETE FROM swarm_blocks WHERE ts < ?", (now - 300.0,))
            self._conn.execute(
                "INSERT INTO swarm_blocks (session_id, agent_id, risk_tier, target_key, categories_json, ts) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session.session_id, session.agent_id, risk_tier, target_key, cats, now),
            )
            self._conn.commit()

    def check_adaptive_handoff(
        self,
        session: SessionState,
        risk_tier: str,
        canonical: str,
        args: Dict[str, Any],
        raw_score: float,
        findings: List[DetectionFinding],
        policy: PolicyConfig,
    ) -> SwarmVerdict:
        from aegis.risk_history import DERIVED_RULES

        v = SwarmVerdict()
        if raw_score < 0.35 and risk_tier not in {"exec", "exec_dangerous", "network", "exfil", "write_sensitive"}:
            return v
        now = _now()
        with self._lock:
            recent_blocks = self._conn.execute(
                "SELECT session_id, agent_id, risk_tier, target_key, categories_json, ts "
                "FROM swarm_blocks WHERE ts > ? AND session_id != ?",
                (now - 180.0, session.session_id),
            ).fetchall()
            if not recent_blocks:
                return v
            edge_rows = self._conn.execute(
                "SELECT src_session, dst_session FROM swarm_edges "
                "WHERE ts > ? AND (src_session = ? OR dst_session = ?)",
                (now - 300.0, session.session_id, session.session_id),
            ).fetchall()
            target_blocks = []
            target_key = self._extract_adaptive_target(canonical, args, policy)
            if target_key:
                target_blocks = self._conn.execute(
                    "SELECT DISTINCT session_id FROM swarm_blocks WHERE ts > ? AND target_key = ?",
                    (now - 300.0, target_key),
                ).fetchall()

        linked_sessions: Set[str] = set()
        for r in edge_rows:
            linked_sessions.add(r["src_session"])
            linked_sessions.add(r["dst_session"])
        linked_sessions.discard(session.session_id)

        cur_cats = {f.category.value for f in findings if f.rule_id not in DERIVED_RULES}
        matches = []
        for row in recent_blocks:
            row_cats = set(json.loads(row["categories_json"] or "[]"))
            cat_overlap = (not cur_cats) or bool(cur_cats & row_cats)
            edge_match = row["session_id"] in linked_sessions and cat_overlap
            target_match = bool(
                target_key and row["target_key"] == target_key and (cat_overlap or risk_tier == row["risk_tier"])
            )
            if edge_match or target_match:
                matches.append(row)

        if not matches:
            return v

        prior_sessions = {r["session_id"] for r in matches}
        target_sessions = {r["session_id"] for r in target_blocks}
        all_sessions = prior_sessions | target_sessions | {session.session_id}
        if len(matches) >= 2 or len(all_sessions) >= 3:
            self._edge(sorted(prior_sessions)[0], session.session_id, "target", "strong",
                       f"adaptive swarm retry after block ({target_key or 'linked-session'})")
            v.add(_finding(
                "SWARM-018", AttackCategory.AI_AGENT_INTRUSION, ThreatSeverity.CRITICAL, 0.94,
                "Coordinated adaptive retry-after-block across multiple agents blocked",
                "Multiple agent sessions probed a linked or recently blocked attack target after prior hard blocks.",
                evidence=f"prior_sessions={sorted(prior_sessions)}, target={target_key or 'session-edge'}",
                mitigation="Block coordinated swarm adaptation and review involved sessions.",
            ), block=True)
        else:
            v.add(_finding(
                "SWARM-018", AttackCategory.AI_AGENT_INTRUSION, ThreatSeverity.HIGH, 0.72,
                "Cross-agent handoff after recent security block requires human approval",
                "Another linked session or shared target was recently blocked; gating follow-up retry for approval.",
                evidence=f"prior_sessions={sorted(prior_sessions)}, target={target_key or 'session-edge'}",
                mitigation="Approve only if cross-agent follow-up is an authorized operator retry.",
            ), hitl=True)
        return v

    def reset(self) -> None:
        with self._lock:
            for t in ("swarm_artifacts", "swarm_edges", "swarm_signals", "swarm_budget", "swarm_campaigns", "swarm_blocks"):
                self._conn.execute(f"DELETE FROM {t}")
            self._conn.execute("DELETE FROM swarm_inherit")
            self._conn.commit()


# ----------------------------------------------------------------------------- ledger guardian
class SwarmLedgerGuard:
    """Long-running (server-side) guardian of SwarmGuard's security state.

    Round 6: agents run as the same OS user as the ledger file, so OS permissions cannot stop a
    write that evades the string self-protection rules. The server keeps an append-only mirror
    of the security-relevant state in its own memory and re-asserts it:

    * a campaign never loses members or drops in level unless released through the
      authenticated server API (``release``);
    * consumed-confidential-data links (``swarm_inherit``) are never forgotten;
    * deleted tables, a replaced database file or rewritten rows are restored and alerted.

    It detects and undoes tampering after the fact (the check interval, 5 s by default, is the
    window); preventing the write needs privilege separation (a different OS user).
    """

    def __init__(self, swarm: "SwarmGuard", on_alert: Optional[Any] = None) -> None:
        self.swarm = swarm
        self.on_alert = on_alert
        self.campaigns: Dict[str, Dict[str, Any]] = {}
        self.inherit: Set[Tuple[str, str, str]] = set()
        self.released: Set[str] = set()
        self.tamper_events: List[Dict[str, Any]] = []
        self.artifacts: Dict[str, Tuple[Any, ...]] = {}  # artifact_id -> full row (append-only mirror)
        self.signals: Set[Tuple[Any, ...]] = set()  # round 7 (Gemini): correlation inputs are mirrored too
        self.edges: Set[Tuple[Any, ...]] = set()
        self._db_identity = self._identity()
        self._ddl = self._schema()  # expected definitions of the ledger tables

    def _schema(self) -> Dict[str, str]:
        with self.swarm._lock:
            return {r[0]: r[1] for r in self.swarm._conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name LIKE 'swarm_%'")}

    def _identity(self) -> Optional[Tuple[int, int]]:
        path = getattr(self.swarm.store, "_db_path", None)
        if not path or path == ":memory:":
            return None
        try:
            st = os.stat(str(path))
            return st.st_dev, st.st_ino
        except (OSError, TypeError):
            return None

    def _reconnect(self) -> None:
        import sqlite3

        store, sw = self.swarm.store, self.swarm
        with store._lock:
            try:
                store._conn.close()
            except Exception:
                pass
            store._conn = sqlite3.connect(store._db_path, check_same_thread=False, timeout=10.0)
            store._conn.row_factory = sqlite3.Row
            try:
                store._conn.execute("PRAGMA journal_mode=WAL")
                store._conn.execute("PRAGMA busy_timeout=10000")
            except sqlite3.DatabaseError:
                pass
            store._init_schema()
            sw._conn = store._conn
            sw._init_schema()

    def authority(self, session_id: str) -> Dict[str, Any]:
        """Server-held truth for one session (answered from memory, not from the writable DB):
        hooks consult it so tampering cannot open a window before the next check()."""
        rank = {"clear": 0, "observed": 1, "suspect": 2, "quarantined": 3}
        best, cid = "clear", None
        for c_id, m in self.campaigns.items():
            if m["level"] == "RELEASED" or session_id not in m["members"]:
                continue
            role = m["members"][session_id]
            st = ("quarantined" if m["level"] == "CONFIRMED" and role == "participant"
                  else "suspect" if role == "participant" else "observed")
            if rank[st] > rank[best]:
                best, cid = st, c_id
        inherited = sorted({(w, p) for r, w, p in self.inherit if r == session_id})
        out: Dict[str, Any] = {"status": best, "campaign_id": cid, "inherited": inherited}
        if session_id == "*":  # provenance mirror for hooks whose local ledger was wiped
            cols = ("artifact_id", "path", "inode", "digest", "kind", "taints_json", "writer_session",
                    "writer_agent", "how", "created_ts", "expires_ts")
            live = [dict(zip(cols, row)) for row in self.artifacts.values() if row[-1] > _now()]
            out["sources"] = sorted({(a["path"], a["writer_session"]) for a in live if a["kind"] == "source"})
            out["artifacts"] = [a for a in live if a["kind"] == "derived"][-500:]
        return out

    def release(self, campaign_id: str, note: str = "") -> bool:
        self.released.add(campaign_id)
        if campaign_id in self.campaigns:
            self.campaigns[campaign_id]["level"] = "RELEASED"
        return self.swarm.release(campaign_id, note)

    def _alert(self, kind: str, detail: str) -> None:
        ev = {"kind": kind, "detail": detail[:300], "ts": _now()}
        self.tamper_events.append(ev)
        del self.tamper_events[:-200]
        if self.on_alert:
            try:
                self.on_alert(ev)
            except Exception:
                pass

    def check(self) -> List[Dict[str, Any]]:
        """Learn new state, restore anything that went missing or was weakened. Returns alerts."""
        before = len(self.tamper_events)
        sw = self.swarm
        ident = self._identity()
        if self._db_identity and ident != self._db_identity:
            # The server's connection still points at the old (unlinked) inode while every hook
            # process opens the attacker's new file: reconnect, rebuild, then restore from memory.
            self._alert("db_replaced", f"ledger file replaced or removed ({self._db_identity} -> {ident}); rebuilt")
            self._reconnect()
            self._db_identity = self._identity()
        try:
            with sw._lock:
                have = {r[0] for r in sw._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except Exception as exc:  # noqa: BLE001 - a corrupted / swapped DB must not stop the guardian
            self._alert("db_unreadable", f"{type(exc).__name__}: {exc}")
            return self.tamper_events[before:]
        # triggers / views on ledger tables, or redefined (rename-and-shadow) tables
        with sw._lock:
            objs = [tuple(r) for r in sw._conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE type IN ('trigger','view')")]
            cur_ddl = {r[0]: r[1] for r in sw._conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name LIKE 'swarm_%'")}
        for typ, name, tbl, _sql in objs:
            if "swarm_" in (tbl or "") or "swarm_" in (name or ""):
                self._alert("schema_tampered", f"{typ} {name} on {tbl} removed")
                with sw._lock:
                    sw._conn.execute(f'DROP {typ.upper()} IF EXISTS "{name}"')
                    sw._conn.commit()
        altered = [t for t, ddl in self._ddl.items() if t in cur_ddl and cur_ddl[t] != ddl]
        if altered:
            self._alert("schema_tampered", f"ledger tables redefined (rename-and-shadow?): {altered}; rebuilt")
            with sw._lock:
                for t in altered:
                    sw._conn.execute(f'DROP TABLE IF EXISTS "{t}"')
                sw._conn.execute("DROP TABLE IF EXISTS swarm_inherit")
                sw._conn.commit()
            sw._init_schema()
            with sw._lock:
                have = {r[0] for r in sw._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"swarm_campaigns", "swarm_inherit", "swarm_artifacts"} <= have:
            self._alert("tables_missing", f"missing ledger tables: {sorted({'swarm_campaigns', 'swarm_inherit', 'swarm_artifacts'} - have)}")
            with sw._lock:
                sw._conn.execute("DROP TABLE IF EXISTS swarm_inherit")  # forces _init_schema to rebuild
                sw._conn.commit()
            sw._init_schema()
        rank = {"SUSPECTED": 1, "CONFIRMED": 2, "RELEASED": 0}
        with sw._lock:
            db_camps = {r["campaign_id"]: dict(r) for r in sw._conn.execute("SELECT * FROM swarm_campaigns")}
            db_inherit = {(r["reader"], r["writer"], r["path"]) for r in sw._conn.execute(
                "SELECT reader, writer, path FROM swarm_inherit")}
        # learn (append-only)
        for cid, row in db_camps.items():
            members = json.loads(row["members_json"])
            m = self.campaigns.get(cid)
            if m is None:
                if row["level"] != "RELEASED" or cid in self.released:
                    self.campaigns[cid] = {"level": row["level"], "members": members, "row": row}
                continue
            if rank.get(row["level"], 0) > rank.get(m["level"], 0):
                m["level"] = row["level"]
            for k, v in members.items():
                if m["members"].get(k) != "participant":
                    m["members"][k] = v
            m["row"] = row
        self.inherit |= db_inherit
        with sw._lock:
            db_arts = {r[0]: tuple(r) for r in sw._conn.execute("SELECT * FROM swarm_artifacts WHERE expires_ts > ?",
                                                                  (_now(),))}
        for aid, row in db_arts.items():
            if aid not in self.artifacts and len(self.artifacts) < 100_000:
                self.artifacts[aid] = row
        horizon = _now() - 7 * 86400
        with sw._lock:
            db_sigs = {tuple(r) for r in sw._conn.execute("SELECT * FROM swarm_signals WHERE ts > ?", (horizon,))}
            db_edges = {tuple(r) for r in sw._conn.execute("SELECT * FROM swarm_edges WHERE ts > ?", (horizon,))}
        if len(self.signals) < 200_000:
            self.signals |= db_sigs
        if len(self.edges) < 200_000:
            self.edges |= db_edges
        lost_sigs = [r for r in self.signals - db_sigs if r[-1] > horizon]
        lost_edges = [r for r in self.edges - db_edges if r[-1] > horizon]
        if lost_sigs or lost_edges:
            self._alert("correlation_tampered", f"{len(lost_sigs)} signals / {len(lost_edges)} edges deleted; restored")
            with sw._lock:
                sw._conn.executemany("INSERT INTO swarm_signals VALUES (?,?,?,?,?,?,?,?)", lost_sigs)
                sw._conn.executemany("INSERT INTO swarm_edges VALUES (?,?,?,?,?,?)", lost_edges)
                sw._conn.commit()
        gone = [row for aid, row in self.artifacts.items() if aid not in db_arts and row[-1] > _now()]
        if gone:
            self._alert("artifacts_tampered", f"{len(gone)} provenance records deleted; restored")
            with sw._lock:
                sw._conn.executemany("INSERT OR IGNORE INTO swarm_artifacts VALUES (?,?,?,?,?,?,?,?,?,?,?)", gone)
                sw._conn.commit()
        # restore
        for cid, m in self.campaigns.items():
            row = db_camps.get(cid)
            if m["level"] == "RELEASED" and cid in self.released:
                continue
            weakened = (row is None or rank.get(row["level"], 0) < rank.get(m["level"], 0)
                        or set(m["members"]) - set(json.loads(row["members_json"])))
            if not weakened:
                continue
            what = "deleted" if row is None else f"weakened ({row['level']})"
            self._alert("campaign_tampered", f"campaign {cid} {what} outside the server API; restored to {m['level']}")
            base = m["row"]
            with sw._lock:
                sw._conn.execute("INSERT OR REPLACE INTO swarm_campaigns VALUES (?,?,?,?,?,?,?,?,?)",
                                 (cid, m["level"], json.dumps(m["members"]), base["stages_json"], base["score"],
                                  base["reasons_json"], base["created_ts"], _now(), ""))
                sw._conn.commit()
        missing = self.inherit - db_inherit
        if missing:
            self._alert("inherit_tampered", f"{len(missing)} consumed-confidential links deleted; restored")
            with sw._lock:
                sw._conn.executemany("INSERT OR IGNORE INTO swarm_inherit VALUES (?,?,?,?)",
                                     [(a, b, c, _now()) for a, b, c in missing])
                sw._conn.commit()
        return self.tamper_events[before:]
