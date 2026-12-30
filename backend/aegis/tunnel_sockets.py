"""Port-agnostic covert tunnel / relay socket classifier.

Shared by the Blue-Team patrol, Host EDR and the ISO 27001 audit. Detection is behavioural:
it looks at *which process* owns a socket and *how* it is used (listener vs. outbound, SSH
speaking to a non-SSH service port), on ANY port. ``restricted_tunnel_ports`` is only an
optional IOC watchlist on top of that (e.g. ports seen in a past incident), never the sole
signal.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Iterable, List

# Binaries whose job is to relay / tunnel traffic. A listener owned by one of these is a
# tunnel endpoint no matter which port it picked.
TUNNEL_RELAY_BINARIES = frozenset({
    "socat", "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "pwncat",
    "chisel", "frpc", "frps", "ligolo", "ligolo-ng", "ligolo-agent", "ligolo-proxy",
    "ngrok", "cloudflared", "sshuttle", "gost", "rathole", "bore", "iodine", "iodined",
    "dnscat", "dnscat2", "ptunnel", "ptunnel-ng", "hans", "stunnel", "revsocks", "microsocks",
    "sliver", "sliver-client", "sliver-server", "merlin", "wstunnel", "udp2raw", "kcptun",
    "npc", "nps", "earthworm", "iox", "websocat", "corkscrew", "proxytunnel", "sslh",
})

SSH_CLIENT_BINARIES = frozenset({"ssh", "autossh", "sftp", "scp", "sshpass", "dbclient", "plink"})
SSHD_BINARIES = frozenset({"sshd", "dropbear"})

# Well-known application-protocol ports. SSH speaking to one of these is protocol
# masquerading (blending into allowed web/DNS/mail/proxy egress), whatever the exact port.
MASQUERADE_PORTS = frozenset({
    20, 21, 23, 25, 53, 80, 110, 123, 143, 389, 443, 465, 587, 636, 853, 993, 995,
    1080, 3128, 3389, 5222, 8000, 8008, 8080, 8081, 8443, 8888, 9443,
})

DEFAULT_SSH_PORTS = (22,)


def proc_basename(name: str) -> str:
    base = os.path.basename((name or "").strip()).lower()
    return base[:-4] if base.endswith(".exe") else base


def classify_tcp_conn(
    conn: Any,
    restricted_ports: Iterable[int] = (),
    allowed_ssh_ports: Iterable[int] = DEFAULT_SSH_PORTS,
) -> List[Dict[str, Any]]:
    """Return patrol findings for one ``aegis.hostos.TcpConn`` (empty list = benign)."""
    restricted = set(restricted_ports or ())
    ssh_ok = set(allowed_ssh_ports or DEFAULT_SSH_PORTS)
    proc = proc_basename(getattr(conn, "process", "") or "")
    status = (getattr(conn, "status", "") or "").upper()
    local = conn.local
    remote = conn.remote
    desc = conn.describe()
    evidence = f"proc={proc or '?'} pid={conn.pid} socket={desc}"
    hits: List[Dict[str, Any]] = []

    def add(rule_id: str, mitre: str, severity: str, title: str, indicator: str) -> None:
        hits.append({
            "rule_id": rule_id,
            "mitre": mitre,
            "module": "network_tunnel_patrol",
            "severity": severity,
            "title": title,
            "evidence": evidence,
            "indicator": indicator,
            "pid": conn.pid,
            "process": proc,
            "local_host": local[0],
            "remote_ip": remote[0] if remote else None,
            "port": local[1] if status == "LISTEN" else (remote[1] if remote else local[1]),
            "status": status,
        })

    # 1. Optional IOC watchlist (configurable; incident-specific ports belong here only).
    if status == "LISTEN" and local[1] in restricted:
        add("BT-NET-01", "T1572", "critical",
            f"Listener on IOC-watchlisted port (TCP/{local[1]})", f"tcp:{local[1]}")
    elif status == "ESTABLISHED" and remote and remote[1] in restricted:
        add("BT-NET-01", "T1572 / T1571", "critical",
            f"Connection to IOC-watchlisted port (TCP/{remote[1]})", f"tcp:{remote[1]}")

    # 2. Tunnel / relay tooling on ANY port.
    if proc in TUNNEL_RELAY_BINARIES:
        if status == "LISTEN":
            add("BT-NET-03", "T1572 / T1090", "critical",
                f"Tunnel/relay tool '{proc}' listening on TCP/{local[1]}", f"tcp:{local[1]}")
        elif status == "ESTABLISHED" and remote:
            add("BT-NET-03", "T1572 / T1090", "high",
                f"Tunnel/relay tool '{proc}' connected to {remote[0]}:{remote[1]}", desc)

    # 3. SSH client talking to a non-SSH port (any port outside the SSH allowlist).
    if proc in SSH_CLIENT_BINARIES and status == "ESTABLISHED" and remote and remote[1] not in ssh_ok:
        if remote[1] in MASQUERADE_PORTS:
            add("BT-NET-02", "T1572 / T1071", "critical",
                f"SSH protocol masquerading over well-known service port TCP/{remote[1]}", desc)
        else:
            add("BT-NET-02", "T1571", "high",
                f"SSH session on non-standard port TCP/{remote[1]}", desc)

    # 4. SSH port-forward listeners (ssh -L / -D / -R gateway) and sshd on unexpected ports.
    if status == "LISTEN":
        if proc in SSH_CLIENT_BINARIES:
            add("BT-NET-04", "T1572", "high",
                f"SSH client '{proc}' port-forward listener on TCP/{local[1]}", desc)
        elif proc in SSHD_BINARIES and local[1] not in ssh_ok:
            add("BT-NET-04", "T1572 / T1571", "high",
                f"SSH daemon listening on non-standard port TCP/{local[1]}", desc)
    return hits


def classify_connections(
    conns: Iterable[Any],
    restricted_ports: Iterable[int] = (),
    allowed_ssh_ports: Iterable[int] = DEFAULT_SSH_PORTS,
) -> List[Dict[str, Any]]:
    """Classify a TCP table; de-duplicates by (rule, pid, port, indicator)."""
    seen = set()
    out: List[Dict[str, Any]] = []
    restricted = list(restricted_ports or ())
    for c in conns:
        for h in classify_tcp_conn(c, restricted, allowed_ssh_ports):
            key = (h["rule_id"], h["pid"], h["port"], h["indicator"])
            if key in seen:
                continue
            seen.add(key)
            out.append(h)
    return out
