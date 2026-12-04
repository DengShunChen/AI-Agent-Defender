"""netguard: minimal privileged helper that applies network blocks for AegisAgent.

The AegisAgent server runs unprivileged (Phase 0). Packet-filter changes need root, so
they go through this small, separate helper with a deliberately narrow interface:

* Operations: ``block`` / ``unblock`` a single IP (parsed by :mod:`ipaddress`), ``list``,
  ``status``. Nothing else - no rules, no commands, no paths.
* Refuses loopback, link-local, multicast, unspecified, this host's own addresses, the
  default gateway and the configured DNS servers (blocking those would cut the host off).
* TTLs are capped (default 1 h, max 24 h) and expired *by the helper itself*, so a block
  never outlives a crashed server.
* Peer authentication: unix-socket peer PID (LOCAL_PEERPID / SO_PEERCRED). The first
  client whose command line is ``aegis serve`` and whose uid matches ``--client-uid`` is
  pinned; other processes are rejected until that pinned process exits.
  Limitation: a same-uid attacker that kills the server first can connect in its place.

Backends: ``dry-run`` (records only; used by tests), ``nft`` (Linux nftables, own table
``inet aegis``) and ``pf`` (macOS packet filter, rules in anchor ``com.apple/aegis`` which
the stock /etc/pf.conf ``anchor "com.apple/*"`` evaluates). The pf backend has NOT been
exercised on a live system; verify it with the commands in the README before relying on it.

Windows: not supported yet (no unix-socket peer-PID pinning; a named-pipe transport and a
Windows Firewall backend would be needed). The server then reports netguard as unavailable
and only AegisAgent-level blocking applies.

Run (as root):  sudo aegis netguard --backend pf --client-uid $(id -u)
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

DEFAULT_SOCKET = "/var/run/aegis-netguard.sock"
DEFAULT_TTL = 3600
MAX_TTL = 86400
PF_ANCHOR = "com.apple/aegis"
PF_TABLE = "aegis_block"


# ---------------------------------------------------------------- safety
def _system_resolvers() -> Set[str]:
    found: Set[str] = set()
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            if line.strip().startswith("nameserver"):
                found.add(line.split()[1])
    except (OSError, IndexError):
        pass
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["scutil", "--dns"], text=True, timeout=3, stderr=subprocess.DEVNULL)
            found.update(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", out))
        except (OSError, subprocess.SubprocessError):
            pass
    return found


def _default_gateways() -> Set[str]:
    gws: Set[str] = set()
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["route", "-n", "get", "default"], text=True, timeout=3, stderr=subprocess.DEVNULL)
            gws.update(re.findall(r"gateway:\s*(\S+)", out))
        else:
            for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000":
                    gws.add(socket.inet_ntoa(struct.pack("<L", int(f[2], 16))))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return gws


def _own_addresses() -> Set[str]:
    addrs: Set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addrs.add(info[4][0])
    except OSError:
        pass
    return addrs


class IpPolicy:
    def __init__(self, protected: Optional[Set[str]] = None) -> None:
        self.protected = protected if protected is not None else (
            _system_resolvers() | _default_gateways() | _own_addresses()
        )

    def validate(self, raw: str) -> str:
        ip = ipaddress.ip_address(str(raw).strip())  # raises ValueError for anything but one IP
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError(f"refusing to block special address {ip}")
        if str(ip) in self.protected:
            raise ValueError(f"refusing to block {ip}: own address, default gateway or DNS server")
        return str(ip)


# ---------------------------------------------------------------- backends
class DryRunBackend:
    name = "dry-run"

    def __init__(self) -> None:
        self.blocked: Set[str] = set()
        self.log: List[str] = []

    def setup(self) -> None:
        self.log.append("setup")

    def add(self, ip: str) -> None:
        self.blocked.add(ip)
        self.log.append(f"add {ip}")

    def delete(self, ip: str) -> None:
        self.blocked.discard(ip)
        self.log.append(f"delete {ip}")

    def teardown(self) -> None:
        self.blocked.clear()
        self.log.append("teardown")


class PfBackend:
    """macOS pf: rules + table inside anchor com.apple/aegis (UNVERIFIED on a live system)."""

    name = "pf"
    RULES = f"table <{PF_TABLE}> persist\nblock drop quick from <{PF_TABLE}> to any\nblock drop quick from any to <{PF_TABLE}>\n"

    def __init__(self, run: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> None:
        self.run = run
        self.token: Optional[str] = None

    def _pfctl(self, *args: str, stdin: Optional[str] = None) -> subprocess.CompletedProcess:
        res = self.run(["/sbin/pfctl", *args], input=stdin, text=True, capture_output=True, timeout=10)
        if res.returncode != 0:
            raise RuntimeError(f"pfctl {' '.join(args)} failed: {res.stderr.strip()[:200]}")
        return res

    def setup(self) -> None:
        self._pfctl("-a", PF_ANCHOR, "-f", "-", stdin=self.RULES)
        res = self._pfctl("-E")  # enable pf with a reference-counted token
        m = re.search(r"Token\s*:\s*(\d+)", (res.stdout or "") + (res.stderr or ""))
        self.token = m.group(1) if m else None

    def add(self, ip: str) -> None:
        self._pfctl("-a", PF_ANCHOR, "-t", PF_TABLE, "-T", "add", ip)

    def delete(self, ip: str) -> None:
        self._pfctl("-a", PF_ANCHOR, "-t", PF_TABLE, "-T", "delete", ip)

    def teardown(self) -> None:
        try:
            self._pfctl("-a", PF_ANCHOR, "-F", "all")
        finally:
            if self.token:
                self._pfctl("-X", self.token)  # release only our enable reference


class NftablesBackend:
    """Linux nftables: dedicated ``table inet aegis`` with IPv4/IPv6 sets and drop rules on
    the input and output hooks. Teardown deletes only this table."""

    name = "nft"
    TABLE = "aegis"
    RULES = (
        "table inet aegis {\n"
        "  set block4 { type ipv4_addr; }\n"
        "  set block6 { type ipv6_addr; }\n"
        "  chain input { type filter hook input priority -10; policy accept;\n"
        "    ip saddr @block4 drop\n    ip6 saddr @block6 drop\n  }\n"
        "  chain output { type filter hook output priority -10; policy accept;\n"
        "    ip daddr @block4 drop\n    ip6 daddr @block6 drop\n  }\n"
        "}\n"
    )

    def __init__(self, run: Callable[..., subprocess.CompletedProcess] = subprocess.run, nft: str = "nft") -> None:
        self.run = run
        self.nft = nft

    def _nft(self, *args: str, stdin: Optional[str] = None) -> subprocess.CompletedProcess:
        res = self.run([self.nft, *args], input=stdin, text=True, capture_output=True, timeout=10)
        if res.returncode != 0:
            raise RuntimeError(f"nft {' '.join(args)} failed: {res.stderr.strip()[:200]}")
        return res

    @staticmethod
    def _set_for(ip: str) -> str:
        return "block6" if ":" in ip else "block4"

    def setup(self) -> None:
        # Recreate our own table from scratch (never touches other tables)
        self.run([self.nft, "delete", "table", "inet", self.TABLE], text=True, capture_output=True, timeout=10)
        self._nft("-f", "-", stdin=self.RULES)

    def add(self, ip: str) -> None:
        self._nft("add", "element", "inet", self.TABLE, self._set_for(ip), "{", ip, "}")

    def delete(self, ip: str) -> None:
        self._nft("delete", "element", "inet", self.TABLE, self._set_for(ip), "{", ip, "}")

    def teardown(self) -> None:
        self._nft("delete", "table", "inet", self.TABLE)


# ---------------------------------------------------------------- peer auth
def peer_pid(conn: socket.socket) -> Optional[int]:
    try:
        if sys.platform == "darwin":
            return int(conn.getsockopt(0, 2))  # SOL_LOCAL, LOCAL_PEERPID
        if hasattr(socket, "SO_PEERCRED"):
            pid, _uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            return pid
    except OSError:
        return None
    return None


def _proc_uid_and_cmd(pid: int) -> tuple[Optional[int], str]:
    from aegis.hostos import current as current_host

    api = current_host().proc_api
    info = api.info(pid) if api else None
    if not info or info.get("zombie") or info.get("uid") is None:
        return None, ""
    return int(info["uid"]), api.command(pid)


AEGIS_SERVE_RE = re.compile(r"(?:^|/)aegis\s+serve\b|aegis\.cli\s+serve\b")


class PeerPinner:
    """Pins the first `aegis serve` process (of client_uid) until it exits."""

    def __init__(self, client_uid: Optional[int], inspect: Callable[[int], tuple] = _proc_uid_and_cmd,
                 alive: Callable[[int], bool] = lambda pid: _proc_uid_and_cmd(pid)[0] is not None) -> None:
        self.client_uid = client_uid
        self.inspect = inspect
        self.alive = alive
        self.pinned: Optional[int] = None

    def authorize(self, pid: Optional[int]) -> bool:
        if not pid:
            return False
        if self.pinned and self.pinned != pid and self.alive(self.pinned):
            return False
        if self.pinned == pid:
            return True
        uid, cmd = self.inspect(pid)
        if uid is None or (self.client_uid is not None and uid != self.client_uid) or not AEGIS_SERVE_RE.search(cmd):
            return False
        self.pinned = pid
        return True


# ---------------------------------------------------------------- server
class NetguardServer:
    def __init__(self, backend: Any, socket_path: str = DEFAULT_SOCKET, policy: Optional[IpPolicy] = None,
                 pinner: Optional[PeerPinner] = None, clock: Callable[[], float] = time.time) -> None:
        self.backend = backend
        self.socket_path = socket_path
        self.policy = policy or IpPolicy()
        self.pinner = pinner or PeerPinner(client_uid=None)
        self.clock = clock
        self.blocks: Dict[str, float] = {}  # ip -> expiry
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.ready = threading.Event()  # set once the socket is listening (bind alone is not enough)
        self._sock: Optional[socket.socket] = None

    def handle(self, request: Dict[str, Any]) -> Dict[str, Any]:
        op = request.get("op")
        try:
            if op == "status":
                return {"ok": True, "backend": self.backend.name, "blocked": len(self.blocks)}
            if op == "list":
                now = self.clock()
                return {"ok": True, "blocks": [{"ip": ip, "expires_in": int(exp - now)} for ip, exp in self.blocks.items()]}
            if op in {"block", "unblock"}:
                ip = self.policy.validate(request.get("ip", ""))
                with self._lock:
                    if op == "block":
                        ttl = max(60, min(int(request.get("ttl", DEFAULT_TTL)), MAX_TTL))
                        if ip not in self.blocks:
                            self.backend.add(ip)
                        self.blocks[ip] = self.clock() + ttl
                        return {"ok": True, "ip": ip, "ttl": ttl}
                    if ip in self.blocks:
                        self.backend.delete(ip)
                        del self.blocks[ip]
                    return {"ok": True, "ip": ip, "unblocked": True}
            return {"ok": False, "error": "unknown op"}
        except (ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}
        except RuntimeError as exc:
            return {"ok": False, "error": f"backend error: {exc}"}

    def expire(self) -> List[str]:
        now = self.clock()
        expired: List[str] = []
        with self._lock:
            for ip in [ip for ip, exp in self.blocks.items() if exp <= now]:
                try:
                    self.backend.delete(ip)
                except RuntimeError:
                    continue
                del self.blocks[ip]
                expired.append(ip)
        return expired

    def _serve_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5)
            if not self.pinner.authorize(peer_pid(conn)):
                conn.sendall(b'{"ok": false, "error": "unauthorized peer"}\n')
                try:
                    conn.shutdown(socket.SHUT_WR)
                    conn.settimeout(0.2)
                    conn.recv(4096)
                except OSError:
                    pass
                return
            data = b""
            while not data.endswith(b"\n") and len(data) < 4096:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            try:
                req = json.loads(data.decode() or "{}")
            except ValueError:
                req = {}
            conn.sendall((json.dumps(self.handle(req if isinstance(req, dict) else {})) + "\n").encode())

    def serve_forever(self) -> None:
        self.backend.setup()
        try:
            os.unlink(self.socket_path)
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(self.socket_path)
        os.chmod(self.socket_path, 0o666)  # access is gated by peer-PID pinning, not file mode
        sock.listen(8)
        sock.settimeout(1.0)
        self._sock = sock
        self.ready.set()
        last_expire = 0.0
        try:
            while not self._stop.is_set():
                if self.clock() - last_expire >= 5:
                    self.expire()
                    last_expire = self.clock()
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()
        finally:
            sock.close()
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
            for ip in list(self.blocks):
                try:
                    self.backend.delete(ip)
                except RuntimeError:
                    pass
            self.blocks.clear()
            self.backend.teardown()

    def stop(self) -> None:
        self._stop.set()


# ---------------------------------------------------------------- client (used by the server)
class NetguardClient:
    def __init__(self, socket_path: Optional[str] = None) -> None:
        self.socket_path = socket_path or os.environ.get("AEGIS_NETGUARD_SOCKET", DEFAULT_SOCKET)

    def _call(self, req: Dict[str, Any]) -> Dict[str, Any]:
        if not hasattr(socket, "AF_UNIX"):
            return {"ok": False, "error": "netguard is not supported on this platform"}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(self.socket_path)
                send_err: Optional[OSError] = None
                try:
                    s.sendall((json.dumps(req) + "\n").encode())
                except (BrokenPipeError, ConnectionResetError) as exc:
                    send_err = exc
                data = b""
                while not data.endswith(b"\n"):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if not data and send_err is not None:
                    raise send_err
            return json.loads(data.decode() or "{}")
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": f"netguard unreachable: {exc}"}

    def available(self) -> bool:
        return os.path.exists(self.socket_path) and bool(self._call({"op": "status"}).get("ok"))

    def status(self) -> Dict[str, Any]:
        if not os.path.exists(self.socket_path):
            return {"available": False, "reason": f"helper socket {self.socket_path} not found (helper not installed)"}
        res = self._call({"op": "status"})
        return {"available": bool(res.get("ok")), **res}

    def block(self, ip: str, ttl: int = DEFAULT_TTL) -> Dict[str, Any]:
        return self._call({"op": "block", "ip": ip, "ttl": ttl})

    def unblock(self, ip: str) -> Dict[str, Any]:
        return self._call({"op": "unblock", "ip": ip})
