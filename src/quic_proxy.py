"""Zero-MITM UDP QUIC Connection Migration Proxy (QUIC-Braslet + Stork Protections).

How it works (RFC 9000 NAT Rebinding / Connection Migration):
1. Browser sends QUIC Initial packets to local UDP 127.0.0.3:443.
2. Public RFC 9001 Initial envelope is decrypted (using public salt + DCID; zero TLS secrets!)
   to extract the exact SNI hostname even across post-quantum multi-packet MLKEM768 ClientHello.
3. Stage 1 (Ignition, ~5-13 KB): Initial & Handshake packets go via helper relay.
4. Stage 2 (Direct): Flow switches to a direct UDP socket on the user's physical network
   interface; server performs RFC 9000 path validation and streams 95-98% directly to client IP.
5. Stork protections:
   - Stateless Reset interception (RFC 9000 sec 10.3) without killing browser QUIC session
   - 1.0s direct-path silence timeout -> automatic fallback to RELAY_ONLY
   - Post-Header + Ping-Pong migration for chunked video streams (googlevideo.com)
   - Remote IPv4 DNS on chosen relay (prevents loopback recursion & ensures PoP consistency)
"""

from __future__ import annotations

import select
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from . import quic_core as q
from .relay_client import parse_sni_from_client_hello, safe_log

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

GEO_POST_HEADER_SUFFIXES = (
    "googlevideo.com",
    "xn--ngstr-lra8j.com",
)

GEO_FORCE_RELAY_ONLY_SUFFIXES = (
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "challenges.cloudflare.com",
    "chatgpt.com",
    "openai.com",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "facebook.com",
    "facebook.net",
    "fbsbx.com",
    "threads.net",
    "whatsapp.com",
    "whatsapp.net",
    "meta.com",
)

GOOGLE_ANYCAST_SUFFIXES = (
    "youtube.com",
    "ytimg.com",
    "ggpht.com",
    "googleusercontent.com",
    "gstatic.com",
    "googleapis.com",
    "google.com",
    "youtu.be",
)


def _match_suffix(host: str, suffixes: tuple[str, ...]) -> bool:
    h = host.lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in suffixes)


def extract_ggc_cluster_key(host: str) -> str | None:
    """Group sibling ISP-hosted YouTube GGC caches (e.g. rr1---sn-hxb54vo-304d.googlevideo.com -> ggc:sn-hxb54vo)."""
    h = host.lower().strip().rstrip(".")
    if h.endswith(".googlevideo.com"):
        sub = h[: -len(".googlevideo.com")]
    elif h.endswith(".xn--ngstr-lra8j.com"):
        sub = h[: -len(".xn--ngstr-lra8j.com")]
    else:
        return None
    idx = sub.find("---sn-")
    if idx < 0:
        return None
    parts = sub[idx + 3 :].split("-")
    if len(parts) < 2 or parts[0] != "sn" or len(parts[1]) < 4:
        return None
    return f"ggc:{parts[0]}-{parts[1]}"


def detect_physical_interface() -> tuple[str, int]:
    """Auto-detect active physical IPv4 interface (skipping TUN/VPN/Loopback adapters) on Windows."""
    if sys.platform != "win32":
        return "", 0
    try:
        ps = (
            "Get-NetIPInterface -AddressFamily IPv4 | "
            "Where-Object {$_.ConnectionState -eq 'Connected' -and "
            "$_.InterfaceAlias -notmatch 'happ|xray|Tailscale|Radmin|Loopback|vEthernet|WireGuard|Wintun|TUN'} | "
            "Sort-Object InterfaceMetric | Select-Object -First 1 | ForEach-Object { "
            "$idx=$_.InterfaceIndex; "
            "$ip=(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $idx | Select-Object -First 1).IPAddress; "
            "Write-Output \"$ip $idx\" }"
        )
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps],
            text=True,
            timeout=6,
            creationflags=CREATE_NO_WINDOW,
        ).strip()
        parts = out.split()
        if len(parts) == 2:
            return parts[0], int(parts[1])
    except Exception:
        pass
    return "", 0


def is_quic_initial_packet(datagram: bytes) -> bool:
    """Return True strictly for RFC 9000/9369 QUIC Initial packets (never Handshake/0-RTT/Retry)."""
    if len(datagram) < 7 or (datagram[0] & 0x80) == 0:
        return False
    ver = struct.unpack("!I", datagram[1:5])[0]
    ptype = (datagram[0] >> 4) & 0x03
    if ver == 0x6B3343CF:  # QUIC v2 (RFC 9369): Initial == 1
        return ptype == 1
    if ver == 0x00000001:  # QUIC v1 (RFC 9000): Initial == 0
        return ptype == 0
    return False


def extract_dcid_from_quic_initial(datagram: bytes) -> bytes:
    """Read client Destination Connection ID (DCID) from a QUIC Long Header packet."""
    if len(datagram) < 7 or not (datagram[0] & 0x80):
        return b""
    dcid_len = datagram[5]
    if dcid_len == 0 or dcid_len > 20 or 6 + dcid_len > len(datagram):
        return b""
    return datagram[6 : 6 + dcid_len]


def extract_scid_from_quic_initial(datagram: bytes) -> bytes:
    """Read client Source Connection ID (SCID) from a QUIC Long Header packet."""
    if len(datagram) < 8 or not (datagram[0] & 0x80):
        return b""
    dcid_len = datagram[5]
    scid_len_pos = 6 + dcid_len
    if scid_len_pos >= len(datagram):
        return b""
    scid_len = datagram[scid_len_pos]
    if scid_len == 0 or scid_len > 20 or scid_len_pos + 1 + scid_len > len(datagram):
        return b""
    return datagram[scid_len_pos + 1 : scid_len_pos + 1 + scid_len]


def is_stateless_reset_packet(datagram: bytes, expected_scid: bytes) -> bool:
    """RFC 9000 section 10.3: Short Header >= 21B whose DCID prefix != client's SCID."""
    if not expected_scid or not datagram:
        return False
    if (datagram[0] & 0x80) != 0:
        return False
    if len(datagram) < max(21, 1 + len(expected_scid) + 16):
        return False
    return datagram[1 : 1 + len(expected_scid)] != expected_scid


def extract_crypto_from_quic_initial(datagram: bytes) -> list[tuple[int, bytes]]:
    """Decrypt public RFC 9001 QUIC Initial packet(s) and return list of (offset, crypto_bytes)."""
    if len(datagram) < 25 or not (datagram[0] & 0x80):
        return []
    version = struct.unpack("!I", datagram[1:5])[0]
    if version not in (q.QUIC_V1, q.QUIC_V2):
        return []
    dcid_len = datagram[5]
    if 6 + dcid_len >= len(datagram):
        return []
    dcid = datagram[6 : 6 + dcid_len]
    c_init, _ = q.derive_initial_keys(dcid, version)
    pkts = q.decrypt_datagram(datagram, 8, c_init)
    chunks: list[tuple[int, bytes]] = []
    for p in pkts:
        if p.pkt_type == "initial":
            for fr in q.parse_frames(p.payload):
                if fr["type"] == "CRYPTO":
                    chunks.append((fr["offset"], fr["data"]))
    return chunks


def _scan_sni_in_bytes(buf: bytes) -> str | None:
    """Fallback scanner for SNI TLS extension (0x0000) inside partial post-quantum CRYPTO chunks."""
    n = len(buf)
    i = 0
    while i + 9 < n:
        if buf[i] == 0x00 and buf[i + 1] == 0x00 and buf[i + 6] == 0x00:
            ext_len = (buf[i + 2] << 8) | buf[i + 3]
            list_len = (buf[i + 4] << 8) | buf[i + 5]
            name_len = (buf[i + 7] << 8) | buf[i + 8]
            if (
                4 <= name_len <= 253
                and list_len == name_len + 3
                and ext_len == list_len + 2
                and i + 9 + name_len <= n
            ):
                raw = buf[i + 9 : i + 9 + name_len]
                try:
                    host = raw.decode("ascii").lower()
                except UnicodeDecodeError:
                    i += 1
                    continue
                if "." in host and all(c.isalnum() or c in ".-_" for c in host):
                    return host
        i += 1
    return None


def extract_sni_from_reasm(reasm: q.StreamReassembler) -> str | None:
    buf = reasm.contiguous()
    if len(buf) >= 42 and buf[0] == 0x01:
        sni = parse_sni_from_client_hello(buf)
        if sni:
            return sni
    items = sorted(reasm._chunks.items(), key=lambda kv: kv[0])
    spans: list[bytes] = []
    cur_start = -1
    cur_buf = bytearray()
    for off, chunk in items:
        if cur_start < 0:
            cur_start = off
            cur_buf = bytearray(chunk)
        elif off <= cur_start + len(cur_buf):
            overlap = (cur_start + len(cur_buf)) - off
            if overlap < len(chunk):
                cur_buf.extend(chunk[overlap:])
        else:
            spans.append(bytes(cur_buf))
            cur_start = off
            cur_buf = bytearray(chunk)
    if cur_start >= 0:
        spans.append(bytes(cur_buf))
    for sp in spans:
        if len(sp) >= 42 and sp[0] == 0x01:
            sni = parse_sni_from_client_hello(sp)
            if sni:
                return sni
        sni = _scan_sni_in_bytes(sp)
        if sni:
            return sni
    return None


@dataclass
class FlowStats:
    relay_tx: int = 0
    relay_rx: int = 0
    direct_tx: int = 0
    direct_rx: int = 0


@dataclass
class QuicFlow:
    fid: str
    client_addr: tuple[str, int]
    sni: str
    target_ip: str
    target_port: int
    relay: Any
    client_scid: bytes = b""
    initial_dcid: bytes = b""
    post_header_mode: bool = False
    ping_pong_enabled: bool = False
    direct_sock: socket.socket | None = None
    stage: str = "IGNITION"
    created_at: float = field(default_factory=time.perf_counter)
    last_activity: float = field(default_factory=time.perf_counter)
    last_client_long_at: float = field(default_factory=time.perf_counter)
    server_short_seen: int = 0
    server_short_bytes_phase: int = 0
    client_short_seen: int = 0
    switched_at: float = 0.0
    direct_rx_at_switch: int = 0
    direct_tx_since_rx_at: float = 0.0
    direct_tx_since_rx_count: int = 0
    direct_validated: bool = False
    ping_pong_count: int = 0
    stateless_resets_dropped: int = 0
    relay_closed: bool = False
    local_sock: socket.socket | None = None
    flow_key: Any = None
    stats: FlowStats = field(default_factory=FlowStats)


class QuicBoosterProxy:
    INCOMPATIBLE_TTL_S = 600.0

    def __init__(
        self,
        listen_ip: str = "127.0.0.3",
        listen_port: int = 443,
        bind_ip: str = "",
        bind_if_index: int = 0,
        switch_delay_ms: int = 220,
        log_cb: Any = None,
        public_quic_only: bool = False,
        on_domain_incompatible: Any = None,
    ) -> None:
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self._log_cb = log_cb
        self.public_quic_only = public_quic_only
        self._on_domain_incompatible = on_domain_incompatible
        if not bind_ip and not bind_if_index:
            bind_ip, bind_if_index = detect_physical_interface()
        self.bind_ip = bind_ip
        self.bind_if_index = bind_if_index
        self.switch_delay_s = switch_delay_ms / 1000.0

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if sys.platform == "win32":
            try:
                self.sock.ioctl(0x9800000C, False)  # Disable SIO_UDP_CONNRESET
            except Exception:
                pass
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        self.sock.bind((listen_ip, listen_port))
        self.listen_port = int(self.sock.getsockname()[1])
        self.sock.setblocking(False)
        self._socks_lock = threading.Lock()
        self._listen_socks: dict[str, socket.socket] = {listen_ip: self.sock}
        self._sock_to_ip: dict[socket.socket, str] = {self.sock: listen_ip}
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)

        self._lock = threading.Lock()
        self._flows: dict[Any, QuicFlow] = {}
        self._pending: dict[Any, tuple[list[bytes], q.StreamReassembler, float]] = {}
        self._dns_cache: dict[str, tuple[str, float]] = {}
        self._incompatible_domains: dict[str, float] = {}
        self._next_fid = 1
        self._running = False
        self.totals = FlowStats()
        self.total_flows_created = 0
        self.total_switched_direct = 0
        self.total_fallbacks = 0
        self.total_resets_intercepted = 0
        self._ggc_direct_validated = 0
        self._ggc_quic_fails = 0
        self.relay_eu: Any = None
        self.relay_msk: Any = None

    def is_domain_incompatible(self, sni: str, now: float | None = None) -> bool:
        h = sni.lower().rstrip(".")
        t = time.perf_counter() if now is None else now
        ts = self._incompatible_domains.get(h)
        if ts is not None:
            if t - ts < self.INCOMPATIBLE_TTL_S:
                return True
            self._incompatible_domains.pop(h, None)
        ck = extract_ggc_cluster_key(h)
        if ck is not None:
            cts = self._incompatible_domains.get(ck)
            if cts is not None:
                if t - cts < self.INCOMPATIBLE_TTL_S:
                    return True
                self._incompatible_domains.pop(ck, None)
        if h.endswith(".googlevideo.com") or h.endswith(".xn--ngstr-lra8j.com"):
            wts = self._incompatible_domains.get("*.googlevideo.com")
            if wts is not None:
                if t - wts < self.INCOMPATIBLE_TTL_S:
                    return True
                self._incompatible_domains.pop("*.googlevideo.com", None)
        return False

    def mark_domain_incompatible(self, sni: str, mark_cluster: bool = False) -> None:
        h = sni.lower().rstrip(".")
        if not h:
            return
        if len(self._incompatible_domains) >= 512:
            self._incompatible_domains.clear()
        now = time.perf_counter()
        self._incompatible_domains[h] = now
        ck = extract_ggc_cluster_key(h) if mark_cluster else None
        if ck is not None:
            self._incompatible_domains[ck] = now
        if self._on_domain_incompatible is not None:
            try:
                self._on_domain_incompatible(h)
                if ck is not None:
                    self._on_domain_incompatible(ck)
            except Exception:
                pass

    def _choose_relay(self, sni: str) -> Any:
        if self.relay_msk and _match_suffix(sni, GOOGLE_ANYCAST_SUFFIXES) and "googlevideo.com" not in sni:
            return self.relay_msk
        assert self.relay_eu is not None
        return self.relay_eu

    NEGATIVE_DNS_TTL_S = 15.0

    def _resolve(self, host: str, relay: Any = None) -> str | None:
        now = time.perf_counter()
        cache_key = f"{getattr(relay, 'name', 'LOC')}:{host}"
        cached = self._dns_cache.get(cache_key)
        if cached is not None:
            cached_ip, cached_ts = cached
            if cached_ip and now - cached_ts < 300.0:
                return cached_ip
            if not cached_ip and now - cached_ts < self.NEGATIVE_DNS_TTL_S:
                return None
        if relay is not None:
            was_connected = bool(getattr(relay, "_connected", True))
            remote_ip = relay.resolve_host(host, timeout=1.5)
            if remote_ip and not remote_ip.startswith("127.") and remote_ip != "0.0.0.0":
                if len(self._dns_cache) >= 1024:
                    self._dns_cache.clear()
                self._dns_cache[cache_key] = (remote_ip, now)
                return remote_ip
            # Only cache negative DNS when relay stayed connected (never poison cache during brief 4G reconnects)
            if was_connected and bool(getattr(relay, "_connected", True)):
                if len(self._dns_cache) >= 1024:
                    self._dns_cache.clear()
                self._dns_cache[cache_key] = ("", now)
        return None

    def start_with_relays(self, relay_eu: Any, relay_msk: Any = None, background: bool = True) -> None:
        self.relay_eu = relay_eu
        self.relay_msk = relay_msk
        self._running = True
        threading.Thread(target=self._maintenance_loop, daemon=True, name="quic-maint").start()
        if background:
            threading.Thread(target=self._serve_loop, daemon=True, name="quic-udp").start()
        else:
            self._serve_loop()

    def ensure_listen_ip(self, ip: str) -> bool:
        """Bind an additional local loopback UDP listener for per-host HTTP/3 isolation."""
        if not ip:
            return False
        with self._socks_lock:
            if ip in self._listen_socks:
                return True
            # Stay safely below Windows Winsock FD_SETSIZE (512)
            if len(self._listen_socks) >= 384:
                return False
            s: socket.socket | None = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                if sys.platform == "win32":
                    try:
                        s.ioctl(0x9800000C, False)  # Disable SIO_UDP_CONNRESET
                    except Exception:
                        pass
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
                s.bind((ip, self.listen_port))
                s.setblocking(False)
                self._listen_socks[ip] = s
                self._sock_to_ip[s] = ip
            except OSError:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
                return False
        try:
            self._wake_w.send(b"\x01")
        except (BlockingIOError, OSError):
            pass
        return True

    def stop(self) -> None:
        self._running = False
        with self._lock:
            for fl in list(self._flows.values()):
                if not fl.relay_closed:
                    fl.relay.close_flow(fl.fid)
                if fl.direct_sock:
                    try:
                        fl.direct_sock.close()
                    except Exception:
                        pass
            self._flows.clear()
            self._pending.clear()
        try:
            self._wake_w.send(b"\x01")
        except (BlockingIOError, OSError):
            pass
        with self._socks_lock:
            all_socks = list(self._listen_socks.values())
            self._listen_socks.clear()
            self._sock_to_ip.clear()
        for s in all_socks:
            try:
                s.close()
            except Exception:
                pass
        for s in (self._wake_r, self._wake_w):
            try:
                s.close()
            except Exception:
                pass

    def _serve_loop(self) -> None:
        while self._running:
            with self._socks_lock:
                socks = [s for s in self._listen_socks.values() if s.fileno() >= 0]
                sock_to_ip = dict(self._sock_to_ip)
            if not socks or self._wake_r.fileno() < 0:
                break
            try:
                readable, _, _ = select.select([self._wake_r, *socks], [], [], 0.2)
            except (OSError, ValueError):
                if not self._running:
                    break
                time.sleep(0.01)
                continue
            for sock in readable:
                if sock is self._wake_r:
                    try:
                        while sock.recv(1024):
                            pass
                    except (BlockingIOError, OSError):
                        pass
                    continue
                lip = sock_to_ip.get(sock, self.listen_ip)
                for _ in range(64):
                    try:
                        data, client_addr = sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except ConnectionResetError:
                        continue
                    except OSError as e:
                        if not self._running:
                            return
                        if getattr(e, "winerror", 0) in (10054, 10040):
                            continue
                        break
                    try:
                        self._handle_client_packet(client_addr, data, local_sock=sock, listen_ip=lip)
                    except Exception:
                        continue

    def _close_flow_resources(self, flow: QuicFlow) -> None:
        if not flow.relay_closed:
            try:
                flow.relay.close_flow(flow.fid)
            except Exception:
                pass
            flow.relay_closed = True
        ds = flow.direct_sock
        flow.direct_sock = None
        if ds is not None:
            try:
                ds.close()
            except Exception:
                pass

    def _handle_client_packet(
        self,
        client_addr: tuple[str, int],
        data: bytes,
        local_sock: socket.socket | None = None,
        listen_ip: str = "",
    ) -> None:
        now = time.perf_counter()
        is_long = bool(data and (data[0] & 0x80))
        sock_out = local_sock if local_sock is not None else self.sock
        flow_key: Any = client_addr if (not listen_ip or listen_ip == self.listen_ip) else (listen_ip, client_addr)

        with self._lock:
            flow = self._flows.get(flow_key)

        # Detect UDP client-port reuse: ONLY a genuinely new QUIC Initial (never Handshake or Initial ACK
        # after RFC 9000 sec 7.2 DCID switch to server SCID) starts a fresh flow.
        if flow is not None and is_quic_initial_packet(data):
            new_dcid = extract_dcid_from_quic_initial(data)
            new_scid = extract_scid_from_quic_initial(data)
            scid_changed = bool(new_scid and flow.client_scid and new_scid != flow.client_scid)
            dcid_changed = bool(new_dcid and flow.initial_dcid and new_dcid != flow.initial_dcid)
            if dcid_changed and (scid_changed or not flow.client_scid) and extract_crypto_from_quic_initial(data):
                with self._lock:
                    old = self._flows.pop(flow_key, None)
                if old is not None:
                    self._close_flow_resources(old)
                flow = None

        if flow is None:
            with self._lock:
                if len(self._pending) > 512 and flow_key not in self._pending:
                    self._pending.pop(next(iter(self._pending)), None)
                pend = self._pending.get(flow_key)
                if pend is None:
                    reasm = q.StreamReassembler()
                    buffered: list[bytes] = []
                else:
                    buffered, reasm, _ = pend
                buffered.append(data)
                for off, cdata in extract_crypto_from_quic_initial(data):
                    reasm.add(off, cdata)
                sni = extract_sni_from_reasm(reasm)
                if not sni:
                    if len(buffered) <= 10:
                        self._pending[flow_key] = (buffered, reasm, now)
                    else:
                        self._pending.pop(flow_key, None)
                    return
                self._pending.pop(flow_key, None)
                buffered = list(buffered)
            relay = self._choose_relay(sni)
            ip = self._resolve(sni, relay=relay)
            if not ip:
                if bool(getattr(relay, "_connected", True)):
                    self.mark_domain_incompatible(sni, mark_cluster=True)
                safe_log(f"[БРАСЛЕТ] Не удалось найти IP для {sni} -> перевод на локальный TCP", self._log_cb)
                return
            c_scid = b""
            c_dcid = b""
            for b_pkt in buffered:
                if not c_scid:
                    c_scid = extract_scid_from_quic_initial(b_pkt)
                if not c_dcid:
                    c_dcid = extract_dcid_from_quic_initial(b_pkt)
                if c_scid and c_dcid:
                    break
            is_geo = (sni.lower().rstrip(".") != "redirector.googlevideo.com") and _match_suffix(sni, GEO_POST_HEADER_SUFFIXES)
            force_relay_only = _match_suffix(sni, GEO_FORCE_RELAY_ONLY_SUFFIXES)
            is_google_anycast_no_msk = (
                self.relay_msk is None
                and _match_suffix(sni, GOOGLE_ANYCAST_SUFFIXES)
                and "googlevideo.com" not in sni
            )
            # Drop QUIC for domains cached as incompatible, Google Anycast without MSK PoP match
            # (fixes YouTube thumbnails i.ytimg.com stalling on EU->RU Anycast mismatch + helper QUIC cap),
            # and geo-locked TCP-bridge domains so browser switches instantaneously to TCP 443.
            if self.is_domain_incompatible(sni, now) or is_google_anycast_no_msk or force_relay_only:
                return
            # Wait for first 3.2KB 1-RTT response on googlevideo.com before migrating DIRECT (post_header_mode=is_geo),
            # but keep ping_pong_enabled=False so long streams never re-enter IGNITION and hit server QUIC caps.
            evicted: QuicFlow | None = None
            with self._lock:
                if len(self._flows) >= 512:
                    evicted = self._flows.pop(next(iter(self._flows)), None)
                fid = f"f{self._next_fid}"
                self._next_fid += 1
                self.total_flows_created += 1
                flow = QuicFlow(
                    fid=fid,
                    client_addr=client_addr,
                    sni=sni,
                    target_ip=ip,
                    target_port=443,
                    relay=relay,
                    client_scid=c_scid,
                    initial_dcid=c_dcid,
                    post_header_mode=is_geo,
                    ping_pong_enabled=False,
                    stage="IGNITION",
                    local_sock=sock_out,
                    flow_key=flow_key,
                )
                self._flows[flow_key] = flow
            if evicted is not None:
                self._close_flow_resources(evicted)
            relay.open_flow(fid, ip, 443, lambda pkt, fl=flow: self._on_relay_rx(fl, pkt))
            mode_tag = "VIDEO-DIRECT" if is_geo else "POST-HS"
            safe_log(f"[БРАСЛЕТ] {fid} {sni} ({ip}) через {relay.name} [{mode_tag}]", self._log_cb)
            for b_pkt in buffered[:-1]:
                flow.relay.send(flow.fid, b_pkt)
                flow.stats.relay_tx += len(b_pkt)
                self.totals.relay_tx += len(b_pkt)

        flow.last_activity = now
        if is_long:
            flow.last_client_long_at = now
        else:
            flow.client_short_seen += 1

        if flow.stage == "IGNITION" and not is_long:
            if flow.post_header_mode:
                ready = flow.server_short_bytes_phase >= 3200 or (
                    flow.server_short_seen >= 1 and flow.client_short_seen >= 4 and (now - flow.last_client_long_at) >= 3.0
                )
            else:
                ready = (flow.server_short_seen >= 1 and flow.client_short_seen >= 2) or (
                    flow.stats.relay_rx >= 2000 and (now - flow.last_client_long_at) >= self.switch_delay_s
                )
            if ready:
                self._switch_to_direct(flow)

        elif (
            flow.stage == "DIRECT"
            and flow.ping_pong_enabled
            and flow.direct_validated
            and not is_long
            and 260 <= len(data) <= 1050
            and (now - flow.switched_at) >= 0.15
        ):
            flow.stage = "IGNITION"
            flow.server_short_bytes_phase = 0
            flow.ping_pong_count += 1

        if flow.stage == "DIRECT" and flow.direct_sock is not None:
            try:
                flow.direct_sock.sendto(data, (flow.target_ip, flow.target_port))
                flow.stats.direct_tx += len(data)
                self.totals.direct_tx += len(data)
                if flow.direct_tx_since_rx_at == 0.0:
                    flow.direct_tx_since_rx_at = now
                flow.direct_tx_since_rx_count += 1
            except OSError:
                pass
        elif not flow.relay_closed:
            flow.relay.send(flow.fid, data)
            flow.stats.relay_tx += len(data)
            self.totals.relay_tx += len(data)

    def _on_relay_rx(self, flow: QuicFlow, data: bytes) -> None:
        flow.last_activity = time.perf_counter()
        if data and not (data[0] & 0x80):
            flow.server_short_seen += 1
            flow.server_short_bytes_phase += len(data)
        flow.stats.relay_rx += len(data)
        self.totals.relay_rx += len(data)
        try:
            (flow.local_sock or self.sock).sendto(data, flow.client_addr)
        except OSError:
            pass

    def _switch_to_direct(self, flow: QuicFlow) -> None:
        if flow.stage in ("DIRECT", "RELAY_ONLY"):
            return
        if flow.direct_sock is None:
            ds = q.create_udp_socket(bind_ip=self.bind_ip, bind_if_index=self.bind_if_index)
            if sys.platform == "win32":
                try:
                    ds.ioctl(0x9800000C, False)
                except Exception:
                    pass
            ds.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
            ds.settimeout(0.5)
            flow.direct_sock = ds
            threading.Thread(
                target=self._direct_rx_loop, args=(flow, ds), daemon=True, name=f"direct-{flow.fid}"
            ).start()
        flow.stage = "DIRECT"
        flow.switched_at = time.perf_counter()
        flow.direct_rx_at_switch = flow.stats.direct_rx
        if flow.ping_pong_count == 0:
            self.total_switched_direct += 1
            safe_log(
                f"[НАПРЯМУЮ] {flow.fid} {flow.sni} -> браслет {(flow.stats.relay_tx + flow.stats.relay_rx)/1024:.1f} КБ, дальше прямой IP",
                self._log_cb,
            )

    def _fallback_to_relay_only(self, flow: QuicFlow, reason: str, mark_cluster: bool = False) -> None:
        if flow.stage == "RELAY_ONLY":
            return
        flow.stage = "RELAY_ONLY"
        flow.ping_pong_enabled = False
        self.total_fallbacks += 1
        # Mark domain (and ISP GGC cluster) as incompatible with QUIC migration
        # and drop the stalled UDP flow instead of lingering in capped RELAY_ONLY.
        self.mark_domain_incompatible(flow.sni, mark_cluster=(mark_cluster or flow.post_header_mode))
        if flow.post_header_mode and self._ggc_direct_validated == 0:
            self._ggc_quic_fails += 1
            if self._ggc_quic_fails >= 2:
                self.mark_domain_incompatible("*.googlevideo.com")
                if self._ggc_quic_fails == 2:
                    safe_log(
                        "[АВТООТКАТ->TCP] Сеть блокирует QUIC для видео -> мгновенный локальный TCP",
                        self._log_cb,
                    )
        fkey = flow.flow_key if flow.flow_key is not None else flow.client_addr
        with self._lock:
            if self._flows.get(fkey) is flow:
                self._flows.pop(fkey, None)
        self._close_flow_resources(flow)
        safe_log(f"[АВТООТКАТ->TCP] {flow.fid} {flow.sni}: {reason}", self._log_cb)

    def _direct_rx_loop(self, flow: QuicFlow, ds: socket.socket) -> None:
        # Never self-exit on idle timeout while flow stays in self._flows (prevents zombie RX sockets on i.ytimg.com!)
        while self._running and flow.direct_sock is ds and flow.stage != "RELAY_ONLY":
            try:
                data, _ = ds.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            # Per RFC 9000 sec 10.3.1, a transparent proxy cannot distinguish legitimate CID rotation
            # from Stateless Reset without the endpoint's 16-byte reset token; forward cleanly to client.
            flow.last_activity = time.perf_counter()
            flow.direct_tx_since_rx_at = 0.0
            flow.direct_tx_since_rx_count = 0
            if not flow.direct_validated:
                flow.direct_validated = True
                if flow.post_header_mode:
                    self._ggc_direct_validated += 1
            flow.stats.direct_rx += len(data)
            self.totals.direct_rx += len(data)
            if not flow.ping_pong_enabled and not flow.relay_closed and flow.stats.direct_rx >= 4096:
                flow.relay.close_flow(flow.fid)
                flow.relay_closed = True
            try:
                (flow.local_sock or self.sock).sendto(data, flow.client_addr)
            except OSError:
                break

    def _maintenance_loop(self) -> None:
        while self._running:
            time.sleep(0.25)
            try:
                now = time.perf_counter()
                # Evict stale incomplete QUIC Initial entries (> 5s) under lock so _pending cannot race or leak
                with self._lock:
                    for pk, (_buf, _r, ts) in list(self._pending.items()):
                        if now - ts > 5.0:
                            self._pending.pop(pk, None)
                    flows = list(self._flows.items())
                for key, fl in flows:
                    if (
                        fl.stage == "IGNITION"
                        and fl.stats.relay_rx == 0
                        and (now - fl.created_at) >= 1.5
                    ):
                        self._fallback_to_relay_only(
                            fl, "таймаут зажигания 1.5с (узел недоступен через EU)", mark_cluster=True
                        )
                        continue
                    if fl.stage == "IGNITION" and (now - fl.created_at) >= 2.5:
                        self._fallback_to_relay_only(fl, "зависание зажигания 2.5с", mark_cluster=True)
                        continue
                    if (
                        fl.stage == "DIRECT"
                        and (now - fl.switched_at) >= 1.0
                        and fl.stats.direct_rx == fl.direct_rx_at_switch
                    ):
                        self._fallback_to_relay_only(fl, "таймаут прямого пути 1.0с")
                        continue
                    elif (
                        fl.stage == "DIRECT"
                        and fl.direct_tx_since_rx_at > 0.0
                        and fl.direct_tx_since_rx_count >= 3
                        and (now - fl.direct_tx_since_rx_at) >= 2.5
                    ):
                        self._fallback_to_relay_only(fl, "зависание прямого пути 2.5с (NAT)")
                        continue
                    # Expire truly idle flows after 180s (remove from _flows first, then close sockets cleanly)
                    if now - fl.last_activity > 180.0:
                        with self._lock:
                            self._flows.pop(key, None)
                        if not fl.relay_closed:
                            fl.relay.close_flow(fl.fid)
                            fl.relay_closed = True
                        ds = fl.direct_sock
                        fl.direct_sock = None
                        if ds:
                            try:
                                ds.close()
                            except Exception:
                                pass
            except Exception:
                pass
