"""Transparent Zero-VPS Telegram bridge for Windows (Direct IPv6 + Cloudflare WebSocket /apiws).

Paired with WinDivert streamdump-style TCP reflection in src/engine.py, this intercepts
Telegram Desktop's blocked IPv4 DC connections (149.154.160.0/20, 91.108.*, 95.161.*)
transparently with ZERO proxy configuration inside Telegram Desktop:
  1. Tier 1: Direct official Telegram IPv6 DC (65ms, full speed, 0 Cloudflare / 0 VPS).
  2. Tier 2: RFC 6455 binary WebSocket over Cloudflare (/apiws) with MTProto Obfuscated2
             packet framing (0 VPS bytes, works even on IPv4-only / Tele2-hotspot ISPs).
"""
from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .relay_client import parse_sni_from_client_hello, safe_log

TG_PROXY_PORT = 34433

PROTO_ABRIDGED = 0xEFEFEFEF
PROTO_INTERMEDIATE = 0xEEEEEEEE
PROTO_PADDED_INTERMEDIATE = 0xDDDDDDDD

DC_IPV6_MAP: dict[int, str] = {
    1: "2001:b28:f23d:f001::a",
    2: "2001:67c:4e8:f002::a",
    3: "2001:b28:f23d:f003::a",
    4: "2001:67c:4e8:f004::a",
    5: "2001:b28:f23f:f005::a",
}

# Official Telegram HTTPS web frontend IPv6 (t.me, telegram.org, web.telegram.org, core.telegram.org)
TG_WEB_IPV6 = "2001:67c:4e8:f004::9"
TG_WEB_IPV4_HOSTS = ("149.154.167.99",)
TG_WEB_SNI_SUFFIXES = ("telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe")
# Exclude standalone HTTPS web hosts (telegra.ph and telegram.org/t.me web frontend) from MTProto DC reflection
# so browsers reach them cleanly on both IPv4-only and dual-stack ISPs via normal bypass/bridge.
TG_EXCLUDE_IPV4_HOSTS = ("149.154.164.13", "149.154.167.99")

_DEFAULT_ENCODED_CF_DOMAINS = (
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "vwbmtmoi.com",
)


def decode_cf_domain(enc: str) -> str:
    if not enc.endswith(".com"):
        return enc
    prefix = enc[:-4]
    n = sum(1 for c in prefix if c.isalpha())
    out = []
    for c in prefix:
        if "a" <= c <= "z":
            out.append(chr(((ord(c) - 97 - n) % 26) + 97))
        elif "A" <= c <= "Z":
            out.append(chr(((ord(c) - 65 - n) % 26) + 65))
        else:
            out.append(c)
    return "".join(out) + ".co.uk"


DEFAULT_CF_DOMAINS: tuple[str, ...] = tuple(decode_cf_domain(d) for d in _DEFAULT_ENCODED_CF_DOMAINS)

# Clean Cloudflare Anycast IPv4 edge pool for carriers/hotspots that drop 104.21/172.67/188.114 on TCP:443
CF_ANYCAST_FALLBACK_IPS: tuple[str, ...] = (
    "104.18.2.2",
    "162.159.135.42",
    "172.64.155.1",
    "104.18.0.1",
    "104.19.192.1",
    "104.18.32.7",
    "162.159.136.234",
)


def is_telegram_dc_ipv4(ip: str) -> bool:
    if ip in TG_EXCLUDE_IPV4_HOSTS:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b, c = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        return False
    if a == 149 and b == 154 and 160 <= c <= 175:
        return True
    if a == 91 and b == 108 and (4 <= c <= 23 or 56 <= c <= 59):
        return True
    if a == 95 and b == 161 and 64 <= c <= 79:
        return True
    return False


def infer_dc_from_ipv4(ip: str) -> int:
    parts = ip.split(".")
    if len(parts) != 4:
        return 2
    try:
        a, b, c, d = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        return 2
    if a == 149 and b == 154:
        if c == 175:
            return 3 if d >= 100 else 1
        if c == 167:
            return 4 if 90 <= d <= 99 else 2
        if 164 <= c <= 166:
            return 4
        if c == 171:
            return 5
        return 2
    if a == 91 and b == 108:
        return 5 if 56 <= c <= 59 else 4
    if a == 95 and b == 161:
        return 4
    return 2


def parse_direct_obf2_init(init: bytes, dst_ip: str) -> tuple[int, int, Any] | None:
    """Inspect a 64-byte direct Telegram Obfuscated2 init packet. Returns (dc_id, proto_tag, shadow_cipher)."""
    if len(init) < 64:
        return None
    if init[0] == 0x16 and init[1] == 0x03 and init[2] <= 4:
        return None
    if init[:4] in (b"GET ", b"POST", b"HEAD", b"OPTI"):
        return None
    try:
        key = init[8:40]
        iv = init[40:56]
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        dec = cipher.update(init[:64])
        tag = struct.unpack("!I", dec[56:60])[0]
        if tag not in (PROTO_ABRIDGED, PROTO_INTERMEDIATE, PROTO_PADDED_INTERMEDIATE):
            return None
        dc_signed = struct.unpack("<h", dec[60:62])[0]
        dc_id = abs(dc_signed)
        if not (1 <= dc_id <= 5):
            dc_id = infer_dc_from_ipv4(dst_ip)
        return dc_id, tag, cipher
    except Exception:
        return None


class MtprotoPacketSplitter:
    """Splits Obfuscated2 stream bytes into exact MTProto transport packets for WS binary frames."""

    def __init__(self, proto_tag: int, shadow_cipher: Any) -> None:
        self._proto = proto_tag
        self._cipher = shadow_cipher
        self._cbuf = bytearray()
        self._pbuf = bytearray()
        self._disabled = False

    def feed(self, chunk: bytes) -> list[bytes]:
        if not chunk:
            return []
        if self._disabled:
            return [chunk]
        try:
            plain = self._cipher.update(chunk)
        except Exception:
            self._disabled = True
            if self._cbuf:
                out = bytes(self._cbuf) + chunk
                self._cbuf.clear()
                self._pbuf.clear()
                return [out]
            return [chunk]
        self._cbuf.extend(chunk)
        self._pbuf.extend(plain)
        parts: list[bytes] = []
        off = 0
        total = len(self._cbuf)
        while off < total:
            pkt_len = self._next_len(off, total - off)
            if pkt_len is None:
                break
            if pkt_len <= 0 or pkt_len > 4 * 1024 * 1024:
                parts.append(bytes(self._cbuf[off:]))
                off = total
                self._disabled = True
                break
            parts.append(bytes(self._cbuf[off : off + pkt_len]))
            off += pkt_len
        if off:
            del self._cbuf[:off]
            del self._pbuf[:off]
        return parts

    def _next_len(self, off: int, avail: int) -> int | None:
        if avail <= 0:
            return None
        if self._proto == PROTO_ABRIDGED:
            first = self._pbuf[off]
            if first in (0x7F, 0xFF):
                if avail < 4:
                    return None
                payload_len = int.from_bytes(self._pbuf[off + 1 : off + 4], "little") * 4
                hdr_len = 4
            else:
                payload_len = (first & 0x7F) * 4
                hdr_len = 1
            if payload_len <= 0 or (hdr_len + payload_len) > 4 * 1024 * 1024:
                return 0
            pkt_len = hdr_len + payload_len
            return pkt_len if avail >= pkt_len else None
        if self._proto in (PROTO_INTERMEDIATE, PROTO_PADDED_INTERMEDIATE):
            if avail < 4:
                return None
            payload_len = struct.unpack_from("<I", self._pbuf, off)[0] & 0x7FFFFFFF
            if payload_len <= 0 or (4 + payload_len) > 4 * 1024 * 1024:
                return 0
            pkt_len = 4 + payload_len
            return pkt_len if avail >= pkt_len else None
        return 0


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _write_ws_frame(sock: socket.socket, opcode: int, data: bytes) -> None:
    mask = os.urandom(4)
    n = len(data)
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    if n:
        # Fast XOR masking in Python using int XOR for large frames
        m_full = (mask * (n // 4 + 1))[:n]
        masked = (int.from_bytes(data, "big") ^ int.from_bytes(m_full, "big")).to_bytes(n, "big")
        sock.sendall(bytes(hdr) + masked)
    else:
        sock.sendall(bytes(hdr))


def _recv_exact_buffered(sock: socket.socket, n: int, prebuf: bytearray) -> bytes | None:
    while len(prebuf) < n:
        chunk = sock.recv(n - len(prebuf))
        if not chunk:
            return None
        prebuf.extend(chunk)
    out = bytes(prebuf[:n])
    del prebuf[:n]
    return out


def _read_ws_frame(sock: socket.socket, prebuf: bytearray | None = None) -> tuple[int, bytes] | None:
    buf = prebuf if prebuf is not None else bytearray()
    h = _recv_exact_buffered(sock, 2, buf)
    if h is None:
        return None
    opcode = h[0] & 0x0F
    masked = bool(h[1] & 0x80)
    ln = h[1] & 0x7F
    if ln == 126:
        b = _recv_exact_buffered(sock, 2, buf)
        if b is None:
            return None
        ln = struct.unpack("!H", b)[0]
    elif ln == 127:
        b = _recv_exact_buffered(sock, 8, buf)
        if b is None:
            return None
        ln = struct.unpack("!Q", b)[0]
    if ln > 16 * 1024 * 1024:
        return None
    mask = _recv_exact_buffered(sock, 4, buf) if masked else None
    payload = _recv_exact_buffered(sock, ln, buf) if ln > 0 else b""
    if payload is None:
        return None
    if mask and payload:
        m_full = (mask * (ln // 4 + 1))[:ln]
        payload = (int.from_bytes(payload, "big") ^ int.from_bytes(m_full, "big")).to_bytes(ln, "big")
    return opcode, payload


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_handshake_on_socket(sock: socket.socket, host: str) -> bytearray | None:
    """Perform RFC 6455 HTTP/1.1 WebSocket Upgrade on an open socket, returning any trailing bytes after \\r\\n\\r\\n."""
    sock.settimeout(3.5)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    req = (
        f"GET /apiws HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Protocol: binary\r\n\r\n"
    ).encode("ascii")
    sock.sendall(req)
    resp = bytearray()
    while b"\r\n\r\n" not in resp and len(resp) < 4096:
        ch = sock.recv(1024)
        if not ch:
            break
        resp.extend(ch)
    hdr_end = resp.find(b"\r\n\r\n")
    if hdr_end < 0:
        return None
    hdr_text = resp[:hdr_end].decode("ascii", "replace")
    prebuf = bytearray(resp[hdr_end + 4 :])
    lines = hdr_text.split("\r\n")
    status_line = lines[0] if lines else ""
    hdrs: dict[str, str] = {}
    for hl in lines[1:]:
        if ":" in hl:
            k, v = hl.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    if (
        " 101 " not in status_line
        or hdrs.get("upgrade", "").lower() != "websocket"
        or hdrs.get("sec-websocket-accept", "") != expected_accept
    ):
        return None
    sock.settimeout(None)
    return prebuf


def _tune_tg_socket(sock: socket.socket, buf_bytes: int = 512 * 1024) -> None:
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, buf_bytes)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def _pipe_sockets(
    a: socket.socket,
    b: socket.socket,
    on_a_to_b: Callable[[int], None] | None = None,
    on_b_to_a: Callable[[int], None] | None = None,
) -> None:
    def _one_way(src: socket.socket, dst: socket.socket, cb: Callable[[int], None] | None) -> None:
        try:
            while True:
                data = src.recv(131072)
                if not data:
                    break
                dst.sendall(data)
                if cb is not None:
                    cb(len(data))
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t = threading.Thread(target=_one_way, args=(b, a, on_b_to_a), daemon=True)
    t.start()
    _one_way(a, b, on_a_to_b)
    t.join(timeout=2.0)


class TelegramWsServer:
    """Local TCP listener fed by WinDivert reflection for transparent Telegram Desktop bypass."""

    def __init__(
        self,
        port: int = TG_PROXY_PORT,
        log_cb: Callable[[str], None] | None = None,
        tcp_bridge_opener: Callable[[str, int], tuple[socket.socket, str] | None] | None = None,
    ) -> None:
        self.port = port
        self._log_cb = log_cb
        self._tcp_bridge_opener = tcp_bridge_opener
        self._bridge_retry_after = 0.0
        self._running = False
        self._sock: socket.socket | None = None
        self._ipv6_blocked_until = 0.0
        self._cf_v6_blocked_until = 0.0
        self._cf_cooldown: dict[tuple[str, bool], float] = {}
        self._dead_cf_ips: dict[str, float] = {}
        self._preferred_cf_domain: str | None = None
        self._preferred_cf_ip: str | None = None
        self._prefer_ws80_until = 0.0
        self._seen_log: set[str] = set()
        self._active_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        self.total_conns = 0
        self.total_bytes = 0
        self.rx_bytes = 0
        self.tx_bytes = 0
        self._ssl_ctx = ssl.create_default_context()

    def _track_socket(self, sock: socket.socket | None) -> bool:
        if sock is None:
            return False
        with self._active_lock:
            if not self._running:
                try:
                    sock.close()
                except OSError:
                    pass
                return False
            self._active_sockets.add(sock)
            return True

    def _untrack_socket(self, sock: socket.socket | None) -> None:
        if sock is None:
            return
        with self._active_lock:
            self._active_sockets.discard(sock)

    def _log(self, msg: str) -> None:
        safe_log(msg, self._log_cb)

    def start(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", self.port))
        s.listen(64)
        s.settimeout(0.5)
        self._sock = s
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True, name="tg-ws-accept").start()

    def stop(self) -> None:
        self._running = False
        s = self._sock
        self._sock = None
        if s:
            try:
                s.close()
            except OSError:
                pass
        with self._active_lock:
            active = list(self._active_sockets)
            self._active_sockets.clear()
        for sock in active:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while self._running and self._sock:
            try:
                cli, peer = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(cli, peer[0]), daemon=True).start()

    def _handle_client(self, cli: socket.socket, orig_dst_ip: str) -> None:
        up: socket.socket | None = None
        if not self._track_socket(cli):
            return
        try:
            _tune_tg_socket(cli)
            cli.settimeout(6.0)
            first = cli.recv(4096)
            if not first:
                return
            cli.settimeout(None)

            # 1) HTTPS web request to t.me / web.telegram.org (TLS ClientHello 0x16 0x03 ..)
            if len(first) >= 48 and first[0] == 0x16 and first[1] == 0x03 and first[2] <= 4 and first[5] == 0x01:
                sni = parse_sni_from_client_hello(first[5:]) or ""
                up = self._open_ipv6_for_host_or_dc(sni, infer_dc_from_ipv4(orig_dst_ip), orig_dst_ip=orig_dst_ip)
                if up is None or not self._track_socket(up):
                    up = None
                    return
                up.sendall(first)
                self.total_conns += 1
                _pipe_sockets(cli, up)
                return

            # 2) MTProto Obfuscated2 (wait until we have at least 64 bytes)
            buf = bytearray(first)
            if len(buf) < 64:
                cli.settimeout(4.0)
                while len(buf) < 64:
                    more = cli.recv(64 - len(buf))
                    if not more:
                        return
                    buf.extend(more)
                cli.settimeout(None)

            init_bytes = bytes(buf[:64])
            extra_bytes = bytes(buf[64:])
            obf = parse_direct_obf2_init(init_bytes, orig_dst_ip)
            dc_id = obf[0] if obf else infer_dc_from_ipv4(orig_dst_ip)

            # Tier 0 (personal EU server only): full-speed unthrottled TCP_BRIDGE to Telegram DC
            if self._tcp_bridge_opener is not None and time.monotonic() >= self._bridge_retry_after:
                br = self._tcp_bridge_opener(orig_dst_ip, 443)
                if br is not None:
                    up, resolved_ip = br
                    if not self._track_socket(up):
                        up = None
                        return
                    _tune_tg_socket(up)
                    self.total_conns += 1
                    if "tg:bridge" not in self._seen_log:
                        self._seen_log.add("tg:bridge")
                        self._log(f"[TELEGRAM] DC{dc_id} -> личный EU-мост ({resolved_ip}, без троттлинга ТСПУ)")
                    up.sendall(init_bytes)
                    self._count_tx(len(init_bytes))
                    if extra_bytes:
                        up.sendall(extra_bytes)
                        self._count_tx(len(extra_bytes))
                    _pipe_sockets(
                        cli,
                        up,
                        on_a_to_b=lambda n: self._count_tx(n),
                        on_b_to_a=lambda n: self._count_rx(n),
                    )
                    return
                self._bridge_retry_after = time.monotonic() + 30.0

            # Tier 1: Direct Telegram IPv6 DC (65ms, 0 Cloudflare, 0 VPS!)
            if time.monotonic() >= self._ipv6_blocked_until:
                up = self._open_ipv6_dc(dc_id)
                if up is not None:
                    if not self._track_socket(up):
                        up = None
                        return
                    self.total_conns += 1
                    if "tg:v6" not in self._seen_log:
                        self._seen_log.add("tg:v6")
                        self._log(f"[TELEGRAM] DC{dc_id} -> прямой IPv6 (без серверов)")
                    up.sendall(init_bytes)
                    self.total_bytes += len(init_bytes)
                    self.tx_bytes += len(init_bytes)
                    if extra_bytes:
                        up.sendall(extra_bytes)
                        self.total_bytes += len(extra_bytes)
                        self.tx_bytes += len(extra_bytes)
                    _pipe_sockets(
                        cli,
                        up,
                        on_a_to_b=lambda n: self._count_tx(n),
                        on_b_to_a=lambda n: self._count_rx(n),
                    )
                    return
                self._ipv6_blocked_until = time.monotonic() + 60.0

            # Tier 2: Zero-VPS Cloudflare WebSocket (/apiws) over strict WSS TLS
            if obf is None:
                return
            _dc, proto_tag, shadow_cipher = obf
            ws_res = self._open_cf_ws(dc_id)
            if ws_res is None:
                return
            ws_sock, ws_prebuf, ws_label = ws_res
            up = ws_sock
            if not self._track_socket(up):
                up = None
                return
            self.total_conns += 1
            if "tg:ws" not in self._seen_log:
                self._seen_log.add("tg:ws")
                self._log(f"[TELEGRAM-WS] DC{dc_id} -> Cloudflare WebSocket ({ws_label}, 0 байт на сервере)")
            self._bridge_ws(cli, ws_sock, ws_prebuf, init_bytes, extra_bytes, proto_tag, shadow_cipher)
        except OSError:
            pass
        finally:
            self._untrack_socket(cli)
            self._untrack_socket(up)
            try:
                cli.close()
            except OSError:
                pass
            if up is not None:
                try:
                    up.close()
                except OSError:
                    pass

    def _open_ipv6_dc(self, dc_id: int) -> socket.socket | None:
        ip6 = DC_IPV6_MAP.get(dc_id, DC_IPV6_MAP[2])
        s: socket.socket | None = None
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            _tune_tg_socket(s)
            s.settimeout(1.2)
            s.connect((ip6, 443, 0, 0))
            s.settimeout(None)
            return s
        except OSError:
            if s:
                try:
                    s.close()
                except OSError:
                    pass
            return None

    def _open_ipv6_addr(self, ip6: str, timeout: float = 2.0) -> socket.socket | None:
        s: socket.socket | None = None
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(timeout)
            s.connect((ip6, 443, 0, 0))
            s.settimeout(None)
            return s
        except OSError:
            if s:
                try:
                    s.close()
                except OSError:
                    pass
            return None

    def _open_ipv6_for_host_or_dc(self, sni: str, dc_id: int, orig_dst_ip: str = "") -> socket.socket | None:
        sni_l = sni.lower().rstrip(".")
        # Prefer known Telegram HTTPS web frontend IPv6 first (WinDivert may suppress AAAA for telegram.org/t.me)
        if orig_dst_ip in TG_WEB_IPV4_HOSTS or any(
            sni_l == suf or sni_l.endswith("." + suf) for suf in TG_WEB_SNI_SUFFIXES
        ):
            s = self._open_ipv6_addr(TG_WEB_IPV6, timeout=2.0)
            if s is not None:
                return s
        if sni_l:
            try:
                infos = socket.getaddrinfo(sni_l, 443, socket.AF_INET6, socket.SOCK_STREAM)
                for fam, stype, proto, _, sa in infos[:2]:
                    s = socket.socket(fam, stype, proto)
                    try:
                        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        s.settimeout(2.0)
                        s.connect(sa)
                        s.settimeout(None)
                        return s
                    except OSError:
                        s.close()
            except OSError:
                pass
        # Never fall back to MTProto DC_IPV6_MAP for HTTPS web SNI: MTProto server replies non-TLS -> SEC_E_INVALID_TOKEN
        if sni_l:
            return None
        return self._open_ipv6_dc(dc_id)

    def _open_cf_ws(self, dc_id: int) -> tuple[socket.socket, bytearray, str] | None:
        now = time.monotonic()
        domains = list(DEFAULT_CF_DOMAINS)
        if self._preferred_cf_domain and self._preferred_cf_domain in domains:
            domains.remove(self._preferred_cf_domain)
            domains.insert(0, self._preferred_cf_domain)

        if now < self._prefer_ws80_until:
            for dom in domains[:2]:
                host = f"kws{dc_id}.{dom}"
                res = self._try_connect_ws(host, use_tls=False)
                if res is not None:
                    s, prebuf, ip_lbl = res
                    self._preferred_cf_domain = dom
                    return s, prebuf, f"{host}:80@{ip_lbl}"
            self._prefer_ws80_until = 0.0

        attempts = 0
        for dom in domains:
            if attempts >= 4:
                break
            host = f"kws{dc_id}.{dom}"
            key = (dom, True)
            if now < self._cf_cooldown.get(key, 0.0):
                continue
            attempts += 1
            res = self._try_connect_ws(host, use_tls=True)
            if res is not None:
                s, prebuf, ip_lbl = res
                self._preferred_cf_domain = dom
                self._cf_cooldown.pop(key, None)
                self._prefer_ws80_until = 0.0
                return s, prebuf, f"{host}:443@{ip_lbl}"
            self._cf_cooldown[key] = time.monotonic() + 30.0

        # Last-resort WS :80 fallback ONLY if all TLS :443 candidates fail (still carries E2E MTProto + Obfuscated2)
        for dom in domains[:2]:
            host = f"kws{dc_id}.{dom}"
            res = self._try_connect_ws(host, use_tls=False)
            if res is not None:
                s, prebuf, ip_lbl = res
                self._preferred_cf_domain = dom
                self._prefer_ws80_until = time.monotonic() + 180.0
                return s, prebuf, f"{host}:80@{ip_lbl}"
        return None

    def _count_tx(self, n: int) -> None:
        self.total_bytes += n
        self.tx_bytes += n

    def _count_rx(self, n: int) -> None:
        self.total_bytes += n
        self.rx_bytes += n

    def _try_connect_ws(self, host: str, use_tls: bool = True) -> tuple[socket.socket, bytearray, str] | None:
        port = 443 if use_tls else 80
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except OSError:
            infos = []
        v6_infos = [i for i in infos if i[0] == socket.AF_INET6]
        v4_infos = [i for i in infos if i[0] == socket.AF_INET]

        now = time.monotonic()
        candidates: list[tuple[int, int, int, Any, bool, str]] = []
        if v6_infos and now >= self._cf_v6_blocked_until:
            fam, stype, proto, _, sa = v6_infos[0]
            candidates.append((fam, stype, proto, sa, True, str(sa[0])))

        seen_v4: set[str] = set()

        def _add_v4(ip_str: str | None) -> None:
            if not ip_str or ip_str in seen_v4:
                return
            if use_tls and now < self._dead_cf_ips.get(ip_str, 0.0):
                return
            seen_v4.add(ip_str)
            candidates.append((socket.AF_INET, socket.SOCK_STREAM, 0, (ip_str, port), False, ip_str))

        if use_tls:
            _add_v4(self._preferred_cf_ip)
        for _fam, _stype, _proto, _, sa in v4_infos[:2]:
            _add_v4(str(sa[0]))
        if use_tls:
            added = 0
            for ip in CF_ANYCAST_FALLBACK_IPS:
                if added >= 3:
                    break
                if ip not in seen_v4 and now >= self._dead_cf_ips.get(ip, 0.0):
                    _add_v4(ip)
                    added += 1
        elif not seen_v4:
            _add_v4(CF_ANYCAST_FALLBACK_IPS[0])

        for fam, stype, proto, sa, is_v6, ip_lbl in candidates[:5]:
            raw: socket.socket | None = None
            sock: socket.socket | None = None
            connected = False
            try:
                raw = socket.socket(fam, stype, proto)
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.settimeout(1.8 if is_v6 else 2.2)
                raw.connect(sa)
                connected = True
                if use_tls:
                    sock = self._ssl_ctx.wrap_socket(raw, server_hostname=host)
                else:
                    sock = raw
                prebuf = ws_handshake_on_socket(sock, host)
                if prebuf is None:
                    sock.close()
                    continue
                if use_tls and not is_v6:
                    self._preferred_cf_ip = ip_lbl
                    self._dead_cf_ips.pop(ip_lbl, None)
                return sock, prebuf, ip_lbl
            except OSError:
                if is_v6:
                    self._cf_v6_blocked_until = time.monotonic() + 300.0
                elif use_tls and not connected:
                    self._dead_cf_ips[ip_lbl] = time.monotonic() + 300.0
                    if self._preferred_cf_ip == ip_lbl:
                        self._preferred_cf_ip = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                elif raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
        return None

    def _bridge_ws(
        self,
        cli: socket.socket,
        ws_sock: socket.socket,
        ws_prebuf: bytearray,
        init_bytes: bytes,
        extra_bytes: bytes,
        proto_tag: int,
        shadow_cipher: Any,
    ) -> None:
        ws_lock = threading.Lock()
        splitter = MtprotoPacketSplitter(proto_tag, shadow_cipher)

        with ws_lock:
            _write_ws_frame(ws_sock, 0x02, init_bytes)
            if extra_bytes:
                for p in splitter.feed(extra_bytes):
                    _write_ws_frame(ws_sock, 0x02, p)

        def _ws_to_cli() -> None:
            try:
                while True:
                    frame = _read_ws_frame(ws_sock, ws_prebuf)
                    if frame is None:
                        break
                    op, payload = frame
                    if op in (0x00, 0x01, 0x02):
                        if payload:
                            cli.sendall(payload)
                            self.total_bytes += len(payload)
                            self.rx_bytes += len(payload)
                    elif op == 0x09:
                        with ws_lock:
                            _write_ws_frame(ws_sock, 0x0A, payload)
                    elif op == 0x08:
                        break
            except OSError:
                pass
            finally:
                try:
                    cli.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        rx_t = threading.Thread(target=_ws_to_cli, daemon=True)
        rx_t.start()
        try:
            while True:
                data = cli.recv(65536)
                if not data:
                    break
                parts = splitter.feed(data)
                if parts:
                    with ws_lock:
                        for p in parts:
                            _write_ws_frame(ws_sock, 0x02, p)
                            self.total_bytes += len(p)
                            self.tx_bytes += len(p)
        except OSError:
            pass
        finally:
            try:
                with ws_lock:
                    _write_ws_frame(ws_sock, 0x08, b"")
            except OSError:
                pass
            try:
                ws_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                ws_sock.close()
            except OSError:
                pass
        rx_t.join(timeout=2.0)
