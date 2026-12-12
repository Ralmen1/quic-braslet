"""Authenticated TLS/TCP client for QuicBraslet Helper Server (Zero SSH!).

Provides:
- TokenRelayClient: multiplexed QUIC Ignition UDP relay + Remote IPv4 DNS over a single TLS connection.
- TokenSniBridge: transparent Zero-MITM local TCP SNI bridge (127.0.0.3:443 & :80) -> helper TCP_BRIDGE.
"""

from __future__ import annotations

import base64
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any


def safe_log(msg: str, log_cb: Any = None) -> None:
    if log_cb is not None:
        try:
            log_cb(msg)
            return
        except Exception:
            pass
    if sys.stdout is not None:
        try:
            print(msg, flush=True)
        except Exception:
            pass


def parse_sni_from_client_hello(ch: bytes) -> str | None:
    """Extract SNI hostname from a TLS 1.2/1.3 ClientHello handshake payload (starting at 0x01)."""
    try:
        pos = 38
        sid_len = ch[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack("!H", ch[pos : pos + 2])[0]
        pos += 2 + cs_len
        comp_len = ch[pos]
        pos += 1 + comp_len
        ext_len = struct.unpack("!H", ch[pos : pos + 2])[0]
        pos += 2
        end = min(pos + ext_len, len(ch))
        while pos + 4 <= end:
            et, el = struct.unpack("!HH", ch[pos : pos + 4])
            eb = ch[pos + 4 : pos + 4 + el]
            pos += 4 + el
            if et == 0x0000 and len(eb) >= 5:
                if eb[2] == 0x00:
                    slen = struct.unpack("!H", eb[3:5])[0]
                    return eb[5 : 5 + slen].decode("ascii", "ignore").lower()
    except Exception:
        pass
    return None


def _make_client_ssl_ctx() -> ssl.SSLContext:
    # Self-signed server certificates are allowed because peer authenticity is enforced via shared token inside TLS.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _connect_helper_socket(host: str, port: int, use_tls: bool = True, timeout: float = 8.0) -> socket.socket:
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if not use_tls:
        return raw
    ctx = _make_client_ssl_ctx()
    tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    return tls_sock


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _recv_line(sock: socket.socket, max_len: int = 1024) -> str:
    buf = bytearray()
    while len(buf) < max_len:
        b = sock.recv(1)
        if not b:
            break
        if b == b"\n":
            break
        buf.extend(b)
    return buf.decode("utf-8", "ignore").strip()


def read_tls_client_hello_and_sni(cli: socket.socket) -> tuple[bytes, str | None]:
    """Read full TLS ClientHello record (supports post-quantum MLKEM768) and extract SNI."""
    cli.settimeout(4.0)
    hdr = _recv_exact(cli, 5)
    if len(hdr) < 5:
        return hdr, None
    if hdr[0] != 0x16:
        rest = b""
        try:
            cli.settimeout(0.2)
            rest = cli.recv(4096)
        except Exception:
            pass
        return hdr + rest, None
    rec_len = struct.unpack("!H", hdr[3:5])[0]
    if rec_len == 0 or rec_len > 16384:
        return hdr, None
    body = _recv_exact(cli, rec_len)
    full = hdr + body
    if len(body) >= 42 and body[0] == 0x01:
        return full, parse_sni_from_client_hello(body)
    return full, None


class TokenRelayClient:
    """Persistent multiplexed TLS/TCP connection to helper_server.py (QUIC_MUX mode)."""

    def __init__(
        self,
        name: str,
        host: str,
        port: int,
        token: str,
        use_tls: bool = True,
        timeout: float = 8.0,
    ) -> None:
        self.name = name
        self.host = host
        self.port = port
        self.token = token
        self.use_tls = use_tls
        self._lock = threading.Lock()
        self._callbacks: dict[str, Any] = {}
        self._dns_waiters: dict[str, tuple[threading.Event, list[str]]] = {}
        self._dns_seq = 0
        self._closed = False

        self.sock = _connect_helper_socket(host, port, use_tls=use_tls, timeout=timeout)
        self.sock.settimeout(timeout)
        self.sock.sendall(f"AUTH {token} QUIC_MUX\n".encode("utf-8"))
        resp = _recv_line(self.sock)
        if not resp.startswith("OK"):
            self.sock.close()
            raise RuntimeError(f"Helper {name} ({host}:{port}) rejected auth: {resp!r}")
        self.sock.settimeout(None)
        self._rfile = self.sock.makefile("r", encoding="ascii", errors="ignore", newline="\n")
        self._reader = threading.Thread(target=self._read_loop, daemon=True, name=f"relay-{name}")
        self._reader.start()

    def _send_line(self, line: str) -> None:
        if self._closed:
            return
        try:
            self.sock.sendall((line + "\n").encode("ascii"))
        except OSError:
            pass

    def _read_loop(self) -> None:
        try:
            for raw in self._rfile:
                if self._closed:
                    break
                line = raw.strip()
                if not line:
                    continue
                parts = line.split(" ", 2)
                if parts[0] == "R" and len(parts) == 3:
                    fid, b64 = parts[1], parts[2]
                    with self._lock:
                        cb = self._callbacks.get(fid)
                    if cb:
                        try:
                            cb(base64.b64decode(b64))
                        except Exception:
                            pass
                elif parts[0] == "DNS" and len(parts) >= 2:
                    req_id = parts[1]
                    ip = parts[2].strip() if len(parts) == 3 else ""
                    with self._lock:
                        waiter = self._dns_waiters.pop(req_id, None)
                    if waiter:
                        ev, box = waiter
                        box.append(ip)
                        ev.set()
        except OSError:
            pass

    def resolve_host(self, host: str, timeout: float = 2.0) -> str | None:
        ev = threading.Event()
        box: list[str] = []
        with self._lock:
            if self._closed:
                return None
            self._dns_seq += 1
            req_id = str(self._dns_seq)
            self._dns_waiters[req_id] = (ev, box)
            self._send_line(f"D {req_id} {host}")
        if ev.wait(timeout) and box and box[0]:
            return box[0]
        with self._lock:
            self._dns_waiters.pop(req_id, None)
        return None

    def open_flow(self, fid: str, dst_ip: str, dst_port: int, on_recv: Any) -> None:
        with self._lock:
            self._callbacks[fid] = on_recv
            self._send_line(f"O {fid} {dst_ip} {dst_port}")

    def send(self, fid: str, data: bytes) -> None:
        b64 = base64.b64encode(data).decode("ascii")
        with self._lock:
            if fid not in self._callbacks:
                return
            self._send_line(f"S {fid} {b64}")

    def close_flow(self, fid: str) -> None:
        with self._lock:
            existed = self._callbacks.pop(fid, None) is not None
            if existed:
                self._send_line(f"C {fid}")

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._callbacks.clear()
            for ev, _box in self._dns_waiters.values():
                ev.set()
            self._dns_waiters.clear()
            try:
                self.sock.sendall(b"Q\n")
            except OSError:
                pass
        try:
            self._rfile.close()
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def _pipe_half(src: socket.socket, dst: socket.socket, counter_cb: Any = None) -> None:
    try:
        while True:
            data = src.recv(32768)
            if not data:
                break
            dst.sendall(data)
            if counter_cb:
                counter_cb(len(data))
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def test_helper_connection(
    host: str,
    port: int,
    token: str,
    use_tls: bool = True,
    timeout: float = 5.0,
) -> tuple[bool, str]:
    """Quick live diagnostic: authenticate with helper_server.py, measure RTT and test remote IPv4 DNS."""
    t0 = time.perf_counter()
    rc: TokenRelayClient | None = None
    try:
        rc = TokenRelayClient("TEST", host, port, token, use_tls=use_tls, timeout=timeout)
        rtt_ms = int((time.perf_counter() - t0) * 1000)
        dns_ip = rc.resolve_host("chatgpt.com", timeout=2.5)
        if dns_ip:
            return True, f"Связь ОК ({rtt_ms} мс, IPv4 DNS готов)"
        return True, f"Связь ОК ({rtt_ms} мс)"
    except Exception as e:
        return False, f"Ошибка: {e}"
    finally:
        if rc is not None:
            rc.close()


class TokenSniBridge:
    """Zero-MITM local TCP SNI bridge (127.0.0.3:443 & :80) -> helper_server.py TCP_BRIDGE."""

    def __init__(
        self,
        listen_ip: str,
        helper_host: str,
        helper_port: int,
        token: str,
        use_tls: bool = True,
        log_cb: Any = None,
        relay_resolver: TokenRelayClient | None = None,
        tcp_bridge_disabled: bool = False,
        bridge_domains: tuple[str, ...] | None = None,
    ) -> None:
        self.listen_ip = listen_ip
        self.helper_host = helper_host
        self.helper_port = helper_port
        self.token = token
        self.use_tls = use_tls
        self._log_cb = log_cb
        self._relay_resolver = relay_resolver
        self.tcp_bridge_disabled = tcp_bridge_disabled
        self._bridge_domains = tuple(d.lower().lstrip(".") for d in bridge_domains) if bridge_domains is not None else None
        self._socks_list: list[socket.socket] = []
        self._active_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        self._running = False
        self.total_conns = 0
        self.total_bytes = 0
        self._seen_hosts: set[str] = set()
        self._dns_cache: dict[str, tuple[str, float]] = {}

    def start(self, ports: tuple[int, ...] = (443, 80)) -> None:
        self._running = True
        for port in ports:
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.listen_ip, port))
                srv.listen(128)
                srv.settimeout(0.5)
                self._socks_list.append(srv)
                threading.Thread(target=self._accept_loop, args=(srv, port), daemon=True, name=f"sni-{port}").start()
            except OSError:
                if port == ports[0]:
                    self.stop()
                    raise

    def stop(self) -> None:
        self._running = False
        for s in self._socks_list:
            try:
                s.close()
            except Exception:
                pass
        self._socks_list.clear()
        with self._active_lock:
            active = list(self._active_sockets)
            self._active_sockets.clear()
        for s in active:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass

    def _accept_loop(self, srv: socket.socket, port: int) -> None:
        while self._running:
            try:
                cli, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(cli, port), daemon=True).start()

    def _add_bytes(self, n: int) -> None:
        self.total_bytes += n

    def _resolve_direct_ipv4(self, host: str) -> str | None:
        now = time.monotonic()
        cached = self._dns_cache.get(host)
        if cached and (now - cached[1]) < 300.0:
            return cached[0]
        ip = None
        if self._relay_resolver is not None:
            try:
                ip = self._relay_resolver.resolve_host(host, timeout=2.5)
            except Exception:
                ip = None
        if not ip:
            try:
                ip = socket.gethostbyname(host)
            except Exception:
                ip = None
        if ip and not ip.startswith("127."):
            self._dns_cache[host] = (ip, now)
            return ip
        return None

    @staticmethod
    def _compute_sni_cut_offsets(sni: str, sni_rel_idx: int, max_offset: int) -> list[int]:
        """Compute 1 or 2 cut offsets inside SNI so both leading label and SLD are broken."""
        cuts: list[int] = []
        n = len(sni)
        if n <= 2:
            cuts.append(sni_rel_idx + 1)
        else:
            parts = sni.split(".")
            if len(parts) >= 3:
                # Break leading subdomain label (e.g., youtubei / rr3 / instagram) AND SLD (googlevideo / fbcdn)
                first_cut = sni_rel_idx + min(2, max(1, len(parts[0]) - 1))
                sld_start = len(sni) - len(parts[-1]) - 1 - len(parts[-2])
                sld_cut = sni_rel_idx + sld_start + max(1, len(parts[-2]) // 2)
                cuts.append(first_cut)
                if sld_cut > first_cut + 1:
                    cuts.append(sld_cut)
            else:
                cuts.append(sni_rel_idx + max(1, n // 2))
        return sorted({max(1, min(max_offset - 1, c)) for c in cuts})

    @staticmethod
    def _send_local_tls_split(up: socket.socket, initial: bytes, sni: str) -> None:
        idx = initial.find(sni.encode("ascii", "ignore"))
        if len(initial) >= 12 and initial[0] == 0x16 and idx >= 5:
            decl = struct.unpack("!H", initial[3:5])[0]
            if 5 + decl <= len(initial) and decl >= 4:
                cuts = TokenSniBridge._compute_sni_cut_offsets(sni, idx - 5, decl)
                hdr = initial[:3]
                body = initial[5 : 5 + decl]
                tail = initial[5 + decl :]
                prev = 0
                recs: list[bytes] = []
                for c in cuts:
                    if c > prev:
                        seg = body[prev:c]
                        recs.append(hdr + struct.pack("!H", len(seg)) + seg)
                        prev = c
                last_seg = body[prev:]
                recs.append(hdr + struct.pack("!H", len(last_seg)) + last_seg + tail)
                for i, rec in enumerate(recs):
                    up.sendall(rec)
                    if i == 0:
                        try:
                            up.send(b"a", socket.MSG_OOB)
                        except OSError:
                            pass
                        time.sleep(0.005)
                    elif i + 1 < len(recs):
                        time.sleep(0.003)
                return
        up.sendall(initial)

    def _track_socket(self, sock: socket.socket | None) -> None:
        if sock is None:
            return
        with self._active_lock:
            if self._running:
                self._active_sockets.add(sock)

    def _untrack_socket(self, sock: socket.socket | None) -> None:
        if sock is None:
            return
        with self._active_lock:
            self._active_sockets.discard(sock)

    def _handle_client(self, cli: socket.socket, port: int) -> None:
        up: socket.socket | None = None
        self._track_socket(cli)
        try:
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if port == 443:
                initial, sni = read_tls_client_hello_and_sni(cli)
                if not sni:
                    return
                target_host = sni
            else:
                cli.settimeout(4.0)
                initial = cli.recv(4096)
                target_host = ""
                for line in initial.decode("ascii", "ignore").splitlines():
                    if line.lower().startswith("host:"):
                        target_host = line.split(":", 1)[1].strip().split(":")[0].lower()
                        break
                if not target_host:
                    return

            allow_bridge = not self.tcp_bridge_disabled
            if allow_bridge and self._bridge_domains is not None:
                h = target_host.lower().rstrip(".")
                allow_bridge = any(h == d or h.endswith("." + d) for d in self._bridge_domains)

            use_local_fallback = not allow_bridge
            resolved_ip = ""
            if not use_local_fallback:
                up = _connect_helper_socket(self.helper_host, self.helper_port, use_tls=self.use_tls, timeout=8.0)
                up.settimeout(8.0)
                up.sendall(f"AUTH {self.token} TCP_BRIDGE {target_host} {port}\n".encode("utf-8"))
                resp = _recv_line(up)
                if resp.startswith("OK"):
                    resolved_ip = resp.split(" ", 1)[1] if " " in resp else ""
                elif "TCP_BRIDGE_DISABLED" in resp or "DOMAIN_FORBIDDEN" in resp:
                    if "TCP_BRIDGE_DISABLED" in resp:
                        self.tcp_bridge_disabled = True
                    use_local_fallback = True
                    try:
                        up.close()
                    except Exception:
                        pass
                    up = None
                else:
                    return

            if use_local_fallback:
                direct_ip = self._resolve_direct_ipv4(target_host)
                if not direct_ip:
                    return
                up = socket.create_connection((direct_ip, port), timeout=6.0)
                self._track_socket(up)
                up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.total_conns += 1
                if target_host not in self._seen_hosts:
                    self._seen_hosts.add(target_host)
                    safe_log(f"[ЛОКАЛ-TCP] {target_host}:{port} -> TLS-разрез ({direct_ip})", self._log_cb)
                up.settimeout(None)
                cli.settimeout(None)
                if port == 443:
                    self._send_local_tls_split(up, initial, target_host)
                else:
                    up.sendall(initial)
                self.total_bytes += len(initial)
            else:
                assert up is not None
                self._track_socket(up)
                self.total_conns += 1
                if target_host not in self._seen_hosts:
                    self._seen_hosts.add(target_host)
                    safe_log(f"[TCP-МОСТ] {target_host}:{port} -> Zero-MITM IPv4 ({resolved_ip})", self._log_cb)
                up.settimeout(None)
                cli.settimeout(None)
                up.sendall(initial)
                self.total_bytes += len(initial)

            t1 = threading.Thread(target=_pipe_half, args=(cli, up, self._add_bytes), daemon=True)
            t2 = threading.Thread(target=_pipe_half, args=(up, cli, self._add_bytes), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception:
            pass
        finally:
            self._untrack_socket(cli)
            self._untrack_socket(up)
            try:
                cli.close()
            except Exception:
                pass
            if up:
                try:
                    up.close()
                except Exception:
                    pass
