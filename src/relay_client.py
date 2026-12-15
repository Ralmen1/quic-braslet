"""Authenticated TLS/TCP client for QuicBraslet Helper Server (Zero SSH!).

Provides:
- TokenRelayClient: multiplexed QUIC Ignition UDP relay + Remote IPv4 DNS over a single TLS connection.
- TokenSniBridge: transparent Zero-MITM local TCP SNI bridge (127.0.0.3:443 & :80) -> helper TCP_BRIDGE.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import queue
import select
import socket
import ssl
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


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


def parse_sni_with_offset(ch: bytes) -> tuple[str, int, int] | None:
    """Strictly parse SNI hostname and its exact (offset, length) in a TLS ClientHello payload (starting at 0x01).

    Returns None when the ClientHello or SNI extension is truncated or malformed (never returns partial hostnames).
    """
    n = len(ch)
    if n < 42 or ch[0] != 0x01:
        return None
    try:
        pos = 38
        if pos >= n:
            return None
        sid_len = ch[pos]
        pos += 1 + sid_len
        if pos + 2 > n:
            return None
        cs_len = struct.unpack("!H", ch[pos : pos + 2])[0]
        pos += 2 + cs_len
        if pos >= n:
            return None
        comp_len = ch[pos]
        pos += 1 + comp_len
        if pos + 2 > n:
            return None
        ext_len = struct.unpack("!H", ch[pos : pos + 2])[0]
        pos += 2
        ext_end = pos + ext_len
        if ext_end > n:
            # Truncated extensions block: still scan only complete extensions inside available bytes
            ext_end = n
        while pos + 4 <= ext_end:
            et, el = struct.unpack("!HH", ch[pos : pos + 4])
            eb_start = pos + 4
            eb_end = eb_start + el
            if eb_end > ext_end:
                # Truncated extension: do NOT decode partial SNI!
                return None
            pos = eb_end
            if et == 0x0000 and el >= 5:
                list_len = struct.unpack("!H", ch[eb_start : eb_start + 2])[0]
                if list_len + 2 > el:
                    return None
                if ch[eb_start + 2] == 0x00:
                    slen = struct.unpack("!H", ch[eb_start + 3 : eb_start + 5])[0]
                    name_start = eb_start + 5
                    name_end = name_start + slen
                    if slen == 0 or name_end > eb_end:
                        return None
                    raw = ch[name_start:name_end]
                    host = raw.decode("ascii").lower()
                    if "." in host and all(c.isalnum() or c in ".-_" for c in host):
                        return host, name_start, slen
    except Exception:
        return None
    return None


def parse_sni_from_client_hello(ch: bytes) -> str | None:
    """Extract complete SNI hostname from a TLS 1.2/1.3 ClientHello handshake payload (starting at 0x01)."""
    res = parse_sni_with_offset(ch)
    return res[0] if res is not None else None


def compute_cert_spki_sha256(der_cert: bytes) -> str:
    cert = x509.load_der_x509_certificate(der_cert)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest().lower()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _make_client_ssl_ctx(verify_ca: bool = False) -> ssl.SSLContext:
    if verify_ca:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _connect_helper_socket(
    host: str,
    port: int,
    use_tls: bool = True,
    timeout: float = 8.0,
    spki_pins: tuple[str, ...] = (),
) -> socket.socket:
    norm_pins = tuple(p.strip().lower().replace(":", "") for p in spki_pins if p.strip())
    if norm_pins and not use_tls:
        raise RuntimeError("Для защищённого профиля помощника требуется TLS.")
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if not use_tls:
        return raw

    # Domain names without explicit SPKI pin try system CA verification first.
    if not norm_pins and not _is_ip_literal(host):
        try:
            ctx_ca = _make_client_ssl_ctx(verify_ca=True)
            return ctx_ca.wrap_socket(raw, server_hostname=host)
        except ssl.SSLCertVerificationError:
            try:
                raw.close()
            except OSError:
                pass
            raw = socket.create_connection((host, port), timeout=timeout)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            raise

    ctx = _make_client_ssl_ctx(verify_ca=False)
    try:
        tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        try:
            raw.close()
        except OSError:
            pass
        raise

    if norm_pins:
        der = tls_sock.getpeercert(binary_form=True)
        if not der:
            tls_sock.close()
            raise RuntimeError("TLS_PIN_MISMATCH: сервер не предъявил сертификат.")
        got_pin = compute_cert_spki_sha256(der)
        if got_pin not in norm_pins:
            tls_sock.close()
            raise RuntimeError("TLS_PIN_MISMATCH: отпечаток ключа сервера не совпадает с доверенным.")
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
    """Read full TLS ClientHello across one or multiple TLS records (supports MLKEM768) and extract SNI."""
    cli.settimeout(4.0)
    raw_all = bytearray()
    hs_buf = bytearray()
    for _ in range(4):
        hdr = _recv_exact(cli, 5)
        if len(hdr) < 5:
            raw_all.extend(hdr)
            return bytes(raw_all), None
        if hdr[0] != 0x16:
            raw_all.extend(hdr)
            if not hs_buf:
                try:
                    cli.settimeout(0.2)
                    raw_all.extend(cli.recv(4096))
                except Exception:
                    pass
            return bytes(raw_all), None
        rec_len = struct.unpack("!H", hdr[3:5])[0]
        if rec_len == 0 or rec_len > 16384 or len(raw_all) + 5 + rec_len > 20480:
            raw_all.extend(hdr)
            return bytes(raw_all), None
        body = _recv_exact(cli, rec_len)
        raw_all.extend(hdr)
        raw_all.extend(body)
        if len(body) < rec_len:
            return bytes(raw_all), None
        hs_buf.extend(body)
        if len(hs_buf) >= 4 and hs_buf[0] == 0x01:
            sni = parse_sni_from_client_hello(bytes(hs_buf))
            if sni:
                return bytes(raw_all), sni
            decl_hs_len = int.from_bytes(hs_buf[1:4], "big")
            if len(hs_buf) >= 4 + decl_hs_len:
                return bytes(raw_all), None
        else:
            return bytes(raw_all), None
    return bytes(raw_all), parse_sni_from_client_hello(bytes(hs_buf))


class TokenRelayClient:
    """Persistent multiplexed TLS/TCP connection to helper_server.py (QUIC_MUX mode).

    Uses a single dedicated non-blocking I/O thread so OpenSSL SSLSocket is never
    touched concurrently from multiple threads, sends 45s keepalive heartbeats
    (preventing server 300s idle / NAT drops), and auto-reconnects seamlessly.
    """

    KEEPALIVE_INTERVAL_S = 45.0

    def __init__(
        self,
        name: str,
        host: str,
        port: int,
        token: str,
        use_tls: bool = True,
        timeout: float = 8.0,
        spki_pins: tuple[str, ...] = (),
        auto_reconnect: bool = True,
        log_cb: Any = None,
    ) -> None:
        self.name = name
        self.host = host
        self.port = port
        self.token = token
        self.use_tls = use_tls
        self.timeout = timeout
        self.spki_pins = spki_pins
        self.auto_reconnect = auto_reconnect
        self._log_cb = log_cb
        self._lock = threading.Lock()
        self._callbacks: dict[str, Any] = {}
        self._dns_waiters: dict[str, tuple[threading.Event, list[str]]] = {}
        self._dns_seq = 0
        self._user_closed = False
        self._connected = False
        self._tx_queue: queue.SimpleQueue[bytes | None] = queue.SimpleQueue()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self.sock: socket.socket | None = None
        self.reconnect_count = 0

        self.sock, self.connect_rtt_ms = self._connect_and_auth()
        self._connected = True
        self._io_thread = threading.Thread(target=self._io_loop, daemon=True, name=f"relay-{name}")
        self._io_thread.start()

    @property
    def _closed(self) -> bool:
        return self._user_closed or not self._connected

    def _connect_and_auth(self) -> tuple[socket.socket, int]:
        t_conn0 = time.perf_counter()
        s = _connect_helper_socket(
            self.host,
            self.port,
            use_tls=self.use_tls,
            timeout=self.timeout,
            spki_pins=self.spki_pins,
        )
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        s.settimeout(self.timeout)
        s.sendall(f"AUTH {self.token} QUIC_MUX\n".encode("utf-8"))
        resp = _recv_line(s)
        if not resp.startswith("OK"):
            try:
                s.close()
            except Exception:
                pass
            raise RuntimeError(f"Helper {self.name} ({self.host}:{self.port}) rejected auth: {resp!r}")
        rtt_ms = max(1, int(round((time.perf_counter() - t_conn0) * 1000.0)))
        s.setblocking(False)
        return s, rtt_ms

    def _wake(self) -> None:
        try:
            self._wake_w.send(b"\x01")
        except OSError:
            pass

    def _drain_wake(self) -> None:
        try:
            while self._wake_r.recv(1024):
                pass
        except OSError:
            pass

    def _enqueue_line(self, line: str) -> None:
        if self._user_closed:
            return
        self._tx_queue.put((line + "\n").encode("ascii"))
        self._wake()

    def _clear_tx_queue(self) -> None:
        try:
            while True:
                item = self._tx_queue.get_nowait()
                if item is None:
                    self._tx_queue.put(None)
                    break
        except queue.Empty:
            pass

    def _close_current_sock(self, sock: socket.socket | None, send_quit: bool = False) -> None:
        if sock is None:
            return
        if send_quit:
            try:
                sock.settimeout(0.2)
                sock.sendall(b"Q\n")
            except OSError:
                pass
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except Exception:
            pass

    def _handle_server_line(self, line: str) -> None:
        if not line or line == "PONG":
            return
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

    def _io_loop(self) -> None:
        backoff = 0.5
        try:
            while not self._user_closed:
                sock = self.sock
                if sock is None:
                    if not self.auto_reconnect:
                        break
                    deadline = time.monotonic() + backoff
                    while not self._user_closed and time.monotonic() < deadline:
                        rem = max(0.05, min(0.25, deadline - time.monotonic()))
                        try:
                            r, _, _ = select.select([self._wake_r], [], [], rem)
                            if r:
                                self._drain_wake()
                        except OSError:
                            break
                    if self._user_closed:
                        break
                    try:
                        new_sock, rtt_ms = self._connect_and_auth()
                        self.sock = new_sock
                        self.connect_rtt_ms = rtt_ms
                        self._connected = True
                        self.reconnect_count += 1
                        backoff = 0.5
                        safe_log(
                            f"[РЕЛЕ] Соединение QUIC_MUX восстановлено ({self.name}, {rtt_ms} мс)",
                            self._log_cb,
                        )
                        sock = new_sock
                    except Exception:
                        backoff = min(5.0, backoff * 2.0)
                        continue

                rx_buf = bytearray()
                tx_buf = bytearray()
                last_tx = time.monotonic()
                need_write_for_read = False
                broken = False

                while not self._user_closed and not broken:
                    try:
                        while True:
                            item = self._tx_queue.get_nowait()
                            if item is None:
                                self._user_closed = True
                                break
                            tx_buf.extend(item)
                    except queue.Empty:
                        pass
                    if self._user_closed:
                        break

                    now = time.monotonic()
                    if not tx_buf and (now - last_tx) >= self.KEEPALIVE_INTERVAL_S:
                        tx_buf.extend(b"P\n")

                    ssl_pending = getattr(sock, "pending", None)
                    want_write = bool(tx_buf) or need_write_for_read
                    if callable(ssl_pending) and ssl_pending() > 0:
                        rlist: list[socket.socket] = [sock]
                        wlist: list[socket.socket] = [sock] if want_write else []
                    else:
                        try:
                            rlist, wlist, _ = select.select(
                                [sock, self._wake_r],
                                [sock] if want_write else [],
                                [],
                                1.0,
                            )
                        except OSError:
                            broken = True
                            break

                    if self._wake_r in rlist:
                        self._drain_wake()

                    if sock in wlist and tx_buf:
                        try:
                            sent = sock.send(tx_buf[:32768])
                            if sent <= 0:
                                broken = True
                                break
                            del tx_buf[:sent]
                            last_tx = time.monotonic()
                        except (ssl.SSLWantWriteError, ssl.SSLWantReadError, BlockingIOError):
                            pass
                        except OSError:
                            broken = True
                            break

                    if sock in rlist or (need_write_for_read and sock in wlist):
                        need_write_for_read = False
                        while True:
                            try:
                                chunk = sock.recv(65536)
                            except ssl.SSLWantWriteError:
                                need_write_for_read = True
                                break
                            except (ssl.SSLWantReadError, BlockingIOError):
                                break
                            except OSError:
                                broken = True
                                break
                            if not chunk:
                                broken = True
                                break
                            rx_buf.extend(chunk)
                            if len(rx_buf) > 4 * 1024 * 1024:
                                broken = True
                                break
                            if not (callable(ssl_pending) and ssl_pending() > 0):
                                break

                        while b"\n" in rx_buf:
                            nl = rx_buf.index(b"\n")
                            line = bytes(rx_buf[:nl]).decode("ascii", errors="ignore").strip()
                            del rx_buf[: nl + 1]
                            self._handle_server_line(line)

                self._connected = False
                self.sock = None
                self._close_current_sock(sock, send_quit=self._user_closed)
                self._clear_tx_queue()
                with self._lock:
                    self._callbacks.clear()
                    for ev, _box in self._dns_waiters.values():
                        ev.set()
                    self._dns_waiters.clear()
                if not self.auto_reconnect:
                    break
        finally:
            self._connected = False
            sock = self.sock
            self.sock = None
            self._close_current_sock(sock, send_quit=False)
            for s in (self._wake_r, self._wake_w):
                try:
                    s.close()
                except Exception:
                    pass

    def resolve_host(self, host: str, timeout: float = 2.0) -> str | None:
        ev = threading.Event()
        box: list[str] = []
        with self._lock:
            if self._user_closed or not self._connected:
                return None
            self._dns_seq += 1
            req_id = str(self._dns_seq)
            self._dns_waiters[req_id] = (ev, box)
        self._enqueue_line(f"D {req_id} {host}")
        if ev.wait(timeout) and box and box[0]:
            return box[0]
        with self._lock:
            self._dns_waiters.pop(req_id, None)
        return None

    def open_flow(self, fid: str, dst_ip: str, dst_port: int, on_recv: Any) -> None:
        with self._lock:
            if self._user_closed or not self._connected:
                return
            self._callbacks[fid] = on_recv
        self._enqueue_line(f"O {fid} {dst_ip} {dst_port}")

    def send(self, fid: str, data: bytes) -> None:
        with self._lock:
            if self._user_closed or not self._connected or fid not in self._callbacks:
                return
        b64 = base64.b64encode(data).decode("ascii")
        self._enqueue_line(f"S {fid} {b64}")

    def close_flow(self, fid: str) -> None:
        with self._lock:
            existed = self._callbacks.pop(fid, None) is not None
        if existed:
            self._enqueue_line(f"C {fid}")

    def close(self) -> None:
        with self._lock:
            if self._user_closed:
                return
            self._user_closed = True
            self._connected = False
            self._callbacks.clear()
            for ev, _box in self._dns_waiters.values():
                ev.set()
            self._dns_waiters.clear()
        self._tx_queue.put(None)
        self._wake()
        try:
            if self._io_thread.is_alive() and threading.current_thread() is not self._io_thread:
                self._io_thread.join(timeout=1.0)
        except Exception:
            pass


def _tune_high_throughput_socket(sock: socket.socket, buf_bytes: int = 512 * 1024) -> None:
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, buf_bytes)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def open_helper_tcp_bridge(
    helper_host: str,
    helper_port: int,
    token: str,
    target_host: str,
    target_port: int = 443,
    *,
    use_tls: bool = True,
    spki_pins: tuple[str, ...] = (),
    timeout: float = 6.0,
) -> tuple[socket.socket, str] | None:
    """Open a Zero-MITM TCP_BRIDGE tunnel through helper_server.py; returns (sock, resolved_ip) or None."""
    up: socket.socket | None = None
    try:
        up = _connect_helper_socket(
            helper_host,
            helper_port,
            use_tls=use_tls,
            timeout=timeout,
            spki_pins=spki_pins,
        )
        _tune_high_throughput_socket(up)
        up.settimeout(timeout)
        up.sendall(f"AUTH {token} TCP_BRIDGE {target_host} {target_port}\n".encode("utf-8"))
        resp = _recv_line(up)
        if resp.startswith("OK"):
            resolved_ip = resp.split(" ", 1)[1].strip() if " " in resp else target_host
            up.settimeout(None)
            return up, resolved_ip
        try:
            up.close()
        except Exception:
            pass
        return None
    except OSError:
        if up is not None:
            try:
                up.close()
            except Exception:
                pass
        return None


def _pipe_half(src: socket.socket, dst: socket.socket, counter_cb: Any = None) -> None:
    try:
        while True:
            data = src.recv(131072)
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


@dataclass(frozen=True)
class HelperProbeResult:
    ok: bool
    category: str  # "ok" | "timeout" | "tls" | "auth" | "unreachable" | "cancelled"
    rtt_ms: int | None
    used_tls: bool
    dns_ok: bool
    message: str


def test_helper_connection_detailed(
    host: str,
    port: int,
    token: str,
    use_tls: bool = True,
    timeout: float = 5.0,
    spki_pins: tuple[str, ...] = (),
    cancel_event: threading.Event | None = None,
) -> HelperProbeResult:
    """Live diagnostic with explicit error classification (timeout/tls/auth/unreachable) and cancel check."""
    if cancel_event is not None and cancel_event.is_set():
        return HelperProbeResult(False, "cancelled", None, use_tls, False, "Проверка отменена")
    t0 = time.perf_counter()
    rc: TokenRelayClient | None = None
    try:
        rc = TokenRelayClient("TEST", host, port, token, use_tls=use_tls, timeout=timeout, spki_pins=spki_pins)
        rtt_ms = max(1, int(round((time.perf_counter() - t0) * 1000.0)))
        if cancel_event is not None and cancel_event.is_set():
            return HelperProbeResult(False, "cancelled", rtt_ms, use_tls, False, "Проверка отменена")
        dns_ip = rc.resolve_host("chatgpt.com", timeout=2.5)
        if cancel_event is not None and cancel_event.is_set():
            return HelperProbeResult(False, "cancelled", rtt_ms, use_tls, bool(dns_ip), "Проверка отменена")
        proto = "TLS" if use_tls else "TCP"
        if dns_ip:
            return HelperProbeResult(True, "ok", rtt_ms, use_tls, True, f"Ответ за {rtt_ms} мс · {proto} · DNS ОК")
        return HelperProbeResult(True, "ok", rtt_ms, use_tls, False, f"Ответ за {rtt_ms} мс · {proto} · без ответа DNS")
    except (TimeoutError, socket.timeout):
        return HelperProbeResult(False, "timeout", None, use_tls, False, "Таймаут ожидания ответа от сервера")
    except ssl.SSLError as e:
        return HelperProbeResult(False, "tls", None, use_tls, False, f"Ошибка TLS: {e.reason or e.__class__.__name__}")
    except Exception as e:
        msg = str(e)
        low = msg.lower()
        if "tls_pin_mismatch" in low or "отпечаток" in low or "tls" in low:
            return HelperProbeResult(False, "tls", None, use_tls, False, "Ошибка TLS: неверный сертификат или пин")
        if "rejected auth" in low or "unauthorized" in low or "rate_limited" in low or "bad_auth" in low:
            if "rate_limited" in low:
                return HelperProbeResult(False, "auth", None, use_tls, False, "Отказ авторизации: слишком много попыток")
            return HelperProbeResult(False, "auth", None, use_tls, False, "Отказ авторизации: неверный токен")
        if "timed out" in low or "timeout" in low:
            return HelperProbeResult(False, "timeout", None, use_tls, False, "Таймаут ожидания ответа от сервера")
        return HelperProbeResult(False, "unreachable", None, use_tls, False, "Сервер недоступен или отклонил соединение")
    finally:
        if rc is not None:
            rc.close()


def test_helper_connection(
    host: str,
    port: int,
    token: str,
    use_tls: bool = True,
    timeout: float = 5.0,
    spki_pins: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Quick live diagnostic: authenticate with helper_server.py, verify TLS pin, measure RTT and remote DNS."""
    res = test_helper_connection_detailed(host, port, token, use_tls=use_tls, timeout=timeout, spki_pins=spki_pins)
    return res.ok, res.message


class _AcceptShard:
    """Single select()-driven accept thread handling up to MAX_SOCKS non-blocking listeners.

    Keeps Winsock select() well under FD_SETSIZE (512) while allowing hundreds of
    per-host loopback IPs (127.64.x.y / 127.32.x.y) with zero thread explosion.
    """

    MAX_SOCKS = 128

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[socket.socket, int] = {}
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._closed = False

    def count(self) -> int:
        with self._lock:
            return len(self._entries)

    def add_many(self, pairs: list[tuple[socket.socket, int]]) -> None:
        with self._lock:
            if self._closed:
                for srv, _ in pairs:
                    try:
                        srv.close()
                    except Exception:
                        pass
                return
            for srv, port in pairs:
                self._entries[srv] = port
        self._wake()

    def _wake(self) -> None:
        try:
            self._wake_w.send(b"\x01")
        except (BlockingIOError, OSError):
            pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
            socks = list(self._entries.keys())
            self._entries.clear()
        self._wake()
        for s in socks:
            try:
                s.close()
            except Exception:
                pass
        for s in (self._wake_r, self._wake_w):
            try:
                s.close()
            except Exception:
                pass

    def run(self, is_running: Any, on_accept: Any) -> None:
        while is_running() and not self._closed:
            with self._lock:
                entries = [(s, p) for s, p in self._entries.items() if s.fileno() >= 0]
            if self._closed or self._wake_r.fileno() < 0:
                break
            rlist: list[socket.socket] = [self._wake_r] + [s for s, _ in entries]
            port_map = dict(entries)
            try:
                readable, _, _ = select.select(rlist, [], [], 0.5)
            except (OSError, ValueError):
                if not is_running() or self._closed:
                    break
                time.sleep(0.02)
                continue
            for sock in readable:
                if sock is self._wake_r:
                    try:
                        while sock.recv(1024):
                            pass
                    except (BlockingIOError, OSError):
                        pass
                    continue
                port = port_map.get(sock, 443)
                while is_running() and not self._closed:
                    try:
                        cli, _ = sock.accept()
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    try:
                        cli.setblocking(True)
                    except OSError:
                        try:
                            cli.close()
                        except Exception:
                            pass
                        continue
                    on_accept(cli, port)


class TokenSniBridge:
    """Zero-MITM local TCP SNI bridge (per-host loopback IPs :443 & :80) -> helper_server.py TCP_BRIDGE."""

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
        spki_pins: tuple[str, ...] = (),
        extra_listen_ips: tuple[str, ...] = (),
        ip_host_lookup: Any = None,
        binary_ports: tuple[int, ...] = (9339,),
        on_bridge_unreachable: Any = None,
    ) -> None:
        self.listen_ip = listen_ip
        self.extra_listen_ips = tuple(ip for ip in extra_listen_ips if ip and ip != listen_ip)
        self.helper_host = helper_host
        self.helper_port = helper_port
        self.token = token
        self.use_tls = use_tls
        self.spki_pins = spki_pins
        self._log_cb = log_cb
        self._relay_resolver = relay_resolver
        self.tcp_bridge_disabled = tcp_bridge_disabled
        self._bridge_domains = tuple(d.lower().lstrip(".") for d in bridge_domains) if bridge_domains is not None else None
        self._ip_host_lookup = ip_host_lookup
        self._binary_ports = frozenset(int(p) for p in binary_ports)
        self._on_bridge_unreachable = on_bridge_unreachable
        self._listen_lock = threading.Lock()
        self._ports: tuple[int, ...] = (443, 80)
        self._bound_ips: set[str] = set()
        self._bound_endpoints: set[tuple[str, int]] = set()
        self._shards: list[_AcceptShard] = []
        self._socks_list: list[socket.socket] = []
        self._active_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        self._running = False
        self.total_conns = 0
        self.total_bytes = 0
        self.rx_bytes = 0
        self.tx_bytes = 0
        self.local_fallback_bytes = 0
        self.local_rx_bytes = 0
        self.local_tx_bytes = 0
        self._seen_hosts: set[str] = set()
        self._dns_cache: dict[str, tuple[str, float]] = {}

    def _spawn_client(self, cli: socket.socket, port: int) -> None:
        threading.Thread(target=self._handle_client, args=(cli, port), daemon=True).start()

    def ensure_listen_ip(self, ip: str, raise_on_primary: bool = False, extra_ports: tuple[int, ...] = ()) -> bool:
        """Bind and start accepting connections on an additional local loopback IP (thread-safe)."""
        if not ip:
            return False
        with self._listen_lock:
            if not self._running:
                return False
            base_ports = self._ports or (443, 80)
            target_ports = tuple(dict.fromkeys((*base_ports, *(int(p) for p in extra_ports if int(p) > 0))))
            missing_ports = [p for p in target_ports if (ip, p) not in self._bound_endpoints]
            if not missing_ports:
                return True
            already_bound_ip = ip in self._bound_ips
            opened: list[tuple[socket.socket, int]] = []
            for idx, port in enumerate(missing_ports):
                srv: socket.socket | None = None
                try:
                    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind((ip, port))
                    srv.listen(128)
                    srv.setblocking(False)
                    opened.append((srv, port))
                except OSError:
                    if srv is not None:
                        try:
                            srv.close()
                        except Exception:
                            pass
                    if not already_bound_ip and idx == 0:
                        for s_old, _ in opened:
                            try:
                                s_old.close()
                            except Exception:
                                pass
                        if raise_on_primary:
                            raise
                        return False
            if not opened:
                return already_bound_ip
            shard: _AcceptShard | None = None
            for cand in reversed(self._shards):
                if cand.count() + len(opened) <= _AcceptShard.MAX_SOCKS:
                    shard = cand
                    break
            if shard is None:
                shard = _AcceptShard()
                self._shards.append(shard)
                shard_idx = len(self._shards)
                threading.Thread(
                    target=shard.run,
                    args=(lambda: self._running, self._spawn_client),
                    daemon=True,
                    name=f"sni-shard-{shard_idx}",
                ).start()
            shard.add_many(opened)
            for srv, p_bound in opened:
                self._socks_list.append(srv)
                self._bound_endpoints.add((ip, p_bound))
            self._bound_ips.add(ip)
            return True

    def start(self, ports: tuple[int, ...] = (443, 80)) -> None:
        self._ports = tuple(ports)
        self._running = True
        listen_ips = (self.listen_ip,) + self.extra_listen_ips
        try:
            for ip in listen_ips:
                self.ensure_listen_ip(ip, raise_on_primary=(ip == self.listen_ip))
        except OSError:
            self.stop()
            raise

    def stop(self) -> None:
        self._running = False
        with self._listen_lock:
            shards = list(self._shards)
            self._shards.clear()
            self._socks_list.clear()
            self._bound_ips.clear()
            self._bound_endpoints.clear()
        for shard in shards:
            try:
                shard.close()
            except Exception:
                pass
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

    def _add_bytes(self, n: int) -> None:
        self.total_bytes += n

    def _add_bridge_tx(self, n: int) -> None:
        self.total_bytes += n
        self.tx_bytes += n

    def _add_bridge_rx(self, n: int) -> None:
        self.total_bytes += n
        self.rx_bytes += n

    def _add_local_bytes(self, n: int) -> None:
        self.local_fallback_bytes += n

    def _add_local_tx(self, n: int) -> None:
        self.local_fallback_bytes += n
        self.local_tx_bytes += n

    def _add_local_rx(self, n: int) -> None:
        self.local_fallback_bytes += n
        self.local_rx_bytes += n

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
            if len(self._dns_cache) >= 1024:
                self._dns_cache.clear()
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
        if len(initial) >= 12 and initial[0] == 0x16:
            decl = struct.unpack("!H", initial[3:5])[0]
            if 5 + decl <= len(initial) and decl >= 42:
                parsed = parse_sni_with_offset(initial[5 : 5 + decl])
                if parsed is not None:
                    _h, sni_rel_idx, _slen = parsed
                    cuts = TokenSniBridge._compute_sni_cut_offsets(sni, sni_rel_idx, decl)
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

    def _track_socket(self, sock: socket.socket | None) -> bool:
        if sock is None:
            return False
        with self._active_lock:
            if not self._running:
                try:
                    sock.close()
                except Exception:
                    pass
                return False
            self._active_sockets.add(sock)
            return True

    def _untrack_socket(self, sock: socket.socket | None) -> None:
        if sock is None:
            return
        with self._active_lock:
            self._active_sockets.discard(sock)

    def _handle_client(self, cli: socket.socket, port: int) -> None:
        up: socket.socket | None = None
        if not self._track_socket(cli):
            return
        try:
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if port == 443:
                initial, sni = read_tls_client_hello_and_sni(cli)
                if not sni:
                    return
                target_host = sni
            elif port in self._binary_ports:
                # Non-TLS binary protocols (e.g. Supercell TCP:9339) identify target via per-host loopback IP
                local_ip = cli.getsockname()[0]
                target_host = str(self._ip_host_lookup(local_ip) or "").lower().strip().rstrip(".") if self._ip_host_lookup else ""
                if not target_host:
                    return
                initial = b""
            else:
                cli.settimeout(4.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf and len(buf) < 8192:
                    ch = cli.recv(4096)
                    if not ch:
                        break
                    buf.extend(ch)
                initial = bytes(buf)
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
                up = _connect_helper_socket(
                    self.helper_host,
                    self.helper_port,
                    use_tls=self.use_tls,
                    timeout=8.0,
                    spki_pins=self.spki_pins,
                )
                up.settimeout(8.0)
                up.sendall(f"AUTH {self.token} TCP_BRIDGE {target_host} {port}\n".encode("utf-8"))
                resp = _recv_line(up)
                if resp.startswith("OK"):
                    resolved_ip = resp.split(" ", 1)[1] if " " in resp else ""
                elif "TCP_BRIDGE_DISABLED" in resp or "DOMAIN_FORBIDDEN" in resp or "PORT_FORBIDDEN" in resp:
                    if "TCP_BRIDGE_DISABLED" in resp:
                        self.tcp_bridge_disabled = True
                    elif "PORT_FORBIDDEN" in resp and port == 9339 and "port9339_warn" not in self._seen_hosts:
                        self._seen_hosts.add("port9339_warn")
                        safe_log("[ИНФО] Сервер не разрешил порт 9339 (обновите helper_server.py: --tcp-ports 80,443,9339)", self._log_cb)
                    use_local_fallback = True
                    try:
                        up.close()
                    except Exception:
                        pass
                    up = None
                else:
                    if (
                        ("DNS_FAILED" in resp or "CONNECT_FAILED" in resp)
                        and target_host.endswith(".googlevideo.com")
                        and self._on_bridge_unreachable is not None
                    ):
                        try:
                            self._on_bridge_unreachable(target_host)
                        except Exception:
                            pass
                        warn_key = f"unreach:{target_host}"
                        if len(self._seen_hosts) < 2048 and warn_key not in self._seen_hosts:
                            self._seen_hosts.add(warn_key)
                            safe_log(
                                f"[TCP-МОСТ] {target_host} недоступен через EU ({resp}) -> перевод на локальный обход",
                                self._log_cb,
                            )
                    return

            if use_local_fallback:
                direct_ip = self._resolve_direct_ipv4(target_host)
                if not direct_ip:
                    return
                up = socket.create_connection((direct_ip, port), timeout=6.0)
                if not self._track_socket(up):
                    up = None
                    return
                up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.total_conns += 1
                if len(self._seen_hosts) < 2048 and target_host not in self._seen_hosts:
                    self._seen_hosts.add(target_host)
                    safe_log(f"[ЛОКАЛ-TCP] {target_host}:{port} -> TLS-разрез ({direct_ip})", self._log_cb)
                up.settimeout(None)
                cli.settimeout(None)
                if initial:
                    if port == 443:
                        self._send_local_tls_split(up, initial, target_host)
                    else:
                        up.sendall(initial)
                    self.local_fallback_bytes += len(initial)
                    self.local_tx_bytes += len(initial)
                tx_cb = self._add_local_tx
                rx_cb = self._add_local_rx
            else:
                assert up is not None
                if not self._track_socket(up):
                    up = None
                    return
                self.total_conns += 1
                if len(self._seen_hosts) < 2048 and target_host not in self._seen_hosts:
                    self._seen_hosts.add(target_host)
                    safe_log(f"[TCP-МОСТ] {target_host}:{port} -> Zero-MITM IPv4 ({resolved_ip})", self._log_cb)
                up.settimeout(None)
                cli.settimeout(None)
                _tune_high_throughput_socket(cli)
                _tune_high_throughput_socket(up)
                if initial:
                    up.sendall(initial)
                    self.total_bytes += len(initial)
                    self.tx_bytes += len(initial)
                    # Russian ISP-hosted GGC caches accept TCP SYN from EU helper but silently drop EU TLS ClientHello.
                    # Verify first ServerHello bytes arrive within 3.5s so stale ISP GGCs switch cleanly to local PAWS!
                    if port == 443 and target_host.endswith(".googlevideo.com"):
                        up.settimeout(3.5)
                        try:
                            first_rx = up.recv(16384)
                        except OSError:
                            first_rx = b""
                        if not first_rx:
                            if self._on_bridge_unreachable is not None:
                                try:
                                    self._on_bridge_unreachable(target_host)
                                except Exception:
                                    pass
                            warn_key = f"silent:{target_host}"
                            if len(self._seen_hosts) < 2048 and warn_key not in self._seen_hosts:
                                self._seen_hosts.add(warn_key)
                                safe_log(
                                    f"[TCP-МОСТ] {target_host} не ответил на TLS через EU -> перевод на локальный обход",
                                    self._log_cb,
                                )
                            return
                        up.settimeout(None)
                        cli.sendall(first_rx)
                        self._add_bridge_rx(len(first_rx))
                tx_cb = self._add_bridge_tx
                rx_cb = self._add_bridge_rx

            t1 = threading.Thread(target=_pipe_half, args=(cli, up, tx_cb), daemon=True)
            t2 = threading.Thread(target=_pipe_half, args=(up, cli, rx_cb), daemon=True)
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
