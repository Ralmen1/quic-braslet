"""QuicBraslet Helper Server - zero-dependency Python 3.10+ asyncio relay for Online mode.

Provides two authenticated modes over TLS (auto-generated self-signed cert via openssl, or --no-tls):
1. QUIC_MUX: Multiplexed UDP Ignition relay + Remote IPv4 DNS for QUIC Connection Migration (RFC 9000).
   Includes built-in anti-abuse caps (--max-quic-kb, --max-quic-sec, allowed ports, SSRF filter).
2. TCP_BRIDGE: Zero-MITM strict-IPv4 TCP stream relay (never sees plaintext HTTPS or certificates).
   Can be restricted with --allow-domains or disabled completely with --disable-tcp-bridge.

Usage on any Linux VPS (Python 3.10+ stdlib only, no pip install needed):
    python3 helper_server.py --listen 0.0.0.0 --port 8443 --token YOUR_STRONG_TOKEN
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hmac
import ipaddress
import logging
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("braslet-helper")


def is_public_ipv4(ip_str: str) -> bool:
    """Block loopback, RFC1918, link-local, CGNAT, multicast, and reserved IPs (SSRF protection)."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return bool(addr.is_global and not addr.is_multicast and not addr.is_private and not addr.is_loopback)


def domain_allowed(host: str, allow_suffixes: tuple[str, ...]) -> bool:
    if not allow_suffixes:
        return True
    h = host.lower().strip().rstrip(".")
    if not h:
        return False
    # Never let raw IPv4/IPv6 literals bypass a domain allowlist
    try:
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        pass
    return any(h == s or h.endswith("." + s) for s in allow_suffixes)


def ensure_self_signed_cert(cert_path: Path, key_path: Path) -> tuple[Path, Path]:
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError(
            "openssl binary not found for auto-generating TLS cert. "
            "Install openssl or pass --cert/--key (or --no-tls for local testing)."
        )
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path),
            "-out", str(cert_path),
            "-days", "825",
            "-subj", "/CN=braslet-helper",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(key_path, 0o600)
    log.info("Generated self-signed TLS cert: %s", cert_path)
    return cert_path, key_path


class _UdpFlowProtocol(asyncio.DatagramProtocol):
    def __init__(self, fid: str, on_rx: asyncio.coroutines, max_bytes: int) -> None:
        self.fid = fid
        self.on_rx = on_rx
        self.max_bytes = max_bytes
        self.bytes_used = 0
        self.created_at = time.monotonic()
        self.transport: asyncio.DatagramTransport | None = None
        self.closed = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
        if self.closed:
            return
        self.bytes_used += len(data)
        if self.max_bytes > 0 and self.bytes_used > self.max_bytes:
            self.close()
            return
        self.on_rx(self.fid, data)

    def error_received(self, _exc: Exception) -> None:
        pass

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            if self.transport is not None:
                self.transport.close()
                self.transport = None


class BrasletHelperServer:
    def __init__(
        self,
        token: str,
        max_quic_kb: int = 64,
        max_quic_sec: float = 15.0,
        quic_ports: tuple[int, ...] = (443,),
        enable_tcp_bridge: bool = True,
        tcp_ports: tuple[int, ...] = (80, 443, 9339),
        allow_domains: tuple[str, ...] = (),
        allow_private_targets: bool = False,
        max_conns: int = 512,
        max_conns_per_ip: int = 64,
        auth_fail_limit: int = 15,
        auth_fail_window_s: float = 60.0,
    ) -> None:
        self.token = token
        self.token_bytes = token.encode("utf-8")
        self.max_quic_bytes = max(0, max_quic_kb) * 1024
        self.max_quic_sec = max(0.0, max_quic_sec)
        self.quic_ports = quic_ports
        self.enable_tcp_bridge = enable_tcp_bridge
        self.tcp_ports = tcp_ports
        self.allow_domains = tuple(d.lower().strip().lstrip(".").rstrip(".") for d in allow_domains if d.strip())
        self.allow_private_targets = allow_private_targets
        self.max_conns = max(1, max_conns)
        self.max_conns_per_ip = max(1, max_conns_per_ip)
        self.auth_fail_limit = max(1, auth_fail_limit)
        self.auth_fail_window_s = max(1.0, auth_fail_window_s)
        self._active_conns = 0
        self._conns_by_ip: dict[str, int] = {}
        self._auth_fails: dict[str, list[float]] = {}

    def _is_auth_rate_limited(self, peer_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.auth_fail_window_s
        hist = self._auth_fails.get(peer_ip)
        if not hist:
            return False
        hist = [ts for ts in hist if ts > cutoff]
        if not hist:
            self._auth_fails.pop(peer_ip, None)
            return False
        self._auth_fails[peer_ip] = hist
        return len(hist) >= self.auth_fail_limit

    def _record_auth_fail(self, peer_ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self.auth_fail_window_s
        if len(self._auth_fails) > 4096:
            self._auth_fails.clear()
        hist = [ts for ts in self._auth_fails.get(peer_ip, []) if ts > cutoff]
        hist.append(now)
        self._auth_fails[peer_ip] = hist

    async def _resolve_ipv4(self, host: str, port: int) -> str | None:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM),
                timeout=3.0,
            )
        except Exception:
            return None
        for info in infos:
            ip = info[4][0]
            if self.allow_private_targets or is_public_ipv4(ip):
                return ip
        return None

    @staticmethod
    def _enable_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        if self._active_conns >= self.max_conns or self._conns_by_ip.get(peer_ip, 0) >= self.max_conns_per_ip:
            try:
                writer.write(b"ERR BUSY\n")
                await asyncio.wait_for(writer.drain(), timeout=2.0)
            except Exception:
                pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        self._active_conns += 1
        self._conns_by_ip[peer_ip] = self._conns_by_ip.get(peer_ip, 0) + 1
        self._enable_tcp_nodelay(writer)
        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=8.0)
            if not raw_line:
                return
            if self._is_auth_rate_limited(peer_ip):
                writer.write(b"ERR RATE_LIMITED\n")
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return
            parts = raw_line.decode("utf-8", "ignore").strip().split()
            if len(parts) < 3 or parts[0] != "AUTH":
                writer.write(b"ERR BAD_HANDSHAKE\n")
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return
            token, mode = parts[1], parts[2]
            if not hmac.compare_digest(token.encode("utf-8"), self.token_bytes):
                self._record_auth_fail(peer_ip)
                log.warning("Auth rejected from %s", peer)
                writer.write(b"ERR UNAUTHORIZED\n")
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return

            if mode == "QUIC_MUX":
                writer.write(b"OK QUIC_MUX\n")
                await asyncio.wait_for(writer.drain(), timeout=5.0)
                await self._serve_quic_mux(reader, writer)
            elif mode == "TCP_BRIDGE" and len(parts) == 5:
                target_host = parts[3].lower().strip().rstrip(".")
                try:
                    target_port = int(parts[4])
                except ValueError:
                    writer.write(b"ERR BAD_PORT\n")
                    await asyncio.wait_for(writer.drain(), timeout=3.0)
                    return
                await self._serve_tcp_bridge(reader, writer, target_host, target_port)
            else:
                writer.write(b"ERR BAD_MODE\n")
                await asyncio.wait_for(writer.drain(), timeout=3.0)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            self._active_conns = max(0, self._active_conns - 1)
            rem = self._conns_by_ip.get(peer_ip, 1) - 1
            if rem <= 0:
                self._conns_by_ip.pop(peer_ip, None)
            else:
                self._conns_by_ip[peer_ip] = rem
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _serve_tcp_bridge(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target_host: str,
        target_port: int,
    ) -> None:
        if not self.enable_tcp_bridge:
            writer.write(b"ERR TCP_BRIDGE_DISABLED\n")
            await asyncio.wait_for(writer.drain(), timeout=3.0)
            return
        if target_port not in self.tcp_ports:
            writer.write(b"ERR PORT_FORBIDDEN\n")
            await asyncio.wait_for(writer.drain(), timeout=3.0)
            return
        if not domain_allowed(target_host, self.allow_domains):
            writer.write(b"ERR DOMAIN_FORBIDDEN\n")
            await asyncio.wait_for(writer.drain(), timeout=3.0)
            return

        ip: str | None = None
        try:
            ip_obj = ipaddress.ip_address(target_host.strip("[]"))
            if isinstance(ip_obj, ipaddress.IPv4Address) and (self.allow_private_targets or is_public_ipv4(str(ip_obj))):
                ip = str(ip_obj)
            else:
                writer.write(b"ERR PRIVATE_IP_BLOCKED\n")
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return
        except ValueError:
            ip = await self._resolve_ipv4(target_host, target_port)

        if not ip:
            writer.write(b"ERR DNS_FAILED\n")
            await asyncio.wait_for(writer.drain(), timeout=3.0)
            return

        try:
            connect_timeout = (
                2.0
                if target_host.endswith(".googlevideo.com") or target_host.endswith(".xn--ngstr-lra8j.com")
                else 8.0
            )
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, target_port), timeout=connect_timeout)
            self._enable_tcp_nodelay(up_w)
        except Exception:
            writer.write(b"ERR CONNECT_FAILED\n")
            await asyncio.wait_for(writer.drain(), timeout=3.0)
            return

        try:
            writer.write(f"OK {ip}\n".encode("ascii"))
            await asyncio.wait_for(writer.drain(), timeout=5.0)

            async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await asyncio.wait_for(src.read(32768), timeout=300.0)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await asyncio.wait_for(dst.drain(), timeout=30.0)
                except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.CancelledError):
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            t1 = asyncio.create_task(_pipe(reader, up_w))
            t2 = asyncio.create_task(_pipe(up_r, writer))
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            if pending:
                # Allow graceful half-close drain up to 15s, then tear down remaining side
                _d2, still = await asyncio.wait(pending, timeout=15.0)
                for p_task in still:
                    p_task.cancel()
                if still:
                    await asyncio.gather(*still, return_exceptions=True)
            for d_task in done:
                d_task.exception() if not d_task.cancelled() else None
        finally:
            try:
                up_w.close()
                await up_w.wait_closed()
            except Exception:
                pass

    async def _serve_quic_mux(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        loop = asyncio.get_running_loop()
        flows: dict[str, _UdpFlowProtocol] = {}
        closing = False
        tx_queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)
        dns_tasks: set[asyncio.Task[None]] = set()

        def _enqueue_line(line: bytes) -> None:
            if closing or writer.is_closing():
                return
            try:
                tx_queue.put_nowait(line)
            except asyncio.QueueFull:
                # Drop excess UDP datagrams cleanly rather than buffering unbounded memory
                pass

        def _on_udp_rx(fid: str, data: bytes) -> None:
            if closing or writer.is_closing():
                return
            line = f"R {fid} {base64.b64encode(data).decode('ascii')}\n".encode("ascii")
            _enqueue_line(line)

        async def _writer_loop() -> None:
            try:
                while True:
                    item = await tx_queue.get()
                    if item is None or writer.is_closing():
                        break
                    writer.write(item)
                    await asyncio.wait_for(writer.drain(), timeout=10.0)
            except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.CancelledError):
                pass

        async def _reaper() -> None:
            while not closing:
                await asyncio.sleep(1.0)
                if self.max_quic_sec <= 0:
                    continue
                now = time.monotonic()
                for fid, proto in list(flows.items()):
                    if proto.closed or (now - proto.created_at) > self.max_quic_sec:
                        proto.close()
                        flows.pop(fid, None)

        async def _resolve_and_reply(req_id: str, host: str) -> None:
            try:
                ip = await self._resolve_ipv4(host, 443)
                _enqueue_line(f"DNS {req_id} {ip or ''}\n".encode("ascii"))
            except Exception:
                _enqueue_line(f"DNS {req_id} \n".encode("ascii"))

        reaper_task = asyncio.create_task(_reaper())
        writer_task = asyncio.create_task(_writer_loop())
        try:
            while not writer_task.done():
                try:
                    raw = await asyncio.wait_for(reader.readline(), timeout=300.0)
                except asyncio.TimeoutError:
                    break
                if not raw:
                    break
                parts = raw.decode("utf-8", "ignore").strip().split(" ")
                cmd = parts[0] if parts else ""
                if cmd == "O" and len(parts) == 4:
                    fid, ip_str, port_s = parts[1], parts[2], parts[3]
                    try:
                        port = int(port_s)
                    except ValueError:
                        continue
                    if port not in self.quic_ports:
                        continue
                    if not (self.allow_private_targets or is_public_ipv4(ip_str)):
                        continue
                    if fid not in flows and len(flows) >= 64:
                        oldest_fid = next(iter(flows))
                        old_ev = flows.pop(oldest_fid, None)
                        if old_ev:
                            old_ev.close()
                    old = flows.pop(fid, None)
                    if old:
                        old.close()
                    try:
                        _tr, proto = await loop.create_datagram_endpoint(
                            lambda f=fid: _UdpFlowProtocol(f, _on_udp_rx, self.max_quic_bytes),
                            remote_addr=(ip_str, port),
                            family=socket.AF_INET,
                        )
                        flows[fid] = proto  # type: ignore[assignment]
                    except Exception:
                        pass
                elif cmd == "S" and len(parts) == 3:
                    fid, b64 = parts[1], parts[2]
                    proto = flows.get(fid)
                    if proto and not proto.closed and proto.transport is not None:
                        try:
                            payload = base64.b64decode(b64)
                            proto.bytes_used += len(payload)
                            if self.max_quic_bytes > 0 and proto.bytes_used > self.max_quic_bytes:
                                proto.close()
                                flows.pop(fid, None)
                            else:
                                proto.transport.sendto(payload)
                        except Exception:
                            pass
                elif cmd == "C" and len(parts) == 2:
                    proto = flows.pop(parts[1], None)
                    if proto:
                        proto.close()
                elif cmd == "D" and len(parts) == 3:
                    req_id, host = parts[1], parts[2]
                    if len(dns_tasks) < 16:
                        dt = asyncio.create_task(_resolve_and_reply(req_id, host))
                        dns_tasks.add(dt)
                        dt.add_done_callback(dns_tasks.discard)
                    else:
                        _enqueue_line(f"DNS {req_id} \n".encode("ascii"))
                elif cmd == "P":
                    _enqueue_line(b"PONG\n")
                elif cmd == "Q":
                    break
        finally:
            closing = True
            reaper_task.cancel()
            for dt in list(dns_tasks):
                dt.cancel()
            try:
                tx_queue.put_nowait(None)
            except asyncio.QueueFull:
                writer_task.cancel()
            await asyncio.gather(reaper_task, writer_task, *dns_tasks, return_exceptions=True)
            for proto in list(flows.values()):
                proto.close()
            flows.clear()


async def run_server(args: argparse.Namespace) -> None:
    ssl_ctx: ssl.SSLContext | None = None
    if not args.no_tls:
        cert, key = ensure_self_signed_cert(Path(args.cert), Path(args.key))
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(str(cert), str(key))

    quic_ports = tuple(int(p) for p in args.quic_ports.split(",") if p.strip())
    tcp_ports = tuple(int(p) for p in args.tcp_ports.split(",") if p.strip())
    allow_domains = tuple(d.strip() for d in args.allow_domains.split(",") if d.strip())

    helper = BrasletHelperServer(
        token=args.token,
        max_quic_kb=args.max_quic_kb,
        max_quic_sec=args.max_quic_sec,
        quic_ports=quic_ports,
        enable_tcp_bridge=not args.disable_tcp_bridge,
        tcp_ports=tcp_ports,
        allow_domains=allow_domains,
        max_conns=args.max_conns,
        max_conns_per_ip=args.max_conns_per_ip,
    )
    server = await asyncio.start_server(helper.handle_client, args.listen, args.port, ssl=ssl_ctx)
    addrs = ", ".join(str(s.getsockname()) for s in (server.sockets or []))
    log.info(
        "QuicBraslet Helper listening on %s (TLS=%s, QUIC cap=%sKB/%ss, TCP bridge=%s)",
        addrs,
        "ON" if ssl_ctx else "OFF",
        args.max_quic_kb if args.max_quic_kb > 0 else "unlimited",
        args.max_quic_sec if args.max_quic_sec > 0 else "unlimited",
        "ON" if not args.disable_tcp_bridge else "OFF",
    )
    async with server:
        await server.serve_forever()


def main() -> int:
    ap = argparse.ArgumentParser(description="QuicBraslet Helper Server (QUIC Ignition + Zero-MITM IPv4 TCP Bridge)")
    ap.add_argument("--listen", default="0.0.0.0", help="Bind IP address (default: 0.0.0.0)")
    ap.add_argument("--port", type=int, default=8443, help="TCP listen port (default: 8443)")
    ap.add_argument("--token", default=os.environ.get("BRASLET_TOKEN", ""), help="Shared auth token (or BRASLET_TOKEN env)")
    ap.add_argument("--cert", default="cert.pem", help="TLS certificate path (auto-generated if missing)")
    ap.add_argument("--key", default="key.pem", help="TLS private key path (auto-generated if missing)")
    ap.add_argument("--no-tls", action="store_true", help="Disable TLS wrapper (local testing only)")
    ap.add_argument("--max-quic-kb", type=int, default=64, help="Max KB per QUIC Ignition flow (0 = unlimited, default: 64)")
    ap.add_argument("--max-quic-sec", type=float, default=15.0, help="Max lifetime per QUIC Ignition flow in sec (0 = unlimited)")
    ap.add_argument("--quic-ports", default="443", help="Allowed UDP target ports for QUIC Ignition (default: 443)")
    ap.add_argument("--disable-tcp-bridge", action="store_true", help="Disable TCP SNI bridge (QUIC-Braslet Ignition only)")
    ap.add_argument(
        "--tcp-ports",
        default="80,443,2053,2083,2087,2096,8443,9339",
        help="Allowed TCP target ports for bridge (default: 80,443,2053,2083,2087,2096,8443,9339)",
    )
    ap.add_argument("--allow-domains", default="", help="Optional comma-separated domain allowlist for TCP bridge")
    ap.add_argument("--max-conns", type=int, default=512, help="Global max concurrent connections (default: 512)")
    ap.add_argument("--max-conns-per-ip", type=int, default=64, help="Max concurrent connections per client IP (default: 64)")
    ap.add_argument("--print-uri", default="", metavar="PUBLIC_HOST", help="Print a quicbraslet://v1 subscription link for PUBLIC_HOST (with SPKI pin) and exit")
    ap.add_argument("--uri-name", default="My Server", help="Profile display name for --print-uri")
    ap.add_argument("--qr", action="store_true", help="Also print a scannable Unicode QR code alongside --print-uri")
    args = ap.parse_args()

    if not args.token or len(args.token) < 8:
        print("ERROR: Provide a strong --token (at least 8 chars) or set BRASLET_TOKEN.", file=sys.stderr)
        return 2

    if args.print_uri:
        import hashlib
        import urllib.parse
        pin_hex = ""
        if not args.no_tls:
            cert_path, _ = ensure_self_signed_cert(Path(args.cert), Path(args.key))
            try:
                from cryptography import x509 as _x509
                from cryptography.hazmat.primitives import serialization as _ser
                cert_obj = _x509.load_pem_x509_certificate(cert_path.read_bytes())
                spki = cert_obj.public_key().public_bytes(
                    _ser.Encoding.DER, _ser.PublicFormat.SubjectPublicKeyInfo
                )
                pin_hex = hashlib.sha256(spki).hexdigest()
            except Exception:
                pin_hex = ""
        pub_host = args.print_uri.strip()
        ep = pub_host if ":" in pub_host else f"{pub_host}:{args.port}"
        q_items = [("eu", ep), ("token", args.token.strip())]
        if args.uri_name.strip():
            q_items.append(("name", args.uri_name.strip()[:40]))
        q_items.append(("tls", "0" if args.no_tls else "1"))
        if pin_hex:
            q_items.append(("pin", pin_hex))
        uri = f"quicbraslet://v1?{urllib.parse.urlencode(q_items, quote_via=urllib.parse.quote)}"
        print(uri)
        if args.qr:
            try:
                sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
                from src.qr_code import encode_qr_matrix
                mat = encode_qr_matrix(uri)
                q = 2
                n = len(mat)
                grid = [[False] * (n + 2 * q) for _ in range(n + 2 * q)]
                for r in range(n):
                    for c in range(n):
                        grid[r + q][c + q] = mat[r][c]
                print()
                for r in range(0, len(grid), 2):
                    top = grid[r]
                    bot = grid[r + 1] if r + 1 < len(grid) else [False] * len(top)
                    line = []
                    for a, b in zip(top, bot):
                        # Inverted half-blocks on dark terminals: light module = white block, dark module = space
                        line.append(" " if (a and b) else ("▄" if a else ("▀" if b else "█")))
                    print("".join(line))
            except Exception as exc:
                print(f"(QR render skipped: {exc})", file=sys.stderr)
        return 0

    try:
        asyncio.run(run_server(args))
    except KeyboardInterrupt:
        log.info("Shutting down.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
