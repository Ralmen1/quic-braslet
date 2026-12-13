"""Cross-platform routing invariants, helper caps, VideoMeter & privacy scanner tests."""

from __future__ import annotations

import re
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from preflight import privacy
from preflight.live import VideoMeter
from server.helper_server import BrasletHelperServer, _UdpFlowProtocol
from src import config, engine, quic_proxy
from test_suite import _make_dns_query


class PreflightContractTests(unittest.TestCase):
    def test_cross_platform_domain_parity(self) -> None:
        kotlin = (ROOT / "android/app/src/main/java/com/quicbraslet/android/core/BrasletConfig.kt").read_text("utf-8")
        groups = {"SERVICE_" + k.upper(): values for k, values in config.SERVICE_DOMAIN_GROUPS.items()}
        groups.update(
            GAME_CDN_SKIP=engine.ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES,
            LOCAL_INFRA_SKIP=engine.LOCAL_INFRA_SKIP_SUFFIXES,
            DIRECT_PASSTHROUGH_SUFFIXES=engine.DIRECT_PASSTHROUGH_SUFFIXES,
            BRASLET_QUIC_SUFFIXES=engine.BRASLET_QUIC_SUFFIXES,
            RU_EXCLUDE_SUFFIXES=engine.RU_EXCLUDE_SUFFIXES,
        )
        for name, domains in groups.items():
            m = re.search(r"val\s+" + name + r"\s*=\s*listOf\((.*?)\)", kotlin, re.S)
            self.assertIsNotNone(m, f"Missing {name} in BrasletConfig.kt")
            kt_domains = re.findall(r'"([^"]+)"', m.group(1))
            self.assertEqual(sorted(domains), sorted(kt_domains), f"Domain mismatch between Python and Kotlin: {name}")

        for value in (config.PUBLIC_EU_ENDPOINT, config.PUBLIC_QUIC_TOKEN, *config.PUBLIC_EU_SPKI_PINS):
            self.assertIn(f'"{value}"', kotlin, "Built-in EU constant mismatch between Python and Kotlin")

    def test_youtube_online_invariants(self) -> None:
        # 1) Built-in EU must never force youtubei.googleapis.com or www.youtube.com via EU
        #    (otherwise YouTube assigns EU GGC 173.194.x.x which stalls from Russia).
        cfg = config.AppConfig(mode="online")
        pub_domains = cfg.active_public_ai_domains()
        self.assertNotIn("youtubei.googleapis.com", pub_domains)
        self.assertNotIn("www.youtube.com", pub_domains)
        self.assertNotIn("youtube.com", pub_domains)
        self.assertIn("chatgpt.com", pub_domains)
        self.assertIn("rutracker.org", pub_domains)
        # Built-in EU remains strictly read-only
        self.assertFalse(cfg.update_active_profile_services({"route_all_apps": True, "enable_chatgpt": False}))

        # 2) Android LocalSocks5Router keeps youtubei local-first, prefers phone public dstIp,
        #    and separates postHeaderMode (true for googlevideo) from pingPongEnabled (false).
        router_kt = (ROOT / "android/app/src/main/java/com/quicbraslet/android/vpn/LocalSocks5Router.kt").read_text("utf-8")
        self.assertIn('sni.equals("youtubei.googleapis.com", ignoreCase = true)', router_kt)
        self.assertIn("postHeaderMode = isVideo", router_kt)
        self.assertIn("pingPongEnabled = false", router_kt)
        self.assertIn("val targetIp = if (isPublicDstIp) dstIp", router_kt)

        # 3) Windows QuicBoosterProxy keeps post_header_mode=is_geo and ping_pong_enabled=False
        qp_src = (ROOT / "src/quic_proxy.py").read_text("utf-8")
        self.assertIn("post_header_mode=is_geo", qp_src)
        self.assertIn("ping_pong_enabled=False", qp_src)
        self.assertTrue(quic_proxy._match_suffix("rr1---sn-abc.googlevideo.com", quic_proxy.GEO_POST_HEADER_SUFFIXES))

        # 4) IPv6 TLS SNI parser & IPv6 RST+ACK packet synthesis work cleanly for cached IPv6 fallback
        import socket as _sock
        import struct as _struct
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from src import quic_core as _qc

        ch, _, _ = _qc.build_tls13_client_hello("www.youtube.com", b"\x01" * 8, X25519PrivateKey.generate())
        tls_rec = b"\x16\x03\x01" + _struct.pack("!H", len(ch)) + ch
        src6 = _sock.inet_pton(_sock.AF_INET6, "2001:db8::1")
        dst6 = _sock.inet_pton(_sock.AF_INET6, "2001:db8::2")
        tcp_hdr = _struct.pack("!HHIIBBHHH", 51234, 443, 1000, 2000, 5 << 4, 0x18, 65535, 0, 0)
        ip6_hdr = _struct.pack("!IHBB16s16s", 0x60000000, len(tcp_hdr) + len(tls_rec), 6, 64, src6, dst6)
        pkt6 = ip6_hdr + tcp_hdr + tls_rec
        parsed6 = engine.parse_ipv6_tcp_tls(pkt6)
        self.assertIsNotNone(parsed6)
        self.assertEqual(parsed6[4], "www.youtube.com")
        rst6 = engine.build_ipv6_tcp_rst_ack_packet(pkt6)
        self.assertIsNotNone(rst6)
        self.assertEqual(len(rst6), 60)
        self.assertEqual(rst6[6], 6)
        self.assertEqual(rst6[40 + 13], 0x14)  # RST+ACK

    def test_dns_bypass_all_modes(self) -> None:
        for mode in ("local", "eu", "all", "manual"):
            cfg = config.AppConfig(mode="local" if mode == "local" else "online")
            if mode in ("manual", "all"):
                profile = cfg.upsert_profile(
                    config.ServerProfile(
                        id="custom",
                        name="Custom",
                        eu_endpoint="helper.example.org:9443",
                        token=secrets.token_hex(16),
                        route_all_apps=(mode == "all"),
                        extra_tcp_domains=["chosen.example.org"],
                    )
                )
                self.assertTrue(cfg.select_profile(profile.id))
            router = engine.BrasletEngine(cfg)
            for host in (
                "printer.lan",
                "ya.ru",
                "sberbank.ru",
                "ozon.ru",
                "cdn.twitch.tv",
                "edge.steamcontent.com",
                "cdn.riotgames.com",
                "pool.ntp.org",
            ):
                self.assertFalse(engine.is_local_tcp_bypass(host), host)
                for qtype in (1, 28, 65):
                    self.assertIsNone(router._build_dns_reply_if_boosted(_make_dns_query(host, qtype)), f"{mode}:{host}:{qtype}")
            if mode in ("manual", "all"):
                for qtype in (1, 28, 65):
                    self.assertIsNone(
                        router._build_dns_reply_if_boosted(_make_dns_query("helper.example.org", qtype)),
                        f"helper loop in {mode}",
                    )
                self.assertTrue(router._should_use_tcp_only_dns("chosen.example.org"))
                self.assertEqual(mode == "all", router._should_use_tcp_only_dns("notchosen.example.org"))

    def test_helper_limits(self) -> None:
        helper = BrasletHelperServer(secrets.token_hex(16))
        self.assertEqual((helper.max_quic_bytes, helper.max_quic_sec), (65536, 15))
        self.assertFalse(helper.allow_private_targets)
        received: list[int] = []
        flow = _UdpFlowProtocol("check", lambda _, b: received.append(len(b)), helper.max_quic_bytes)
        flow.datagram_received(bytes(65536), ("", 0))
        flow.datagram_received(bytes(1), ("", 0))
        self.assertTrue(flow.closed)
        self.assertEqual(received, [65536])

    def test_video_meter_filters(self) -> None:
        meter = VideoMeter()
        base = {
            "url": "https://rr1---sn-test.googlevideo.com/videoplayback",
            "status": 206,
            "securityDetails": {"valid": True},
            "mimeType": "video/mp4",
            "remoteIPAddress": "83.174.196.208",
        }
        for patch in (
            {"mimeType": "audio/mp4"},
            {"status": 403},
            {"fromDiskCache": True},
            {"url": "https://googlevideo.com.invalid/videoplayback"},
            {},
        ):
            meter.response({"requestId": "1", "response": {**base, **patch}})
            meter.chunk({"requestId": "1", "encodedDataLength": 500})
        self.assertEqual(meter.received, 500)
        self.assertIn("83.174.196.208", meter.ggc_ips)
        meter.response({"requestId": "2", "response": {**base, "mimeType": "application/vnd.yt-ump"}})
        meter.chunk({"requestId": "2", "encodedDataLength": 200})
        self.assertEqual(meter.received, 700)
        meter.response({"requestId": "2", "response": {**base, "status": 403}})
        meter.chunk({"requestId": "2", "encodedDataLength": 200})
        self.assertEqual(meter.received, 700)
        self.assertEqual(meter.rejected, 2)

    def test_privacy_scanner_and_external_blocklist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bl = Path(tmp) / "blocklist.txt"
            bl.write_text("# operator local rules\nsynthblockbrand\nre:203\\.0\\.113\\.77\n", encoding="utf-8")
            extras = privacy.load_external_blocklist(bl)

            for sample in (
                "-----BEGIN " + "PRIVATE KEY-----",
                "ghp_" + "A" * 36,
                "+7" + " (999) 123-45-67",
                "C:\\" + "Users\\realperson\\secret.txt",
                "leak " + "synthblockbrand here",
                "ip 203.0.113.77 leaked",
            ):
                self.assertTrue(list(privacy.scan_bytes(sample.encode("utf-8"), extra_patterns=extras)), sample)
                self.assertTrue(list(privacy.scan_bytes(sample.encode("utf-16le"), binary=True, extra_patterns=extras)), sample)

            # Normal diagnostic logs with public IPs must NOT false-positive
            self.assertFalse(list(privacy.scan_bytes(b"[DIRECT] rr1.googlevideo.com (83.174.196.208)", extra_patterns=extras)))
            self.assertFalse(list(privacy.scan_bytes(b"C:\\Users\\yourname\\QuicBraslet", extra_patterns=extras)))

        # Real diagnostic IPs stay readable in redact_secrets while custom tokens are scrubbed
        clean = config.redact_secrets("AUTH mytok9999 target 83.174.196.208", ["mytok9999"])
        self.assertNotIn("mytok9999", clean)
        self.assertIn("83.174.196.208", clean)

    def test_apksigner_output_parser(self) -> None:
        from preflight.android import parse_signer_digests

        h = "a" * 64
        old_fmt = f"Signer #1 certificate SHA-256 digest: {h}\n"
        new_fmt = f"V2 Signer: certificate SHA-256 digest: {h}\nV3 Signer: certificate SHA-256 digest: {h}\n"
        self.assertEqual(parse_signer_digests(old_fmt), [h])
        self.assertEqual(parse_signer_digests(new_fmt), [h])

    def test_relay_auto_reconnect_after_server_eof(self) -> None:
        import socket
        import threading
        import time
        from src.relay_client import TokenRelayClient

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        accepted = 0

        def _serve() -> None:
            nonlocal accepted
            try:
                # Conn #1: accept auth, then immediately close (simulates 300s idle / NAT drop)
                c1, _ = srv.accept()
                accepted += 1
                c1.recv(256)
                c1.sendall(b"OK\n")
                c1.close()

                # Conn #2: accept reconnect auth and serve DNS query
                c2, _ = srv.accept()
                accepted += 1
                rf = c2.makefile("r", encoding="ascii", errors="ignore")
                rf.readline()
                c2.sendall(b"OK\n")
                for line in rf:
                    parts = line.strip().split(" ")
                    if parts and parts[0] == "D" and len(parts) == 3:
                        c2.sendall(f"DNS {parts[1]} 1.1.1.1\n".encode("ascii"))
                    elif parts and parts[0] == "Q":
                        break
                rf.close()
                c2.close()
            except OSError:
                pass

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            rc = TokenRelayClient("TEST", "127.0.0.1", port, "tok_reconnect_1234", use_tls=False)
            deadline = time.monotonic() + 3.0
            while rc.reconnect_count < 1 and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertGreaterEqual(rc.reconnect_count, 1)
            self.assertEqual(rc.resolve_host("example.com", timeout=2.0), "1.1.1.1")
            rc.close()
        finally:
            try:
                srv.close()
            except OSError:
                pass

    def test_telegram_personal_bridge_tier0(self) -> None:
        import socket
        import threading
        from src.tg_ws_bridge import TelegramWsServer

        # Mock upstream echo server returned by personal TCP_BRIDGE opener
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(2)
        echo_port = echo_srv.getsockname()[1]

        def _echo() -> None:
            try:
                c, _ = echo_srv.accept()
                data = c.recv(128)
                c.sendall(b"TGOK:" + data[:8])
                c.close()
            except OSError:
                pass

        threading.Thread(target=_echo, daemon=True).start()
        opened: list[tuple[str, int]] = []

        def _opener(ip: str, port: int):
            opened.append((ip, port))
            return socket.create_connection(("127.0.0.1", echo_port), timeout=2.0), "149.154.167.51"

        tg = TelegramWsServer(port=0, tcp_bridge_opener=_opener)
        tg.start()
        tg_port = tg._sock.getsockname()[1]
        try:
            cli = socket.create_connection(("127.0.0.1", tg_port), timeout=2.0)
            cli.settimeout(3.0)
            cli.sendall(b"ABCDEFGH" + b"\x00" * 56)
            resp = cli.recv(64)
            cli.close()
            self.assertEqual(resp, b"TGOK:ABCDEFGH")
            self.assertEqual(len(opened), 1)
            self.assertGreaterEqual(tg.tx_bytes, 64)
            self.assertGreaterEqual(tg.rx_bytes, len(resp))
        finally:
            tg.stop()
            try:
                echo_srv.close()
            except OSError:
                pass

    def test_per_host_loopback_ip_prevents_http2_and_http3_coalescing(self) -> None:
        import socket
        import struct
        from src import engine as eng
        from src.config import AppConfig, ServerProfile
        from src.quic_proxy import QuicBoosterProxy, QuicFlow
        from src.relay_client import TokenSniBridge

        def _dns_q(domain: str) -> bytes:
            labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
            return b"\x11\x22\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + struct.pack("!HH", 1, 1)

        # 1) GitHub wildcard-cert subdomains MUST get distinct 127.64.x.y IPs (prevents RFC 9113 coalescing onto collector.github.com)
        cfg = AppConfig(mode="online")
        prof = cfg.upsert_profile(ServerProfile(id="", name="Personal", eu_endpoint="my.example.net:9443", token="strong_token_99"))
        cfg.select_profile(prof.id)
        e = eng.BrasletEngine(cfg)
        gh_hosts = ["github.com", "collector.github.com", "alive.github.com", "api.github.com", "insights.github.com"]
        gh_ips = [socket.inet_ntoa(e._build_dns_reply_if_boosted(_dns_q(h))[-4:]) for h in gh_hosts]
        self.assertEqual(len(set(gh_ips)), len(gh_hosts), f"Subdomains collided on loopback IP: {dict(zip(gh_hosts, gh_ips))}")
        for ip in gh_ips:
            self.assertTrue(eng.is_tcp_only_loopback_ip(ip), f"Unexpected TCP loopback IP: {ip}")
        # Sticky: repeated queries for github.com return the exact same IP
        self.assertEqual(socket.inet_ntoa(e._build_dns_reply_if_boosted(_dns_q("github.com"))[-4:]), gh_ips[0])

        # 2) QUIC-Braslet wildcard subdomains MUST get distinct 127.32.x.y IPs (prevents HTTP/3 coalescing)
        cfg_pub = AppConfig(mode="online")
        e_pub = eng.BrasletEngine(cfg_pub)
        q_hosts = ["rr1---sn-a.googlevideo.com", "rr2---sn-b.googlevideo.com", "x.com", "pbs.twimg.com"]
        q_ips = [socket.inet_ntoa(e_pub._build_dns_reply_if_boosted(_dns_q(h))[-4:]) for h in q_hosts]
        self.assertEqual(len(set(q_ips)), len(q_hosts), f"QUIC hosts collided: {dict(zip(q_hosts, q_ips))}")
        for ip in q_ips:
            self.assertTrue(eng.is_quic_loopback_ip(ip), f"Unexpected QUIC loopback IP: {ip}")

        # 3) LRU eviction respects cert families: never reuses a *.github.com IP for another *.github.com subdomain
        alloc = eng.LoopbackIpAllocator(64, "127.0.0.4", max_ips=2)
        ip_gh = alloc.allocate("github.com")
        ip_other = alloc.allocate("example.org")
        ip_coll = alloc.allocate("collector.github.com")
        self.assertNotEqual(ip_coll, ip_gh, "LRU must not reuse github.com IP for collector.github.com")
        self.assertEqual(ip_coll, ip_other)

        # 4) Live dynamic loopback bind on TokenSniBridge + QuicBoosterProxy reply source-IP fidelity
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.64.99.1", 0))
        dyn_port = probe_sock.getsockname()[1]
        probe_sock.close()

        bridge = TokenSniBridge("127.64.99.1", "127.0.0.1", 1, "tok_dummy_1234", use_tls=False)
        bridge.start(ports=(dyn_port,))
        try:
            self.assertTrue(bridge.ensure_listen_ip("127.64.99.2"))
            self.assertTrue(bridge.ensure_listen_ip("127.64.99.3"))
            for target_ip in ("127.64.99.1", "127.64.99.2", "127.64.99.3"):
                c = socket.create_connection((target_ip, dyn_port), timeout=2.0)
                c.close()
        finally:
            bridge.stop()

        proxy = QuicBoosterProxy(listen_ip="127.32.99.1", listen_port=0, bind_ip="127.0.0.1", bind_if_index=0)
        try:
            self.assertTrue(proxy.ensure_listen_ip("127.32.99.2"))
            cli_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cli_udp.bind(("127.0.0.1", 0))
            cli_udp.settimeout(2.0)
            fl = QuicFlow(
                fid="f_multi",
                client_addr=cli_udp.getsockname(),
                sni="x.com",
                target_ip="1.1.1.1",
                target_port=443,
                relay=None,
                local_sock=proxy._listen_socks["127.32.99.2"],
                flow_key=("127.32.99.2", cli_udp.getsockname()),
            )
            proxy._on_relay_rx(fl, b"\x40hello-from-multi-ip")
            pkt, src = cli_udp.recvfrom(2048)
            cli_udp.close()
            self.assertEqual(pkt, b"\x40hello-from-multi-ip")
            self.assertEqual(src[0], "127.32.99.2")
            self.assertEqual(src[1], proxy.listen_port)
        finally:
            proxy.stop()


if __name__ == "__main__":
    unittest.main()
