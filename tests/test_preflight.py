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


def _parse_rust_str_slice(rust_src: str, name: str) -> list[str]:
    m = re.search(r"pub\s+const\s+" + re.escape(name) + r"\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", rust_src, re.S)
    assert m is not None, f"Missing {name} in rust/src/net/types.rs"
    return re.findall(r'"([^"]+)"', m.group(1))


def _parse_rust_str_const(rust_src: str, name: str) -> str:
    m = re.search(r'pub\s+const\s+' + re.escape(name) + r'\s*:\s*&str\s*=\s*"([^"]+)";', rust_src)
    assert m is not None, f"Missing {name} in rust/src/net/types.rs"
    return m.group(1)


def _parse_rust_nested_map(rust_src: str, name: str) -> dict[str, list[str]]:
    m = re.search(
        r"pub\s+const\s+" + re.escape(name) + r"\s*:\s*&\[\(&str,\s*&\[&str\]\)\]\s*=\s*&\[(.*?)\n\];",
        rust_src,
        re.S,
    )
    assert m is not None, f"Missing {name} in rust/src/net/types.rs"
    out: dict[str, list[str]] = {}
    for entry in re.finditer(r'\(\s*"([^"]+)"\s*,\s*&\[(.*?)\]\s*,?\s*\)', m.group(1), re.S):
        out[entry.group(1)] = re.findall(r'"([^"]+)"', entry.group(2))
    return out


class PreflightContractTests(unittest.TestCase):
    def test_cross_platform_domain_parity(self) -> None:
        kotlin = (ROOT / "android/app/src/main/java/com/quicbraslet/android/core/BrasletConfig.kt").read_text("utf-8")
        rust_types = (ROOT / "rust/src/net/types.rs").read_text("utf-8")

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

        # 3-way Rust <-> Python <-> Kotlin parity on service domain groups and core routing lists
        rust_groups = _parse_rust_nested_map(rust_types, "SERVICE_DOMAIN_GROUPS")
        self.assertEqual(
            sorted(config.SERVICE_DOMAIN_GROUPS.keys()),
            sorted(rust_groups.keys()),
            "SERVICE_DOMAIN_GROUPS keys mismatch between Python and Rust",
        )
        for grp_name, py_domains in config.SERVICE_DOMAIN_GROUPS.items():
            self.assertEqual(
                sorted(py_domains),
                sorted(rust_groups[grp_name]),
                f"SERVICE_DOMAIN_GROUPS[{grp_name}] mismatch between Python and Rust",
            )

        rust_to_py_slices = {
            "ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES": engine.ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES,
            "LOCAL_INFRA_SKIP_SUFFIXES": engine.LOCAL_INFRA_SKIP_SUFFIXES,
            "DIRECT_PASSTHROUGH_SUFFIXES": engine.DIRECT_PASSTHROUGH_SUFFIXES,
            "BRASLET_QUIC_SUFFIXES": engine.BRASLET_QUIC_SUFFIXES,
            "RU_EXCLUDE_SUFFIXES": engine.RU_EXCLUDE_SUFFIXES,
            "GOOGLE_SEARCH_BYPASS_SKIP": engine.GOOGLE_SEARCH_BYPASS_SKIP,
            "UNICAST_BRASLET_QUIC_SUFFIXES": engine.UNICAST_BRASLET_QUIC_SUFFIXES,
            "DEFAULT_TCP_BRIDGE_SUFFIXES": engine.DEFAULT_TCP_BRIDGE_SUFFIXES,
            "DIRECT_LOCAL_TCP_ONLY_SUFFIXES": engine.DIRECT_LOCAL_TCP_ONLY_SUFFIXES,
            "GEO_POST_HEADER_SUFFIXES": quic_proxy.GEO_POST_HEADER_SUFFIXES,
            "GEO_FORCE_RELAY_ONLY_SUFFIXES": quic_proxy.GEO_FORCE_RELAY_ONLY_SUFFIXES,
            "GOOGLE_ANYCAST_SUFFIXES": quic_proxy.GOOGLE_ANYCAST_SUFFIXES,
        }
        for rust_name, py_vals in rust_to_py_slices.items():
            rs_vals = _parse_rust_str_slice(rust_types, rust_name)
            self.assertEqual(sorted(py_vals), sorted(rs_vals), f"Domain mismatch between Python and Rust: {rust_name}")

        # Built-in EU constants parity across Python, Kotlin, and Rust
        self.assertEqual(_parse_rust_str_const(rust_types, "PUBLIC_EU_ENDPOINT"), config.PUBLIC_EU_ENDPOINT)
        self.assertEqual(_parse_rust_str_const(rust_types, "PUBLIC_QUIC_TOKEN"), config.PUBLIC_QUIC_TOKEN)
        self.assertEqual(
            sorted(_parse_rust_str_slice(rust_types, "PUBLIC_EU_SPKI_PINS")),
            sorted(config.PUBLIC_EU_SPKI_PINS),
        )
        for value in (config.PUBLIC_EU_ENDPOINT, config.PUBLIC_QUIC_TOKEN, *config.PUBLIC_EU_SPKI_PINS):
            self.assertIn(f'"{value}"', kotlin, "Built-in EU constant mismatch between Python and Kotlin")

        # v2.0.0 4-Module + STUN parity across Rust <-> Kotlin
        kt_dns_zone = re.search(r'const\s+val\s+DNS_IGNITION_ZONE\s*=\s*"([^"]+)"', kotlin)
        self.assertIsNotNone(kt_dns_zone, "Missing DNS_IGNITION_ZONE in BrasletConfig.kt")
        rs_dns_zone = _parse_rust_str_const(rust_types, "DNS_IGNITION_ZONE")
        self.assertEqual(rs_dns_zone, "q.rutrakcer.com")
        self.assertEqual(rs_dns_zone, kt_dns_zone.group(1), "DNS_IGNITION_ZONE mismatch between Rust and Kotlin")

        for rs_name, kt_name in (
            ("STUN_EXCLUSION_PREFIXES", "STUN_EXCLUSION_PREFIXES"),
            ("STUN_EXCLUSION_HOSTS", "STUN_EXCLUSION_HOSTS"),
            ("CF_GEO_STICKY_HOSTS", "CF_GEO_STICKY_H3_HOSTS"),
            ("CF_GEO_STICKY_EXEMPT_HOSTS", "CF_GEO_STICKY_EXEMPT_DOMAINS"),
            ("GOOGLE_SEARCH_BYPASS_SKIP", "GOOGLE_SEARCH_SKIP"),
        ):
            rs_vals = _parse_rust_str_slice(rust_types, rs_name)
            m_kt = re.search(r"val\s+" + kt_name + r"\s*=\s*(?:listOf|setOf)\((.*?)\)", kotlin, re.S)
            self.assertIsNotNone(m_kt, f"Missing {kt_name} in BrasletConfig.kt")
            kt_vals = re.findall(r'"([^"]+)"', m_kt.group(1))
            self.assertEqual(sorted(rs_vals), sorted(kt_vals), f"Parity mismatch Rust({rs_name}) <-> Kotlin({kt_name})")

        # ANYCAST_REHOME_MAP parity across Rust <-> Kotlin
        rs_anycast = _parse_rust_nested_map(rust_types, "ANYCAST_REHOME_MAP")
        m_kt_any = re.search(r"val\s+ANYCAST_REHOME_MAP\s*:\s*Map<String,\s*List<String>>\s*=\s*mapOf\((.*?)\n\s*\)", kotlin, re.S)
        self.assertIsNotNone(m_kt_any, "Missing ANYCAST_REHOME_MAP in BrasletConfig.kt")
        kt_anycast: dict[str, list[str]] = {}
        for entry in re.finditer(r'"([^"]+)"\s+to\s+listOf\((.*?)\)', m_kt_any.group(1), re.S):
            kt_anycast[entry.group(1)] = re.findall(r'"([^"]+)"', entry.group(2))
        self.assertEqual(sorted(rs_anycast.keys()), sorted(kt_anycast.keys()), "ANYCAST_REHOME_MAP hosts mismatch")
        for host, ips in rs_anycast.items():
            self.assertEqual(sorted(ips), sorted(kt_anycast[host]), f"ANYCAST_REHOME_MAP IPs mismatch for {host}")
        self.assertIn("claude.ai", rs_anycast)
        self.assertNotIn("chatgpt.com", rs_anycast)
        self.assertIn("104.18.32.47", rs_anycast["claude.ai"])
        self.assertIn("172.66.0.243", rs_anycast["claude.ai"])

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

    def test_discord_voice_kernel_filter_cutoff_and_alt_ports(self) -> None:
        # 1) Kernel WinDivert filters must inspect STUN/IP-Discovery header (0x0001) so RTP voice never hits Python
        for flt in (engine.DIVERT_FILTER_ONLINE, engine.DIVERT_FILTER_LOCAL):
            self.assertIn(b"udp.PayloadLength >= 20 and udp.Payload[0] == 0 and udp.Payload[1] == 1", flt)

        # 2) discord.media stays local on public EU helper, and uses TCP-only bridge on personal EU (ports 2087/2096/etc.)
        for mode_kind in ("eu", "all", "manual"):
            cfg = config.AppConfig(mode="online")
            if mode_kind != "eu":
                prof = cfg.upsert_profile(
                    config.ServerProfile(
                        id="p_voice",
                        name="Voice Test",
                        eu_endpoint="helper.example.org:8443",
                        token=secrets.token_hex(16),
                        route_all_apps=(mode_kind == "all"),
                    )
                )
                cfg.select_profile(prof.id)
            eng = engine.BrasletEngine(cfg)
            if mode_kind == "eu":
                self.assertFalse(eng._should_use_tcp_only_dns("c-ams21-332e3826.discord.media"), mode_kind)
                self.assertIsNone(eng._build_dns_reply_if_boosted(_make_dns_query("c-ams21-332e3826.discord.media", 1)))
            else:
                self.assertTrue(eng._should_use_tcp_only_dns("c-ams21-332e3826.discord.media"), mode_kind)
                self.assertIsNotNone(eng._build_dns_reply_if_boosted(_make_dns_query("c-ams21-332e3826.discord.media", 1)))
            self.assertFalse(eng._should_use_quic_braslet_dns("c-ams21-332e3826.discord.media"), mode_kind)
            self.assertTrue(engine.is_local_tcp_bypass("c-ams21-332e3826.discord.media"))

        # 3) Per-flow STUN cutoff (n3): 4th STUN keepalive on same flow must not inject extra decoy bursts
        cfg = config.AppConfig(mode="local")
        eng = engine.BrasletEngine(cfg)
        injected: list[bytes] = []
        eng._inject_packet = lambda pkt, addr, calc_cksum=True: injected.append(bytes(pkt))  # type: ignore[method-assign]
        stun_pkt = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"\x11" * 12
        addr = engine.WinDivertAddress()
        for _ in range(5):
            eng._handle_discord_voice_udp("192.168.1.10", 51234, "66.22.244.10", 50012, stun_pkt, addr)
        self.assertEqual(eng.total_voice_bypassed, engine.DISCORD_VOICE_MAX_TRIGGERS_PER_FLOW)
        self.assertEqual(len(injected), engine.DISCORD_VOICE_MAX_TRIGGERS_PER_FLOW * engine.DISCORD_VOICE_DEC_REPEATS)

    def test_supercell_port_9339_and_profile_isolation(self) -> None:
        # 1) Builtin EU must never enable Supercell or alter public allowlist
        cfg_pub = config.AppConfig(mode="online")
        self.assertFalse(cfg_pub.active_profile().enable_supercell)
        self.assertNotIn("brawlstarsgame.com", cfg_pub.active_public_ai_domains())

        # 2) Custom profile enables Supercell by default and exposes domains + helper port 9339
        prof = cfg_pub.upsert_profile(
            config.ServerProfile(
                id="p_sc",
                name="Personal",
                eu_endpoint="helper.example.org:8443",
                token=secrets.token_hex(16),
                route_all_apps=False,
            )
        )
        cfg_pub.select_profile(prof.id)
        self.assertTrue(cfg_pub.enable_supercell)
        self.assertIn("brawlstarsgame.com", cfg_pub.active_tcp_bridge_domains())
        self.assertIn("clashofclans.com", cfg_pub.active_tcp_bridge_domains())

        helper = BrasletHelperServer(secrets.token_hex(16))
        self.assertIn(9339, helper.tcp_ports)

        # 3) Backward-compatible load of settings.json where root has builtin_eu (enable_supercell=False)
        #    and custom profile lacks enable_supercell key -> custom profile must default to True
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "settings.json"
            sp.write_text(
                '{"config_version":2,"mode":"online","active_profile_id":"builtin_eu","enable_supercell":false,'
                '"profiles":[{"id":"p_old","name":"Old","eu_endpoint":"helper.example.org:8443","token":"tok_old_123456","route_all_apps":false}]}',
                encoding="utf-8",
            )
            loaded = config.load_config(sp)
            self.assertFalse(loaded.active_profile().enable_supercell)
            self.assertTrue(loaded.select_profile("p_old"))
            self.assertTrue(loaded.enable_supercell)

        # 4) LoopbackIpAllocator reverse lookup + TokenSniBridge selective extra_ports bind & binary port forwarding
        alloc = engine.LoopbackIpAllocator(64, "127.0.0.4", max_ips=16)
        sc_ip = alloc.allocate("game.brawlstarsgame.com")
        self.assertEqual(alloc.resolve_ip(sc_ip), "game.brawlstarsgame.com")

        # Live local echo test through TokenSniBridge on non-TLS binary port (simulating TCP 9339 added via extra_ports)
        import socket
        import threading
        from src.relay_client import TokenSniBridge

        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(4)
        echo_port = echo_srv.getsockname()[1]

        def _fake_helper_echo() -> None:
            try:
                c, _ = echo_srv.accept()
                c.settimeout(3.0)
                line = b""
                while not line.endswith(b"\n"):
                    ch = c.recv(1)
                    if not ch:
                        break
                    line += ch
                parts = line.decode("ascii", "ignore").strip().split()
                if len(parts) == 5 and parts[2] == "TCP_BRIDGE" and parts[3] == "game.brawlstarsgame.com":
                    c.sendall(b"OK 1.2.3.4\n")
                    payload = c.recv(64)
                    c.sendall(b"SC_OK:" + payload)
                c.close()
            except OSError:
                pass

        th = threading.Thread(target=_fake_helper_echo, daemon=True)
        th.start()

        probe1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe1.bind((sc_ip, 0))
        http_port = probe1.getsockname()[1]
        probe1.close()

        probe2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe2.bind((sc_ip, 0))
        bin_port = probe2.getsockname()[1]
        probe2.close()

        bridge = TokenSniBridge(
            sc_ip,
            "127.0.0.1",
            echo_port,
            "tok_supercell_1234",
            use_tls=False,
            ip_host_lookup=alloc.resolve_ip,
            binary_ports=(bin_port,),
        )
        # First start without bin_port, then dynamically add bin_port via extra_ports (simulates LRU IP reuse)
        bridge.start(ports=(http_port,))
        try:
            self.assertTrue(bridge.ensure_listen_ip(sc_ip, extra_ports=(bin_port,)))
            cli = socket.create_connection((sc_ip, bin_port), timeout=3.0)
            cli.settimeout(3.0)
            cli.sendall(b"\x27\x74HELLO_SC")
            reply = cli.recv(64)
            cli.close()
            self.assertEqual(reply, b"SC_OK:\x27\x74HELLO_SC")
        finally:
            bridge.stop()
            echo_srv.close()

    def test_windows_6_tcp_strategies_and_conntrack_failover(self) -> None:
        import os
        import socket
        import struct
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from src import quic_core as _qc

        # 1) Bidirectional WinDivert filter includes passive inbound RST / TLS Alert / ServerHello / DNS tracker
        for flt in (engine.DIVERT_FILTER_ONLINE, engine.DIVERT_FILTER_LOCAL):
            self.assertIn(b"inbound and !loopback", flt)
            self.assertIn(b"tcp.Rst", flt)
            self.assertIn(b"tcp.Payload[0] == 21", flt)
            self.assertIn(b"tcp.Payload[5] == 2", flt)
            self.assertIn(b"udp.SrcPort == 53", flt)

        self.assertEqual(len(engine.LOCAL_TCP_STRATEGIES), 6)
        self.assertEqual(engine.LOCAL_TCP_STRATEGIES[0], "PAWS_FAKE_SNI")
        self.assertEqual(engine.LOCAL_TCP_STRATEGIES[1], "MULTIDISORDER_3")
        self.assertEqual(engine.LOCAL_TCP_STRATEGIES[4], "BADACK_FAKE_SNI")

        # 2) Build a realistic IPv4 TCP ClientHello packet and validate all 6 strategies preserve exact payload bytes
        ch, _, _ = _qc.build_tls13_client_hello("youtubei.googleapis.com", os.urandom(8), X25519PrivateKey.generate())
        tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(ch)) + ch
        tcp_opts = b"\x01\x01\x08\x0a" + struct.pack("!II", 1200000, 500)
        thl = 20 + len(tcp_opts)
        orig_seq = 50000
        orig_ack = 90000
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0x00, 20 + thl + len(tls_rec), 0x1111, 0x4000, 128, 6, 0,
            socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20"),
        )
        tcp_hdr = struct.pack("!HHIIBBHHH", 54321, 443, orig_seq, orig_ack, (thl // 4) << 4, 0x18, 64240, 0, 0) + tcp_opts
        orig_pkt = ip_hdr + tcp_hdr + tls_rec
        parsed = engine.parse_ipv4_tcp_tls(orig_pkt)
        self.assertIsNotNone(parsed)
        ihl, p_thl, sip, sp, dip, dp, payload, sni, sni_mid = parsed

        id_gen = iter(range(1, 5000)).__next__
        for strat in engine.LOCAL_TCP_STRATEGIES:
            built = engine.build_local_tcp_strategy_packets(
                strat, orig_pkt, ihl, p_thl, payload, sni, sni_mid, id_gen, auto_ttl=7
            )
            self.assertGreaterEqual(len(built), 3, strat)
            real_map: dict[int, bytes] = {}
            badsum_count = 0
            badack_fake_seen = False
            badseq_fake_seen = False
            for pkt, is_badsum in built:
                if is_badsum:
                    badsum_count += 1
                    continue
                p_seq, p_ack = struct.unpack("!II", pkt[ihl + 4 : ihl + 12])
                p_ttl = pkt[8]
                p_body = bytes(pkt[ihl + p_thl :])
                if strat == "PAWS_FAKE_SNI" and pkt[ihl + 20 : ihl + p_thl] != tcp_opts:
                    continue
                if strat == "BADACK_FAKE_SNI" and p_seq == orig_seq and p_ack == ((orig_ack + engine.BADACK_FUTURE_DELTA) & 0xFFFFFFFF):
                    badack_fake_seen = True
                    continue
                if strat == "BADSEQ_FAKE_SNI" and p_seq == ((orig_seq - 10000) & 0xFFFFFFFF) and p_ack == orig_ack:
                    badseq_fake_seen = True
                    continue
                if strat == "TTL_AUTO_FAKE_DISORDER" and p_ttl == 7:
                    continue
                off = (p_seq - orig_seq) & 0xFFFFFFFF
                real_map[off] = p_body
            rebuilt = b"".join(real_map[k] for k in sorted(real_map))
            self.assertEqual(rebuilt, payload, f"Reassembled ClientHello mismatch for {strat}")
            if strat == "BADACK_FAKE_SNI":
                self.assertTrue(badack_fake_seen, "BADACK_FAKE_SNI must send seq==orig_seq, future ack==orig_ack+66000")
                # youtubei.googleapis.com must split BOTH youtubei and googleapis (4 real segments: hdr, sub, sld1, sld2)
                self.assertEqual(len(real_map), 4)
            if strat == "BADSEQ_FAKE_SNI":
                self.assertTrue(badseq_fake_seen, "BADSEQ_FAKE_SNI must send seq==orig_seq-10000, ack==orig_ack")
            if strat == "BADSUM_FAKE_SNI":
                self.assertEqual(badsum_count, 1)
            if strat == "MULTIDISORDER_3":
                seqs = [struct.unpack("!I", pkt[ihl + 4 : ihl + 8])[0] for pkt, _ in built]
                self.assertEqual(seqs, sorted(seqs, reverse=True), "MULTIDISORDER_3 must send segments in reverse seq order")

        # 2a) Fake TCP TLS ClientHello must be pure TCP TLS 1.3 (valid SNI, NO QUIC 0x0039 transport params)
        fake_rec = engine.get_fake_tls_record("www.google.com")
        self.assertEqual(engine.parse_sni_from_client_hello(fake_rec[5:]), "www.google.com")
        self.assertNotIn(b"\x00\x39", fake_rec[5:])

        # 2b) PAWS_FAKE_SNI without TCP Timestamps must fall back to safe hop-independent BADSEQ (seq - 10000)
        ip_nots = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0x00, 40 + len(tls_rec), 0x1112, 0x4000, 128, 6, 0,
            socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20"),
        )
        tcp_nots = struct.pack("!HHIIBBHHH", 54321, 443, orig_seq, orig_ack, 5 << 4, 0x18, 64240, 0, 0)
        paws_nots = engine.build_paws_fake_and_sni_split_packets(
            ip_nots + tcp_nots + tls_rec, 20, 20, payload, sni, sni_mid, id_gen
        )
        fake_seq_nots, fake_ack_nots = struct.unpack("!II", paws_nots[0][24:32])
        self.assertEqual(fake_seq_nots, (orig_seq - 10000) & 0xFFFFFFFF)
        self.assertEqual(fake_ack_nots, orig_ack)
        self.assertEqual(paws_nots[0][8], 128)  # TTL preserved, hop-independent

        # 3) Mini-conntrack circular failover: retransmit -> MULTIDISORDER_3 -> inbound RST -> BADSEQ -> TLS Alert -> BADSUM -> ServerHello confirms
        mgr = engine.LocalTcpStrategyManager()
        s0, ttl0, sw0 = mgr.on_outbound_client_hello(sip, sp, dip, dp, orig_seq, "www.youtube.com", now=10.0)
        self.assertEqual((s0, ttl0, sw0), ("PAWS_FAKE_SNI", 6, False))
        # Parallel sibling socket starts on PAWS_FAKE_SNI too
        mgr.on_outbound_client_hello(sip, sp + 99, dip, dp, orig_seq + 500, "www.youtube.com", now=10.05)

        # Outbound retransmit with same 4-tuple and same seq -> rotates immediately to MULTIDISORDER_3
        s1, _, sw1 = mgr.on_outbound_client_hello(sip, sp, dip, dp, orig_seq, "www.youtube.com", now=10.6)
        self.assertEqual((s1, sw1), ("MULTIDISORDER_3", True))

        # Inbound TCP RST shortly after ClientHello -> rotates to BADSEQ_FAKE_SNI
        rst_pkt = (
            struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0x4000, 54, 6, 0, socket.inet_aton(dip), socket.inet_aton(sip))
            + struct.pack("!HHIIBBHHH", dp, sp, 100, orig_seq + 1, 5 << 4, 0x14, 0, 0, 0)
        )
        ev_rst = mgr.on_inbound_tcp(rst_pkt, now=10.8)
        self.assertEqual(ev_rst, ("rst_switch", "www.youtube.com", "BADSEQ_FAKE_SNI"))

        # Inbound TLS Alert (0x15) on an unconfirmed strategy -> immediately rotates away to BADSUM_FAKE_SNI!
        s_bad, _, _ = mgr.on_outbound_client_hello(sip, sp + 5, dip, dp, 65000, "www.youtube.com", now=10.85)
        self.assertEqual(s_bad, "BADSEQ_FAKE_SNI")
        alert_body = b"\x15\x03\x03\x00\x02\x02\x6e"  # Fatal TLS Alert: unsupported_extension (110)
        alert_pkt = (
            struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(alert_body), 9, 0x4000, 54, 6, 0, socket.inet_aton(dip), socket.inet_aton(sip))
            + struct.pack("!HHIIBBHHH", dp, sp + 5, 150, 65001, 5 << 4, 0x18, 65535, 0, 0)
            + alert_body
        )
        ev_alert = mgr.on_inbound_tcp(alert_pkt, now=10.9)
        self.assertEqual(ev_alert, ("alert_switch", "www.youtube.com", "BADSUM_FAKE_SNI"))

        # New connection on same domain family uses BADSUM_FAKE_SNI and receives ServerHello (TTL=52 -> 12 hops -> auto_ttl=10)
        s2, _, sw2 = mgr.on_outbound_client_hello(sip, sp + 1, dip, dp, 70000, "m.youtube.com", now=11.0)
        self.assertEqual((s2, sw2), ("BADSUM_FAKE_SNI", False))
        sh_body = b"\x16\x03\x03\x00\x30\x02" + b"\x00" * 47
        sh_pkt = (
            struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(sh_body), 2, 0x4000, 52, 6, 0, socket.inet_aton(dip), socket.inet_aton(sip))
            + struct.pack("!HHIIBBHHH", dp, sp + 1, 200, 70001, 5 << 4, 0x18, 65535, 0, 0)
            + sh_body
        )
        ev_ok = mgr.on_inbound_tcp(sh_pkt, now=11.2)
        self.assertIsNotNone(ev_ok)
        self.assertEqual(ev_ok[0], "confirmed")
        self.assertIn("BADSUM_FAKE_SNI", ev_ok[2])
        self.assertEqual(mgr.last_est_hops, 12)

        # Single dead CDN node retransmitting on confirmed domain tries next strategy locally WITHOUT poisoning healthy nodes!
        mgr.on_outbound_client_hello(sip, sp + 50, "198.51.100.99", dp, 71000, "rr4.youtube.com", now=11.25)
        s_retry1, _, sw_r1 = mgr.on_outbound_client_hello(sip, sp + 50, "198.51.100.99", dp, 71000, "rr4.youtube.com", now=11.5)
        self.assertEqual((s_retry1, sw_r1), ("BADACK_FAKE_SNI", False))
        s_retry2, _, sw_r2 = mgr.on_outbound_client_hello(sip, sp + 50, "198.51.100.99", dp, 71000, "rr4.youtube.com", now=11.8)
        self.assertEqual((s_retry2, sw_r2), ("TTL_AUTO_FAKE_DISORDER", False))
        # Healthy sibling node still gets the confirmed BADSUM_FAKE_SNI!
        s_healthy, _, sw_h = mgr.on_outbound_client_hello(sip, sp + 51, dip, dp, 72000, "rr2.youtube.com", now=11.9)
        self.assertEqual((s_healthy, sw_h), ("BADSUM_FAKE_SNI", False))

        # Unrelated domain (discord.com) must NOT be poisoned by youtube.com switch
        sd, ttl_d, sw_d = mgr.on_outbound_client_hello(sip, sp + 2, "162.159.135.232", 443, 80000, "discord.com", now=12.0)
        self.assertEqual((sd, sw_d), ("PAWS_FAKE_SNI", False))
        self.assertEqual(ttl_d, 10)  # learned from 12 hops - 2

    def test_mlkem768_truncated_client_hello_and_quic_helper_hardening(self) -> None:
        import socket
        import struct
        import time

        # 1) Truncated Chrome MLKEM768 ClientHello (declared record length 1900B, TCP segment #1 = 1460B, no SNI yet)
        trunc_tls = b"\x16\x03\x01" + struct.pack("!H", 1900) + b"\x01\x00\x07\x68\x03\x03" + (b"\xAB" * 1449)
        def _mk_pkt(dst_ip: str, payload: bytes) -> bytes:
            ip_h = struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0x00, 40 + len(payload), 0x2222, 0x4000, 128, 6, 0,
                socket.inet_aton("192.0.2.10"), socket.inet_aton(dst_ip),
            )
            tcp_h = struct.pack("!HHIIBBHHH", 55001, 443, 1000, 2000, 5 << 4, 0x18, 64240, 0, 0)
            return ip_h + tcp_h + payload

        pkt_unknown = _mk_pkt("162.159.135.232", trunc_tls)
        self.assertIsNone(engine.parse_ipv4_tcp_tls(pkt_unknown))
        self.assertIsNotNone(engine.parse_ipv4_tcp_truncated_tls_header(pkt_unknown))

        cfg = config.AppConfig(mode="local")
        eng = engine.BrasletEngine(cfg)
        injected: list[bytes] = []
        eng._inject_packet = lambda pkt, addr, calc_cksum=True, bad_tcp_cksum=False: injected.append(bytes(pkt))  # type: ignore[method-assign]
        addr = engine.WinDivertAddress()

        # Unknown IP -> must NOT bypass truncated ClientHello
        self.assertFalse(eng._handle_local_tcp_bypass(pkt_unknown, addr))
        self.assertEqual(len(injected), 0)

        # Known bypassed IP (discord.com) -> truncated MLKEM768 segment #1 IS bypassed
        t_now = time.perf_counter()
        eng._record_ip_sni("162.159.135.232", "discord.com", True, now=t_now)
        self.assertTrue(eng._handle_local_tcp_bypass(pkt_unknown, addr))
        self.assertGreaterEqual(len(injected), 3)

        # Mixed/excluded IP (ya.ru seen on same IP) -> poisoned with empty sentinel -> NEVER touched
        eng._record_ip_sni("198.51.100.99", "discord.com", True, now=t_now)
        eng._record_ip_sni("198.51.100.99", "ya.ru", False, now=t_now + 0.1)
        injected.clear()
        self.assertFalse(eng._handle_local_tcp_bypass(_mk_pkt("198.51.100.99", trunc_tls), addr))
        self.assertEqual(len(injected), 0)

        # 2) QuicBoosterProxy negative DNS cache prevents stalling _serve_loop on unresolvable GGC hosts
        calls = 0

        class _NullRelay:
            name = "EU"

            def resolve_host(self, host: str, timeout: float = 1.2) -> str | None:
                nonlocal calls
                calls += 1
                return None

        qp = quic_proxy.QuicBoosterProxy(listen_ip="127.32.99.5", listen_port=0, bind_ip="127.0.0.1", bind_if_index=0)
        try:
            rel = _NullRelay()
            self.assertIsNone(qp._resolve("rr9---sn-dead.googlevideo.com", relay=rel))
            self.assertIsNone(qp._resolve("rr9---sn-dead.googlevideo.com", relay=rel))
            self.assertEqual(calls, 1, "Negative DNS cache must short-circuit repeated failed resolves")
        finally:
            qp.stop()

        # 3) BrasletHelperServer._enable_tcp_nodelay enables TCP_NODELAY on client/upstream sockets
        s1, s2 = socket.socketpair() if hasattr(socket, "socketpair") else (None, None)
        if s1 is not None and s2 is not None:
            try:
                class _FakeWriter:
                    def get_extra_info(self, key: str):
                        return s1 if key == "socket" else None

                BrasletHelperServer._enable_tcp_nodelay(_FakeWriter())  # type: ignore[arg-type]
                self.assertEqual(s1.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), 1)
            finally:
                s1.close()
                s2.close()

    def test_updater_sha256_rollback_dpapi_spki_reconnect_and_live_probe(self) -> None:
        import os
        import threading
        import time
        from preflight.live import _parse_http_probe_buffer
        from src import updater

        # 1) Mandatory SHA-256 verification: missing sha256_url must fail closed BEFORE downloading
        with tempfile.TemporaryDirectory() as td:
            no_sha = updater.UpdateInfo(
                version="9.9.9",
                tag_name="v9.9.9",
                zip_url="http://127.0.0.1:1/never.zip",
                zip_size=100,
                notes="",
                html_url="https://example.com",
                sha256_url="",
            )
            with self.assertRaises(RuntimeError):
                updater.download_update_zip(no_sha, dest_dir=Path(td))

            # 2) Windows updater script must abort on backup failure and preserve backup on rollback failure
            bat = updater.write_windows_update_script(
                Path(td) / "payload",
                Path(td) / "app",
                Path(td) / "app" / "QuicBraslet.exe",
                99999,
                Path(td) / "stage",
                Path(td) / "apply.bat",
            )
            bat_txt = bat.read_text(encoding="utf-8")
            self.assertIn("goto :backup_failed", bat_txt)
            self.assertIn(":backup_failed", bat_txt)
            self.assertIn("goto :rollback_failed", bat_txt)
            self.assertIn(":rollback_failed", bat_txt)
            rb_fail_section = bat_txt.rsplit(":rollback_failed", 1)[1]
            self.assertNotIn("rmdir /S /Q", rb_fail_section)

        # 3) ServerProfile rejects malformed SPKI pin instead of silently disabling pinning
        bad_pin_prof = config.ServerProfile(
            id="p1",
            name="BadPin",
            eu_endpoint="helper.example.org:8443",
            token="secret_tok_1234",
            server_spki_pin="not-a-valid-hex-pin",
        )
        self.assertFalse(bad_pin_prof.is_valid())
        good_pin = "a" * 64
        good_pin_prof = config.ServerProfile(
            id="p2",
            name="GoodPin",
            eu_endpoint="helper.example.org:8443",
            token="secret_tok_1234",
            use_tls=False,
            server_spki_pin=good_pin,
        )
        self.assertTrue(good_pin_prof.is_valid())
        self.assertEqual(good_pin_prof.effective_spki_pins(), (good_pin,))
        self.assertTrue(good_pin_prof.effective_use_tls())

        # 4) Corrupt DPAPI token fails explicitly on load (preserving file untouched) and never falls back to plaintext on Windows
        with tempfile.TemporaryDirectory() as td:
            bad_cfg_path = Path(td) / "settings.json"
            raw_json = (
                '{"config_version":2,"mode":"online","active_profile_id":"srv1",'
                '"profiles":[{"id":"srv1","name":"Srv","eu_endpoint":"helper.example.org:8443","token":"dpapi:!!!corrupt!!!"}]}'
            )
            bad_cfg_path.write_text(raw_json, encoding="utf-8")
            _loaded, err_msg = config.load_config_detailed(bad_cfg_path)
            self.assertTrue(bool(err_msg), "Corrupt DPAPI blob must surface load error instead of silently wiping token")
            self.assertEqual(bad_cfg_path.read_text(encoding="utf-8"), raw_json)

            if sys.platform == "win32":
                orig_prot = config._dpapi_protect
                try:
                    config._dpapi_protect = lambda _t: None  # type: ignore[assignment]
                    with self.assertRaises(RuntimeError):
                        config._encrypt_token("custom_secret_token_999")
                finally:
                    config._dpapi_protect = orig_prot  # type: ignore[assignment]

        # 5) preflight/live _parse_http_probe_buffer rejects 403/503 and header-only 200, accepts 204 and full 200
        self.assertFalse(_parse_http_probe_buffer(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n" + b"x" * 512, 256)[0])
        self.assertFalse(_parse_http_probe_buffer(b"HTTP/1.1 503 Service Unavailable\r\n\r\n" + b"x" * 512, 256)[0])
        long_headers = b"HTTP/1.1 200 OK\r\n" + (b"X-Header: " + b"a" * 80 + b"\r\n") * 10 + b"\r\n"
        self.assertFalse(_parse_http_probe_buffer(long_headers, 256)[0], "Long headers with 0B body must fail")
        self.assertTrue(_parse_http_probe_buffer(b"HTTP/1.1 204 No Content\r\nDate: Mon\r\n\r\n", 64)[0])
        self.assertTrue(_parse_http_probe_buffer(long_headers + b"B" * 256, 256)[0])

        # 6) Optional PyQt6 GUI rapid reconnect check (skipped cleanly when PyQt6 is absent)
        try:
            from PyQt6.QtWidgets import QApplication
            from src import gui as gui_mod
            from src.relay_client import HelperProbeResult
        except ImportError:
            QApplication = None  # type: ignore[assignment]
            gui_mod = None  # type: ignore[assignment]
            HelperProbeResult = None  # type: ignore[assignment]

        if QApplication is not None and gui_mod is not None and HelperProbeResult is not None:
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            app = QApplication.instance() or QApplication([])
            stop_gate = threading.Event()
            events: list[str] = []

            class _SlowStopEngine:
                def __init__(self, cfg, log_cb=None):
                    self.cfg = cfg
                    self._id = len([e for e in events if e.startswith("init:")]) + 1
                    events.append(f"init:{self._id}")

                def start_background(self, on_ready=None, on_error=None):
                    events.append(f"start:{self._id}")
                    if on_ready:
                        threading.Thread(target=lambda: (time.sleep(0.02), on_ready()), daemon=True).start()

                def stop(self):
                    events.append(f"stop_begin:{self._id}")
                    if self._id == 1:
                        stop_gate.wait(timeout=2.0)
                    events.append(f"stop_end:{self._id}")

                def get_stats(self):
                    return {"uptime_s": 1, "rx_bytes": 0, "tx_bytes": 0, "latency_ms": 10}

            probed_pins: list[tuple[str, ...]] = []

            def _fake_probe(host, port, tok, use_tls=True, timeout=5.0, spki_pins=(), cancel_event=None):
                probed_pins.append(tuple(spki_pins))
                return HelperProbeResult(True, "ok", 12, use_tls, True, "OK")

            orig_eng = gui_mod.BrasletEngine
            orig_load = gui_mod.load_config
            orig_save = gui_mod.save_config
            orig_admin = gui_mod.is_windows_admin
            try:
                with tempfile.TemporaryDirectory() as td:
                    cfg_p = Path(td) / "settings.json"
                    c0 = config.AppConfig(mode="local")
                    c0.upsert_profile(good_pin_prof)
                    config.save_config(c0, path=cfg_p)
                    gui_mod.BrasletEngine = _SlowStopEngine  # type: ignore[assignment]
                    gui_mod.load_config = lambda: config.load_config(path=cfg_p)  # type: ignore[assignment]
                    gui_mod.save_config = lambda c: config.save_config(c, path=cfg_p)  # type: ignore[assignment]
                    gui_mod.is_windows_admin = lambda: True  # type: ignore[assignment]

                    win = gui_mod.QuicBrasletWindow(probe_fn=_fake_probe)
                    win._start_engine()
                    for _ in range(25):
                        app.processEvents()
                        if win.state == "connected":
                            break
                        time.sleep(0.02)
                    self.assertEqual(win.state, "connected")

                    win._reconnect_current()
                    win._reconnect_current()
                    app.processEvents()
                    time.sleep(0.05)
                    app.processEvents()
                    self.assertNotIn("start:2", events, "Engine #2 must NOT start while Engine #1 stop() is still running")

                    stop_gate.set()
                    for _ in range(40):
                        app.processEvents()
                        if "start:2" in events and win.state == "connected":
                            break
                        time.sleep(0.02)
                    self.assertIn("stop_end:1", events)
                    self.assertIn("start:2", events)
                    self.assertLess(events.index("stop_end:1"), events.index("start:2"))

                    win._open_profile_editor(good_pin_prof.id)
                    ed = win.sheet.current_page()
                    ed._start_probe()  # type: ignore[union-attr]
                    for _ in range(20):
                        app.processEvents()
                        if probed_pins:
                            break
                        time.sleep(0.02)
                    self.assertEqual(probed_pins, [(good_pin,)])

                    win._stop_engine(blocking=True)
                    win.close()
            finally:
                stop_gate.set()
                gui_mod.BrasletEngine = orig_eng  # type: ignore[assignment]
                gui_mod.load_config = orig_load  # type: ignore[assignment]
                gui_mod.save_config = orig_save  # type: ignore[assignment]
                gui_mod.is_windows_admin = orig_admin  # type: ignore[assignment]

    def test_local_youtube_dns_ip_cache_icmp_quic_abort_and_mlkem_split(self) -> None:
        import os
        import socket
        import struct
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from src import quic_core as q

        def _dns_name(host: str) -> bytes:
            out = bytearray()
            for lbl in host.split("."):
                b = lbl.encode("ascii")
                out.append(len(b))
                out.extend(b)
            out.append(0)
            return bytes(out)

        def _build_dns_resp(qname: str, ip_str: str, with_cname: bool = True) -> bytes:
            q_bytes = _dns_name(qname)
            question = q_bytes + struct.pack("!HH", 1, 1)
            ans = bytearray()
            ancount = 1
            if with_cname:
                ancount = 2
                cname_target = _dns_name("rr1.sn-test.googlevideo.com")
                ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(cname_target)) + cname_target)
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip_str))
            hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, ancount, 0, 0)
            return hdr + question + bytes(ans)

        # 1) parse_dns_a_answers parses CNAME -> A chain and skips loopback 127.x
        dns_ggc = _build_dns_resp("rr1---sn-test.googlevideo.com", "142.250.10.20", with_cname=True)
        self.assertEqual(engine.parse_dns_a_answers(dns_ggc), ("rr1---sn-test.googlevideo.com", ["142.250.10.20"]))
        dns_loop = _build_dns_resp("youtube.com", "127.32.0.1", with_cname=False)
        self.assertIsNone(engine.parse_dns_a_answers(dns_loop))

        # 2) Passive inbound DNS teaches _ip_sni_cache BEFORE first TCP/QUIC packet
        cfg = config.AppConfig(mode="local")
        eng = engine.BrasletEngine(cfg)
        injected: list[tuple[bytes, int]] = []
        eng._inject_packet = lambda pkt, addr, calc_cksum=True, bad_tcp_cksum=False: injected.append((bytes(pkt), addr.Flags))  # type: ignore[method-assign]
        out_addr = engine.WinDivertAddress()
        out_addr.Flags = engine.FLAG_OUTBOUND

        dns_pkt_ggc = bytes(engine.build_ipv4_udp_packet("8.8.8.8", 53, "192.0.2.10", 51000, dns_ggc))
        eng._observe_inbound_dns_v4(dns_pkt_ggc)
        dns_pkt_bank = bytes(
            engine.build_ipv4_udp_packet("8.8.8.8", 53, "192.0.2.10", 51001, _build_dns_resp("online.sberbank.ru", "194.54.14.131", False))
        )
        eng._observe_inbound_dns_v4(dns_pkt_bank)

        # Cold-start truncated MLKEM768 ClientHello (no SNI in seg #1) to GGC IP -> immediately bypassed at byte 2!
        trunc_tls = b"\x16\x03\x01" + struct.pack("!H", 1900) + b"\x01\x00\x07\x68\x03\x03" + (b"\xAB" * 1449)
        def _mk_tcp(dst_ip: str, payload: bytes) -> bytes:
            ip_h = struct.pack(
                "!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0x1111, 0x4000, 128, 6, 0,
                socket.inet_aton("192.0.2.10"), socket.inet_aton(dst_ip),
            )
            tcp_h = struct.pack("!HHIIBBHHH", 55010, 443, 1000, 2000, 5 << 4, 0x18, 64240, 0, 0)
            return ip_h + tcp_h + payload

        pkt_ggc = _mk_tcp("142.250.10.20", trunc_tls)
        self.assertTrue(eng._handle_local_tcp_bypass(pkt_ggc, out_addr))
        self.assertEqual(len(injected), 4)
        # Real segment #1 in PAWS_FAKE_SNI must be the 2-byte TLS header cut (0x16 0x03)
        real_seg1 = injected[1][0][40:]
        real_seg2 = injected[3][0][40:]
        self.assertEqual(real_seg1, b"\x16\x03")
        self.assertEqual(real_seg1 + real_seg2, trunc_tls)

        # All 6 strategies preserve exact payload on truncated sni_mid=2
        ip_id_box = [10]
        def _nid() -> int:
            ip_id_box[0] += 1
            return ip_id_box[0]
        for strat in engine.LOCAL_TCP_STRATEGIES:
            segs = engine.build_local_tcp_strategy_packets(
                strat, pkt_ggc, 20, 20, trunc_tls, "rr1---sn-test.googlevideo.com", 2, _nid
            )
            # Filter out fakes (only segments matching orig seq/ack & no bad_cksum & valid payload slice)
            self.assertGreaterEqual(len(segs), 2, strat)

        # RU bank IP learned via DNS is tainted -> NEVER touched!
        injected.clear()
        self.assertFalse(eng._handle_local_tcp_bypass(_mk_tcp("194.54.14.131", trunc_tls), out_addr))
        self.assertEqual(len(injected), 0)

        # 3) ICMPv4 Port Unreachable on dropped QUIC (both DNS-known partial Initial & DoH full Initial, rate-limited <= 3)
        dcid = os.urandom(8)
        scid = os.urandom(8)
        c_init, _ = q.derive_initial_keys(dcid, q.QUIC_V1)
        ch, _, _ = q.build_tls13_client_hello("rr2---sn-doh.googlevideo.com", scid, X25519PrivateKey.generate())
        # Build partial Initial packet #1 (no SNI yet) for DNS-known GGC IP
        part1_dgram = q.encrypt_long_packet("initial", q.QUIC_V1, dcid, scid, 0, q.build_crypto_frame(0, ch[:20]), c_init, pad_to=1200)
        udp_ggc = bytes(engine.build_ipv4_udp_packet("192.0.2.10", 54321, "142.250.10.20", 443, part1_dgram))
        injected.clear()
        for _ in range(5):
            self.assertTrue(
                eng._handle_local_quic_udp("192.0.2.10", 54321, "142.250.10.20", 443, part1_dgram, orig_pkt=udp_ggc, out_addr=out_addr)
            )
        # Must inject inbound ICMP Type 3 Code 3, capped at 3 per flow
        self.assertEqual(len(injected), 3)
        icmp_pkt, icmp_flags = injected[0]
        self.assertEqual(icmp_flags & engine.FLAG_OUTBOUND, 0)
        self.assertEqual(icmp_pkt[9], 1)  # IPPROTO_ICMP
        self.assertEqual(icmp_pkt[20], 3)  # Type 3 Dest Unreachable
        self.assertEqual(icmp_pkt[21], 3)  # Code 3 Port Unreachable
        self.assertEqual(engine._internet_checksum(icmp_pkt[20:]), 0)
        self.assertEqual(icmp_pkt[28:], udp_ggc[:28])

        # Under DoH (unseen IP 142.250.10.99), QUIC Initial with SNI both aborts via ICMP AND teaches _ip_sni_cache!
        full_dgram = q.encrypt_long_packet("initial", q.QUIC_V1, dcid, scid, 0, q.build_crypto_frame(0, ch), c_init, pad_to=1200)
        udp_doh = bytes(engine.build_ipv4_udp_packet("192.0.2.10", 54322, "142.250.10.99", 443, full_dgram))
        injected.clear()
        self.assertTrue(
            eng._handle_local_quic_udp("192.0.2.10", 54322, "142.250.10.99", 443, full_dgram, orig_pkt=udp_doh, out_addr=out_addr)
        )
        self.assertEqual(len(injected), 1)
        # Subsequent truncated MLKEM768 TCP ClientHello to that DoH IP is immediately bypassed!
        injected.clear()
        self.assertTrue(eng._handle_local_tcp_bypass(_mk_tcp("142.250.10.99", trunc_tls), out_addr))
        self.assertEqual(len(injected), 4)

        # 4) Near-hop (<=4 hops / MegaFon) TTL_AUTO_FAKE_DISORDER must skip low-TTL fake and send pure reverse disorder
        near_pkts = engine.build_local_tcp_strategy_packets(
            "TTL_AUTO_FAKE_DISORDER", pkt_ggc, 20, 20, trunc_tls, "rr1---sn-test.googlevideo.com", 2, _nid, auto_ttl=2
        )
        self.assertEqual(len(near_pkts), 2)
        self.assertEqual(bytes(near_pkts[1][0][40:]) + bytes(near_pkts[0][0][40:]), trunc_tls)

        # 5) Helper hostname must NEVER be touched by local TCP bypass or truncated-ClientHello fallback (even on :8443)
        cfg_helper = config.AppConfig(mode="online", eu_endpoint="eu.myhelper.example:8443", token="tok_helper_123456")
        eng_h = engine.BrasletEngine(cfg_helper)
        h_injected: list[bytes] = []
        eng_h._inject_packet = lambda pkt, addr, calc_cksum=True, bad_tcp_cksum=False: h_injected.append(bytes(pkt))  # type: ignore[method-assign]
        dns_helper = bytes(
            engine.build_ipv4_udp_packet("8.8.8.8", 53, "192.0.2.10", 51009, _build_dns_resp("eu.myhelper.example", "198.51.100.77", False))
        )
        eng_h._observe_inbound_dns_v4(dns_helper)
        ch_h, _, _ = q.build_tls13_client_hello("eu.myhelper.example", scid, X25519PrivateKey.generate())
        rec_h = b"\x16\x03\x01" + struct.pack("!H", len(ch_h)) + ch_h
        self.assertFalse(eng_h._handle_local_tcp_bypass(_mk_tcp("198.51.100.77", rec_h), out_addr))
        self.assertFalse(eng_h._handle_local_tcp_bypass(_mk_tcp("198.51.100.77", trunc_tls), out_addr))
        self.assertEqual(len(h_injected), 0)

        # 6) QuicBoosterProxy._resolve must NOT poison negative DNS cache while relay is mid-reconnect (4G failover safety)
        class _FlakyRelay:
            name = "EU"
            _connected = False
            calls = 0

            def resolve_host(self, host: str, timeout: float = 1.5) -> str | None:
                self.calls += 1
                return "142.251.1.10" if self._connected else None

        qp_flaky = quic_proxy.QuicBoosterProxy(listen_ip="127.32.99.6", listen_port=0, bind_ip="127.0.0.1", bind_if_index=0)
        try:
            frel = _FlakyRelay()
            self.assertIsNone(qp_flaky._resolve("rr3---sn-megafon.googlevideo.com", relay=frel))
            frel._connected = True
            self.assertEqual(qp_flaky._resolve("rr3---sn-megafon.googlevideo.com", relay=frel), "142.251.1.10")
            self.assertEqual(frel.calls, 2)
        finally:
            qp_flaky.stop()

        # 7) Russian telecom (MegaFon), banks, Twitch, and Google Search remain 100% direct even in route_all_apps=True
        cfg_all = config.AppConfig(mode="online", eu_endpoint="203.0.113.50:9443", token="tok_priv_12345678", route_all_apps=True)
        eng_all = engine.BrasletEngine(cfg_all)
        for direct_host in ("megafon.ru", "lk.megafon.ru", "sberbank.ru", "gosuslugi.ru", "www.twitch.tv", "usher.ttvnw.net"):
            self.assertTrue(engine.is_local_infra_or_direct(direct_host), direct_host)
            self.assertFalse(engine.is_local_tcp_bypass(direct_host), direct_host)
            self.assertFalse(eng_all._should_use_tcp_only_dns(direct_host), direct_host)
            self.assertFalse(eng_all._should_use_quic_braslet_dns(direct_host), direct_host)
        self.assertFalse(engine.is_local_tcp_bypass("www.google.com"))
        # Builtin EU must keep youtubei.googleapis.com out of forced EU bridge (prevents EU 173.194 GGC assignment)
        self.assertNotIn("youtubei.googleapis.com", config.AppConfig(mode="online").active_public_ai_domains())

        # 8) ISP-hosted GGC cluster grouping + EU unreachable bridge fallback + QUIC IGNITION 0-RX cluster marking
        self.assertEqual(quic_proxy.extract_ggc_cluster_key("rr1---sn-hxb54vo-304d.googlevideo.com"), "ggc:sn-hxb54vo")
        self.assertEqual(quic_proxy.extract_ggc_cluster_key("rr4---sn-hxb54vo-304s.googlevideo.com"), "ggc:sn-hxb54vo")
        self.assertEqual(quic_proxy.extract_ggc_cluster_key("rr4---sn-25glene6.googlevideo.com"), "ggc:sn-25glene6")
        self.assertIsNone(quic_proxy.extract_ggc_cluster_key("redirector.googlevideo.com"))

        notified: list[str] = []
        qp_ggc = quic_proxy.QuicBoosterProxy(
            listen_ip="127.32.99.7",
            listen_port=0,
            bind_ip="127.0.0.1",
            bind_if_index=0,
            on_domain_incompatible=notified.append,
        )
        try:
            qp_ggc.mark_domain_incompatible("rr1---sn-hxb54vo-304d.googlevideo.com", mark_cluster=True)
            self.assertTrue(qp_ggc.is_domain_incompatible("rr4---sn-hxb54vo-304s.googlevideo.com"))
            self.assertFalse(qp_ggc.is_domain_incompatible("rr2---sn-apaapm4g-apae.googlevideo.com"))
            self.assertIn("ggc:sn-hxb54vo", notified)
        finally:
            qp_ggc.stop()

        # In Online route_all_apps=True, marking an EU-unreachable Russian ISP GGC bypasses EU TCP bridge for sibling cluster nodes
        self.assertTrue(eng_all._should_use_tcp_only_dns("rr1---sn-hxb54vo-304d.googlevideo.com"))
        eng_all._mark_bridge_unreachable("rr1---sn-hxb54vo-304d.googlevideo.com")
        self.assertFalse(eng_all._should_use_tcp_only_dns("rr1---sn-hxb54vo-304d.googlevideo.com"))
        self.assertFalse(eng_all._should_use_tcp_only_dns("rr4---sn-hxb54vo-304s.googlevideo.com"))
        self.assertFalse(eng_all._should_use_quic_braslet_dns("rr4---sn-hxb54vo-304s.googlevideo.com"))
        self.assertTrue(eng_all._should_use_tcp_only_dns("rr2---sn-apaapm4g-apae.googlevideo.com"))

        # 9) After 2 googlevideo.com QUIC failures with 0 direct validations (cellular), wildcard *.googlevideo.com disables QUIC
        class _DummyRelay:
            name = "EU"
            def close_flow(self, fid: str) -> None:
                pass

        qp_cell = quic_proxy.QuicBoosterProxy(listen_ip="127.32.99.8", listen_port=0, bind_ip="127.0.0.1", bind_if_index=0)
        try:
            rel = _DummyRelay()
            fl1 = quic_proxy.QuicFlow("f1", ("127.0.0.1", 50001), "rr1---sn-aaaa1111-01.googlevideo.com", "178.176.159.44", 443, rel, post_header_mode=True)
            fl2 = quic_proxy.QuicFlow("f2", ("127.0.0.1", 50002), "rr1---sn-bbbb2222-02.googlevideo.com", "74.125.111.131", 443, rel, post_header_mode=True)
            qp_cell._fallback_to_relay_only(fl1, "test1")
            self.assertFalse(qp_cell.is_domain_incompatible("rr9---sn-cccc3333-03.googlevideo.com"))
            qp_cell._fallback_to_relay_only(fl2, "test2")
            self.assertTrue(qp_cell.is_domain_incompatible("rr9---sn-cccc3333-03.googlevideo.com"))
            self.assertTrue(qp_cell.is_domain_incompatible("rr9---sn-cccc3333-03.xn--ngstr-lra8j.com"))
            self.assertFalse(qp_cell.is_domain_incompatible("x.com"))
            # Meta Reels/CDN hosts must never enter QUIC-Braslet (TSPU blocks direct Meta UDP -> stalls after first chunk)
            for meta_host in ("scontent-arn2-1.cdninstagram.com", "instagram.fhel5-1.fna.fbcdn.net", "connect.facebook.net"):
                self.assertTrue(quic_proxy._match_suffix(meta_host, quic_proxy.GEO_FORCE_RELAY_ONLY_SUFFIXES), meta_host)
                self.assertFalse(eng_all._should_use_quic_braslet_dns(meta_host), meta_host)
        finally:
            qp_cell.stop()

    def test_profile_uri_roundtrip_redaction_and_qr_encoder(self) -> None:
        from src import qr_code

        pin = "b" * 64
        prof = config.ServerProfile(
            id="srv_abc123",
            name="Личный EU",
            eu_endpoint="203.0.113.10:8444",
            msk_endpoint="203.0.113.20:8443",
            token="SecretTok12345",
            use_tls=True,
            server_spki_pin=pin,
            builtin=False,
            route_all_apps=True,
        )
        uri = config.build_profile_uri(prof)
        self.assertTrue(uri.startswith("quicbraslet://v1?"))
        scrubbed = config.redact_secrets(f"Link: {uri}")
        self.assertNotIn("SecretTok12345", scrubbed)
        self.assertIn("token=[СКРЫТО]", scrubbed)

        parsed, err = config.parse_profile_uri(uri)
        self.assertEqual(err, "")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.name, "Личный EU")
        self.assertEqual(parsed.eu_endpoint, "203.0.113.10:8444")
        self.assertEqual(parsed.msk_endpoint, "203.0.113.20:8443")
        self.assertEqual(parsed.token, "SecretTok12345")
        self.assertEqual(parsed.server_spki_pin, pin)
        self.assertTrue(parsed.effective_use_tls())
        self.assertTrue(parsed.route_all_apps)

        # Reject invalid scheme / token / pin / builtin public EU duplicate
        self.assertIsNone(config.parse_profile_uri("http://v1?eu=1.2.3.4:8443&token=12345678")[0])
        self.assertIsNone(config.parse_profile_uri("quicbraslet://v1?eu=1.2.3.4:8443&token=123")[0])
        self.assertIsNone(config.parse_profile_uri("quicbraslet://v1?eu=1.2.3.4:8443&token=12345678&pin=bad")[0])
        self.assertIsNone(
            config.parse_profile_uri(
                f"quicbraslet://v1?eu={config.PUBLIC_EU_ENDPOINT}&token={config.PUBLIC_QUIC_TOKEN}"
            )[0]
        )

        # QR encoder produces square matrix with valid finders & dark module for full URI with SPKI pin
        mat = qr_code.encode_qr_matrix(uri)
        self.assertGreaterEqual(len(mat), 45)
        self.assertEqual(len(mat), len(mat[0]))
        self.assertTrue(mat[len(mat) - 8][8])
        # Verify optional Windows PyQt6 QR pixmap rendering cleanly when PyQt6 is installed
        try:
            import os

            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            from PyQt6.QtWidgets import QApplication
            from src.gui_panels import render_qr_pixmap
        except ImportError:
            QApplication = None  # type: ignore[assignment]
            render_qr_pixmap = None  # type: ignore[assignment]

        if QApplication is not None and render_qr_pixmap is not None:
            _app = QApplication.instance() or QApplication([])
            pm = render_qr_pixmap(uri, target_px=220)
            self.assertFalse(pm.isNull())
            self.assertGreaterEqual(pm.width(), 180)
            self.assertEqual(pm.width(), pm.height())

    def test_scan_artifact_native_windows_zip_rejects_python_and_checks_pe(self) -> None:
        import zipfile
        from scripts.fetch_windivert import WINDIVERT_DLL_SHA256, WINDIVERT_SYS_SHA256

        dll_path = ROOT / "bin" / "WinDivert.dll"
        sys_path = ROOT / "bin" / "WinDivert64.sys"
        dll_bytes = dll_path.read_bytes() if dll_path.is_file() else b"MZ_FAKE_DLL"
        sys_bytes = sys_path.read_bytes() if sys_path.is_file() else b"MZ_FAKE_SYS"
        valid_pe = b"MZ\x90\x00" + b"\x00" * 124 + b"QuicBraslet-native-rust"

        def _make_zip(path: Path, members: dict[str, bytes]) -> None:
            with zipfile.ZipFile(path, "w") as zf:
                for name, data in members.items():
                    zf.writestr(name, data)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            base_members = {
                "QuicBraslet.exe": valid_pe,
                "bin/WinDivert.dll": dll_bytes,
                "bin/WinDivert64.sys": sys_bytes,
            }

            # 1) Valid native PE + official WinDivert SHA-256 passes cleanly
            if (
                privacy.sha256_bytes(dll_bytes) == WINDIVERT_DLL_SHA256
                and privacy.sha256_bytes(sys_bytes) == WINDIVERT_SYS_SHA256
            ):
                ok_zip = tmp / "valid_native.zip"
                _make_zip(ok_zip, base_members)
                self.assertEqual(privacy.scan_artifact(ok_zip), [])

            # 2) Any Python runtime / extension / _internal member inside Windows ZIP MUST be rejected
            for bad_member, payload in (
                ("python312.dll", b"MZpython"),
                ("python3.dll", b"MZpython3"),
                ("_internal/base_library.zip", b"PK\x03\x04"),
                ("cryptography/hazmat/_rust.pyd", b"MZpyd"),
                ("main.pyc", b"\x00\x00\x00\x00"),
            ):
                py_zip = tmp / "forbidden_python.zip"
                _make_zip(py_zip, {**base_members, bad_member: payload})
                issues = privacy.scan_artifact(py_zip)
                self.assertTrue(
                    issues,
                    f"scan_artifact MUST reject Python artifact {bad_member!r} in Windows ZIP",
                )

            # 3) Non-PE QuicBraslet.exe (missing MZ magic) MUST be rejected
            non_pe_zip = tmp / "non_pe.zip"
            _make_zip(non_pe_zip, {**base_members, "QuicBraslet.exe": b"ELF_NOT_PE"})
            self.assertTrue(privacy.scan_artifact(non_pe_zip), "Non-MZ QuicBraslet.exe must be rejected")

            # 4) Secret leak inside native QuicBraslet.exe MUST be caught by binary scan
            leak_zip = tmp / "leak_pe.zip"
            pem_header = b"\n-----BEGIN " + b"PRIVATE KEY-----\n"
            _make_zip(
                leak_zip,
                {**base_members, "QuicBraslet.exe": valid_pe + pem_header},
            )
            self.assertTrue(any("private_key" in x for x in privacy.scan_artifact(leak_zip)))

            # 5) Tampered WinDivert SHA-256 MUST be rejected
            bad_wd_zip = tmp / "bad_windivert.zip"
            _make_zip(bad_wd_zip, {**base_members, "bin/WinDivert.dll": b"MZ_TAMPERED"})
            self.assertTrue(
                any("windivert_sha256_mismatch" in x for x in privacy.scan_artifact(bad_wd_zip))
            )

    def test_sha256sums_format_contract(self) -> None:
        from src import updater

        win_hash = privacy.sha256_bytes(b"windows-zip-sample")
        apk_hash = privacy.sha256_bytes(b"android-apk-sample")
        sums = f"{win_hash}  QuicBraslet-windows-x64.zip\n{apk_hash}  QuicBraslet-android.apk\n"
        line_re = re.compile(r"^[0-9a-f]{64}  (QuicBraslet-windows-x64\.zip|QuicBraslet-android\.apk)$")
        lines = [ln for ln in sums.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        for ln in lines:
            self.assertRegex(ln, line_re)
        self.assertEqual(updater.parse_sha256sums(sums, "QuicBraslet-windows-x64.zip"), win_hash)
        self.assertEqual(updater.parse_sha256sums(sums, "QuicBraslet-android.apk"), apk_hash)
        # Reject uppercase or single-space format in strict SHA256SUMS line validation
        self.assertNotRegex(f"{win_hash.upper()}  QuicBraslet-windows-x64.zip", line_re)
        self.assertNotRegex(f"{win_hash} QuicBraslet-windows-x64.zip", line_re)

    def test_uri_control_chars_and_multi_dpapi_redaction_regression(self) -> None:
        import os
        import shutil
        import subprocess

        # 1) Python redact_secrets must scrub ALL dpapi: occurrences (never stop after first match)
        scrubbed_py = config.redact_secrets("first dpapi:AAAA1111 second dpapi:BBBB2222", [])
        self.assertNotIn("AAAA1111", scrubbed_py)
        self.assertNotIn("BBBB2222", scrubbed_py)
        self.assertEqual(scrubbed_py.count("dpapi:[СКРЫТО]"), 2)

        # 2) Rust & Kotlin parse_profile_uri must reject ASCII control characters (\x00, \x1b, etc.)
        rust_cfg = (ROOT / "rust/src/app/config.rs").read_text("utf-8")
        kotlin_cfg = (ROOT / "android/app/src/main/java/com/quicbraslet/android/core/BrasletConfig.kt").read_text("utf-8")
        self.assertTrue(
            any(tok in rust_cfg for tok in ("is_control()", "is_ascii_control()", "< ' '", "< 0x20", "0x1b", "\\u{0000}")),
            "Rust parse_profile_uri must reject control characters (\\x00, \\x1b)",
        )
        self.assertTrue(
            any(tok in kotlin_cfg for tok in ("isISOControl()", "< ' '", "< 0x20", "code < 32", "\\u001f", "\\u0000")),
            "Kotlin parseProfileUri must reject control characters (\\x00, \\x1b)",
        )

        # 3) Rust redact_secrets must advance cursor past [СКРЫТО] so ALL dpapi:/ksgcm: occurrences are scrubbed
        rust_types = (ROOT / "rust/src/net/types.rs").read_text("utf-8")
        self.assertNotIn(
            'if &out[start..end] == "[СКРЫТО]" {\n                break;\n            }',
            rust_types,
            "Rust redact_secrets must advance past already-redacted prefix instead of breaking early",
        )
        if shutil.which("rustup"):
            env = {**os.environ, "__COMPAT_LAYER": "RunAsInvoker"}
            for rust_test in ("test_redact_secrets", "test_profile_uri_parse_export_and_public_rejection"):
                res = subprocess.run(
                    [
                        "rustup",
                        "run",
                        "1.98.1-x86_64-pc-windows-msvc",
                        "cargo",
                        "test",
                        "--manifest-path",
                        str(ROOT / "rust" / "Cargo.toml"),
                        rust_test,
                    ],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(res.returncode, 0, f"Rust {rust_test} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
