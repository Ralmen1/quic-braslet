"""Unit and live loopback integration test suite for QuicBraslet (client + helper_server)."""

from __future__ import annotations

import asyncio
import ctypes
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from server.helper_server import BrasletHelperServer, domain_allowed, is_public_ipv4
from src import engine as eng
from src import quic_core as q
from src.config import AppConfig, parse_endpoint
from src.quic_proxy import extract_scid_from_quic_initial, is_stateless_reset_packet
from src.relay_client import TokenRelayClient, TokenSniBridge


def test_windivert_filters_and_checksums() -> None:
    dll = eng.load_windivert()
    err_str = ctypes.c_char_p()
    err_pos = ctypes.c_uint(0)
    out_buf = ctypes.create_string_buffer(2048)
    for name, flt in (("ONLINE", eng.DIVERT_FILTER_ONLINE), ("LOCAL", eng.DIVERT_FILTER_LOCAL)):
        ok = dll.WinDivertHelperCompileFilter(
            flt, eng.WINDIVERT_LAYER_NETWORK, out_buf, len(out_buf),
            ctypes.byref(err_str), ctypes.byref(err_pos),
        )
        assert ok == 1, f"{name} filter compile failed at {err_pos.value}: {err_str.value}"

    pkt = eng.build_ipv4_udp_packet("198.51.100.10", 443, "192.0.2.10", 54321, b"quic_payload")
    addr = eng.WinDivertAddress()
    addr.IfIdx = 1
    buf = (ctypes.c_ubyte * len(pkt)).from_buffer(pkt)
    assert dll.WinDivertHelperCalcChecksums(buf, len(pkt), ctypes.byref(addr), 0) == 1
    assert eng.parse_ipv4_udp(bytes(pkt)) == ("198.51.100.10", 443, "192.0.2.10", 54321, b"quic_payload")

    src6 = socket.inet_pton(socket.AF_INET6, "fe80::1")
    dst6 = socket.inet_pton(socket.AF_INET6, "fe80::2")
    pkt6 = eng.build_ipv6_udp_packet(src6, 53, dst6, 55555, b"dns_v6_test")
    addr6 = eng.make_inbound_addr(addr, is_ipv6=True)
    buf6 = (ctypes.c_ubyte * len(pkt6)).from_buffer(pkt6)
    assert dll.WinDivertHelperCalcChecksums(buf6, len(pkt6), ctypes.byref(addr6), 0) == 1
    assert eng.parse_ipv6_udp(bytes(pkt6)) == (src6, 53, dst6, 55555, b"dns_v6_test")
    print("[PASS] 1/9 WinDivert 2.2 ONLINE + LOCAL filters & IPv4/IPv6 checksums")


def test_local_paws_and_sni_split() -> None:
    dll = eng.load_windivert()
    ch, _, _ = q.build_tls13_client_hello("rutracker.org", os.urandom(8), X25519PrivateKey.generate())
    tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(ch)) + ch
    ts_val = 1000000
    tcp_opts = b"\x01\x01\x08\x0a" + struct.pack("!II", ts_val, 500)
    thl = 20 + len(tcp_opts)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 20 + thl + len(tls_rec), 0x2222, 0x4000, 128, 6, 0,
        socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20"),
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", 52222, 443, 5000, 9000, ((thl // 4) << 4), 0x18, 64240, 0, 0) + tcp_opts
    orig = ip_hdr + tcp_hdr + tls_rec

    parsed = eng.parse_ipv4_tcp_tls(orig)
    assert parsed is not None
    ihl, p_thl, _sip, _sp, _dip, _dp, payload, sni, sni_mid = parsed
    assert sni == "rutracker.org" and eng.is_local_tcp_bypass(sni)
    assert not eng.is_local_tcp_bypass("ya.ru")
    assert not eng.is_local_tcp_bypass("www.google.com")
    assert not eng.is_local_tcp_bypass("www.twitch.tv")
    assert not eng.is_local_tcp_bypass("b9950f208a3a.j.cloudfront.hls.ttvnw.net")
    assert not eng.is_local_tcp_bypass("static-cdn.jtvnw.net")

    ip_id = [100]
    pkts = eng.build_paws_fake_and_sni_split_packets(orig, ihl, p_thl, payload, sni, sni_mid, lambda: ip_id.__setitem__(0, ip_id[0] + 1) or ip_id[0])
    assert len(pkts) == 4
    pkt_fake, pkt_r1, _pkt_ftail, pkt_r2 = pkts
    assert struct.unpack("!I", bytes(pkt_fake[44:48]))[0] == ts_val - 600000
    assert bytes(pkt_r1[52:]) + bytes(pkt_r2[52:]) == tls_rec
    addr = eng.WinDivertAddress()
    addr.IfIdx = 1
    for p in pkts:
        b = (ctypes.c_ubyte * len(p)).from_buffer(p)
        assert dll.WinDivertHelperCalcChecksums(b, len(p), ctypes.byref(addr), 0) == 1
    print("[PASS] 2/9 Local pure-Python RFC 7323 PAWS fake + SNI mid-split")


def test_tcp_rst_and_dns_synthesis() -> None:
    ch, _, _ = q.build_tls13_client_hello("claude.ai", os.urandom(8), X25519PrivateKey.generate())
    tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(ch)) + ch
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 40 + len(tls_rec), 0x1111, 0x4000, 128, 6, 0,
        socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.30"),
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", 51234, 443, 1000, 2000, (5 << 4), 0x18, 64240, 0, 0)
    rst = eng.build_tcp_rst_ack_packet(ip_hdr + tcp_hdr + tls_rec)
    assert rst is not None and len(rst) == 40 and rst[33] == 0x14

    qa = b"\x55\x66\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06claude\x02ai\x00" + struct.pack("!HH", 1, 1)
    pa = eng.parse_dns_question(qa)
    assert pa is not None and pa[1] == "claude.ai"
    assert eng.build_dns_a_response(qa, pa[4], eng.LOCAL_LOOPBACK_IP)[-4:] == socket.inet_aton("127.0.0.3")

    qh3 = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07youtube\x03com\x00" + struct.pack("!HH", 65, 1)
    ph3 = eng.parse_dns_question(qh3)
    assert ph3 is not None and b"\x02h3" in eng.build_dns_https_h3_response(qh3, ph3[4])
    print("[PASS] 3/9 Inbound TCP RST+ACK & DNS A / HTTPS(h3) / AAAA synthesis")


def test_routing_and_custom_domains() -> None:
    assert eng.is_braslet_domain("www.youtube.com")
    assert eng.is_braslet_domain("cdn.discordapp.com")
    assert not eng.is_tcp_bridge_domain("cdn.discordapp.com")
    assert eng.is_tcp_bridge_domain("updates.discord.com")
    assert eng.is_tcp_bridge_domain("claude.ai")
    assert eng.is_tcp_bridge_domain("flibusta.is")
    assert eng.is_tcp_bridge_domain("sub.customsite.org", ("customsite.org",))
    assert not eng.is_managed_domain("www.google.com")
    assert not eng.is_managed_domain("ya.ru")
    assert parse_endpoint("helper.example.com:8443") == ("helper.example.com", 8443)
    assert parse_endpoint("helper.example.com") == ("helper.example.com", 8443)
    assert parse_endpoint("bad:99999") is None
    print("[PASS] 4/9 Surgical domain routing & custom TCP bridge domains")


def test_stateless_reset_and_discord_voice() -> None:
    dcid = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    scid = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
    dgrams, _, _, _ = q.build_mutated_initial_packets("baseline", "example.com", dcid, scid, X25519PrivateKey.generate())
    assert extract_scid_from_quic_initial(dgrams[0]) == scid
    assert not is_stateless_reset_packet(b"\x41" + scid + os.urandom(24), scid)
    assert is_stateless_reset_packet(b"\x41" + os.urandom(8) + os.urandom(20), scid)

    assert eng.is_discord_voice_port(50012)
    assert eng.is_discord_voice_discovery_or_stun(b"\x00\x01\x00\x46" + b"\x00" * 70)
    assert eng.is_discord_voice_discovery_or_stun(b"\x00\x01\x00\x00\x21\x12\xa4\x42" + os.urandom(12))
    assert not eng.is_discord_voice_discovery_or_stun(b"\x80\x78" + os.urandom(80))
    decoy = eng.build_discord_voice_decoy()
    assert len(decoy) == 1200 and decoy[:5] == b"\xc5\x00\x00\x00\x01"
    print("[PASS] 5/9 RFC 9000 Stateless Reset detection & native Discord Voice decoy")


def test_helper_ssrf_and_allowlist() -> None:
    assert is_public_ipv4("1.1.1.1")
    assert is_public_ipv4("8.8.8.8")
    for private_ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0"):
        assert not is_public_ipv4(private_ip), f"SSRF check failed for {private_ip}"
    assert domain_allowed("api.claude.ai", ("claude.ai",))
    assert not domain_allowed("evil.com", ("claude.ai",))
    print("[PASS] 6/9 Helper Server SSRF IP filter & domain allowlist")


def test_live_helper_quic_mux_and_auth() -> None:
    """Spin up real BrasletHelperServer + UDP echo target on loopback and test TokenRelayClient end-to-end."""
    # Local UDP echo server simulating QUIC target
    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_sock.bind(("127.0.0.1", 0))
    echo_port = echo_sock.getsockname()[1]
    echo_stop = threading.Event()

    def _echo_loop() -> None:
        echo_sock.settimeout(0.2)
        while not echo_stop.is_set():
            try:
                data, addr = echo_sock.recvfrom(4096)
                echo_sock.sendto(b"ECHO:" + data, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=_echo_loop, daemon=True).start()

    ready_port: list[int] = []
    loop_box: list[asyncio.AbstractEventLoop] = []
    stop_ev = threading.Event()

    def _srv_thread() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_box.append(loop)
        helper = BrasletHelperServer(
            token="test_secret_token_12345",
            max_quic_kb=4,  # Tight 4KB anti-abuse cap
            max_quic_sec=10.0,
            quic_ports=(echo_port,),
            allow_private_targets=True,
        )

        async def _run() -> None:
            srv = await asyncio.start_server(helper.handle_client, "127.0.0.1", 0)
            ready_port.append(srv.sockets[0].getsockname()[1])
            while not stop_ev.is_set():
                await asyncio.sleep(0.05)
            srv.close()
            await srv.wait_closed()

        loop.run_until_complete(_run())
        loop.close()

    t = threading.Thread(target=_srv_thread, daemon=True)
    t.start()
    for _ in range(50):
        if ready_port:
            break
        time.sleep(0.05)
    assert ready_port, "Helper server did not start"
    srv_port = ready_port[0]

    try:
        # 1) Wrong token MUST be rejected
        try:
            TokenRelayClient("BAD", "127.0.0.1", srv_port, "wrong_token_999", use_tls=False)
            raise AssertionError("Wrong token should have been rejected!")
        except RuntimeError as e:
            assert "UNAUTHORIZED" in str(e)

        # 2) Valid token -> UDP relay echo works!
        rc = TokenRelayClient("EU", "127.0.0.1", srv_port, "test_secret_token_12345", use_tls=False)
        received: list[bytes] = []
        rx_ev = threading.Event()

        def _on_rx(d: bytes) -> None:
            received.append(d)
            rx_ev.set()

        rc.open_flow("f1", "127.0.0.1", echo_port, _on_rx)
        rc.send("f1", b"hello_quic_braslet")
        assert rx_ev.wait(2.0) and received == [b"ECHO:hello_quic_braslet"]

        # 3) Anti-abuse 4KB byte cap enforced!
        rc.send("f1", b"X" * 5000)
        time.sleep(0.15)
        rx_ev.clear()
        rc.send("f1", b"after_cap")
        assert not rx_ev.wait(0.25), "Anti-abuse byte cap should have closed the flow!"

        # 4) Remote IPv4 DNS works!
        dns_ip = rc.resolve_host("localhost", timeout=2.0)
        assert dns_ip == "127.0.0.1"
        rc.close()
    finally:
        stop_ev.set()
        echo_stop.set()
        echo_sock.close()
        t.join(timeout=2.0)
    print("[PASS] 7/9 Live Helper Server QUIC_MUX + auth rejection + anti-abuse cap + remote DNS")


def test_live_helper_tcp_sni_bridge() -> None:
    """Spin up real BrasletHelperServer + TCP target + TokenSniBridge and verify Zero-MITM SNI tunneling."""
    # Local TCP server simulating origin HTTPS port 443
    origin_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    origin_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    origin_srv.bind(("127.0.0.1", 0))
    origin_srv.listen(4)
    origin_port = origin_srv.getsockname()[1]
    origin_stop = threading.Event()
    seen_initial: list[bytes] = []

    def _origin_loop() -> None:
        origin_srv.settimeout(0.2)
        while not origin_stop.is_set():
            try:
                c, _ = origin_srv.accept()
                data = c.recv(4096)
                seen_initial.append(data)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                c.close()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=_origin_loop, daemon=True).start()

    ready_port: list[int] = []
    stop_ev = threading.Event()

    def _srv_thread() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        helper = BrasletHelperServer(
            token="tcp_bridge_secret_777",
            tcp_ports=(origin_port, 80, 443),
            allow_private_targets=True,
        )

        async def _run() -> None:
            srv = await asyncio.start_server(helper.handle_client, "127.0.0.1", 0)
            ready_port.append(srv.sockets[0].getsockname()[1])
            while not stop_ev.is_set():
                await asyncio.sleep(0.05)
            srv.close()
            await srv.wait_closed()

        loop.run_until_complete(_run())
        loop.close()

    t = threading.Thread(target=_srv_thread, daemon=True)
    t.start()
    for _ in range(50):
        if ready_port:
            break
        time.sleep(0.05)
    assert ready_port
    srv_port = ready_port[0]

    # Bind TokenSniBridge on an ephemeral loopback IP/port (testing HTTP Host extraction path -> origin_port)
    bridge = TokenSniBridge("127.0.0.9", "127.0.0.1", srv_port, "tcp_bridge_secret_777", use_tls=False)
    bridge.start(ports=(origin_port,))
    try:
        cli = socket.create_connection(("127.0.0.9", origin_port), timeout=4.0)
        cli.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        resp = cli.recv(4096)
        cli.close()
        assert b"200 OK" in resp and bridge.total_conns == 1
        assert seen_initial and b"Host: localhost" in seen_initial[0]
    finally:
        bridge.stop()
        stop_ev.set()
        origin_stop.set()
        origin_srv.close()
        t.join(timeout=2.0)
    print("[PASS] 8/9 Live Helper Server Zero-MITM TCP_BRIDGE end-to-end")


def test_gui_and_dual_mode_engine_helpers() -> None:
    from src import gui

    assert gui.format_kb(512.0) == "512 КБ"
    assert gui.format_kb(2048.0) == "2.00 МБ"
    assert gui.format_uptime(3665) == "01:01:05"

    cfg_local = AppConfig(mode="local")
    e_loc = eng.BrasletEngine(cfg_local)
    assert e_loc.get_stats()["mode"] == "local"
    qa_yt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07youtube\x03com\x00" + struct.pack("!HH", 1, 1)
    qaaaa_yt = b"\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07youtube\x03com\x00" + struct.pack("!HH", 28, 1)
    assert e_loc._build_dns_reply_if_boosted(qa_yt) is None
    assert e_loc._build_dns_reply_if_boosted(qaaaa_yt) is not None

    cfg_on = AppConfig(mode="online", eu_endpoint="helper.example.com:8443", token="strong_token_123")
    assert cfg_on.has_online_server()
    assert "chatgpt.com" in cfg_on.active_tcp_bridge_domains()
    assert "claude.ai" in cfg_on.active_tcp_bridge_domains()
    cfg_no_gpt = AppConfig(mode="online", enable_chatgpt=False, enable_instagram=False, extra_tcp_domains=["gemini.google.com"])
    act = cfg_no_gpt.active_tcp_bridge_domains()
    assert "chatgpt.com" not in act and "instagram.com" not in act
    assert "claude.ai" in act and "gemini.google.com" in act
    e_on = eng.BrasletEngine(cfg_on)
    assert e_on._build_dns_reply_if_boosted(qa_yt) is not None
    # Public hybrid Online mode: YouTube stays on local PAWS+SNI (DNS A passes through), AI + geo/IP go to 127.0.0.3
    cfg_pub = AppConfig(mode="online")
    e_pub = eng.BrasletEngine(cfg_pub)
    assert e_pub.public_hybrid
    assert e_pub._build_dns_reply_if_boosted(qa_yt) is None
    assert e_pub._build_dns_reply_if_boosted(qaaaa_yt) is not None
    qa_deepl = b"\x12\x36\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05deepl\x03com\x00" + struct.pack("!HH", 1, 1)
    assert e_pub._build_dns_reply_if_boosted(qa_deepl) is not None
    qa_rt = b"\x12\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09rutracker\x03org\x00" + struct.pack("!HH", 1, 1)
    assert e_pub._build_dns_reply_if_boosted(qa_rt) is not None
    cuts = TokenSniBridge._compute_sni_cut_offsets("rr3---sn-hxb54vo-304s.googlevideo.com", 10, 200)
    assert len(cuts) == 2 and cuts[0] < cuts[1]
    print("[PASS] 9/10 Dual-mode BrasletEngine DNS/stats, hybrid Online & GUI helpers")


def test_windows_auto_updater() -> None:
    import tempfile, zipfile
    from src import updater

    assert updater.is_newer_version("v1.2.1", "1.2.0")
    assert updater.is_newer_version("1.10.0", "1.2.9")
    assert not updater.is_newer_version("v1.2.0", "1.2.0")
    assert not updater.is_newer_version("1.1.9", "1.2.0")

    sample = {
        "tag_name": "v1.3.0",
        "html_url": "https://github.com/Ralmen1/quic-braslet/releases/tag/v1.3.0",
        "body": "Новые улучшения",
        "assets": [
            {"name": "QuicBraslet-android.apk", "size": 10800000, "browser_download_url": "https://example.com/app.apk"},
            {"name": "QuicBraslet-windows-x64.zip", "size": 39000000, "browser_download_url": "https://example.com/win.zip"},
        ],
    }
    info = updater.parse_release_payload(sample, current_version="1.2.0")
    assert info is not None and info.version == "1.3.0" and info.zip_url.endswith("win.zip")
    assert updater.parse_release_payload(sample, current_version="1.3.0") is None

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        zpath = tmp / "update.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("QuicBraslet.exe", b"MZtest")
            zf.writestr("_internal/data.txt", b"ok")
        payload_dir = updater.extract_update_safely(zpath, tmp / "stage")
        assert (payload_dir / "QuicBraslet.exe").exists()
        bat = updater.write_windows_update_script(
            payload_dir, tmp / "app", tmp / "app" / "QuicBraslet.exe", 99999, tmp / "stage", tmp / "apply.bat"
        )
        bat_txt = bat.read_text(encoding="utf-8")
        assert "robocopy" in bat_txt and "/IS /IT" in bat_txt and "QuicBraslet.exe" in bat_txt
        assert "powershell" in bat_txt and "tasklist" not in bat_txt
    print("[PASS] 10/10 Windows auto-updater semver, release JSON, safe ZIP extract & headless script")


def test_windows_telegram_ws_bridge_and_reflection() -> None:
    import os
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from src import tg_ws_bridge as tg

    assert tg.is_telegram_dc_ipv4("149.154.167.50")
    assert tg.is_telegram_dc_ipv4("91.108.56.192")
    assert tg.is_telegram_dc_ipv4("95.161.76.100")
    assert not tg.is_telegram_dc_ipv4("149.154.164.13")  # telegra.ph standalone HTTPS host
    assert not tg.is_telegram_dc_ipv4("8.8.8.8")
    assert tg.infer_dc_from_ipv4("149.154.175.59") == 1
    assert tg.infer_dc_from_ipv4("149.154.167.50") == 2
    assert tg.infer_dc_from_ipv4("149.154.175.211") == 3
    assert tg.infer_dc_from_ipv4("149.154.167.91") == 4
    assert tg.infer_dc_from_ipv4("91.108.56.192") == 5
    assert tg.decode_cf_domain("virkgj.com").endswith(".co.uk")

    # Obfuscated2 parsing + MtprotoPacketSplitter
    rnd = bytearray(os.urandom(64))
    rnd[0] = 0x42
    ek, eiv = bytes(rnd[8:40]), bytes(rnd[40:56])
    enc = Cipher(algorithms.AES(ek), modes.CTR(eiv)).encryptor()
    ks = enc.update(bytes(rnd))
    tail = b"\xee\xee\xee\xee\x00\x00\x11\x22"
    init = bytearray(rnd)
    for i in range(8):
        init[56 + i] = tail[i] ^ (ks[56 + i] ^ rnd[56 + i])
    parsed = tg.parse_direct_obf2_init(bytes(init), "149.154.167.50")
    assert parsed is not None and parsed[0] == 2 and parsed[1] == tg.PROTO_INTERMEDIATE
    splitter = tg.MtprotoPacketSplitter(parsed[1], parsed[2])
    p1 = struct.pack("<I", 8) + b"12345678"
    p2 = struct.pack("<I", 4) + b"abcd"
    ct = enc.update(p1 + p2)
    frames = splitter.feed(ct[:10]) + splitter.feed(ct[10:])
    assert len(frames) == 2 and len(frames[0]) == 12 and len(frames[1]) == 8
    # TLS ClientHello must not parse as Obfuscated2
    assert tg.parse_direct_obf2_init(b"\x16\x03\x01\x00\x80" + b"\x00" * 64, "149.154.167.99") is None
    assert not tg.is_telegram_dc_ipv4("149.154.167.99")
    assert len(tg.CF_ANYCAST_FALLBACK_IPS) >= 5 and "104.18.2.2" in tg.CF_ANYCAST_FALLBACK_IPS
    print("[PASS] 11/12 Windows Telegram DC matching, Obfuscated2 & MTProto WS packet splitter")


def test_v142_security_and_regression_fixes() -> None:
    import base64
    import datetime
    import hashlib
    import ssl
    import tempfile
    import zipfile
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from src import relay_client as rc_mod
    from src import tg_ws_bridge as tg
    from src import updater

    # 1) #01 Cancel during engine start must prevent late WinDivertOpen / on_ready
    ready_called = []
    e_cancel = eng.BrasletEngine(AppConfig(mode="local"))
    e_cancel.stop()
    e_cancel.start(on_ready=lambda: ready_called.append(True))
    assert not ready_called and e_cancel.handle is None

    # 2) #09 & #10 Truncated SNI returns None (never "exam"); uppercase SNI preserves exact offset
    ch_upper, _, _ = q.build_tls13_client_hello("Example.COM", os.urandom(8), X25519PrivateKey.generate())
    parsed_u = rc_mod.parse_sni_with_offset(ch_upper)
    assert parsed_u is not None
    sni_u, off_u, slen_u = parsed_u
    assert sni_u == "example.com" and slen_u == len("Example.COM")
    assert ch_upper[off_u : off_u + slen_u] == b"Example.COM"
    assert rc_mod.parse_sni_from_client_hello(ch_upper[: off_u + 4]) is None

    # 3) #32 StreamReassembler shorter retransmit must not overwrite longer chunk
    sr = q.StreamReassembler()
    sr.add(0, b"0123456789")
    sr.add(0, b"012")
    assert sr.contiguous() == b"0123456789"

    # 4) #29 Service toggles & #38 IPv6 endpoint + whitespace token
    cfg_t = AppConfig(mode="online", enable_books_forums=False, enable_telegram=False)
    pub_doms = cfg_t.active_public_ai_domains()
    assert "rutracker.org" not in pub_doms and "flibusta.is" not in pub_doms and "telegra.ph" not in pub_doms
    assert parse_endpoint("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert parse_endpoint("2001:db8::1") == ("2001:db8::1", 8443)
    assert parse_endpoint("bad host:8443") is None
    assert not AppConfig(mode="online", eu_endpoint="1.2.3.4:8443", token="bad token 123").has_online_server()
    assert not domain_allowed("1.2.3.4", ("claude.ai",))

    # 5) #04 Updater SHA256SUMS + symlink rejection + rollback script
    fake_sha = "a" * 64
    sums_txt = f"{fake_sha}  QuicBraslet-windows-x64.zip\n"
    assert updater.parse_sha256sums(sums_txt, "QuicBraslet-windows-x64.zip") == fake_sha
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bad_zip = tmp / "sym.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zi = zipfile.ZipInfo("link.txt")
            zi.create_system = 3
            zi.external_attr = 0o120777 << 16
            zf.writestr(zi, "target")
        try:
            updater.extract_update_safely(bad_zip, tmp / "stage")
            raise AssertionError("Symlink entry in ZIP must be rejected")
        except RuntimeError:
            pass
        bat = updater.write_windows_update_script(
            tmp / "p", tmp / "app", tmp / "app" / "QuicBraslet.exe", 99999, tmp / "stage", tmp / "apply.bat"
        )
        bat_txt = bat.read_text(encoding="utf-8")
        assert ":rollback" in bat_txt
        assert "sc stop WinDivert" in bat_txt
        assert "/XF WinDivert64.sys" in bat_txt
        assert "{log_path}" not in bat_txt

    # 6) #24 & #25 Telegram WS handshake trailing bytes + >4 MiB reject
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    k0, iv0 = os.urandom(32), os.urandom(16)
    enc = Cipher(algorithms.AES(k0), modes.CTR(iv0)).encryptor()
    dec = Cipher(algorithms.AES(k0), modes.CTR(iv0)).decryptor()
    splitter = tg.MtprotoPacketSplitter(tg.PROTO_INTERMEDIATE, dec)
    huge_hdr = enc.update(struct.pack("<I", 5 * 1024 * 1024) + b"abcd")
    out_huge = splitter.feed(huge_hdr)
    assert out_huge == [huge_hdr] and splitter._disabled, ">4 MiB MTProto frame must flush immediately and disable splitter"
    s_cli, s_srv = socket.socketpair()
    try:
        def _ws_srv() -> None:
            req = s_srv.recv(4096).decode("latin1")
            key = ""
            for line in req.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + tg.WS_GUID).encode("ascii")).digest()).decode("ascii")
            s_srv.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\nTRAILING_WS".encode("latin1")
            )
        th = threading.Thread(target=_ws_srv, daemon=True)
        th.start()
        leftover = tg.ws_handshake_on_socket(s_cli, "kws2.web.telegram.org")
        th.join(timeout=2.0)
        assert leftover == bytearray(b"TRAILING_WS")
    finally:
        s_cli.close()
        s_srv.close()

    # 7) #11 DoH stale TCP RST cap (max 2 attempts per (sni, dst_ip) within 60s)
    doh_logs: list[str] = []
    e_rst = eng.BrasletEngine(AppConfig(mode="online"), log_cb=doh_logs.append)
    ch_cl, _, _ = q.build_tls13_client_hello("claude.ai", os.urandom(8), X25519PrivateKey.generate())
    rec_cl = b"\x16\x03\x01" + struct.pack("!H", len(ch_cl)) + ch_cl
    ip_cl = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0x00, 40 + len(rec_cl), 0x3333, 0x4000, 128, 6, 0,
        socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.5"),
    )
    tcp_cl = struct.pack("!HHIIBBHHH", 51235, 443, 1000, 2000, (5 << 4), 0x18, 64240, 0, 0)
    pkt_cl = ip_cl + tcp_cl + rec_cl
    assert e_rst._handle_stale_tcp_reset(pkt_cl, eng.WinDivertAddress()) is True
    assert e_rst._handle_stale_tcp_reset(pkt_cl, eng.WinDivertAddress()) is True
    assert e_rst._handle_stale_tcp_reset(pkt_cl, eng.WinDivertAddress()) is False
    assert e_rst.total_stale_rst == 2
    assert any("[DNS/DoH]" in line for line in doh_logs)

    # 8) #03 TLS SPKI pinning + #26/#38 UTF-8 token & failed-auth rate limit on live helper
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-braslet")])
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc - datetime.timedelta(days=1))
        .not_valid_after(now_utc + datetime.timedelta(days=7))
        .sign(key, hashes.SHA256())
    )
    spki_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    good_pin = hashlib.sha256(spki_der).hexdigest()
    utf8_token = "токен_тест_12345"

    with tempfile.TemporaryDirectory() as td:
        cert_p = Path(td) / "c.pem"
        key_p = Path(td) / "k.pem"
        cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_p.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ssl.load_cert_chain(str(cert_p), str(key_p))

        ready_port: list[int] = []
        stop_ev = threading.Event()

        def _tls_srv() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            helper = BrasletHelperServer(token=utf8_token, allow_private_targets=True)
            async def _run() -> None:
                srv = await asyncio.start_server(helper.handle_client, "127.0.0.1", 0, ssl=srv_ssl)
                ready_port.append(srv.sockets[0].getsockname()[1])
                while not stop_ev.is_set():
                    await asyncio.sleep(0.05)
                srv.close()
                await srv.wait_closed()
            loop.run_until_complete(_run())
            loop.close()

        t = threading.Thread(target=_tls_srv, daemon=True)
        t.start()
        for _ in range(50):
            if ready_port:
                break
            time.sleep(0.05)
        assert ready_port
        port = ready_port[0]
        try:
            # Pinned plaintext refused
            try:
                TokenRelayClient("NO_TLS", "127.0.0.1", port, utf8_token, use_tls=False, spki_pins=(good_pin,))
                raise AssertionError("Pinned profile must refuse plaintext")
            except RuntimeError:
                pass
            # Wrong SPKI pin refused before AUTH
            try:
                TokenRelayClient("BAD_PIN", "127.0.0.1", port, utf8_token, use_tls=True, spki_pins=("0" * 64,))
                raise AssertionError("Wrong SPKI pin must fail")
            except RuntimeError as e:
                assert "TLS_PIN_MISMATCH" in str(e)
            # Correct SPKI pin + UTF-8 token succeeds!
            rc_ok = TokenRelayClient("OK_PIN", "127.0.0.1", port, utf8_token, use_tls=True, spki_pins=(good_pin,))
            assert rc_ok.resolve_host("localhost", timeout=2.0) == "127.0.0.1"
            rc_ok.close()
        finally:
            stop_ev.set()
            t.join(timeout=2.0)

    print("[PASS] 12/12 v1.4.2 security & regression fixes (SPKI pin, cancel race, SNI, SHA256SUMS, WS, DoH cap)")


def test_rfc9000_handshake_and_initial_ack_dcid_switch() -> None:
    """Regression test for RFC 9000 sec 7.2: Handshake & Initial ACK switching DCID to server SCID must NOT kill flow."""
    from src.quic_proxy import QuicBoosterProxy, QuicFlow, is_quic_initial_packet

    # 1. Packet type classification (QUIC v1 + QUIC v2)
    v1_init = bytes([0xC3]) + b"\x00\x00\x00\x01" + b"\x08" + b"\x11" * 8 + b"\x08" + b"\x22" * 8 + b"\x00" * 16
    v1_hs = bytes([0xE3]) + b"\x00\x00\x00\x01" + b"\x08" + b"\x99" * 8 + b"\x08" + b"\x22" * 8 + b"\x00" * 16
    v2_init = bytes([0xD3]) + b"\x6b\x33\x43\xcf" + b"\x08" + b"\x11" * 8 + b"\x08" + b"\x22" * 8 + b"\x00" * 16
    v2_hs = bytes([0xF3]) + b"\x6b\x33\x43\xcf" + b"\x08" + b"\x99" * 8 + b"\x08" + b"\x22" * 8 + b"\x00" * 16
    short_hdr = bytes([0x43]) + b"\x99" * 20

    assert is_quic_initial_packet(v1_init) is True
    assert is_quic_initial_packet(v1_hs) is False
    assert is_quic_initial_packet(v2_init) is True
    assert is_quic_initial_packet(v2_hs) is False
    assert is_quic_initial_packet(short_hdr) is False

    # 2. Active QuicFlow must survive both Handshake (type=2) and Initial ACK (type=0, same SCID, no CRYPTO)
    class _DummyRelay:
        name = "EU"
        def __init__(self) -> None:
            self.sent: list[tuple[str, bytes]] = []
            self.closed: list[str] = []
        def send(self, fid: str, pkt: bytes) -> None:
            self.sent.append((fid, pkt))
        def close_flow(self, fid: str) -> None:
            self.closed.append(fid)

    proxy = QuicBoosterProxy(listen_ip="127.0.0.1", listen_port=0, bind_ip="127.0.0.1", bind_if_index=0)
    relay = _DummyRelay()
    cli_addr = ("127.0.0.1", 55123)
    fl = QuicFlow(
        fid="f1",
        client_addr=cli_addr,
        sni="cdnjs.cloudflare.com",
        target_ip="104.17.24.14",
        target_port=443,
        relay=relay,
        client_scid=b"\x22" * 8,
        initial_dcid=b"\x11" * 8,
    )
    proxy._flows[cli_addr] = fl

    # Client sends QUIC v1 Handshake with server-chosen DCID (0x99*8 != 0x11*8)
    proxy._handle_client_packet(cli_addr, v1_hs)
    assert cli_addr in proxy._flows and proxy._flows[cli_addr] is fl, "Handshake packet must NOT kill active flow!"
    assert not relay.closed and len(relay.sent) == 1

    # Client sends QUIC v1 Initial ACK with server-chosen DCID (same SCID 0x22*8, no CRYPTO)
    v1_init_ack = bytes([0xC3]) + b"\x00\x00\x00\x01" + b"\x08" + b"\x99" * 8 + b"\x08" + b"\x22" * 8 + b"\x00" * 32
    proxy._handle_client_packet(cli_addr, v1_init_ack)
    assert cli_addr in proxy._flows and proxy._flows[cli_addr] is fl, "Initial ACK must NOT kill active flow!"
    assert not relay.closed and len(relay.sent) == 2

    proxy.stop()
    print("[PASS] 13/13 RFC 9000 sec 7.2 QUIC Handshake & Initial ACK DCID switch preserves active flow")


if __name__ == "__main__":
    test_windivert_filters_and_checksums()
    test_local_paws_and_sni_split()
    test_tcp_rst_and_dns_synthesis()
    test_routing_and_custom_domains()
    test_stateless_reset_and_discord_voice()
    test_helper_ssrf_and_allowlist()
    test_live_helper_quic_mux_and_auth()
    test_live_helper_tcp_sni_bridge()
    test_gui_and_dual_mode_engine_helpers()
    test_windows_auto_updater()
    test_windows_telegram_ws_bridge_and_reflection()
    test_v142_security_and_regression_fixes()
    test_rfc9000_handshake_and_initial_ack_dcid_switch()
    print("\nALL 13 QUICBRASLET OPEN-SOURCE TESTS PASSED!")
