"""QuicBraslet dual-mode WinDivert 2.2 engine (Local zero-server mode + Online QUIC-Braslet mode).

100% self-contained Python engine with zero external DPI binaries and zero SSH.
"""

from __future__ import annotations

import ctypes
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import quic_core as q
from .config import SERVICE_DOMAIN_GROUPS, AppConfig, parse_endpoint
from .quic_proxy import (
    GEO_FORCE_RELAY_ONLY_SUFFIXES,
    GOOGLE_ANYCAST_SUFFIXES,
    QuicBoosterProxy,
    extract_crypto_from_quic_initial,
    extract_ggc_cluster_key,
    extract_sni_from_reasm,
)
from .relay_client import (
    TokenRelayClient,
    TokenSniBridge,
    open_helper_tcp_bridge,
    parse_sni_from_client_hello,
    parse_sni_with_offset,
    safe_log,
)
from .tg_ws_bridge import TG_PROXY_PORT, TelegramWsServer, is_telegram_dc_ipv4

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
LOCAL_LOOPBACK_IP = "127.0.0.3"      # Fallback UDP QUIC-Braslet + TCP loopback IP
LOCAL_TCP_ONLY_IP = "127.0.0.4"      # Fallback Zero-MITM TCP-only loopback IP (UDP:443 closed)
QUIC_LOOPBACK_PREFIX = "127.32."     # Per-host QUIC-Braslet pool (prevents HTTP/3 connection coalescing)
TCP_ONLY_LOOPBACK_PREFIX = "127.64." # Per-host TCP-only pool (prevents HTTP/2 connection coalescing)
DISCORD_VOICE_DEC_REPEATS = 6
DISCORD_VOICE_MAX_TRIGGERS_PER_FLOW = 3
DISCORD_VOICE_FLOW_IDLE_RESET_S = 30.0
SUPERCELL_GAME_PORT = 9339

# Multi-domain mega-SAN TLS certificate families (RFC 9113 sec 9.1.1 coalescing guard)
_CERT_FAMILY_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "__google__",
        (
            "google.com", "youtube.com", "youtu.be", "googleapis.com", "gstatic.com",
            "ytimg.com", "ggpht.com", "googlevideo.com", "googleusercontent.com",
            "gvt1.com", "gvt2.com", "withgoogle.com", "android.com",
        ),
    ),
    (
        "__github__",
        ("github.com", "githubusercontent.com", "githubassets.com", "github.io"),
    ),
    (
        "__meta__",
        ("facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net", "threads.net"),
    ),
    (
        "__x__",
        ("x.com", "twitter.com", "twimg.com", "t.co"),
    ),
    (
        "__discord__",
        ("discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media"),
    ),
    (
        "__openai__",
        ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"),
    ),
    (
        "__anthropic__",
        ("claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"),
    ),
    (
        "__cloudflare__",
        ("cloudflare.com", "cloudflare-dns.com", "workers.dev", "pages.dev"),
    ),
)

_MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "com.br", "com.mx", "com.tr", "com.ua", "com.cn", "com.tw", "com.hk", "com.sg",
    "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "co.il", "co.nz", "co.za",
})


def is_quic_loopback_ip(ip: str) -> bool:
    return ip == LOCAL_LOOPBACK_IP or ip.startswith(QUIC_LOOPBACK_PREFIX)


def is_tcp_only_loopback_ip(ip: str) -> bool:
    return ip == LOCAL_TCP_ONLY_IP or ip.startswith(TCP_ONLY_LOOPBACK_PREFIX)


def _cert_family(host: str) -> str:
    """Group hostnames that may share a wildcard or multi-SAN TLS certificate."""
    h = host.lower().strip().rstrip(".")
    if not h:
        return ""
    for fam_name, suffixes in _CERT_FAMILY_GROUPS:
        for s in suffixes:
            if h == s or h.endswith("." + s):
                return fam_name
    parts = h.split(".")
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in _MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


class LoopbackIpAllocator:
    """Per-host loopback IPv4 pool (127.x.y.z) that prevents HTTP/2 & HTTP/3 connection coalescing.

    Browsers coalesce HTTP/2 (RFC 9113 sec 9.1.1) and HTTP/3 connections whenever two hostnames
    resolve to the same IP and share a wildcard/multi-SAN TLS certificate (e.g., github.com and
    collector.github.com both presenting *.github.com). Giving each distinct hostname its own
    loopback IP guarantees browsers never misroute requests across subdomains.
    """

    RECENT_FAMILY_TTL_S = 600.0

    def __init__(self, second_octet: int, fallback_ip: str, max_ips: int = 256) -> None:
        self.second_octet = int(second_octet)
        self.fallback_ip = fallback_ip
        self.max_ips = max(1, int(max_ips))
        self._lock = threading.Lock()
        self._next_idx = 0
        self._host_to_ip: dict[str, str] = {}
        self._ip_to_host: OrderedDict[str, str] = OrderedDict()
        self._ip_recent_families: dict[str, dict[str, float]] = {}

    def _candidate_ip(self, idx: int) -> str:
        third = (idx // 250) % 255
        fourth = (idx % 250) + 1
        return f"127.{self.second_octet}.{third}.{fourth}"

    def allocate(self, host: str, bind_fn: Any = None) -> str:
        h = host.lower().strip().rstrip(".")
        if not h:
            return self.fallback_ip
        now = time.monotonic()
        fam = _cert_family(h)
        with self._lock:
            existing = self._host_to_ip.get(h)
            if existing is not None:
                self._ip_to_host.move_to_end(existing)
                fams = self._ip_recent_families.setdefault(existing, {})
                fams[fam] = now
                return existing

            if len(self._ip_to_host) < self.max_ips:
                for _ in range(4):
                    ip = self._candidate_ip(self._next_idx)
                    self._next_idx += 1
                    if ip in self._ip_to_host:
                        continue
                    if bind_fn is not None:
                        try:
                            if not bind_fn(ip):
                                continue
                        except Exception:
                            continue
                    self._host_to_ip[h] = ip
                    self._ip_to_host[ip] = h
                    self._ip_recent_families[ip] = {fam: now}
                    return ip
                return self.fallback_ip

            # Pool at capacity: reuse the least-recently-used already-bound IP whose recent
            # certificate families do not collide with the new hostname.
            chosen_ip: str | None = None
            fallback_lru_ip: str | None = None
            for ip, cur_host in self._ip_to_host.items():
                cur_fam = _cert_family(cur_host)
                fams = self._ip_recent_families.get(ip, {})
                active_fams = {f: ts for f, ts in fams.items() if (now - ts) < self.RECENT_FAMILY_TTL_S}
                self._ip_recent_families[ip] = active_fams
                if cur_fam != fam and fam not in active_fams:
                    chosen_ip = ip
                    break
                if fallback_lru_ip is None and cur_fam != fam:
                    fallback_lru_ip = ip
            if chosen_ip is None:
                chosen_ip = fallback_lru_ip or next(iter(self._ip_to_host))

            old_host = self._ip_to_host.get(chosen_ip)
            if old_host is not None:
                self._host_to_ip.pop(old_host, None)
            self._host_to_ip[h] = chosen_ip
            self._ip_to_host[chosen_ip] = h
            self._ip_to_host.move_to_end(chosen_ip)
            self._ip_recent_families.setdefault(chosen_ip, {})[fam] = now
            return chosen_ip

    def resolve_ip(self, ip: str) -> str | None:
        with self._lock:
            return self._ip_to_host.get(ip)

# Unicast QUIC-Braslet domains that migrate cleanly even with a single EU helper (no MSK helper needed)
UNICAST_BRASLET_QUIC_SUFFIXES = (
    "googlevideo.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "x.com",
    "twitter.com",
    "twimg.com",
)

# Heavy QUIC-Braslet domains (Dual TCP bootstrap + UDP 127.0.0.3:443 -> 95-98% Direct Home IP)
BRASLET_QUIC_SUFFIXES = (
    "rutracker.org",
    "rutracker.cc",
    "rutracker.wiki",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "ggpht.com",
    "yt3.googleusercontent.com",
    "youtubei.googleapis.com",
    "jnn-pa.googleapis.com",
    "googlevideo.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "x.com",
    "twitter.com",
    "twimg.com",
)

# Geo-blocked, TCP-only & Discord Desktop API/Updates -> Zero-MITM IPv4 TCP SNI bridge
DEFAULT_TCP_BRIDGE_SUFFIXES = (
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "challenges.cloudflare.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth0.openai.com",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "flibusta.is",
    "ntc.party",
    "rutor.info",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
)

# Voice/realtime TLS signaling on alternative ports (2053/2083/2087/2096/8443):
# now supported directly via personal EU TCP-bridge (stays local on public helper).
DIRECT_LOCAL_TCP_ONLY_SUFFIXES: tuple[str, ...] = ()

# Local / domestic domains never touched by either mode
RU_EXCLUDE_SUFFIXES = (
    ".ru",
    ".su",
    ".xn--p1ai",
    ".by",
    "yandex.com",
    "yandex.net",
    "yastatic.net",
    "vk.com",
    "vk.me",
    "vkuservideo.net",
    "userapi.com",
    "ok.ru",
    "mail.ru",
    "sberbank.ru",
    "gosuslugi.ru",
    "ozon.ru",
    "wildberries.ru",
    "tbank.ru",
    "avito.ru",
    "kinopoisk.ru",
    "2gis.ru",
)

GOOGLE_SEARCH_BYPASS_SKIP = (
    "www.google.com",
    "google.com",
    "clients1.google.com",
    "clients2.google.com",
)

# Unblocked high-throughput streaming/CDN domains harmed by PAWS fake retransmits (keep 100% native IPv4/IPv6/QUIC)
DIRECT_PASSTHROUGH_SUFFIXES = (
    "twitch.tv",
    "ttvnw.net",
    "jtvnw.net",
    "twitchcdn.net",
    "live-video.net",
)

# Local network & OS connectivity/time endpoints always kept 100% direct even in 'All sites & apps' mode
LOCAL_INFRA_SKIP_SUFFIXES = (
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".arpa",
    ".localhost",
    "msftconnecttest.com",
    "msftncsi.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "pool.ntp.org",
    "time.windows.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "nova-app.eu",
    "dns-ai.ru",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "jetski-webchannel-pa.googleapis.com",
)

# High-bandwidth gaming & non-HTTP-port platforms kept direct in Windows DNS-based 'All sites & apps' mode
ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES = (
    "steamcontent.com",
    "steamserver.net",
    "valve.net",
    "riotgames.com",
    "pvp.net",
    "battle.net",
    "blizzard.com",
    "xboxlive.com",
    "playstation.net",
    "nintendo.net",
)


def resolve_windivert_dll() -> Path:
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / "bin" / "WinDivert.dll")
        candidates.append(exe_dir / "WinDivert.dll")
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass) / "bin" / "WinDivert.dll")
    root = Path(__file__).resolve().parent.parent
    candidates.append(root / "bin" / "WinDivert.dll")
    for p in candidates:
        if p.exists():
            return p
    return candidates[-1]


def domain_matches(host: str, suffixes: tuple[str, ...]) -> bool:
    h = host.lower().rstrip(".")
    for s in suffixes:
        if s.startswith("."):
            if h.endswith(s):
                return True
        elif h == s or h.endswith("." + s):
            return True
    return False


def is_ru_excluded(host: str) -> bool:
    return domain_matches(host, RU_EXCLUDE_SUFFIXES)


def is_braslet_domain(host: str) -> bool:
    return (not is_ru_excluded(host)) and domain_matches(host, BRASLET_QUIC_SUFFIXES)


def is_tcp_bridge_domain(
    host: str,
    extra_domains: tuple[str, ...] = (),
    active_domains: tuple[str, ...] | None = None,
) -> bool:
    if is_ru_excluded(host) or is_braslet_domain(host):
        return False
    if active_domains is not None:
        return bool(active_domains) and domain_matches(host, active_domains)
    return domain_matches(host, DEFAULT_TCP_BRIDGE_SUFFIXES) or (
        bool(extra_domains) and domain_matches(host, extra_domains)
    )


def is_managed_domain(
    host: str,
    extra_domains: tuple[str, ...] = (),
    active_domains: tuple[str, ...] | None = None,
) -> bool:
    return is_braslet_domain(host) or is_tcp_bridge_domain(host, extra_domains, active_domains)


def is_local_infra_or_direct(host: str) -> bool:
    h = host.lower().rstrip(".")
    if not h or "." not in h:
        return True
    return (
        is_ru_excluded(h)
        or domain_matches(h, DIRECT_PASSTHROUGH_SUFFIXES)
        or domain_matches(h, LOCAL_INFRA_SKIP_SUFFIXES)
        or domain_matches(h, ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES)
    )


def is_local_tcp_bypass(sni: str) -> bool:
    h = sni.lower().rstrip(".")
    if not h or is_local_infra_or_direct(h) or h in GOOGLE_SEARCH_BYPASS_SKIP:
        return False
    return True


# --- Native Discord Voice Bypass (pure Python, zero external blobs) ---

def is_discord_voice_port(port: int) -> bool:
    return (50000 <= port <= 50100) or (19294 <= port <= 19344)


def is_discord_voice_discovery_or_stun(payload: bytes) -> bool:
    if len(payload) == 74 and payload[:4] == b"\x00\x01\x00\x46":
        return True
    if len(payload) >= 20 and payload[:2] == b"\x00\x01" and payload[4:8] == b"\x21\x12\xa4\x42":
        return True
    return False


def build_discord_voice_decoy() -> bytes:
    header = b"\xc5\x00\x00\x00\x01\x14" + os.urandom(20) + b"\x00\x00\x44\x9e"
    return header + os.urandom(1200 - len(header))


# --- WinDivert 2.2 ctypes ABI (x64, sizeof(WINDIVERT_ADDRESS) == 80) ---

class WinDivertAddress(ctypes.Structure):
    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("Flags", ctypes.c_uint32),
        ("Reserved2", ctypes.c_uint32),
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
        ("DataRest", ctypes.c_ubyte * 56),
    ]


assert ctypes.sizeof(WinDivertAddress) == 80

WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_FLAG_NONE = 0
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
FLAG_OUTBOUND = 1 << 17
FLAG_IPV6 = 1 << 20
FLAG_TCP_CHECKSUM = 1 << 22


def clone_addr(src: WinDivertAddress) -> WinDivertAddress:
    dst = WinDivertAddress()
    ctypes.memmove(ctypes.byref(dst), ctypes.byref(src), ctypes.sizeof(WinDivertAddress))
    return dst


def make_inbound_addr(out_addr: WinDivertAddress, is_ipv6: bool = False) -> WinDivertAddress:
    in_addr = WinDivertAddress()
    in_addr.Timestamp = 0
    in_addr.Flags = FLAG_IPV6 if is_ipv6 else 0
    in_addr.Reserved2 = 0
    in_addr.IfIdx = out_addr.IfIdx
    in_addr.SubIfIdx = out_addr.SubIfIdx
    return in_addr


def load_windivert(dll_path: Path | None = None) -> ctypes.WinDLL:
    path = dll_path if dll_path is not None else resolve_windivert_dll()
    if not path.exists():
        raise FileNotFoundError(
            f"Не найден драйвер WinDivert.dll ({path}). "
            "Скачай официальный WinDivert 2.2.2 и положи WinDivert.dll + WinDivert64.sys в папку bin/."
        )
    dll = ctypes.WinDLL(str(path), use_last_error=True)
    dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
    dll.WinDivertOpen.restype = ctypes.c_void_p
    dll.WinDivertRecv.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(WinDivertAddress),
    ]
    dll.WinDivertRecv.restype = ctypes.c_int
    dll.WinDivertSend.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(WinDivertAddress),
    ]
    dll.WinDivertSend.restype = ctypes.c_int
    dll.WinDivertClose.argtypes = [ctypes.c_void_p]
    dll.WinDivertClose.restype = ctypes.c_int
    dll.WinDivertHelperCalcChecksums.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(WinDivertAddress), ctypes.c_uint64,
    ]
    dll.WinDivertHelperCalcChecksums.restype = ctypes.c_int
    dll.WinDivertHelperCompileFilter.argtypes = [
        ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
        ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_uint),
    ]
    dll.WinDivertHelperCompileFilter.restype = ctypes.c_int
    return dll


# --- Packet Parsing & Construction ---

def parse_ipv4_udp(pkt: bytes) -> tuple[str, int, str, int, bytes] | None:
    if len(pkt) < 28 or (pkt[0] >> 4) != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl + 8 or pkt[9] != 17:
        return None
    src_ip = socket.inet_ntoa(pkt[12:16])
    dst_ip = socket.inet_ntoa(pkt[16:20])
    src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", pkt[ihl : ihl + 8])
    return src_ip, src_port, dst_ip, dst_port, pkt[ihl + 8 : min(len(pkt), ihl + udp_len)]


def parse_ipv6_udp(pkt: bytes) -> tuple[bytes, int, bytes, int, bytes] | None:
    if len(pkt) < 48 or (pkt[0] >> 4) != 6 or pkt[6] != 17:
        return None
    src_ip16 = pkt[8:24]
    dst_ip16 = pkt[24:40]
    src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", pkt[40:48])
    return src_ip16, src_port, dst_ip16, dst_port, pkt[48 : min(len(pkt), 40 + udp_len)]


def build_ipv4_udp_packet(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes, ip_id: int = 0x1234, ttl: int = 64
) -> bytearray:
    total_len = 20 + 8 + len(payload)
    udp_len = 8 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, total_len, ip_id & 0xFFFF, 0x4000, ttl, 17, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return bytearray(ip_hdr + udp_hdr + payload)


def build_ipv6_udp_packet(
    src_ip16: bytes, src_port: int, dst_ip16: bytes, dst_port: int, payload: bytes, hop_limit: int = 64
) -> bytearray:
    udp_len = 8 + len(payload)
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, udp_len, 17, hop_limit, src_ip16, dst_ip16)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return bytearray(ip6_hdr + udp_hdr + payload)


def _internet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_icmp_port_unreachable(orig_pkt: bytes, ip_id: int = 0x5432) -> bytearray | None:
    """Build RFC 792 ICMPv4 Type 3 Code 3 (Port Unreachable) to abort dropped QUIC instantly in browsers."""
    if len(orig_pkt) < 28 or (orig_pkt[0] >> 4) != 4 or orig_pkt[9] != 17:
        return None
    ihl = (orig_pkt[0] & 0x0F) * 4
    if ihl < 20 or len(orig_pkt) < ihl + 8:
        return None
    orig_src = orig_pkt[12:16]
    orig_dst = orig_pkt[16:20]
    quoted = orig_pkt[: ihl + 8]
    icmp_zero = struct.pack("!BBHI", 3, 3, 0, 0) + quoted
    icmp_ck = _internet_checksum(icmp_zero)
    icmp_pkt = struct.pack("!BBHI", 3, 3, icmp_ck, 0) + quoted
    total_len = 20 + len(icmp_pkt)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, total_len, ip_id & 0xFFFF, 0x4000, 64, 1, 0,
        orig_dst, orig_src,
    )
    return bytearray(ip_hdr + icmp_pkt)


def parse_ipv4_tcp_truncated_tls_header(pkt: bytes) -> tuple[int, int, str, int, str, int, bytes] | None:
    """Detect segment #1 of a multi-segment TLS ClientHello (e.g. Chrome MLKEM768 + PermuteExtensions)
    whose SNI was pushed past MSS (~1460B) into TCP segment #2."""
    if len(pkt) < 60 or (pkt[0] >> 4) != 4 or pkt[9] != 6:
        return None
    total_len = struct.unpack("!H", pkt[2:4])[0]
    frag = struct.unpack("!H", pkt[6:8])[0]
    if (frag & 0x3FFF) != 0 or total_len > len(pkt):
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or total_len < ihl + 20:
        return None
    tcp_hdr_len = ((pkt[ihl + 12] >> 4) & 0x0F) * 4
    if tcp_hdr_len < 20 or total_len < ihl + tcp_hdr_len + 45:
        return None
    payload = pkt[ihl + tcp_hdr_len : total_len]
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None
    declared_rec_len = struct.unpack("!H", payload[3:5])[0]
    if declared_rec_len < 42 or (5 + declared_rec_len) <= len(payload):
        return None
    src_ip = socket.inet_ntoa(pkt[12:16])
    dst_ip = socket.inet_ntoa(pkt[16:20])
    src_port, dst_port = struct.unpack("!HH", pkt[ihl : ihl + 4])
    return ihl, tcp_hdr_len, src_ip, src_port, dst_ip, dst_port, payload


def _compute_extra_sld_cut(sni: str, payload: bytes, sni_mid: int) -> int | None:
    """For 3-label domains where sni_mid cuts the leading subdomain (e.g. youtubei.googleapis.com),
    also return a second cut inside the SLD (googleapis) so 3/4-way split breaks both."""
    parsed = parse_sni_with_offset(payload[5:])
    if parsed is None:
        return None
    host, rel_off, slen = parsed
    labels = host.rstrip(".").split(".")
    if len(labels) < 3 or not labels[-2]:
        return None
    pos = 5 + rel_off
    multi_part = (
        len(labels) >= 3
        and f"{labels[-2]}.{labels[-1]}" in _MULTI_PART_PUBLIC_SUFFIXES
    )
    target_idx = len(labels) - 3 if multi_part else len(labels) - 2
    if target_idx <= 0:
        return None
    sld_start = sum(len(lbl) + 1 for lbl in labels[:target_idx])
    sld_mid = pos + sld_start + max(1, len(labels[target_idx]) // 2)
    if sni_mid + 2 < sld_mid < len(payload) - 1:
        return sld_mid
    return None


def parse_ipv4_tcp_tls(pkt: bytes) -> tuple[int, int, str, int, str, int, bytes, str, int] | None:
    if len(pkt) < 60 or (pkt[0] >> 4) != 4 or pkt[9] != 6:
        return None
    total_len = struct.unpack("!H", pkt[2:4])[0]
    frag = struct.unpack("!H", pkt[6:8])[0]
    # Skip IP-fragmented packets (MF or non-zero fragment offset)
    if (frag & 0x3FFF) != 0 or total_len > len(pkt):
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or total_len < ihl + 20:
        return None
    tcp_hdr_len = ((pkt[ihl + 12] >> 4) & 0x0F) * 4
    if tcp_hdr_len < 20 or total_len < ihl + tcp_hdr_len + 45:
        return None
    payload = pkt[ihl + tcp_hdr_len : total_len]
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None
    parsed = parse_sni_with_offset(payload[5:])
    if parsed is None:
        return None
    sni, rel_off, slen = parsed
    pos = 5 + rel_off
    labels = sni.lower().rstrip(".").split(".")
    if len(labels) >= 3 and labels[0] in ("youtubei", "instagram"):
        sni_mid = pos + 2
    elif len(labels) >= 2 and labels[-2]:
        sld_start = slen - len(labels[-1]) - 1 - len(labels[-2])
        sni_mid = pos + max(1, sld_start + max(1, len(labels[-2]) // 2))
    else:
        sni_mid = pos + max(1, slen // 2)
    src_ip = socket.inet_ntoa(pkt[12:16])
    dst_ip = socket.inet_ntoa(pkt[16:20])
    src_port, dst_port = struct.unpack("!HH", pkt[ihl : ihl + 4])
    return ihl, tcp_hdr_len, src_ip, src_port, dst_ip, dst_port, payload, sni, sni_mid


def build_tcp_rst_ack_packet(orig_pkt: bytes) -> bytearray | None:
    if len(orig_pkt) < 40 or (orig_pkt[0] >> 4) != 4 or orig_pkt[9] != 6:
        return None
    ihl = (orig_pkt[0] & 0x0F) * 4
    thl = ((orig_pkt[ihl + 12] >> 4) & 0x0F) * 4
    if len(orig_pkt) < ihl + thl:
        return None
    payload_len = len(orig_pkt) - (ihl + thl)
    src_ip = orig_pkt[12:16]
    dst_ip = orig_pkt[16:20]
    src_port, dst_port, seq, ack = struct.unpack("!HHII", orig_pkt[ihl : ihl + 12])
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0x00, 40, 0x4321, 0x4000, 64, 6, 0, dst_ip, src_ip)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        dst_port, src_port, ack, (seq + max(1, payload_len)) & 0xFFFFFFFF, (5 << 4), 0x14, 0, 0, 0,
    )
    return bytearray(ip_hdr + tcp_hdr)


def parse_ipv6_tcp_tls(pkt: bytes) -> tuple[str, int, str, int, str] | None:
    if len(pkt) < 105 or (pkt[0] >> 4) != 6 or pkt[6] != 6:
        return None
    payload_len = struct.unpack("!H", pkt[4:6])[0]
    total_len = 40 + payload_len
    if total_len > len(pkt) or total_len < 60:
        return None
    tcp_hdr_len = ((pkt[40 + 12] >> 4) & 0x0F) * 4
    if tcp_hdr_len < 20 or total_len < 40 + tcp_hdr_len + 45:
        return None
    payload = pkt[40 + tcp_hdr_len : total_len]
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None
    parsed = parse_sni_with_offset(payload[5:])
    if parsed is None:
        return None
    sni, _rel_off, _slen = parsed
    src_ip = socket.inet_ntop(socket.AF_INET6, pkt[8:24])
    dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[24:40])
    src_port, dst_port = struct.unpack("!HH", pkt[40:44])
    return src_ip, src_port, dst_ip, dst_port, sni


def build_ipv6_tcp_rst_ack_packet(orig_pkt: bytes) -> bytearray | None:
    if len(orig_pkt) < 60 or (orig_pkt[0] >> 4) != 6 or orig_pkt[6] != 6:
        return None
    thl = ((orig_pkt[40 + 12] >> 4) & 0x0F) * 4
    if len(orig_pkt) < 40 + thl:
        return None
    payload_len = len(orig_pkt) - (40 + thl)
    src_ip16 = orig_pkt[8:24]
    dst_ip16 = orig_pkt[24:40]
    src_port, dst_port, seq, ack = struct.unpack("!HHII", orig_pkt[40:52])
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, 20, 6, 64, dst_ip16, src_ip16)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        dst_port, src_port, ack, (seq + max(1, payload_len)) & 0xFFFFFFFF, (5 << 4), 0x14, 0, 0, 0,
    )
    return bytearray(ip6_hdr + tcp_hdr)


_FAKE_TLS_RECORD_CACHE: dict[str, bytes] = {}
BADACK_FUTURE_DELTA = 66000


def _build_tcp_fake_client_hello(fake_sni: str) -> bytes:
    """Build a standard TCP TLS 1.3 ClientHello (strictly without QUIC 0x0039 transport params)."""
    sni_b = fake_sni.encode("ascii")
    ext_sni = struct.pack("!HHH", 0x0000, len(sni_b) + 5, len(sni_b) + 3) + b"\x00" + struct.pack("!H", len(sni_b)) + sni_b
    ext_ver = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    ext_grp = struct.pack("!HHHH", 0x000A, 4, 2, 0x001D)
    ext_sig = struct.pack("!HHHHHH", 0x000D, 8, 6, 0x0403, 0x0804, 0x0401)
    alpn_list = b"\x02h2\x08http/1.1"
    ext_alpn = struct.pack("!HHH", 0x0010, len(alpn_list) + 2, len(alpn_list)) + alpn_list
    pub = X25519PrivateKey.generate().public_key().public_bytes_raw()
    ks_entry = struct.pack("!HH", 0x001D, len(pub)) + pub
    ext_ks = struct.pack("!HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry
    exts = ext_sni + ext_ver + ext_grp + ext_sig + ext_alpn + ext_ks
    ciphers = struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303)
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + ciphers + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    return b"\x01" + struct.pack("!I", len(body))[1:] + body


def get_fake_tls_record(fake_sni: str) -> bytes:
    rec = _FAKE_TLS_RECORD_CACHE.get(fake_sni)
    if rec is None:
        ch = _build_tcp_fake_client_hello(fake_sni)
        rec = b"\x16\x03\x01" + struct.pack("!H", len(ch)) + ch
        _FAKE_TLS_RECORD_CACHE[fake_sni] = rec
    return rec


def _shift_tcp_timestamp_opt(tcp_opts: bytes, delta: int = -600000) -> tuple[bytes, bool]:
    buf = bytearray(tcp_opts)
    pos = 0
    n = len(buf)
    found = False
    while pos < n:
        kind = buf[pos]
        if kind == 0:
            break
        if kind == 1:
            pos += 1
            continue
        if pos + 1 >= n:
            break
        opt_len = buf[pos + 1]
        if opt_len < 2 or pos + opt_len > n:
            break
        if kind == 8 and opt_len == 10:
            tsval = struct.unpack("!I", buf[pos + 2 : pos + 6])[0]
            struct.pack_into("!I", buf, pos + 2, (tsval + delta) & 0xFFFFFFFF)
            found = True
            break
        pos += opt_len
    return bytes(buf), found


def _build_ipv4_tcp_segment(
    orig_pkt: bytes,
    ihl: int,
    thl: int,
    new_payload: bytes,
    seq: int,
    ip_id: int,
    flags: int | None = None,
    ttl: int | None = None,
    tcp_opts: bytes | None = None,
    ack: int | None = None,
) -> bytearray:
    ip_hdr = bytearray(orig_pkt[:ihl])
    tcp_hdr = bytearray(orig_pkt[ihl : ihl + thl])
    if tcp_opts is not None and len(tcp_opts) == (thl - 20):
        tcp_hdr[20:thl] = tcp_opts
    struct.pack_into("!H", ip_hdr, 2, ihl + thl + len(new_payload))
    struct.pack_into("!H", ip_hdr, 4, ip_id & 0xFFFF)
    if ttl is not None:
        ip_hdr[8] = ttl & 0xFF
    struct.pack_into("!H", ip_hdr, 10, 0)
    struct.pack_into("!I", tcp_hdr, 4, seq & 0xFFFFFFFF)
    if ack is not None:
        struct.pack_into("!I", tcp_hdr, 8, ack & 0xFFFFFFFF)
    if flags is not None:
        tcp_hdr[13] = flags & 0xFF
    struct.pack_into("!H", tcp_hdr, 16, 0)
    return bytearray(ip_hdr + tcp_hdr + new_payload)


LOCAL_TCP_STRATEGIES: tuple[str, ...] = (
    "PAWS_FAKE_SNI",
    "MULTIDISORDER_3",
    "BADSEQ_FAKE_SNI",
    "BADSUM_FAKE_SNI",
    "BADACK_FAKE_SNI",
    "TTL_AUTO_FAKE_DISORDER",
)


def _estimate_hops_from_ttl(ttl: int) -> int | None:
    if ttl <= 0 or ttl > 255:
        return None
    if ttl <= 64:
        hops = 64 - ttl
    elif ttl <= 128:
        hops = 128 - ttl
    else:
        hops = 255 - ttl
    return hops if 1 <= hops <= 32 else None


def _strategy_domain_key(sni: str) -> str:
    h = sni.lower().strip().rstrip(".")
    parts = h.split(".")
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in _MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def build_local_tcp_strategy_packets(
    strategy: str,
    orig_pkt: bytes,
    ihl: int,
    thl: int,
    payload: bytes,
    sni: str,
    sni_mid: int,
    next_ip_id: Any,
    auto_ttl: int = 6,
) -> list[tuple[bytearray, bool]]:
    """Build pure-Python local DPI bypass segments for the given strategy.

    Returns a list of (packet_bytes, corrupt_tcp_checksum) tuples.
    All strategies strictly preserve sum(len(real_segments)) == len(payload).
    """
    if strategy == "PAWS_FAKE_SNI" or strategy not in LOCAL_TCP_STRATEGIES:
        pkts = build_paws_fake_and_sni_split_packets(
            orig_pkt, ihl, thl, payload, sni, sni_mid, next_ip_id, auto_ttl=auto_ttl
        )
        return [(p, False) for p in pkts]

    orig_seq, orig_ack = struct.unpack("!II", orig_pkt[ihl + 4 : ihl + 12])
    orig_flags = orig_pkt[ihl + 13]
    is_google_like = domain_matches(
        sni, ("youtube.com", "youtu.be", "ytimg.com", "ggpht.com", "googlevideo.com", "discord.media")
    )
    fake_sni = "www.google.com" if is_google_like else "ya.ru"
    fake_rec = get_fake_tls_record(fake_sni)
    if sni_mid <= 3 and len(payload) > 64:
        cut_points = [2, len(payload) // 2]
    else:
        split_hdr = 2 if sni_mid > 3 else max(1, sni_mid // 2)
        extra_sld_cut = _compute_extra_sld_cut(sni, payload, sni_mid)
        cut_points = [split_hdr, sni_mid]
        if extra_sld_cut is not None:
            cut_points.append(extra_sld_cut)

    def _slice_parts(reverse: bool = False) -> list[tuple[int, bytes, int]]:
        pts = sorted({p for p in cut_points if 0 < p < len(payload)})
        bounds = [0, *pts, len(payload)]
        raw_parts: list[tuple[int, bytes, int]] = []
        last_i = len(bounds) - 2
        for idx_b in range(len(bounds) - 1):
            a, b = bounds[idx_b], bounds[idx_b + 1]
            if b > a:
                flg = (orig_flags | 0x18) if idx_b == last_i else ((orig_flags & ~0x08) | 0x10)
                raw_parts.append((a, payload[a:b], flg))
        return list(reversed(raw_parts)) if reverse else raw_parts

    if strategy == "BADACK_FAKE_SNI":
        # Future ACK (orig_ack + 66000, past SND.NXT): unconditionally discarded by RFC 793 / Linux tcp_ack()
        # (unlike orig_ack - 66000, which can sit inside a server's large MAX.SND.WND and deliver fake bytes to TLS!)
        pkt_fake = _build_ipv4_tcp_segment(
            orig_pkt, ihl, thl, fake_rec,
            seq=orig_seq,
            ack=(orig_ack + BADACK_FUTURE_DELTA) & 0xFFFFFFFF,
            ip_id=next_ip_id(),
            flags=orig_flags,
        )
        out_pkts: list[tuple[bytearray, bool]] = [(pkt_fake, False)]
        for off, seg, flg in _slice_parts(reverse=False):
            out_pkts.append((_build_ipv4_tcp_segment(orig_pkt, ihl, thl, seg, seq=(orig_seq + off) & 0xFFFFFFFF, ip_id=next_ip_id(), flags=flg), False))
        return out_pkts

    if strategy == "MULTIDISORDER_3":
        # Pure fake-free multi-part out-of-order split (tail -> mid -> hdr): ideal for strict CDNs / Meta Proxygen
        return [
            (_build_ipv4_tcp_segment(orig_pkt, ihl, thl, seg, seq=(orig_seq + off) & 0xFFFFFFFF, ip_id=next_ip_id(), flags=flg), False)
            for off, seg, flg in _slice_parts(reverse=True)
        ]

    if strategy == "BADSEQ_FAKE_SNI":
        # Classic zapret2 badseq fake (seq - 10000, ack intact) + multi-cut TLS/SNI split
        pkt_fake = _build_ipv4_tcp_segment(
            orig_pkt, ihl, thl, fake_rec,
            seq=(orig_seq - 10000) & 0xFFFFFFFF,
            ack=orig_ack,
            ip_id=next_ip_id(),
            flags=orig_flags,
        )
        out_pkts = [(pkt_fake, False)]
        for off, seg, flg in _slice_parts(reverse=False):
            out_pkts.append((_build_ipv4_tcp_segment(orig_pkt, ihl, thl, seg, seq=(orig_seq + off) & 0xFFFFFFFF, ip_id=next_ip_id(), flags=flg), False))
        return out_pkts

    if strategy == "BADSUM_FAKE_SNI":
        # Fake ClientHello with corrupted TCP checksum (dropped by target NIC/kernel, parsed by DPI) + mid-SNI split
        pkt_fake = _build_ipv4_tcp_segment(orig_pkt, ihl, thl, fake_rec, seq=orig_seq, ip_id=next_ip_id(), flags=orig_flags)
        s1, s2 = payload[:sni_mid], payload[sni_mid:]
        p1 = _build_ipv4_tcp_segment(orig_pkt, ihl, thl, s1, seq=orig_seq, ip_id=next_ip_id(), flags=(orig_flags & ~0x08) | 0x10)
        p2 = _build_ipv4_tcp_segment(orig_pkt, ihl, thl, s2, seq=(orig_seq + sni_mid) & 0xFFFFFFFF, ip_id=next_ip_id(), flags=orig_flags | 0x18)
        return [(pkt_fake, True), (p1, False), (p2, False)]

    # TTL_AUTO_FAKE_DISORDER: adaptive hop-limited fake + out-of-order mid-SNI split.
    # For nearby servers (<= 4 hops, e.g. local ISP GGC or strict mobile carriers like MegaFon where TTL 1-2 is dropped),
    # skip low-TTL fake completely and use pure out-of-order mid-SNI disorder so fake never reaches the server.
    s1, s2 = payload[:sni_mid], payload[sni_mid:]
    p2 = _build_ipv4_tcp_segment(orig_pkt, ihl, thl, s2, seq=(orig_seq + sni_mid) & 0xFFFFFFFF, ip_id=next_ip_id(), flags=orig_flags | 0x18)
    p1 = _build_ipv4_tcp_segment(orig_pkt, ihl, thl, s1, seq=orig_seq, ip_id=next_ip_id(), flags=(orig_flags & ~0x08) | 0x10)
    if int(auto_ttl) < 3:
        return [(p2, False), (p1, False)]
    clamped_ttl = max(3, min(10, int(auto_ttl)))
    pkt_fake = _build_ipv4_tcp_segment(
        orig_pkt, ihl, thl, fake_rec, seq=orig_seq, ip_id=next_ip_id(), flags=orig_flags, ttl=clamped_ttl,
    )
    return [(pkt_fake, False), (p2, False), (p1, False)]


class LocalTcpStrategyManager:
    """Lightweight TCP handshake conntrack + circular strategy failover (inspired by zapret2)."""

    FLOW_TTL_S = 20.0
    RETRANSMIT_WINDOW_S = 12.0
    RST_FAIL_WINDOW_S = 3.0
    CONFIRM_TTL_S = 1800.0
    MAX_FLOWS = 2048
    MAX_DOMAINS = 512

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # (src_ip, src_port, dst_ip, dst_port) -> dict
        self._flows: dict[tuple[str, int, str, int], dict[str, Any]] = {}
        # domain_key -> dict(idx, confirmed, confirmed_at, fails, est_hops)
        self._domains: dict[str, dict[str, Any]] = {}
        self.last_est_hops: int | None = None
        self.total_switches = 0
        self.total_confirmed = 0

    def _get_domain_state(self, dkey: str) -> dict[str, Any]:
        st = self._domains.get(dkey)
        if st is None:
            if len(self._domains) >= self.MAX_DOMAINS:
                self._domains.pop(next(iter(self._domains)), None)
            st = {"idx": 0, "confirmed": False, "confirmed_at": 0.0, "fails": 0, "est_hops": None}
            self._domains[dkey] = st
        return st

    def _auto_ttl_for(self, st: dict[str, Any]) -> int:
        hops = st.get("est_hops") or self.last_est_hops
        if isinstance(hops, int) and hops >= 5:
            return max(3, min(10, hops - 2))
        if isinstance(hops, int) and 2 <= hops <= 4:
            return max(1, hops - 1)
        return 6

    def on_outbound_client_hello(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        seq: int,
        sni: str,
        now: float | None = None,
    ) -> tuple[str, int, bool]:
        """Select strategy for an outbound ClientHello; auto-rotates safely on TCP retransmit."""
        t = time.perf_counter() if now is None else now
        dkey = _strategy_domain_key(sni)
        fkey = (src_ip, src_port, dst_ip, dst_port)
        switched = False
        with self._lock:
            st = self._get_domain_state(dkey)
            if st["confirmed"] and (t - st["confirmed_at"]) > self.CONFIRM_TTL_S:
                st["confirmed"] = False
            prev = self._flows.get(fkey)
            flow_idx = int(st["idx"]) % len(LOCAL_TCP_STRATEGIES)
            fail_counted = False
            if (
                prev is not None
                and not prev["confirmed"]
                and prev["seq"] == seq
                and (t - prev["sent_at"]) <= self.RETRANSMIT_WINDOW_S
            ):
                fail_counted = bool(prev.get("fail_counted", False))
                if not st["confirmed"]:
                    # Unconfirmed domain: rotate domain strategy immediately if no sibling already moved it
                    if st["idx"] == prev["idx"]:
                        next_idx = (prev["idx"] + 1) % len(LOCAL_TCP_STRATEGIES)
                        st["idx"] = next_idx
                        st["confirmed"] = False
                        st["fails"] = 0
                        switched = True
                        self.total_switches += 1
                    flow_idx = int(st["idx"]) % len(LOCAL_TCP_STRATEGIES)
                else:
                    # Confirmed domain (e.g. healthy googlevideo.com): one dead/IP-blocked CDN node tries
                    # alternate strategies on its own retransmits without poisoning healthy nodes until 2 distinct flows fail.
                    flow_idx = (prev["idx"] + 1) % len(LOCAL_TCP_STRATEGIES)
                    if not fail_counted and st["idx"] == prev["idx"]:
                        fail_counted = True
                        st["fails"] += 1
                        if st["fails"] >= 2:
                            st["idx"] = (st["idx"] + 1) % len(LOCAL_TCP_STRATEGIES)
                            st["confirmed"] = False
                            st["fails"] = 0
                            switched = True
                            self.total_switches += 1
                            flow_idx = int(st["idx"]) % len(LOCAL_TCP_STRATEGIES)
            if len(self._flows) >= self.MAX_FLOWS and fkey not in self._flows:
                self._cleanup_locked(t)
                if len(self._flows) >= self.MAX_FLOWS:
                    self._flows.pop(next(iter(self._flows)), None)
            self._flows[fkey] = {
                "sni": sni,
                "dkey": dkey,
                "seq": seq,
                "idx": flow_idx,
                "sent_at": t,
                "confirmed": False,
                "rst_seen": False,
                "fail_counted": fail_counted,
            }
            return LOCAL_TCP_STRATEGIES[flow_idx], self._auto_ttl_for(st), switched

    def on_inbound_tcp(self, pkt_bytes: bytes, now: float | None = None) -> tuple[str, str, str] | None:
        """Inspect inbound RST, TLS Alert, or TLS ServerHello for tracked local TCP handshakes.

        Returns (event_kind, sni, detail) when a strategy switches or confirms, else None.
        """
        if len(pkt_bytes) < 40 or (pkt_bytes[0] >> 4) != 4 or pkt_bytes[9] != 6:
            return None
        ihl = (pkt_bytes[0] & 0x0F) * 4
        if ihl < 20 or len(pkt_bytes) < ihl + 20:
            return None
        thl = ((pkt_bytes[ihl + 12] >> 4) & 0x0F) * 4
        if thl < 20 or len(pkt_bytes) < ihl + thl:
            return None
        srv_port, cli_port = struct.unpack("!HH", pkt_bytes[ihl : ihl + 4])
        flags = pkt_bytes[ihl + 13]
        srv_ip = socket.inet_ntoa(pkt_bytes[12:16])
        cli_ip = socket.inet_ntoa(pkt_bytes[16:20])
        fkey = (cli_ip, cli_port, srv_ip, srv_port)
        t = time.perf_counter() if now is None else now

        with self._lock:
            flow = self._flows.get(fkey)
            if flow is None or flow["confirmed"]:
                return None
            st = self._get_domain_state(flow["dkey"])

            total_len = struct.unpack("!H", pkt_bytes[2:4])[0]
            end_pos = min(len(pkt_bytes), total_len)
            payload = pkt_bytes[ihl + thl : end_pos]
            is_rst = (flags & 0x04) != 0
            is_tls_alert = len(payload) >= 7 and payload[0] == 0x15

            # 1) Inbound TCP RST or immediate TLS Alert (e.g. fake packet rejected by server) -> rotate strategy
            if is_rst or is_tls_alert:
                if flow["rst_seen"] or (t - flow["sent_at"]) > self.RST_FAIL_WINDOW_S:
                    return None
                flow["rst_seen"] = True
                if st["idx"] == flow["idx"]:
                    if not flow.get("fail_counted", False):
                        flow["fail_counted"] = True
                        st["fails"] += 1
                    if not st["confirmed"] or st["fails"] >= 2:
                        st["idx"] = (st["idx"] + 1) % len(LOCAL_TCP_STRATEGIES)
                        st["confirmed"] = False
                        st["fails"] = 0
                        self.total_switches += 1
                        ev_name = "alert_switch" if is_tls_alert and not is_rst else "rst_switch"
                        return (ev_name, flow["sni"], LOCAL_TCP_STRATEGIES[st["idx"]])
                return None

            # 2) Inbound TLS ServerHello (0x16 ... 0x02) -> confirm strategy & learn path hop count
            if len(payload) >= 6 and payload[0] == 0x16 and payload[5] == 0x02:
                flow["confirmed"] = True
                was_confirmed = bool(st["confirmed"])
                st["idx"] = flow["idx"]
                st["confirmed"] = True
                st["confirmed_at"] = t
                st["fails"] = 0
                hops = _estimate_hops_from_ttl(pkt_bytes[8])
                if hops is not None:
                    st["est_hops"] = hops
                    self.last_est_hops = hops
                self.total_confirmed += 1
                if not was_confirmed and flow["idx"] > 0:
                    hop_txt = f", ~{hops} хопов" if hops is not None else ""
                    return ("confirmed", flow["sni"], f"{LOCAL_TCP_STRATEGIES[flow['idx']]}{hop_txt}")
            return None

    def _cleanup_locked(self, now: float) -> None:
        cutoff = now - self.FLOW_TTL_S
        for k in [k for k, v in self._flows.items() if v["sent_at"] < cutoff]:
            self._flows.pop(k, None)

    def cleanup(self, now: float | None = None) -> None:
        t = time.perf_counter() if now is None else now
        with self._lock:
            self._cleanup_locked(t)


def build_paws_fake_and_sni_split_packets(
    orig_pkt: bytes,
    ihl: int,
    thl: int,
    payload: bytes,
    sni: str,
    sni_mid: int,
    next_ip_id: Any,
    auto_ttl: int = 6,
) -> list[bytearray]:
    """Pure-Python Local DPI bypass: RFC 7323 PAWS timestamp fake (or BADSEQ if no TS) + mid-SNI split."""
    orig_seq, orig_ack = struct.unpack("!II", orig_pkt[ihl + 4 : ihl + 12])
    orig_flags = orig_pkt[ihl + 13]
    orig_opts = orig_pkt[ihl + 20 : ihl + thl]
    fake_opts, has_ts = _shift_tcp_timestamp_opt(orig_opts, delta=-600000)
    # If router/OS stripped TCP Timestamps, fall back to safe hop-independent BADSEQ (seq - 10000),
    # which is guaranteed outside RCV.NXT so servers never deliver fake bytes into TLS.
    fake_ttl = None
    fake_seq = orig_seq if has_ts else ((orig_seq - 10000) & 0xFFFFFFFF)

    is_google_like = domain_matches(
        sni, ("youtube.com", "youtu.be", "ytimg.com", "ggpht.com", "googlevideo.com", "discord.media")
    )
    fake_sni = "www.google.com" if is_google_like else "ya.ru"
    fake_rec = get_fake_tls_record(fake_sni)

    pkt_fake_full = _build_ipv4_tcp_segment(
        orig_pkt, ihl, thl, fake_rec,
        seq=fake_seq, ip_id=0 if is_google_like else next_ip_id(),
        flags=orig_flags, ttl=fake_ttl, tcp_opts=fake_opts,
    )
    seg1 = payload[:sni_mid]
    seg2 = payload[sni_mid:]
    pkt_real_1 = _build_ipv4_tcp_segment(
        orig_pkt, ihl, thl, seg1,
        seq=orig_seq, ip_id=0 if is_google_like else next_ip_id(),
        flags=(orig_flags & ~0x08) | 0x10,
    )
    decoy_tail = (fake_sni.encode("ascii") * ((len(seg2) // max(1, len(fake_sni))) + 1))[: min(len(seg2), 48)]
    pkt_fake_tail = _build_ipv4_tcp_segment(
        orig_pkt, ihl, thl, decoy_tail,
        seq=((orig_seq + sni_mid) if has_ts else (orig_seq - 10000 + sni_mid)) & 0xFFFFFFFF,
        ip_id=next_ip_id(),
        flags=orig_flags, ttl=fake_ttl, tcp_opts=fake_opts,
    )
    pkt_real_2 = _build_ipv4_tcp_segment(
        orig_pkt, ihl, thl, seg2,
        seq=(orig_seq + sni_mid) & 0xFFFFFFFF, ip_id=0 if is_google_like else next_ip_id(),
        flags=orig_flags | 0x18,
    )
    return [pkt_fake_full, pkt_real_1, pkt_fake_tail, pkt_real_2]


# --- DNS Synthesis Helpers ---

def parse_dns_question(payload: bytes) -> tuple[bytes, str, int, int, int, int] | None:
    if len(payload) < 17:
        return None
    txid = payload[0:2]
    flags, qdcount, _ancount, _nscount, arcount = struct.unpack("!HHHHH", payload[2:12])
    if (flags & 0x8000) != 0 or qdcount != 1:
        return None
    pos = 12
    labels: list[str] = []
    n = len(payload)
    while pos < n:
        llen = payload[pos]
        pos += 1
        if llen == 0:
            break
        if (llen & 0xC0) != 0 or pos + llen > n:
            return None
        labels.append(payload[pos : pos + llen].decode("ascii", "ignore"))
        pos += llen
    if pos + 4 > n:
        return None
    qtype, qclass = struct.unpack("!HH", payload[pos : pos + 4])
    return txid, ".".join(labels).lower(), qtype, qclass, pos + 4, arcount


def parse_dns_a_answers(payload: bytes) -> tuple[str, list[str]] | None:
    """Passively extract (qname, [ipv4_answers]) from a standard DNS response (supports CNAME chains)."""
    n = len(payload)
    if n < 28:
        return None
    flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHH", payload[2:12])
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0 or qdcount != 1 or ancount == 0:
        return None
    pos = 12
    labels: list[str] = []
    while pos < n:
        llen = payload[pos]
        pos += 1
        if llen == 0:
            break
        if (llen & 0xC0) != 0 or pos + llen > n:
            return None
        labels.append(payload[pos : pos + llen].decode("ascii", "ignore"))
        pos += llen
    if not labels or pos + 4 > n:
        return None
    _qtype, qclass = struct.unpack("!HH", payload[pos : pos + 4])
    if qclass != 1:
        return None
    pos += 4
    qname = ".".join(labels).lower().rstrip(".")
    ips: list[str] = []
    for _ in range(min(ancount, 32)):
        # Skip compressed/uncompressed answer owner NAME
        steps = 0
        while pos < n and steps < 64:
            b = payload[pos]
            if b == 0:
                pos += 1
                break
            if (b & 0xC0) == 0xC0:
                pos += 2
                break
            if (b & 0xC0) != 0:
                return (qname, ips) if ips else None
            pos += 1 + b
            steps += 1
        if pos + 10 > n:
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", payload[pos : pos + 10])
        pos += 10
        if pos + rdlen > n:
            break
        if rtype == 1 and rclass == 1 and rdlen == 4:
            first_oct = payload[pos]
            if first_oct not in (0, 127):
                ips.append(socket.inet_ntoa(payload[pos : pos + 4]))
        pos += rdlen
    return (qname, ips) if ips else None


def build_dns_https_h3_response(query_payload: bytes, q_end: int, has_edns: bool = False) -> bytes:
    txid = query_payload[0:2]
    rd = query_payload[2] & 0x01
    hdr = txid + struct.pack("!HHHHH", 0x8080 | (rd << 8), 1, 1, 0, 1 if has_edns else 0)
    question = query_payload[12:q_end]
    alpn_val = b"\x02h3"
    svc_param = struct.pack("!HH", 1, len(alpn_val)) + alpn_val
    rdata = struct.pack("!H", 1) + b"\x00" + svc_param
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, 60, len(rdata)) + rdata
    edns = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00" if has_edns else b""
    return hdr + question + answer + edns


def build_dns_a_response(query_payload: bytes, q_end: int, ipv4_str: str, ttl: int = 15, has_edns: bool = False) -> bytes:
    txid = query_payload[0:2]
    rd = query_payload[2] & 0x01
    hdr = txid + struct.pack("!HHHHH", 0x8080 | (rd << 8), 1, 1, 0, 1 if has_edns else 0)
    question = query_payload[12:q_end]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ipv4_str)
    edns = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00" if has_edns else b""
    return hdr + question + answer + edns


def build_dns_empty_noerror(query_payload: bytes, q_end: int, has_edns: bool = False) -> bytes:
    txid = query_payload[0:2]
    rd = query_payload[2] & 0x01
    hdr = txid + struct.pack("!HHHHH", 0x8080 | (rd << 8), 1, 0, 0, 1 if has_edns else 0)
    question = query_payload[12:q_end]
    edns = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00" if has_edns else b""
    return hdr + question + edns


TG_DIVERT_CLAUSE = (
    b"(ip and tcp and ("
    b"tcp.SrcPort == 34433 or ("
    b"(tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 5222) and "
    b"ip.DstAddr != 149.154.164.13 and ip.DstAddr != 149.154.167.99 and ("
    b"(ip.DstAddr >= 149.154.160.0 and ip.DstAddr <= 149.154.175.255) or "
    b"(ip.DstAddr >= 91.108.4.0 and ip.DstAddr <= 91.108.23.255) or "
    b"(ip.DstAddr >= 91.108.56.0 and ip.DstAddr <= 91.108.59.255) or "
    b"(ip.DstAddr >= 95.161.64.0 and ip.DstAddr <= 95.161.79.255)"
    b"))))"
)

INBOUND_TCP_TRACK_CLAUSE = (
    b"(inbound and !loopback and ip and "
    b"(tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443) and "
    b"(tcp.Rst or (tcp.PayloadLength >= 7 and tcp.PayloadLength <= 40 and tcp.Payload[0] == 21 and tcp.Payload[1] == 3) or "
    b"(tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 2)))"
)

INBOUND_DNS_TRACK_CLAUSE = (
    b"(inbound and !loopback and ip and udp.SrcPort == 53 and udp.PayloadLength >= 28)"
)

DIVERT_FILTER_ONLINE = (
    b"(outbound and !loopback and ("
    b"udp.DstPort == 53 or "
    b"udp.DstPort == 443 or "
    b"(ip and ((udp.DstPort >= 50000 and udp.DstPort <= 50100) or (udp.DstPort >= 19294 and udp.DstPort <= 19344)) "
    b"and udp.PayloadLength >= 20 and udp.Payload[0] == 0 and udp.Payload[1] == 1) or "
    + TG_DIVERT_CLAUSE
    + b" or "
    b"(ip and (tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) "
    b"and tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[5] == 1) or "
    b"(ipv6 and tcp.DstPort == 443 and tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[5] == 1)"
    b")) or "
    + INBOUND_TCP_TRACK_CLAUSE
    + b" or "
    + INBOUND_DNS_TRACK_CLAUSE
)

DIVERT_FILTER_LOCAL = (
    b"(outbound and !loopback and ("
    b"udp.DstPort == 53 or "
    b"udp.DstPort == 443 or "
    b"(ip and ((udp.DstPort >= 50000 and udp.DstPort <= 50100) or (udp.DstPort >= 19294 and udp.DstPort <= 19344)) "
    b"and udp.PayloadLength >= 20 and udp.Payload[0] == 0 and udp.Payload[1] == 1) or "
    + TG_DIVERT_CLAUSE
    + b" or "
    b"(ip and (tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) "
    b"and tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[5] == 1) or "
    b"(ipv6 and tcp.DstPort == 443 and tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[5] == 1)"
    b")) or "
    + INBOUND_TCP_TRACK_CLAUSE
    + b" or "
    + INBOUND_DNS_TRACK_CLAUSE
)


def _ensure_tg_firewall_rule(port: int = TG_PROXY_PORT) -> None:
    """Allow WinDivert-reflected inbound TCP strictly from official Telegram DC CIDRs to local bridge port."""
    if sys.platform != "win32":
        return
    rule_name = "QuicBraslet-Telegram-Bridge"
    remote_ips = (
        "149.154.160.0/20,91.108.4.0/22,91.108.8.0/21,"
        "91.108.16.0/21,91.108.56.0/22,95.161.64.0/20"
    )
    try:
        chk = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
            capture_output=True,
            timeout=3,
            creationflags=CREATE_NO_WINDOW,
        )
        if chk.returncode != 0:
            subprocess.run(
                [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=allow", "protocol=TCP",
                    f"localport={port}", f"remoteip={remote_ips}", "profile=any",
                ],
                capture_output=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
    except Exception:
        pass


class BrasletEngine:
    """Unified Local/Online DPI & QUIC Connection Migration engine."""

    def __init__(self, config: AppConfig, log_cb: Any = None) -> None:
        self.config = config
        self.mode = config.mode
        self.extra_domains = tuple(config.extra_tcp_domains)
        self.active_tcp_domains = config.active_tcp_bridge_domains()
        self.public_hybrid = self.mode == "online" and config.is_using_public_helper()
        self.route_all_apps = self.mode == "online" and (not self.public_hybrid) and bool(config.route_all_apps)
        self.public_eu_domains = config.active_public_ai_domains()
        self._helper_hosts: set[str] = set()
        for raw_ep in (config.eu_endpoint, config.msk_endpoint):
            ep = parse_endpoint(raw_ep)
            if ep is not None and ep[0]:
                self._helper_hosts.add(ep[0].lower().rstrip("."))
        self._log_cb = log_cb
        self.dll = load_windivert()
        self.handle: int | None = None
        self._send_lock = threading.Lock()
        self._stop_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._ip_id = 100
        self._running = False
        self._ready = False
        self._started_at = 0.0

        self.relay_eu: TokenRelayClient | None = None
        self.relay_msk: TokenRelayClient | None = None
        self.quic_proxy: QuicBoosterProxy | None = None
        self.sni_bridge: TokenSniBridge | None = None
        self.tg_bridge: TelegramWsServer | None = None

        self._discord_voice_seen: set[str] = set()
        self._discord_voice_flows: dict[tuple[str, int, str, int], tuple[int, float]] = {}
        self._local_tcp_seen: set[str] = set()
        self._ip_sni_cache: dict[str, tuple[str, float]] = {}
        self._tcp_strategy_mgr = LocalTcpStrategyManager()
        self._stale_rst_attempts: dict[tuple[str, str], tuple[int, float]] = {}
        self._doh_warned: set[str] = set()
        self._local_quic_pending: dict[tuple[str, int, str, int], tuple[q.StreamReassembler, float]] = {}
        self._local_quic_drop_flows: dict[tuple[str, int, str, int], tuple[float, int]] = {}
        self._dynamic_quic_domains: dict[str, float] = {}
        self._quic_incompatible_domains: dict[str, float] = {}
        self._bridge_bypass_hosts: dict[str, float] = {}
        self._tg_orig_port: dict[tuple[str, int], int] = {}
        self._quic_ip_pool: LoopbackIpAllocator | None = LoopbackIpAllocator(32, LOCAL_LOOPBACK_IP, max_ips=128)
        self._tcp_ip_pool: LoopbackIpAllocator | None = LoopbackIpAllocator(64, LOCAL_TCP_ONLY_IP, max_ips=256)

        self.total_dns_h3 = 0
        self.total_dns_aaaa_drop = 0
        self.total_dns_a = 0
        self.total_stale_rst = 0
        self.total_voice_bypassed = 0
        self.total_local_tcp_splits = 0
        self.total_local_quic_drops = 0

    def _is_helper_host(self, host: str) -> bool:
        h = host.lower().rstrip(".")
        return h in self._helper_hosts

    def _is_quic_incompatible(self, host: str, now: float | None = None) -> bool:
        h = host.lower().rstrip(".")
        t = time.perf_counter() if now is None else now
        with self._state_lock:
            ts = self._quic_incompatible_domains.get(h)
            if ts is not None:
                if t - ts < QuicBoosterProxy.INCOMPATIBLE_TTL_S:
                    return True
                self._quic_incompatible_domains.pop(h, None)
            ck = extract_ggc_cluster_key(h)
            if ck is not None:
                cts = self._quic_incompatible_domains.get(ck)
                if cts is not None:
                    if t - cts < QuicBoosterProxy.INCOMPATIBLE_TTL_S:
                        return True
                    self._quic_incompatible_domains.pop(ck, None)
            if h.endswith(".googlevideo.com") or h.endswith(".xn--ngstr-lra8j.com"):
                wts = self._quic_incompatible_domains.get("*.googlevideo.com")
                if wts is not None:
                    if t - wts < QuicBoosterProxy.INCOMPATIBLE_TTL_S:
                        return True
                    self._quic_incompatible_domains.pop("*.googlevideo.com", None)
            return False

    def _is_bridge_bypassed(self, host: str, now: float | None = None) -> bool:
        h = host.lower().rstrip(".")
        t = time.perf_counter() if now is None else now
        with self._state_lock:
            ts = self._bridge_bypass_hosts.get(h)
            if ts is not None:
                if t - ts < 180.0:
                    return True
                self._bridge_bypass_hosts.pop(h, None)
            ck = extract_ggc_cluster_key(h)
            if ck is not None:
                cts = self._bridge_bypass_hosts.get(ck)
                if cts is not None:
                    if t - cts < 180.0:
                        return True
                    self._bridge_bypass_hosts.pop(ck, None)
            return False

    def _mark_bridge_unreachable(self, host: str) -> None:
        h = host.lower().rstrip(".")
        if not h:
            return
        now = time.perf_counter()
        ck = extract_ggc_cluster_key(h)
        with self._state_lock:
            if len(self._bridge_bypass_hosts) >= 256:
                self._bridge_bypass_hosts.clear()
            self._bridge_bypass_hosts[h] = now
            self._quic_incompatible_domains[h] = now
            if ck is not None:
                self._bridge_bypass_hosts[ck] = now
                self._quic_incompatible_domains[ck] = now

    def _mark_quic_incompatible(self, host: str) -> None:
        h = host.lower().rstrip(".")
        if not h:
            return
        now = time.perf_counter()
        with self._state_lock:
            if len(self._quic_incompatible_domains) >= 512:
                self._quic_incompatible_domains.clear()
            self._quic_incompatible_domains[h] = now
            self._dynamic_quic_domains.pop(h, None)

    def _register_dynamic_quic_domain(self, host: str) -> bool:
        h = host.lower().rstrip(".")
        if not h or self._is_quic_incompatible(h):
            return False
        now = time.perf_counter()
        with self._state_lock:
            if h in self._dynamic_quic_domains:
                return False
            if len(self._dynamic_quic_domains) >= 256:
                self._dynamic_quic_domains.pop(next(iter(self._dynamic_quic_domains)), None)
            self._dynamic_quic_domains[h] = now
        self._log(f"[ДИНАМ-QUIC] {h} -> подключён к QUIC-Браслету (RFC 9000)")
        return True

    def _is_google_anycast_without_msk(self, host: str) -> bool:
        if self.relay_msk is not None:
            return False
        h = host.lower().rstrip(".")
        return domain_matches(h, GOOGLE_ANYCAST_SUFFIXES) and "googlevideo.com" not in h

    def _is_eligible_dynamic_quic(self, host: str) -> bool:
        h = host.lower().rstrip(".")
        if not h or "." not in h or self._is_helper_host(h) or is_local_infra_or_direct(h):
            return False
        if domain_matches(h, DIRECT_LOCAL_TCP_ONLY_SUFFIXES):
            return False
        if h in GOOGLE_SEARCH_BYPASS_SKIP or domain_matches(h, ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES):
            return False
        if domain_matches(h, GEO_FORCE_RELAY_ONLY_SUFFIXES) or self._is_google_anycast_without_msk(h):
            return False
        if self.public_hybrid and domain_matches(h, self.public_eu_domains):
            return False
        if self._is_quic_incompatible(h):
            return False
        return True

    def _should_use_quic_braslet_dns(self, host: str) -> bool:
        if self.mode != "online":
            return False
        h = host.lower().rstrip(".")
        if not h or self._is_helper_host(h) or is_local_infra_or_direct(h):
            return False
        if domain_matches(h, DIRECT_LOCAL_TCP_ONLY_SUFFIXES):
            return False
        if self._is_quic_incompatible(h) or domain_matches(h, GEO_FORCE_RELAY_ONLY_SUFFIXES):
            return False
        if self._is_google_anycast_without_msk(h):
            return False
        if self.public_hybrid and domain_matches(h, self.public_eu_domains):
            return False
        if domain_matches(h, UNICAST_BRASLET_QUIC_SUFFIXES):
            # On a personal EU server without MSK helper, if www.youtube.com goes via EU TCP-bridge
            # (e.g. route_all_apps=True), YouTube assigns EU GGC nodes (173.194.x.x / 185.181.x.x)
            # where direct Russian UDP migration fails and freezes h3 at ~148B -> use TCP-only 127.0.0.4.
            if (
                "googlevideo.com" in h
                and not self.public_hybrid
                and self.relay_msk is None
                and self._should_use_tcp_only_dns("www.youtube.com")
            ):
                return False
            return True
        if self.relay_msk is not None and is_braslet_domain(h):
            return True
        with self._state_lock:
            ts = self._dynamic_quic_domains.get(h)
            if ts is not None:
                if (time.perf_counter() - ts) < 1800.0:
                    return True
                self._dynamic_quic_domains.pop(h, None)
        return False

    def _should_use_tcp_only_dns(self, host: str) -> bool:
        if self.mode != "online":
            return False
        h = host.lower().rstrip(".")
        if not h or self._is_helper_host(h) or is_local_infra_or_direct(h):
            return False
        if domain_matches(h, DIRECT_LOCAL_TCP_ONLY_SUFFIXES):
            return False
        if self._is_bridge_bypassed(h):
            return False
        if self.public_hybrid:
            return bool(self.public_eu_domains) and domain_matches(h, self.public_eu_domains)
        if self.route_all_apps:
            return not domain_matches(h, ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES)
        return is_managed_domain(h, self.extra_domains, active_domains=self.active_tcp_domains)

    def _lookup_loopback_host(self, ip: str) -> str | None:
        tcp_pool = getattr(self, "_tcp_ip_pool", None)
        if tcp_pool is not None:
            host = tcp_pool.resolve_ip(ip)
            if host:
                return host
        quic_pool = getattr(self, "_quic_ip_pool", None)
        if quic_pool is not None:
            return quic_pool.resolve_ip(ip)
        return None

    def _log(self, msg: str) -> None:
        safe_log(msg, self._log_cb)

    def _next_ip_id(self) -> int:
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        return self._ip_id

    def _inject_packet(
        self, pkt: bytearray, addr: WinDivertAddress, calc_cksum: bool = True, bad_tcp_cksum: bool = False
    ) -> None:
        if not self.handle or not self._running:
            return
        send_addr = clone_addr(addr) if bad_tcp_cksum else addr
        buf = (ctypes.c_ubyte * len(pkt)).from_buffer(pkt)
        if calc_cksum or bad_tcp_cksum:
            self.dll.WinDivertHelperCalcChecksums(buf, len(pkt), ctypes.byref(send_addr), 0)
        if bad_tcp_cksum and len(pkt) >= 40 and (pkt[0] >> 4) == 4 and pkt[9] == 6:
            ihl = (pkt[0] & 0x0F) * 4
            if ihl >= 20 and len(pkt) >= ihl + 18:
                pkt[ihl + 16] ^= 0xFF
                send_addr.Flags &= ~FLAG_TCP_CHECKSUM
        with self._send_lock:
            if self.handle and self._running:
                self.dll.WinDivertSend(self.handle, buf, len(pkt), None, ctypes.byref(send_addr))

    def _pass_outbound(self, raw_buf: ctypes.Array, pkt_len: int, addr: WinDivertAddress) -> None:
        with self._send_lock:
            if self.handle and self._running:
                self.dll.WinDivertSend(self.handle, raw_buf, pkt_len, None, ctypes.byref(addr))

    def get_stats(self) -> dict[str, Any]:
        qp = self.quic_proxy
        sb = self.sni_bridge
        tg = self.tg_bridge
        d_kb = ((qp.totals.direct_tx + qp.totals.direct_rx) / 1024.0) if qp else 0.0
        r_kb = ((qp.totals.relay_tx + qp.totals.relay_rx) / 1024.0) if qp else 0.0
        pct = (100.0 * d_kb / (d_kb + r_kb)) if (d_kb + r_kb) > 0 else 0.0
        rx_b = (
            (qp.totals.direct_rx + qp.totals.relay_rx if qp else 0)
            + (sb.rx_bytes + sb.local_rx_bytes if sb else 0)
            + (tg.rx_bytes if tg else 0)
        )
        tx_b = (
            (qp.totals.direct_tx + qp.totals.relay_tx if qp else 0)
            + (sb.tx_bytes + sb.local_tx_bytes if sb else 0)
            + (tg.tx_bytes if tg else 0)
        )
        bridge_b = (sb.total_bytes if sb else 0) + (qp.totals.relay_rx + qp.totals.relay_tx if qp else 0)
        has_counters = self.mode == "online" or (tg is not None and (tg.rx_bytes + tg.tx_bytes) > 0)
        latency_ms = self.relay_eu.connect_rtt_ms if (self.mode == "online" and self.relay_eu is not None) else None
        return {
            "mode": self.mode,
            "running": self._running,
            "ready": self._ready,
            "uptime_s": int(time.perf_counter() - self._started_at) if (self._running and self._started_at) else 0,
            "started_monotonic": self._started_at,
            "direct_kb": d_kb,
            "relay_kb": r_kb,
            "direct_pct": pct,
            "quic_flows": qp.total_flows_created if qp else 0,
            "quic_direct_flows": qp.total_switched_direct if qp else 0,
            "quic_fallbacks": qp.total_fallbacks if qp else 0,
            "quic_resets": qp.total_resets_intercepted if qp else 0,
            "tcp_conns": sb.total_conns if sb else 0,
            "tcp_kb": (sb.total_bytes / 1024.0) if sb else 0.0,
            "bridge_bytes": bridge_b,
            "rx_bytes": rx_b if has_counters else None,
            "tx_bytes": tx_b if has_counters else None,
            "has_traffic_counters": has_counters,
            "traffic_scope": "Трафик моста / прокси" if self.mode == "online" else ("Трафик Telegram WS" if has_counters else "Не измеряется в локальном режиме"),
            "latency_ms": latency_ms,
            "local_tcp_splits": self.total_local_tcp_splits,
            "local_quic_drops": self.total_local_quic_drops,
            "voice_bypassed": self.total_voice_bypassed,
        }

    def start_background(self, on_ready: Any = None, on_error: Any = None) -> threading.Thread:
        def _runner() -> None:
            try:
                self.start(on_ready=on_ready)
            except Exception as e:
                was_cancelled = self._cancel_event.is_set()
                self.stop()
                if on_error and not was_cancelled:
                    try:
                        on_error(str(e))
                    except Exception:
                        pass

        t = threading.Thread(target=_runner, daemon=True, name=f"braslet-{self.mode}")
        t.start()
        return t

    def _start_online_components(self) -> None:
        # Always enable local PAWS + SNI multi-split in Online mode too so all non-bridge sites
        # (YouTube, Instagram, Discord, BBC, SoundCloud, etc.) run at full direct home speed.
        subprocess.run(
            ["netsh", "interface", "tcp", "set", "global", "timestamps=enabled"],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
        )
        get_fake_tls_record("www.google.com")
        get_fake_tls_record("ya.ru")

        eu = parse_endpoint(self.config.eu_endpoint)
        if not eu or len(self.config.token.strip()) < 8:
            raise RuntimeError(
                "Для Онлайн-режима укажи адрес сервера-помощника и токен (минимум 8 символов) в Настройках сервера."
            )
        eu_host, eu_port = eu
        token = self.config.token.strip()
        spki_pins = self.config.effective_spki_pins()
        use_tls = True if spki_pins else self.config.use_tls

        if self._cancel_event.is_set():
            return
        self._log(f"[1/4] Подключаю основной помощник ({eu_host}:{eu_port})...")
        self.relay_eu = TokenRelayClient("EU", eu_host, eu_port, token, use_tls=use_tls, spki_pins=spki_pins, log_cb=self._log_cb)
        if self._cancel_event.is_set():
            return
        self._log("      Основной помощник подключен.")

        msk = parse_endpoint(self.config.msk_endpoint)
        if msk and not self._cancel_event.is_set():
            msk_host, msk_port = msk
            self._log(f"[2/4] Подключаю доп. помощник для Google Anycast ({msk_host}:{msk_port})...")
            try:
                self.relay_msk = TokenRelayClient("MSK", msk_host, msk_port, token, use_tls=use_tls, log_cb=self._log_cb)
                self._log("      Дополнительный помощник подключен.")
            except Exception as e:
                self._log(f"      Доп. помощник недоступен ({e}), работаю через основной.")
                self.relay_msk = None
        else:
            self._log("[2/4] Дополнительный помощник не указан, работаю через основной.")

        if self._cancel_event.is_set():
            return
        if self.public_hybrid:
            # Dual-loopback hybrid Online mode:
            # - 127.0.0.3:443 UDP+TCP -> full RFC 9000 QUIC-Braslet (googlevideo, X, Discord CDN, dynamic HTTP/3)
            # - 127.0.0.4:443 TCP-only -> EU Zero-MITM bridge (AI, Turnstile, RuTracker; UDP closed -> instant TCP)
            self._log("[3/4] Запускаю движок 127.0.0.3 (QUIC-Браслет) + 127.0.0.4 (TCP-мост EU)...")
            self.quic_proxy = QuicBoosterProxy(
                listen_ip=LOCAL_LOOPBACK_IP,
                listen_port=443,
                log_cb=self._log_cb,
                public_quic_only=True,
                on_domain_incompatible=self._mark_quic_incompatible,
            )
            self.quic_proxy.start_with_relays(self.relay_eu, self.relay_msk, background=True)
        else:
            all_tag = " · Все сайты" if self.route_all_apps else ""
            self._log(f"[3/4] Запускаю движок 127.0.0.3 (QUIC-Браслет) + 127.0.0.4 (TCP-мост IPv4{all_tag})...")
            self.quic_proxy = QuicBoosterProxy(
                listen_ip=LOCAL_LOOPBACK_IP,
                listen_port=443,
                log_cb=self._log_cb,
                public_quic_only=False,
                on_domain_incompatible=self._mark_quic_incompatible,
            )
            self.quic_proxy.start_with_relays(self.relay_eu, self.relay_msk, background=True)
        if self._cancel_event.is_set():
            return
        self.sni_bridge = TokenSniBridge(
            LOCAL_LOOPBACK_IP,
            eu_host,
            eu_port,
            token,
            use_tls=use_tls,
            log_cb=self._log_cb,
            relay_resolver=self.relay_eu,
            tcp_bridge_disabled=False,
            bridge_domains=self.config.active_public_ai_domains() if self.config.is_using_public_helper() else None,
            spki_pins=spki_pins,
            extra_listen_ips=(LOCAL_TCP_ONLY_IP,),
            ip_host_lookup=self._lookup_loopback_host,
            on_bridge_unreachable=self._mark_bridge_unreachable,
        )
        self.sni_bridge.start(ports=(443, 80))
        iface = (self.quic_proxy.bind_ip if self.quic_proxy else "") or "auto"
        self._log(f"      Движок готов (прямой интерфейс: {iface}, без MITM).")

    def _start_local_components(self) -> None:
        if self._cancel_event.is_set():
            return
        self._log("[1/2] Включаю TCP Timestamps (RFC 7323 PAWS) для локального обхода...")
        subprocess.run(
            ["netsh", "interface", "tcp", "set", "global", "timestamps=enabled"],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
        )
        get_fake_tls_record("www.google.com")
        get_fake_tls_record("ya.ru")
        self._log("      Локальный PAWS + разрез SNI и Discord Voice готовы (без серверов).")

    def start(self, on_ready: Any = None) -> None:
        if self._cancel_event.is_set():
            return
        if self.config.enable_telegram:
            _ensure_tg_firewall_rule(TG_PROXY_PORT)
            if self._cancel_event.is_set():
                return
            tg_bridge_opener = None
            if self.mode == "online" and not self.public_hybrid:
                eu = parse_endpoint(self.config.eu_endpoint)
                tok = self.config.token.strip()
                if eu and len(tok) >= 8:
                    eu_h, eu_p = eu
                    pins = self.config.effective_spki_pins()
                    tls_on = True if pins else self.config.use_tls
                    tg_bridge_opener = lambda dst_ip, dst_port, _h=eu_h, _p=eu_p, _t=tok, _tls=tls_on, _pins=pins: (
                        open_helper_tcp_bridge(_h, _p, _t, dst_ip, dst_port, use_tls=_tls, spki_pins=_pins)
                    )
            self.tg_bridge = TelegramWsServer(
                port=TG_PROXY_PORT,
                log_cb=self._log_cb,
                tcp_bridge_opener=tg_bridge_opener,
            )
            self.tg_bridge.start()

        if self._cancel_event.is_set():
            self.stop()
            return

        if self.mode == "online":
            self._start_online_components()
            if self._cancel_event.is_set():
                self.stop()
                return
            self._log("[4/4] Включаю перехват WinDivert (DNS + Discord Voice)...")
            flt = DIVERT_FILTER_ONLINE
        else:
            self._start_local_components()
            if self._cancel_event.is_set():
                self.stop()
                return
            self._log("[2/2] Включаю локальный перехват WinDivert (PAWS + SNI + Discord Voice)...")
            flt = DIVERT_FILTER_LOCAL

        with self._stop_lock:
            if self._cancel_event.is_set():
                h = None
            else:
                h = self.dll.WinDivertOpen(flt, WINDIVERT_LAYER_NETWORK, 100, WINDIVERT_FLAG_NONE)
                if not h or h == INVALID_HANDLE_VALUE:
                    err = ctypes.get_last_error()
                    raise RuntimeError(f"WinDivertOpen failed (winerr={err}). Запусти приложение от имени администратора.")
                self.handle = h
                self._running = True
                self._ready = True
                self._started_at = time.perf_counter()

        if h is None:
            self.stop()
            return

        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        threading.Thread(target=self._maintenance_loop, daemon=True, name="engine-maint").start()

        if self.mode == "online":
            self._log("[ГОТОВО] Онлайн-режим активен: QUIC-Браслет (прямой IP) + TCP-мост IPv4.")
        else:
            self._log("[ГОТОВО] Локальный режим активен (без серверов).")

        if on_ready and not self._cancel_event.is_set():
            try:
                on_ready()
            except Exception:
                pass

        self._recv_loop()

    def stop(self) -> None:
        self._cancel_event.set()
        with self._stop_lock:
            was_running = (
                self._running
                or self.handle is not None
                or self.sni_bridge is not None
                or self.quic_proxy is not None
                or self.tg_bridge is not None
                or self.relay_eu is not None
                or self.relay_msk is not None
            )
            self._running = False
            self._ready = False
            h = self.handle
            self.handle = None
            sni_br = self.sni_bridge
            self.sni_bridge = None
            tg_br = self.tg_bridge
            self.tg_bridge = None
            qp = self.quic_proxy
            self.quic_proxy = None
            r_eu = self.relay_eu
            self.relay_eu = None
            r_msk = self.relay_msk
            self.relay_msk = None
            self._quic_ip_pool = LoopbackIpAllocator(32, LOCAL_LOOPBACK_IP, max_ips=128)
            self._tcp_ip_pool = LoopbackIpAllocator(64, LOCAL_TCP_ONLY_IP, max_ips=256)

        if h:
            try:
                self.dll.WinDivertClose(h)
            except Exception:
                pass
        if sni_br:
            sni_br.stop()
        if tg_br:
            tg_br.stop()
        if qp:
            qp.stop()
        if r_eu:
            r_eu.close()
        if r_msk:
            r_msk.close()
        if was_running:
            try:
                subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=2, creationflags=CREATE_NO_WINDOW)
            except Exception:
                pass

    def _recv_loop(self) -> None:
        buf_size = 65535
        raw_buf = (ctypes.c_ubyte * buf_size)()
        recv_len = ctypes.c_uint(0)
        addr = WinDivertAddress()
        consecutive_errs = 0

        while self._running and self.handle:
            ok = self.dll.WinDivertRecv(
                self.handle, raw_buf, buf_size, ctypes.byref(recv_len), ctypes.byref(addr)
            )
            if not ok:
                if not self._running:
                    break
                consecutive_errs += 1
                if consecutive_errs > 32:
                    time.sleep(0.05)
                continue
            consecutive_errs = 0
            n = recv_len.value
            if n <= 0:
                continue
            try:
                pkt_bytes = bytes(raw_buf[:n])
                # Inbound branch: strictly passive observation (TCP RST/ServerHello + DNS A cache) -> always pass through
                if (addr.Flags & FLAG_OUTBOUND) == 0:
                    if len(pkt_bytes) >= 20 and (pkt_bytes[0] >> 4) == 4:
                        if pkt_bytes[9] == 6:
                            self._observe_inbound_tcp(pkt_bytes)
                        elif pkt_bytes[9] == 17:
                            self._observe_inbound_dns_v4(pkt_bytes)
                    self._pass_outbound(raw_buf, n, addr)
                    continue

                ip_ver = pkt_bytes[0] >> 4

                if ip_ver == 6:
                    p6 = parse_ipv6_udp(pkt_bytes)
                    if p6 is not None:
                        src16, sport, dst16, dport, payload = p6
                        if dport == 53:
                            if self._handle_dns_v6(src16, sport, dst16, dport, payload, addr):
                                continue
                        elif dport == 443:
                            s_ip = socket.inet_ntop(socket.AF_INET6, src16)
                            d_ip = socket.inet_ntop(socket.AF_INET6, dst16)
                            if self._handle_local_quic_udp(s_ip, sport, d_ip, 443, payload):
                                continue
                    elif len(pkt_bytes) >= 105 and pkt_bytes[6] == 6:
                        if self._handle_ipv6_tcp_fallback(pkt_bytes, addr):
                            continue
                    self._pass_outbound(raw_buf, n, addr)
                    continue

                if ip_ver != 4:
                    self._pass_outbound(raw_buf, n, addr)
                    continue

                proto = pkt_bytes[9]
                if proto == 17:
                    p4 = parse_ipv4_udp(pkt_bytes)
                    if p4 is None:
                        self._pass_outbound(raw_buf, n, addr)
                        continue
                    src_ip, src_port, dst_ip, dst_port, payload = p4
                    if dst_port == 53:
                        if self._handle_dns_v4(src_ip, src_port, dst_ip, dst_port, payload, addr):
                            continue
                        self._pass_outbound(raw_buf, n, addr)
                        continue
                    if is_discord_voice_port(dst_port):
                        self._handle_discord_voice_udp(src_ip, src_port, dst_ip, dst_port, payload, addr)
                        self._pass_outbound(raw_buf, n, addr)
                        continue
                    if dst_port == 443:
                        if self._handle_local_quic_udp(src_ip, src_port, dst_ip, dst_port, payload, orig_pkt=pkt_bytes, out_addr=addr):
                            continue
                        self._pass_outbound(raw_buf, n, addr)
                        continue

                elif proto == 6:
                    if self.tg_bridge and self._handle_telegram_tcp_reflect(pkt_bytes, addr):
                        continue
                    if self.mode == "online":
                        if self._handle_stale_tcp_reset(pkt_bytes, addr):
                            continue
                        if self._handle_local_tcp_bypass(pkt_bytes, addr):
                            continue
                    else:
                        if self._handle_local_tcp_bypass(pkt_bytes, addr):
                            continue
            except Exception:
                # Isolate malformed packet errors so one weird packet never stops the engine
                pass

            self._pass_outbound(raw_buf, n, addr)

    def _allocate_quic_loopback_ip(self, host: str) -> str:
        pool = getattr(self, "_quic_ip_pool", None)
        if pool is None:
            pool = LoopbackIpAllocator(32, LOCAL_LOOPBACK_IP, max_ips=128)
            self._quic_ip_pool = pool
        qp = getattr(self, "quic_proxy", None)
        sb = getattr(self, "sni_bridge", None)
        if qp is None and sb is None:
            return pool.allocate(host, bind_fn=None)

        def _bind_quic_and_tcp(ip: str) -> bool:
            if sb is not None and not sb.ensure_listen_ip(ip):
                return False
            if qp is not None and not qp.ensure_listen_ip(ip):
                return False
            return True

        return pool.allocate(host, bind_fn=_bind_quic_and_tcp)

    def _allocate_tcp_loopback_ip(self, host: str) -> str:
        pool = getattr(self, "_tcp_ip_pool", None)
        if pool is None:
            pool = LoopbackIpAllocator(64, LOCAL_TCP_ONLY_IP, max_ips=256)
            self._tcp_ip_pool = pool
        sb = getattr(self, "sni_bridge", None)
        if sb is None:
            return pool.allocate(host, bind_fn=None)
        needs_supercell_port = (
            not self.public_hybrid
            and (self.route_all_apps or self.config.enable_supercell)
            and domain_matches(host, SERVICE_DOMAIN_GROUPS["supercell"])
        )
        extra_ports = (SUPERCELL_GAME_PORT,) if needs_supercell_port else ()
        ip = pool.allocate(host, bind_fn=lambda cand_ip: sb.ensure_listen_ip(cand_ip, extra_ports=extra_ports))
        if extra_ports:
            # Also ensure port 9339 is bound if an already-bound LRU loopback IP was reused
            sb.ensure_listen_ip(ip, extra_ports=extra_ports)
        return ip

    def _is_online_loopback_domain(self, host: str) -> bool:
        if self.mode != "online" or is_local_infra_or_direct(host) or self._is_helper_host(host):
            return False
        return self._should_use_quic_braslet_dns(host) or self._should_use_tcp_only_dns(host)

    def _build_dns_reply_if_boosted(self, payload: bytes) -> bytes | None:
        qinfo = parse_dns_question(payload)
        if qinfo is None:
            return None
        _txid, qname, qtype, qclass, q_end, arcount = qinfo
        if qclass != 1:
            return None
        if self._is_helper_host(qname) or is_local_infra_or_direct(qname):
            return None

        if self.mode == "local":
            if is_local_tcp_bypass(qname) and qtype in (28, 65):
                self.total_dns_aaaa_drop += 1
                return build_dns_empty_noerror(payload, q_end, has_edns=(arcount > 0))
            return None

        # Online mode:
        # 1) QUIC-Braslet domains (unicast googlevideo/X/Discord CDN + dynamic HTTP/3) -> per-host 127.32.x.y + HTTPS(h3)
        if self._should_use_quic_braslet_dns(qname):
            if qtype == 1:
                self.total_dns_a += 1
                ip = self._allocate_quic_loopback_ip(qname)
                return build_dns_a_response(payload, q_end, ip, ttl=15, has_edns=(arcount > 0))
            if qtype == 65:
                self.total_dns_h3 += 1
                return build_dns_https_h3_response(payload, q_end, has_edns=(arcount > 0))
            if qtype == 28:
                self.total_dns_aaaa_drop += 1
                return build_dns_empty_noerror(payload, q_end, has_edns=(arcount > 0))
            return None

        # 2) TCP-only Zero-MITM bridge domains -> per-host 127.64.x.y (prevents HTTP/2 connection coalescing!)
        if self._should_use_tcp_only_dns(qname):
            if qtype == 1:
                self.total_dns_a += 1
                ip = self._allocate_tcp_loopback_ip(qname)
                return build_dns_a_response(payload, q_end, ip, ttl=15, has_edns=(arcount > 0))
            if qtype in (28, 65):
                self.total_dns_aaaa_drop += 1
                return build_dns_empty_noerror(payload, q_end, has_edns=(arcount > 0))
            return None

        # 3) Remaining foreign domains on public EU / manual custom list -> suppress AAAA/HTTPS for clean IPv4 TCP
        if is_local_tcp_bypass(qname) and qtype in (28, 65):
            self.total_dns_aaaa_drop += 1
            return build_dns_empty_noerror(payload, q_end, has_edns=(arcount > 0))

        return None

    def _handle_dns_v4(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes, out_addr: WinDivertAddress
    ) -> bool:
        resp_dns = self._build_dns_reply_if_boosted(payload)
        if resp_dns is None:
            return False
        resp_pkt = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, resp_dns, self._next_ip_id())
        self._inject_packet(resp_pkt, make_inbound_addr(out_addr, is_ipv6=False))
        return True

    def _handle_dns_v6(
        self, src16: bytes, src_port: int, dst16: bytes, dst_port: int, payload: bytes, out_addr: WinDivertAddress
    ) -> bool:
        resp_dns = self._build_dns_reply_if_boosted(payload)
        if resp_dns is None:
            return False
        resp_pkt = build_ipv6_udp_packet(dst16, dst_port, src16, src_port, resp_dns)
        self._inject_packet(resp_pkt, make_inbound_addr(out_addr, is_ipv6=True))
        return True

    def _drop_local_quic_flow(
        self,
        key: tuple[str, int, str, int],
        now: float,
        orig_pkt: bytes | None = None,
        out_addr: WinDivertAddress | None = None,
    ) -> bool:
        send_icmp = False
        with self._state_lock:
            prev = self._local_quic_drop_flows.get(key)
            icmp_cnt = prev[1] if prev is not None else 0
            if orig_pkt is not None and out_addr is not None and icmp_cnt < 3:
                icmp_cnt += 1
                send_icmp = True
            self._local_quic_drop_flows[key] = (now, icmp_cnt)
        self.total_local_quic_drops += 1
        if send_icmp and orig_pkt is not None and out_addr is not None:
            icmp_pkt = build_ipv4_icmp_port_unreachable(orig_pkt, self._next_ip_id())
            if icmp_pkt is not None:
                self._inject_packet(icmp_pkt, make_inbound_addr(out_addr, is_ipv6=False), calc_cksum=True)
        return True

    def _handle_local_quic_udp(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        payload: bytes,
        orig_pkt: bytes | None = None,
        out_addr: WinDivertAddress | None = None,
    ) -> bool:
        if not payload:
            return False
        now = time.perf_counter()
        key = (src_ip, src_port, dst_ip, dst_port)
        with self._state_lock:
            already_dropped = key in self._local_quic_drop_flows
        if already_dropped:
            return self._drop_local_quic_flow(key, now, orig_pkt=orig_pkt, out_addr=out_addr)
        if not (payload[0] & 0x80):
            return False
        chunks = extract_crypto_from_quic_initial(payload)
        if not chunks:
            return False
        with self._state_lock:
            pend = self._local_quic_pending.get(key)
        reasm = pend[0] if pend else q.StreamReassembler()
        for off, cdata in chunks:
            reasm.add(off, cdata)
        sni = extract_sni_from_reasm(reasm)
        if not sni:
            # In Local mode, if passive DNS already confirmed dst_ip belongs exclusively to a bypassed foreign domain
            # (e.g. rr*.googlevideo.com), abort QUIC on Initial packet #1 immediately instead of leaking packet #1.
            if self.mode == "local" and orig_pkt is not None:
                cached_sni = self._lookup_bypass_sni_for_ip(dst_ip, now)
                if cached_sni and is_local_tcp_bypass(cached_sni):
                    with self._state_lock:
                        self._local_quic_pending.pop(key, None)
                    return self._drop_local_quic_flow(key, now, orig_pkt=orig_pkt, out_addr=out_addr)
            with self._state_lock:
                self._local_quic_pending[key] = (reasm, now)
            return False
        with self._state_lock:
            self._local_quic_pending.pop(key, None)
        if orig_pkt is not None and not self._is_helper_host(sni):
            # Also feed IP->SNI cache from QUIC Initials (helps even when Chrome uses Secure DNS / DoH!)
            self._record_ip_sni(dst_ip, sni, is_local_tcp_bypass(sni), now)
        if self._is_helper_host(sni) or is_local_infra_or_direct(sni):
            return False
        if self.mode == "online" and not self._is_online_loopback_domain(sni) and self._is_eligible_dynamic_quic(sni):
            # Dynamically promote newly discovered foreign HTTP/3 domains to QUIC-Braslet (127.0.0.3)
            # and drop this direct Initial so next connection / DNS lookup routes through RFC 9000 migration.
            self._register_dynamic_quic_domain(sni)
            return self._drop_local_quic_flow(key, now, orig_pkt=orig_pkt, out_addr=out_addr)
        if is_local_tcp_bypass(sni) or (self.mode == "online" and self._is_online_loopback_domain(sni)):
            return self._drop_local_quic_flow(key, now, orig_pkt=orig_pkt, out_addr=out_addr)
        return False

    def _handle_telegram_tcp_reflect(self, pkt_bytes: bytes, out_addr: WinDivertAddress) -> bool:
        """WinDivert streamdump-style reflection for Telegram Desktop IPv4 DC TCP flows."""
        if len(pkt_bytes) < 40 or (pkt_bytes[0] >> 4) != 4 or pkt_bytes[9] != 6:
            return False
        ihl = (pkt_bytes[0] & 0x0F) * 4
        if ihl < 20 or len(pkt_bytes) < ihl + 20:
            return False
        src_port, dst_port = struct.unpack("!HH", pkt_bytes[ihl : ihl + 4])
        dst_ip = socket.inet_ntoa(pkt_bytes[16:20])

        # Direction A: Telegram Desktop -> Telegram DC (443/80/5222) => reflect to local TelegramWsServer
        if src_port != TG_PROXY_PORT and dst_port in (443, 80, 5222) and is_telegram_dc_ipv4(dst_ip):
            if len(self._tg_orig_port) > 4096:
                self._tg_orig_port.pop(next(iter(self._tg_orig_port)), None)
            self._tg_orig_port[(dst_ip, src_port)] = dst_port
            ref = bytearray(pkt_bytes)
            ref[12:16], ref[16:20] = pkt_bytes[16:20], pkt_bytes[12:16]
            ref[ihl + 2 : ihl + 4] = struct.pack("!H", TG_PROXY_PORT)
            self._inject_packet(ref, make_inbound_addr(out_addr, is_ipv6=False), calc_cksum=True)
            return True

        # Direction B: local TelegramWsServer (SrcPort == TG_PROXY_PORT) -> reflect back to Telegram Desktop
        if src_port == TG_PROXY_PORT:
            orig_dp = self._tg_orig_port.get((dst_ip, dst_port), 443)
            ref = bytearray(pkt_bytes)
            ref[12:16], ref[16:20] = pkt_bytes[16:20], pkt_bytes[12:16]
            ref[ihl : ihl + 2] = struct.pack("!H", orig_dp)
            self._inject_packet(ref, make_inbound_addr(out_addr, is_ipv6=False), calc_cksum=True)
            return True

        return False

    def _observe_inbound_tcp(self, pkt_bytes: bytes) -> None:
        res = self._tcp_strategy_mgr.on_inbound_tcp(pkt_bytes)
        if res is None:
            return
        kind, sni, detail = res
        if kind == "rst_switch":
            self._log(f"[АВТО-СТРАТЕГИЯ] {sni}: сброс RST -> переключаю на {detail}")
        elif kind == "alert_switch":
            self._log(f"[АВТО-СТРАТЕГИЯ] {sni}: TLS Alert -> переключаю на {detail}")
        elif kind == "confirmed":
            self._log(f"[АВТО-СТРАТЕГИЯ] {sni}: подтверждена {detail}")

    def _observe_inbound_dns_v4(self, pkt_bytes: bytes) -> None:
        p4 = parse_ipv4_udp(pkt_bytes)
        if p4 is None:
            return
        _src_ip, src_port, _dst_ip, _dst_port, payload = p4
        if src_port != 53:
            return
        parsed = parse_dns_a_answers(payload)
        if parsed is None:
            return
        qname, ips = parsed
        if not qname:
            return
        bypass_ok = (not self._is_helper_host(qname)) and is_local_tcp_bypass(qname)
        now = time.perf_counter()
        for ip in ips:
            self._record_ip_sni(ip, qname, bypass_ok, now)

    def _record_ip_sni(self, dst_ip: str, sni: str, bypass_ok: bool, now: float) -> None:
        with self._state_lock:
            if len(self._ip_sni_cache) >= 512 and dst_ip not in self._ip_sni_cache:
                self._ip_sni_cache.pop(next(iter(self._ip_sni_cache)), None)
            prev = self._ip_sni_cache.get(dst_ip)
            if not bypass_ok:
                # Mark shared/excluded IPs with empty sentinel so truncated MLKEM768 fallback never touches RU/banks/Google Search
                self._ip_sni_cache[dst_ip] = ("", now)
                return
            if prev is not None and prev[0] == "" and (now - prev[1]) < 600.0:
                return
            self._ip_sni_cache[dst_ip] = (sni, now)

    def _lookup_bypass_sni_for_ip(self, dst_ip: str, now: float) -> str | None:
        with self._state_lock:
            entry = self._ip_sni_cache.get(dst_ip)
            if entry is None:
                return None
            cached_sni, ts = entry
            if (now - ts) > 600.0:
                self._ip_sni_cache.pop(dst_ip, None)
                return None
            return cached_sni or None

    def _handle_local_tcp_bypass(self, pkt_bytes: bytes, out_addr: WinDivertAddress) -> bool:
        now = time.perf_counter()
        parsed = parse_ipv4_tcp_tls(pkt_bytes)
        if parsed is not None:
            ihl, thl, sip, sp, dst_ip, dp, payload, sni, sni_mid = parsed
            bypass_ok = (not self._is_helper_host(sni)) and is_local_tcp_bypass(sni)
            self._record_ip_sni(dst_ip, sni, bypass_ok, now)
            if not bypass_ok:
                return False
        else:
            # Chrome 130-145 X25519MLKEM768 + PermuteExtensions can push SNI past byte 1460 into TCP segment #2.
            # If this dst_ip is a freshly verified bypassed foreign host (never RU/banks/Twitch), break segment #1 too.
            trunc = parse_ipv4_tcp_truncated_tls_header(pkt_bytes)
            if trunc is None:
                return False
            ihl, thl, sip, sp, dst_ip, dp, payload = trunc
            cached_sni = self._lookup_bypass_sni_for_ip(dst_ip, now)
            if not cached_sni or not is_local_tcp_bypass(cached_sni):
                return False
            sni = cached_sni
            sni_mid = 2 if len(payload) > 4 else 1
        seq = struct.unpack("!I", pkt_bytes[ihl + 4 : ihl + 8])[0]
        strategy, auto_ttl, switched = self._tcp_strategy_mgr.on_outbound_client_hello(
            sip, sp, dst_ip, dp, seq, sni
        )
        pkts = build_local_tcp_strategy_packets(
            strategy, pkt_bytes, ihl, thl, payload, sni, sni_mid, self._next_ip_id, auto_ttl=auto_ttl
        )
        send_addr = clone_addr(out_addr)
        for p, bad_ck in pkts:
            self._inject_packet(p, send_addr, calc_cksum=True, bad_tcp_cksum=bad_ck)
        self.total_local_tcp_splits += 1
        if switched:
            self._log(f"[АВТО-СТРАТЕГИЯ] {sni} ({dst_ip}): ретрансмит -> переключаю на {strategy}")
        elif len(self._local_tcp_seen) < 2048 and sni not in self._local_tcp_seen:
            self._local_tcp_seen.add(sni)
            self._log(f"[ЛОКАЛ-TCP] {sni} ({dst_ip}) -> {strategy}")
        return True

    def _handle_discord_voice_udp(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes, out_addr: WinDivertAddress
    ) -> None:
        if not is_discord_voice_discovery_or_stun(payload):
            return
        now = time.perf_counter()
        flow_key = (src_ip, src_port, dst_ip, dst_port)
        count, last_ts = self._discord_voice_flows.get(flow_key, (0, 0.0))
        if now - last_ts > DISCORD_VOICE_FLOW_IDLE_RESET_S:
            count = 0
        if count >= DISCORD_VOICE_MAX_TRIGGERS_PER_FLOW:
            self._discord_voice_flows[flow_key] = (count, now)
            return
        if len(self._discord_voice_flows) >= 512:
            cutoff = now - DISCORD_VOICE_FLOW_IDLE_RESET_S * 2.0
            self._discord_voice_flows = {k: v for k, v in self._discord_voice_flows.items() if v[1] > cutoff}
            if len(self._discord_voice_flows) >= 512:
                self._discord_voice_flows.clear()
        self._discord_voice_flows[flow_key] = (count + 1, now)

        decoy = build_discord_voice_decoy()
        send_addr = clone_addr(out_addr)
        for _ in range(DISCORD_VOICE_DEC_REPEATS):
            dec_pkt = build_ipv4_udp_packet(src_ip, src_port, dst_ip, dst_port, decoy, self._next_ip_id())
            self._inject_packet(dec_pkt, send_addr, calc_cksum=True)
        self.total_voice_bypassed += 1
        if len(self._discord_voice_seen) < 1024 and dst_ip not in self._discord_voice_seen:
            self._discord_voice_seen.add(dst_ip)
            self._log(f"[DISCORD-ГОЛОС] Обход для голоса ({dst_ip}:{dst_port}) -> локально")

    def _handle_ipv6_tcp_fallback(self, pkt_bytes: bytes, out_addr: WinDivertAddress) -> bool:
        """Reset cached/direct IPv6 TLS for foreign/managed domains so browsers switch cleanly to protected IPv4."""
        parsed = parse_ipv6_tcp_tls(pkt_bytes)
        if parsed is None:
            return False
        _sip, _sp, dst_ip, _dp, sni = parsed
        if self._is_helper_host(sni) or is_local_infra_or_direct(sni):
            return False
        needs_v4 = (self.mode == "online" and self._is_online_loopback_domain(sni)) or is_local_tcp_bypass(sni)
        if not needs_v4:
            return False
        now = time.perf_counter()
        key = (f"v6:{sni}", dst_ip)
        count, first_ts = self._stale_rst_attempts.get(key, (0, now))
        if now - first_ts > 60.0:
            count, first_ts = 0, now
        if count >= 4:
            return False
        if len(self._stale_rst_attempts) > 1024:
            self._stale_rst_attempts.clear()
        self._stale_rst_attempts[key] = (count + 1, first_ts)
        rst = build_ipv6_tcp_rst_ack_packet(pkt_bytes)
        if rst is not None:
            self._inject_packet(rst, make_inbound_addr(out_addr, is_ipv6=True), calc_cksum=True)
            self.total_stale_rst += 1
            if count == 0:
                self._log(f"[IPv6->IPv4] {sni} ({dst_ip}) -> перевод на защищённый IPv4")
            return True
        return False

    def _handle_stale_tcp_reset(self, pkt_bytes: bytes, out_addr: WinDivertAddress) -> bool:
        parsed = parse_ipv4_tcp_tls(pkt_bytes)
        if parsed is None:
            return False
        _ihl, _thl, _sip, _sp, dst_ip, _dp, _payload, sni, _sni_mid = parsed
        if not self._is_online_loopback_domain(sni):
            return False
        now = time.perf_counter()
        key = (sni, dst_ip)
        count, first_ts = self._stale_rst_attempts.get(key, (0, now))
        if now - first_ts > 60.0:
            count, first_ts = 0, now
        if count >= 2:
            # Browser keeps resolving real IP (likely Secure DNS / DoH): stop resetting to prevent RST loop!
            if len(self._doh_warned) < 512 and sni not in self._doh_warned:
                self._doh_warned.add(sni)
                self._log(f"[DNS/DoH] {sni} идёт мимо системного DNS ({dst_ip}). Для EU-моста отключи Secure DNS (DoH) в браузере.")
            return False
        if len(self._stale_rst_attempts) > 1024:
            self._stale_rst_attempts.clear()
        self._stale_rst_attempts[key] = (count + 1, first_ts)
        rst = build_tcp_rst_ack_packet(pkt_bytes)
        if rst is not None:
            self._inject_packet(rst, make_inbound_addr(out_addr, is_ipv6=False), calc_cksum=True)
        self.total_stale_rst += 1
        if count == 0:
            self._log(f"[СБРОС-КЭША] {sni} ({dst_ip}) -> обнови вкладку (F5)")
        return True

    def _maintenance_loop(self) -> None:
        while self._running:
            time.sleep(1.0)
            try:
                now = time.perf_counter()
                self._tcp_strategy_mgr.cleanup(now)
                with self._state_lock:
                    for k, (_, ts) in list(self._local_quic_pending.items()):
                        if now - ts > 5.0:
                            self._local_quic_pending.pop(k, None)
                    for k, (ts, _) in list(self._local_quic_drop_flows.items()):
                        if now - ts > 30.0:
                            self._local_quic_drop_flows.pop(k, None)
                    for k, ts in list(self._quic_incompatible_domains.items()):
                        if now - ts > QuicBoosterProxy.INCOMPATIBLE_TTL_S:
                            self._quic_incompatible_domains.pop(k, None)
                    for k, ts in list(self._bridge_bypass_hosts.items()):
                        if now - ts > 180.0:
                            self._bridge_bypass_hosts.pop(k, None)
                    for k, ts in list(self._dynamic_quic_domains.items()):
                        if now - ts > 1800.0:
                            self._dynamic_quic_domains.pop(k, None)
                    for k, (_, ts) in list(self._ip_sni_cache.items()):
                        if now - ts > 600.0:
                            self._ip_sni_cache.pop(k, None)
            except Exception:
                pass
