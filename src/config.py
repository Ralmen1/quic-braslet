"""Local user settings management (%LOCALAPPDATA%/QuicBraslet/settings.json)."""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

# Built-in community EU helper (strictly allowlisted light domains + 64KB/15s QUIC cap)
PUBLIC_EU_ENDPOINT = "95.182.96.140:8443"
PUBLIC_QUIC_TOKEN = "public-quic-braslet-2026"
# Pinned SHA-256 SPKI (public key) fingerprints for built-in helper TLS verification (supports key rotation)
PUBLIC_EU_SPKI_PINS: tuple[str, ...] = (
    "dcecdc44f7d1ad52b6efa16f44519d73f88e14bb08620e899e2ac3b983d08953",
)

SERVICE_DOMAIN_GROUPS: dict[str, tuple[str, ...]] = {
    "chatgpt": (
        "chatgpt.com",
        "openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "cdn.auth0.com",
        "challenges.cloudflare.com",
    ),
    "claude": (
        "claude.ai",
        "claude.com",
        "anthropic.com",
        "claudeusercontent.com",
        "challenges.cloudflare.com",
    ),
    "ai_extra": (
        "gemini.google.com",
        "aistudio.google.com",
        "generativelanguage.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "proactivebackend-pa.googleapis.com",
        "grok.com",
        "x.ai",
        "perplexity.ai",
        "copilot.microsoft.com",
        "character.ai",
        "poe.com",
        "cursor.com",
    ),
    "geo_unblock": (
        "deepl.com",
        "grammarly.com",
        "miro.com",
        "intel.com",
        "open.spotify.com",
        "spotify.com",
        "netflix.com",
        "canva.com",
        "notion.so",
        "proton.me",
        "protonmail.com",
        "web.whatsapp.com",
        "whatsapp.net",
        "7tv.app",
        "tuta.com",
        "hetzner.com",
        "zona.media",
    ),
    "instagram": (
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
        "facebook.com",
        "fbsbx.com",
    ),
    "telegram": (
        "telegram.org",
        "t.me",
        "tdesktop.com",
        "telegra.ph",
        "telesco.pe",
        "telegram.me",
    ),
    "discord_tcp": (
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
    ),
    "books_forums": (
        "flibusta.is",
        "ntc.party",
        "rutor.info",
        "rutracker.org",
        "rutracker.cc",
        "rutracker.wiki",
        "nyaa.si",
    ),
}


@dataclass
class AppConfig:
    mode: str = "local"  # "local" works with zero servers; "online" uses built-in public helper or own server
    eu_endpoint: str = PUBLIC_EU_ENDPOINT
    msk_endpoint: str = ""  # optional secondary helper for local Anycast PoP matching
    token: str = PUBLIC_QUIC_TOKEN
    use_tls: bool = True
    server_spki_pin: str = ""  # optional user-specified SHA-256 SPKI pin for custom server
    enable_chatgpt: bool = True
    enable_claude: bool = True
    enable_instagram: bool = True
    enable_telegram: bool = True
    enable_discord_tcp: bool = True
    enable_books_forums: bool = True
    extra_tcp_domains: list[str] = field(default_factory=list)
    theme: str = "light"  # "light" (Swiss clean) or "dark"

    def has_online_server(self) -> bool:
        tok = self.token.strip()
        return bool(parse_endpoint(self.eu_endpoint) and len(tok) >= 8 and not any(c.isspace() for c in tok))

    def is_using_public_helper(self) -> bool:
        ep = parse_endpoint(self.eu_endpoint)
        pub = parse_endpoint(PUBLIC_EU_ENDPOINT)
        return ep is not None and ep == pub and self.token.strip() == PUBLIC_QUIC_TOKEN

    def effective_spki_pins(self) -> tuple[str, ...]:
        if self.is_using_public_helper():
            return PUBLIC_EU_SPKI_PINS
        raw = self.server_spki_pin.strip().lower().replace(":", "")
        if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw):
            return (raw,)
        return ()

    def active_tcp_bridge_domains(self) -> tuple[str, ...]:
        out: list[str] = []
        if self.enable_chatgpt:
            out.extend(SERVICE_DOMAIN_GROUPS["chatgpt"])
        if self.enable_claude:
            out.extend(SERVICE_DOMAIN_GROUPS["claude"])
        if self.enable_chatgpt or self.enable_claude:
            out.extend(SERVICE_DOMAIN_GROUPS["ai_extra"])
        if self.enable_instagram:
            out.extend(SERVICE_DOMAIN_GROUPS["instagram"])
        if self.enable_telegram:
            out.extend(SERVICE_DOMAIN_GROUPS["telegram"])
        if self.enable_discord_tcp:
            out.extend(SERVICE_DOMAIN_GROUPS["discord_tcp"])
        if self.enable_books_forums:
            out.extend(SERVICE_DOMAIN_GROUPS["books_forums"])
            out.append("challenges.cloudflare.com")
        out.extend(SERVICE_DOMAIN_GROUPS["geo_unblock"])
        for d in self.extra_tcp_domains:
            clean = d.strip().lower().lstrip(".").rstrip(".")
            if clean:
                out.append(clean)
        return tuple(dict.fromkeys(out))

    def active_public_ai_domains(self) -> tuple[str, ...]:
        """Domains served by the built-in community EU bridge (respecting service toggles)."""
        out: list[str] = []
        if self.enable_chatgpt:
            out.extend(SERVICE_DOMAIN_GROUPS["chatgpt"])
        if self.enable_claude:
            out.extend(SERVICE_DOMAIN_GROUPS["claude"])
        if self.enable_chatgpt or self.enable_claude:
            out.extend(SERVICE_DOMAIN_GROUPS["ai_extra"])
        if self.enable_books_forums:
            out.extend(SERVICE_DOMAIN_GROUPS["books_forums"])
            out.append("challenges.cloudflare.com")
        if self.enable_telegram:
            out.append("telegra.ph")
        out.extend(SERVICE_DOMAIN_GROUPS["geo_unblock"])
        return tuple(dict.fromkeys(out))


def parse_endpoint(raw: str, default_port: int = 8443) -> tuple[str, int] | None:
    s = raw.strip()
    if not s or any(c.isspace() for c in s):
        return None
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].strip()
    if not s:
        return None

    # Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:8443
    if s.startswith("["):
        end = s.find("]")
        if end < 2:
            return None
        host = s[1:end].strip()
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return None
        rest = s[end + 1 :]
        if not rest:
            return host, default_port
        if not rest.startswith(":"):
            return None
        try:
            port = int(rest[1:])
        except ValueError:
            return None
        return (host, port) if (1 <= port <= 65535) else None

    # Bare IPv6 without brackets (contains multiple colons)
    if s.count(":") > 1:
        try:
            ipaddress.IPv6Address(s)
            return s, default_port
        except ValueError:
            return None

    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return None
        host = host.strip()
        if not host or not (1 <= port <= 65535):
            return None
        return host, port
    return s, default_port


def _dpapi_protect(text: str) -> str | None:
    if sys.platform != "win32" or not text:
        return None
    try:
        class _Blob(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

        raw = text.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _Blob()
        crypt32 = ctypes.windll.crypt32
        k32 = ctypes.windll.kernel32
        if not crypt32.CryptProtectData(ctypes.byref(in_blob), "QuicBraslet", None, None, None, 0x01, ctypes.byref(out_blob)):
            return None
        try:
            enc = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return "dpapi:" + base64.b64encode(enc).decode("ascii")
        finally:
            k32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def _dpapi_unprotect(encoded: str) -> str | None:
    if sys.platform != "win32" or not encoded.startswith("dpapi:"):
        return None
    try:
        class _Blob(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

        raw = base64.b64decode(encoded[6:])
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _Blob()
        crypt32 = ctypes.windll.crypt32
        k32 = ctypes.windll.kernel32
        if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
        finally:
            k32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def settings_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
    return base / "QuicBraslet" / "settings.json"


def load_config() -> AppConfig:
    p = settings_path()
    if not p.exists():
        return AppConfig()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        mode = data.get("mode", "local")
        if mode not in ("local", "online"):
            mode = "local"
        extra = data.get("extra_tcp_domains", [])
        if not isinstance(extra, list):
            extra = []
        saved_eu = str(data.get("eu_endpoint", "")).strip()
        raw_tok = str(data.get("token", "")).strip()
        if raw_tok.startswith("dpapi:"):
            saved_tok = (_dpapi_unprotect(raw_tok) or "").strip()
        else:
            saved_tok = raw_tok
        # Auto-populate built-in public helper if user never saved a custom server
        if not saved_eu and not saved_tok:
            saved_eu = PUBLIC_EU_ENDPOINT
            saved_tok = PUBLIC_QUIC_TOKEN
        return AppConfig(
            mode=mode,
            eu_endpoint=saved_eu,
            msk_endpoint=str(data.get("msk_endpoint", "")).strip(),
            token=saved_tok,
            use_tls=bool(data.get("use_tls", True)),
            server_spki_pin=str(data.get("server_spki_pin", "")).strip(),
            enable_chatgpt=bool(data.get("enable_chatgpt", True)),
            enable_claude=bool(data.get("enable_claude", True)),
            enable_instagram=bool(data.get("enable_instagram", True)),
            enable_telegram=bool(data.get("enable_telegram", True)),
            enable_discord_tcp=bool(data.get("enable_discord_tcp", True)),
            enable_books_forums=bool(data.get("enable_books_forums", True)),
            extra_tcp_domains=[str(d).strip().lower() for d in extra if str(d).strip()],
            theme="dark" if str(data.get("theme", "light")).lower() == "dark" else "light",
        )
    except Exception:
        return AppConfig()


def save_config(cfg: AppConfig) -> None:
    p = settings_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    data = asdict(cfg)
    tok = str(data.get("token", "")).strip()
    if tok and tok != PUBLIC_QUIC_TOKEN:
        enc = _dpapi_protect(tok)
        if enc:
            data["token"] = enc
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, p)
