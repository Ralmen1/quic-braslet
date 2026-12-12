"""Local user settings management (%LOCALAPPDATA%/QuicBraslet/settings.json)."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

# Built-in community QUIC-only helper (64 KB/15s ignition cap, TCP bridge disabled - cannot be abused as VPN)
PUBLIC_EU_ENDPOINT = "95.182.96.140:8443"
PUBLIC_QUIC_TOKEN = "public-quic-braslet-2026"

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
        "rutor.info",
        "rutracker.org",
        "rutracker.cc",
        "rutracker.wiki",
        "nyaa.si",
        "flibusta.is",
        "ntc.party",
        "telegra.ph",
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
    ),
}


@dataclass
class AppConfig:
    mode: str = "local"  # "local" works with zero servers; "online" uses built-in public QUIC helper or own server
    eu_endpoint: str = PUBLIC_EU_ENDPOINT
    msk_endpoint: str = ""  # optional secondary helper for local Anycast PoP matching
    token: str = PUBLIC_QUIC_TOKEN
    use_tls: bool = True
    enable_chatgpt: bool = True
    enable_claude: bool = True
    enable_instagram: bool = True
    enable_telegram: bool = True
    enable_discord_tcp: bool = True
    enable_books_forums: bool = True
    extra_tcp_domains: list[str] = field(default_factory=list)
    theme: str = "light"  # "light" (Swiss clean) or "dark"

    def has_online_server(self) -> bool:
        return bool(parse_endpoint(self.eu_endpoint) and len(self.token.strip()) >= 8)

    def is_using_public_helper(self) -> bool:
        return self.eu_endpoint.strip() == PUBLIC_EU_ENDPOINT and self.token.strip() == PUBLIC_QUIC_TOKEN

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
        out.extend(SERVICE_DOMAIN_GROUPS["geo_unblock"])
        for d in self.extra_tcp_domains:
            clean = d.strip().lower().lstrip(".")
            if clean:
                out.append(clean)
        # Preserve order, deduplicate
        return tuple(dict.fromkeys(out))

    def active_public_ai_domains(self) -> tuple[str, ...]:
        """Domains served by the built-in community EU bridge (AI + geo/IP-blocked services)."""
        out: list[str] = []
        if self.enable_chatgpt:
            out.extend(SERVICE_DOMAIN_GROUPS["chatgpt"])
        if self.enable_claude:
            out.extend(SERVICE_DOMAIN_GROUPS["claude"])
        if self.enable_chatgpt or self.enable_claude:
            out.extend(SERVICE_DOMAIN_GROUPS["ai_extra"])
        out.extend(SERVICE_DOMAIN_GROUPS["geo_unblock"])
        return tuple(dict.fromkeys(out))


def parse_endpoint(raw: str, default_port: int = 8443) -> tuple[str, int] | None:
    s = raw.strip()
    if not s:
        return None
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].strip()
    if not s:
        return None
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return None
        if not host or not (1 <= port <= 65535):
            return None
        return host.strip(), port
    return s, default_port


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
        saved_tok = str(data.get("token", "")).strip()
        # Auto-populate built-in public QUIC helper if user never saved a custom server
        if not saved_eu and not saved_tok:
            saved_eu = PUBLIC_EU_ENDPOINT
            saved_tok = PUBLIC_QUIC_TOKEN
        return AppConfig(
            mode=mode,
            eu_endpoint=saved_eu,
            msk_endpoint=str(data.get("msk_endpoint", "")).strip(),
            token=saved_tok,
            use_tls=bool(data.get("use_tls", True)),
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
    p.write_text(json.dumps(asdict(cfg), ensure_ascii=False, indent=2), encoding="utf-8")
