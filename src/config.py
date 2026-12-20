"""Local user settings management (%LOCALAPPDATA%/QuicBraslet/settings.json) with v2 multi-profile migration."""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import os
import re
import sys
import urllib.parse
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

CONFIG_VERSION = 2

# Built-in community EU helper (strictly allowlisted light domains + 64KB/15s QUIC cap)
PUBLIC_EU_ENDPOINT = "95.182.96.140:8443"
PUBLIC_QUIC_TOKEN = "public-quic-braslet-2026"
# Pinned SHA-256 SPKI (public key) fingerprints for built-in helper TLS verification (supports key rotation)
PUBLIC_EU_SPKI_PINS: tuple[str, ...] = (
    "dcecdc44f7d1ad52b6efa16f44519d73f88e14bb08620e899e2ac3b983d08953",
)

BUILTIN_EU_PROFILE_ID = "builtin_eu"
BUILTIN_EU_PROFILE_NAME = "Встроенный EU"

# Palette key -> (Russian display label, Dark theme hex, Light theme hex)
RING_PALETTES: dict[str, tuple[str, str, str]] = {
    "emerald": ("Изумруд", "#00DF9A", "#00845E"),
    "azure": ("Лазурь", "#38BDF8", "#0284C7"),
    "lilac": ("Сирень", "#A78BFA", "#7C3AED"),
    "rose": ("Роза", "#FB7185", "#E11D48"),
    "amber": ("Янтарь", "#FBBF24", "#D97706"),
}

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_AUTH_SECRET_RE = re.compile(r"(AUTH\s+)(\S+)", re.IGNORECASE)
_DPAPI_SECRET_RE = re.compile(r"dpapi:[A-Za-z0-9+/=_-]+")
_URI_TOKEN_RE = re.compile(r"([?&]token=)([^&\s]+)", re.IGNORECASE)

PROFILE_URI_SCHEME = "quicbraslet"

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
        "rutor.is",
        "rutracker.org",
        "rutracker.cc",
        "rutracker.wiki",
        "nnmclub.to",
        "nnm-club.me",
        "kinozal.tv",
        "kinozal.me",
        "rustorka.com",
        "tapochek.net",
        "4pda.to",
        "nyaa.si",
    ),
    "supercell": (
        "brawlstarsgame.com",
        "supercell.com",
        "supercell.net",
        "supercellid.com",
        "clashroyaleapp.com",
        "clashofclans.com",
        "boombeach.com",
        "haydaygame.com",
        "squadbusters.com",
        "supercellgames.com",
    ),
}


def is_valid_spki_pin(raw: str) -> bool:
    s = (raw or "").strip().lower().replace(":", "")
    if not s:
        return True
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


@dataclass
class ServerProfile:
    id: str
    name: str
    eu_endpoint: str
    msk_endpoint: str = ""  # optional secondary helper for Google Anycast PoP matching
    token: str = ""
    use_tls: bool = True
    server_spki_pin: str = ""
    builtin: bool = False
    # Per-profile service & domain routing (builtin_eu is fixed read-only; custom profiles default to route_all_apps=True)
    route_all_apps: bool = True
    enable_chatgpt: bool = True
    enable_claude: bool = True
    enable_instagram: bool = True
    enable_telegram: bool = True
    enable_discord_tcp: bool = True
    enable_books_forums: bool = True
    enable_supercell: bool = True
    extra_tcp_domains: list[str] = field(default_factory=list)

    def is_valid(self) -> bool:
        tok = self.token.strip()
        if parse_endpoint(self.eu_endpoint) is None:
            return False
        if self.msk_endpoint.strip():
            m_ep = parse_endpoint(self.msk_endpoint)
            if m_ep is None or m_ep == parse_endpoint(self.eu_endpoint):
                return False
        if not is_valid_spki_pin(self.server_spki_pin):
            return False
        return len(tok) >= 8 and not any(c.isspace() for c in tok)

    def effective_spki_pins(self) -> tuple[str, ...]:
        if self.builtin or is_public_endpoint_and_token(self.eu_endpoint, self.token):
            return PUBLIC_EU_SPKI_PINS
        raw = self.server_spki_pin.strip().lower().replace(":", "")
        if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw):
            return (raw,)
        return ()

    def effective_use_tls(self) -> bool:
        if self.builtin or self.effective_spki_pins():
            return True
        return bool(self.use_tls)

    def enabled_service_count(self) -> int:
        if self.builtin:
            return 6
        return sum(
            1
            for flag in (
                self.enable_chatgpt,
                self.enable_claude,
                self.enable_instagram,
                self.enable_telegram,
                self.enable_discord_tcp,
                self.enable_books_forums,
                self.enable_supercell,
            )
            if flag
        )


def make_builtin_eu_profile() -> ServerProfile:
    return ServerProfile(
        id=BUILTIN_EU_PROFILE_ID,
        name=BUILTIN_EU_PROFILE_NAME,
        eu_endpoint=PUBLIC_EU_ENDPOINT,
        msk_endpoint="",
        token=PUBLIC_QUIC_TOKEN,
        use_tls=True,
        server_spki_pin="",
        builtin=True,
        route_all_apps=False,
        enable_chatgpt=True,
        enable_claude=True,
        enable_instagram=True,
        enable_telegram=True,
        enable_discord_tcp=True,
        enable_books_forums=True,
        enable_supercell=False,
        extra_tcp_domains=[],
    )


def is_public_endpoint_and_token(eu_endpoint: str, token: str) -> bool:
    ep = parse_endpoint(eu_endpoint)
    pub = parse_endpoint(PUBLIC_EU_ENDPOINT)
    return ep is not None and ep == pub and token.strip() == PUBLIC_QUIC_TOKEN


@dataclass
class AppConfig:
    mode: str = "local"  # "local" works with zero servers; "online" uses selected server profile
    eu_endpoint: str = PUBLIC_EU_ENDPOINT
    msk_endpoint: str = ""  # optional secondary helper for Google Anycast PoP matching
    token: str = PUBLIC_QUIC_TOKEN
    use_tls: bool = True
    server_spki_pin: str = ""  # optional user-specified SHA-256 SPKI pin for custom server
    enable_chatgpt: bool = True
    enable_claude: bool = True
    enable_instagram: bool = True
    enable_telegram: bool = True
    enable_discord_tcp: bool = True
    enable_books_forums: bool = True
    enable_supercell: bool = False
    extra_tcp_domains: list[str] = field(default_factory=list)
    route_all_apps: bool = False
    theme: str = "dark"  # "dark" (Swiss Minimal 2.0) or "light"
    # v2 multi-profile & Swiss Minimal 2.0 UI preferences
    config_version: int = CONFIG_VERSION
    profiles: list[ServerProfile] = field(default_factory=list)
    active_profile_id: str = BUILTIN_EU_PROFILE_ID
    ring_color: str = "emerald"
    ring_width: int = 3
    ring_period_s: int = 50
    ring_animate: bool = True
    ring_glow: bool = True
    show_timer: bool = True
    show_metrics: bool = True
    notify_connect: bool = True
    notify_disconnect: bool = True
    notify_mode_change: bool = True
    autostart: bool = False
    debug_mode: bool = False

    def __post_init__(self) -> None:
        self.mode = "online" if self.mode == "online" else "local"
        self.theme = "light" if str(self.theme).lower() == "light" else "dark"
        if self.ring_color not in RING_PALETTES:
            self.ring_color = "emerald"
        self.ring_width = max(1, min(6, int(self.ring_width)))
        self.ring_period_s = max(10, min(100, int(self.ring_period_s)))
        self._ensure_profiles_initialized()

    def _ensure_profiles_initialized(self) -> None:
        # Normalize profile list and guarantee immutable built-in EU profile at index 0
        normalized: list[ServerProfile] = [make_builtin_eu_profile()]
        seen_ids = {BUILTIN_EU_PROFILE_ID}
        for p in self.profiles:
            if not isinstance(p, ServerProfile):
                continue
            if p.id == BUILTIN_EU_PROFILE_ID or p.builtin:
                continue
            pid = p.id.strip() or f"srv_{uuid.uuid4().hex[:8]}"
            if pid in seen_ids:
                pid = f"srv_{uuid.uuid4().hex[:8]}"
            seen_ids.add(pid)
            normalized.append(
                ServerProfile(
                    id=pid,
                    name=p.name.strip() or "Сервер",
                    eu_endpoint=p.eu_endpoint.strip(),
                    msk_endpoint=p.msk_endpoint.strip(),
                    token=p.token.strip(),
                    use_tls=bool(p.use_tls),
                    server_spki_pin=p.server_spki_pin.strip(),
                    builtin=False,
                    route_all_apps=bool(p.route_all_apps),
                    enable_chatgpt=bool(p.enable_chatgpt),
                    enable_claude=bool(p.enable_claude),
                    enable_instagram=bool(p.enable_instagram),
                    enable_telegram=bool(p.enable_telegram),
                    enable_discord_tcp=bool(p.enable_discord_tcp),
                    enable_books_forums=bool(p.enable_books_forums),
                    enable_supercell=bool(p.enable_supercell),
                    extra_tcp_domains=[str(d).strip().lower() for d in p.extra_tcp_domains if str(d).strip()],
                )
            )

        # Backward compatibility: if constructed directly with custom eu_endpoint/token without profiles list
        if len(normalized) == 1:
            is_pub = is_public_endpoint_and_token(self.eu_endpoint, self.token)
            if not is_pub and (self.eu_endpoint.strip() or self.token.strip() or self.msk_endpoint.strip()):
                custom_id = "custom_migrated"
                normalized.append(
                    ServerProfile(
                        id=custom_id,
                        name="Мой сервер",
                        eu_endpoint=self.eu_endpoint.strip(),
                        msk_endpoint=self.msk_endpoint.strip(),
                        token=self.token.strip(),
                        use_tls=bool(self.use_tls),
                        server_spki_pin=self.server_spki_pin.strip(),
                        builtin=False,
                        route_all_apps=bool(self.route_all_apps) if self.extra_tcp_domains else True,
                        enable_chatgpt=bool(self.enable_chatgpt),
                        enable_claude=bool(self.enable_claude),
                        enable_instagram=bool(self.enable_instagram),
                        enable_telegram=bool(self.enable_telegram),
                        enable_discord_tcp=bool(self.enable_discord_tcp),
                        enable_books_forums=bool(self.enable_books_forums),
                        enable_supercell=bool(self.enable_supercell) if self.extra_tcp_domains else True,
                        extra_tcp_domains=[str(d).strip().lower() for d in self.extra_tcp_domains if str(d).strip()],
                    )
                )
                if self.active_profile_id == BUILTIN_EU_PROFILE_ID:
                    self.active_profile_id = custom_id

        self.profiles = normalized
        if not any(p.id == self.active_profile_id for p in self.profiles):
            self.active_profile_id = BUILTIN_EU_PROFILE_ID
        self.sync_active_fields()

    def active_profile(self) -> ServerProfile:
        for p in self.profiles:
            if p.id == self.active_profile_id:
                return p
        return self.profiles[0]

    def get_profile(self, profile_id: str) -> ServerProfile | None:
        for p in self.profiles:
            if p.id == profile_id:
                return p
        return None

    def sync_active_fields(self) -> None:
        p = self.active_profile()
        self.eu_endpoint = p.eu_endpoint
        self.msk_endpoint = p.msk_endpoint
        self.token = p.token
        self.use_tls = p.effective_use_tls()
        self.server_spki_pin = p.server_spki_pin
        if p.builtin:
            self.route_all_apps = False
            self.enable_chatgpt = True
            self.enable_claude = True
            self.enable_instagram = True
            self.enable_telegram = True
            self.enable_discord_tcp = True
            self.enable_books_forums = True
            self.enable_supercell = False
            self.extra_tcp_domains = []
        else:
            self.route_all_apps = bool(p.route_all_apps)
            self.enable_chatgpt = bool(p.enable_chatgpt)
            self.enable_claude = bool(p.enable_claude)
            self.enable_instagram = bool(p.enable_instagram)
            self.enable_telegram = bool(p.enable_telegram)
            self.enable_discord_tcp = bool(p.enable_discord_tcp)
            self.enable_books_forums = bool(p.enable_books_forums)
            self.enable_supercell = bool(p.enable_supercell)
            self.extra_tcp_domains = list(p.extra_tcp_domains)

    def select_profile(self, profile_id: str) -> bool:
        if self.get_profile(profile_id) is None:
            return False
        self.active_profile_id = profile_id
        self.sync_active_fields()
        return True

    def upsert_profile(self, profile: ServerProfile) -> ServerProfile:
        if profile.id == BUILTIN_EU_PROFILE_ID or profile.builtin:
            raise ValueError("Встроенный EU-профиль защищён от перезаписи.")
        pid = profile.id.strip() or f"srv_{uuid.uuid4().hex[:8]}"
        clean = ServerProfile(
            id=pid,
            name=profile.name.strip(),
            eu_endpoint=profile.eu_endpoint.strip(),
            msk_endpoint=profile.msk_endpoint.strip(),
            token=profile.token.strip(),
            use_tls=bool(profile.use_tls),
            server_spki_pin=profile.server_spki_pin.strip(),
            builtin=False,
            route_all_apps=bool(profile.route_all_apps),
            enable_chatgpt=bool(profile.enable_chatgpt),
            enable_claude=bool(profile.enable_claude),
            enable_instagram=bool(profile.enable_instagram),
            enable_telegram=bool(profile.enable_telegram),
            enable_discord_tcp=bool(profile.enable_discord_tcp),
            enable_books_forums=bool(profile.enable_books_forums),
            enable_supercell=bool(profile.enable_supercell),
            extra_tcp_domains=[str(d).strip().lower() for d in profile.extra_tcp_domains if str(d).strip()],
        )
        for i, existing in enumerate(self.profiles):
            if existing.id == pid:
                self.profiles[i] = clean
                self.sync_active_fields()
                return clean
        self.profiles.append(clean)
        self.sync_active_fields()
        return clean

    def update_active_profile_services(self, patch: dict[str, Any]) -> bool:
        """Update per-profile service/domain settings on the active profile. Builtin EU is strictly read-only."""
        p = self.active_profile()
        if p.builtin or self.is_using_public_helper():
            return False
        if "route_all_apps" in patch:
            p.route_all_apps = bool(patch["route_all_apps"])
        for attr in (
            "enable_chatgpt",
            "enable_claude",
            "enable_instagram",
            "enable_telegram",
            "enable_discord_tcp",
            "enable_books_forums",
            "enable_supercell",
        ):
            if attr in patch:
                setattr(p, attr, bool(patch[attr]))
        if "extra_tcp_domains" in patch:
            raw = patch["extra_tcp_domains"]
            if isinstance(raw, list):
                p.extra_tcp_domains = [str(d).strip().lower() for d in raw if str(d).strip()]
        self.sync_active_fields()
        return True

    def delete_profile(self, profile_id: str, fallback_profile_id: str = BUILTIN_EU_PROFILE_ID) -> bool:
        if profile_id == BUILTIN_EU_PROFILE_ID:
            return False
        before = len(self.profiles)
        self.profiles = [p for p in self.profiles if p.id != profile_id]
        if len(self.profiles) == before:
            return False
        if self.active_profile_id == profile_id:
            if self.get_profile(fallback_profile_id) is not None:
                self.active_profile_id = fallback_profile_id
            else:
                self.active_profile_id = BUILTIN_EU_PROFILE_ID
        self.sync_active_fields()
        return True

    def all_custom_secrets(self) -> list[str]:
        out: list[str] = []
        for p in self.profiles:
            tok = p.token.strip()
            if tok and tok != PUBLIC_QUIC_TOKEN:
                out.append(tok)
        if self.token.strip() and self.token.strip() != PUBLIC_QUIC_TOKEN:
            out.append(self.token.strip())
        return list(dict.fromkeys(out))

    def has_online_server(self) -> bool:
        tok = self.token.strip()
        return bool(parse_endpoint(self.eu_endpoint) and len(tok) >= 8 and not any(c.isspace() for c in tok))

    def is_using_public_helper(self) -> bool:
        return is_public_endpoint_and_token(self.eu_endpoint, self.token)

    def effective_spki_pins(self) -> tuple[str, ...]:
        if self.is_using_public_helper():
            return PUBLIC_EU_SPKI_PINS
        raw = self.server_spki_pin.strip().lower().replace(":", "")
        if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw):
            return (raw,)
        return ()

    def enabled_service_count(self) -> int:
        return sum(
            1
            for flag in (
                self.enable_chatgpt,
                self.enable_claude,
                self.enable_instagram,
                self.enable_telegram,
                self.enable_discord_tcp,
                self.enable_books_forums,
                self.enable_supercell,
            )
            if flag
        )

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
        if self.enable_supercell:
            out.extend(SERVICE_DOMAIN_GROUPS["supercell"])
        out.extend(SERVICE_DOMAIN_GROUPS["geo_unblock"])
        for d in self.extra_tcp_domains:
            clean = d.strip().lower().lstrip(".").rstrip(".")
            if clean:
                out.append(clean)
        return tuple(dict.fromkeys(out))

    def active_public_ai_domains(self) -> tuple[str, ...]:
        """Fixed domain allowlist served by the built-in community EU bridge (read-only).

        Note: youtubei.googleapis.com is intentionally kept on local Russian IP (not forced via EU)
        so YouTube assigns fast local Russian GGC video nodes instead of EU 173.194.x.x nodes.
        """
        out: list[str] = []
        out.extend(SERVICE_DOMAIN_GROUPS["chatgpt"])
        out.extend(SERVICE_DOMAIN_GROUPS["claude"])
        out.extend(SERVICE_DOMAIN_GROUPS["ai_extra"])
        out.extend(SERVICE_DOMAIN_GROUPS["books_forums"])
        out.append("challenges.cloudflare.com")
        out.append("telegra.ph")
        out.extend(SERVICE_DOMAIN_GROUPS["geo_unblock"])
        return tuple(dict.fromkeys(out))

    def services_summary_text(self) -> str:
        p = self.active_profile()
        if p.builtin or self.is_using_public_helper():
            return f"{p.name} · фиксированный список"
        if p.route_all_apps:
            return f"{p.name} · Все сайты и приложения"
        return f"{p.name} · Группы {p.enabled_service_count()} из 7 · Домены {len(p.extra_tcp_domains)}"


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


def validate_profile_draft(
    name: str,
    eu_raw: str,
    msk_raw: str,
    token_input: str,
    existing_profiles: Sequence[ServerProfile],
    editing_id: str | None = None,
    existing_token: str = "",
    builtin: bool = False,
) -> dict[str, str]:
    """Validate server profile editor fields; returns per-field Russian error dict (empty = valid)."""
    errors: dict[str, str] = {}
    if builtin:
        errors["name"] = "Встроенный профиль нельзя редактировать."
        return errors

    clean_name = name.strip()
    if not clean_name:
        errors["name"] = "Укажи название профиля."
    elif len(clean_name) > 40:
        errors["name"] = "Название слишком длинное (до 40 символов)."
    else:
        low = clean_name.casefold()
        for p in existing_profiles:
            if p.id != editing_id and p.name.strip().casefold() == low:
                errors["name"] = "Профиль с таким именем уже существует."
                break

    eu_ep = parse_endpoint(eu_raw)
    if not eu_raw.strip():
        errors["eu_endpoint"] = "Укажи адрес основного сервера."
    elif eu_ep is None:
        errors["eu_endpoint"] = "Неверный формат адреса или порт вне диапазона 1-65535."

    msk_clean = msk_raw.strip()
    if msk_clean:
        msk_ep = parse_endpoint(msk_clean)
        if msk_ep is None:
            errors["msk_endpoint"] = "Неверный формат доп. адреса или порт вне 1-65535."
        elif eu_ep is not None and msk_ep == eu_ep:
            errors["msk_endpoint"] = "Дополнительный сервер не должен совпадать с основным."

    tok = token_input.strip()
    if not tok and editing_id and existing_token.strip():
        effective_tok = existing_token.strip()
    else:
        effective_tok = tok
    if len(effective_tok) < 8:
        errors["token"] = "Токен должен быть не короче 8 символов."
    elif any(c.isspace() for c in effective_tok):
        errors["token"] = "Токен не должен содержать пробелы."

    return errors


def normalize_custom_domains(raw: str) -> tuple[list[str], list[str]]:
    """Normalize comma/newline-separated custom domains -> (valid_deduped, invalid_items)."""
    valid: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for chunk in re.split(r"[,;\n]+", raw or ""):
        item = chunk.strip().lower()
        if not item:
            continue
        if "://" in item:
            item = item.split("://", 1)[1]
        item = item.split("/", 1)[0].strip().lstrip(".").rstrip(".")
        if item.startswith("*."):
            item = item[2:]
        if not item or len(item) > 253 or not _DOMAIN_RE.match(item):
            invalid.append(chunk.strip())
            continue
        if item not in seen:
            seen.add(item)
            valid.append(item)
    return valid, invalid


def redact_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub authentication tokens, quicbraslet:// URI tokens, and DPAPI blobs from any text before logging or display."""
    out = _AUTH_SECRET_RE.sub(r"\1[СКРЫТО]", text)
    out = _DPAPI_SECRET_RE.sub("dpapi:[СКРЫТО]", out)
    out = _URI_TOKEN_RE.sub(r"\1[СКРЫТО]", out)
    for sec in extra_secrets:
        s = (sec or "").strip()
        if len(s) >= 6 and s != PUBLIC_QUIC_TOKEN and s in out:
            out = out.replace(s, "[СКРЫТО]")
    return out


def build_profile_uri(profile: ServerProfile) -> str:
    """Build portable one-click `quicbraslet://v1?...` invite link for a custom server profile."""
    if profile.builtin:
        raise ValueError("Встроенный EU-профиль нельзя экспортировать ссылкой.")
    eu = profile.eu_endpoint.strip()
    tok = profile.token.strip()
    if parse_endpoint(eu) is None or len(tok) < 8 or any(c.isspace() for c in tok):
        raise ValueError("Профиль заполнен некорректно: укажи адрес и токен.")
    params: list[tuple[str, str]] = [
        ("eu", eu),
        ("token", tok),
    ]
    clean_name = profile.name.strip()[:40]
    if clean_name:
        params.append(("name", clean_name))
    params.append(("tls", "1" if profile.effective_use_tls() else "0"))
    pin = profile.server_spki_pin.strip().lower().replace(":", "")
    if pin:
        if not is_valid_spki_pin(pin):
            raise ValueError("Некорректный SPKI-пин (нужно 64 hex-символа).")
        params.append(("pin", pin))
    msk = profile.msk_endpoint.strip()
    if msk and parse_endpoint(msk) is not None and parse_endpoint(msk) != parse_endpoint(eu):
        params.append(("msk", msk))
    if not profile.route_all_apps:
        params.append(("all", "0"))
    return f"{PROFILE_URI_SCHEME}://v1?{urllib.parse.urlencode(params, quote_via=urllib.parse.quote)}"


def parse_profile_uri(raw: str) -> tuple[ServerProfile | None, str]:
    """Parse and validate a `quicbraslet://v1?...` profile URI -> (ServerProfile | None, error_message)."""
    text = (raw or "").strip()
    if not text:
        return None, "Вставь ссылку вида quicbraslet://v1?eu=...&token=..."
    if len(text) > 2048:
        return None, "Ссылка слишком длинная."
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() != PROFILE_URI_SCHEME:
        return None, "Неверный формат ссылки (должна начинаться с quicbraslet://)."
    host_ver = (parsed.netloc or "").strip().lower()
    if host_ver not in ("v1", "import", "profile", ""):
        return None, f"Неподдерживаемая версия ссылки: {host_ver}"
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    eu = (qs.get("eu", [""])[0] or "").strip()
    tok = (qs.get("token", [""])[0] or "").strip()
    name = (qs.get("name", [""])[0] or "").strip()[:40]
    tls_raw = (qs.get("tls", ["1"])[0] or "1").strip().lower()
    pin = (qs.get("pin", [""])[0] or "").strip().lower().replace(":", "")
    msk = (qs.get("msk", [""])[0] or "").strip()
    all_raw = (qs.get("all", ["1"])[0] or "1").strip().lower()

    ep = parse_endpoint(eu)
    if ep is None:
        return None, "В ссылке некорректный адрес сервера (eu)."
    if len(tok) < 8 or any(c.isspace() for c in tok):
        return None, "В ссылке некорректный токен (минимум 8 символов без пробелов)."
    if pin and not is_valid_spki_pin(pin):
        return None, "В ссылке некорректный SPKI-пин (должно быть 64 hex-символа)."
    if msk:
        mep = parse_endpoint(msk)
        if mep is None or mep == ep:
            return None, "В ссылке некорректный резервный адрес (msk)."
    if is_public_endpoint_and_token(eu, tok):
        return None, "Это встроенный публичный EU-сервер, он уже есть в списке."

    use_tls = True if pin else (tls_raw not in ("0", "false", "no", "off"))
    route_all = all_raw not in ("0", "false", "no", "off")
    prof = ServerProfile(
        id=f"srv_{uuid.uuid4().hex[:8]}",
        name=name or ep[0],
        eu_endpoint=f"{ep[0]}:{ep[1]}",
        msk_endpoint=f"{parse_endpoint(msk)[0]}:{parse_endpoint(msk)[1]}" if msk else "",  # type: ignore[index]
        token=tok,
        use_tls=use_tls,
        server_spki_pin=pin,
        builtin=False,
        route_all_apps=route_all,
    )
    return prof, ""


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
        if not crypt32.CryptProtectData(
            ctypes.byref(in_blob), "QuicBraslet", None, None, None, 0x01, ctypes.byref(out_blob)
        ):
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
        if not crypt32.CryptUnprotectData(
            ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)
        ):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
        finally:
            k32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def _decrypt_token(raw_tok: str) -> str:
    s = (raw_tok or "").strip()
    if s.startswith("dpapi:"):
        dec = _dpapi_unprotect(s)
        if dec is None:
            raise RuntimeError("Не удалось расшифровать сохранённый токен через Windows DPAPI.")
        return dec.strip()
    return s


def _encrypt_token(tok: str) -> str:
    s = (tok or "").strip()
    if s and s != PUBLIC_QUIC_TOKEN:
        if sys.platform == "win32":
            enc = _dpapi_protect(s)
            if not enc:
                raise RuntimeError("Не удалось зашифровать токен через Windows DPAPI.")
            return enc
    return s


def settings_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
    return base / "QuicBraslet" / "settings.json"


def _parse_config_dict(data: dict[str, Any]) -> tuple[AppConfig, bool]:
    """Parse raw JSON dict (v1 or v2) into AppConfig; returns (cfg, did_migrate)."""
    ver = int(data.get("config_version", 1) or 1)
    did_migrate = ver < CONFIG_VERSION

    mode = str(data.get("mode", "local"))
    if mode not in ("local", "online"):
        mode = "local"

    extra_raw = data.get("extra_tcp_domains", [])
    if isinstance(extra_raw, list):
        extra = [str(d).strip().lower() for d in extra_raw if str(d).strip()]
    else:
        extra = []

    # Preserve existing user's saved theme (legacy v1 defaulted to "light")
    default_theme = "light" if ver < 2 else "dark"
    theme = "light" if str(data.get("theme", default_theme)).lower() == "light" else "dark"

    profiles: list[ServerProfile] = [make_builtin_eu_profile()]
    active_id = BUILTIN_EU_PROFILE_ID

    legacy_chatgpt = bool(data.get("enable_chatgpt", True))
    legacy_claude = bool(data.get("enable_claude", True))
    legacy_ig = bool(data.get("enable_instagram", True))
    legacy_tg = bool(data.get("enable_telegram", True))
    legacy_disc = bool(data.get("enable_discord_tcp", True))
    legacy_books = bool(data.get("enable_books_forums", True))
    legacy_supercell = bool(data.get("enable_supercell", True))

    raw_profiles = data.get("profiles")
    if isinstance(raw_profiles, list) and ver >= 2:
        seen_ids = {BUILTIN_EU_PROFILE_ID}
        for item in raw_profiles:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id", "")).strip()
            if pid == BUILTIN_EU_PROFILE_ID or bool(item.get("builtin", False)):
                continue
            if not pid or pid in seen_ids:
                pid = f"srv_{uuid.uuid4().hex[:8]}"
            seen_ids.add(pid)
            p_extra_raw = item.get("extra_tcp_domains", extra)
            p_extra = [str(d).strip().lower() for d in p_extra_raw if str(d).strip()] if isinstance(p_extra_raw, list) else list(extra)
            profiles.append(
                ServerProfile(
                    id=pid,
                    name=str(item.get("name", "Сервер")).strip() or "Сервер",
                    eu_endpoint=str(item.get("eu_endpoint", "")).strip(),
                    msk_endpoint=str(item.get("msk_endpoint", "")).strip(),
                    token=_decrypt_token(str(item.get("token", ""))),
                    use_tls=bool(item.get("use_tls", True)),
                    server_spki_pin=str(item.get("server_spki_pin", "")).strip(),
                    builtin=False,
                    route_all_apps=bool(item.get("route_all_apps", True)),
                    enable_chatgpt=bool(item.get("enable_chatgpt", legacy_chatgpt)),
                    enable_claude=bool(item.get("enable_claude", legacy_claude)),
                    enable_instagram=bool(item.get("enable_instagram", legacy_ig)),
                    enable_telegram=bool(item.get("enable_telegram", legacy_tg)),
                    enable_discord_tcp=bool(item.get("enable_discord_tcp", legacy_disc)),
                    enable_books_forums=bool(item.get("enable_books_forums", legacy_books)),
                    enable_supercell=bool(item.get("enable_supercell", True)),
                    extra_tcp_domains=p_extra,
                )
            )
        cand_id = str(data.get("active_profile_id", BUILTIN_EU_PROFILE_ID)).strip()
        active_id = cand_id if any(p.id == cand_id for p in profiles) else BUILTIN_EU_PROFILE_ID
    else:
        # Migrate legacy v1 single-server settings cleanly into v2 profiles!
        saved_eu = str(data.get("eu_endpoint", "")).strip()
        saved_msk = str(data.get("msk_endpoint", "")).strip()
        saved_tok = _decrypt_token(str(data.get("token", "")))
        saved_tls = bool(data.get("use_tls", True))
        saved_pin = str(data.get("server_spki_pin", "")).strip()

        if (saved_eu or saved_tok or saved_msk) and not is_public_endpoint_and_token(saved_eu, saved_tok):
            migrated = ServerProfile(
                id="migrated_v1",
                name="Мой сервер",
                eu_endpoint=saved_eu,
                msk_endpoint=saved_msk,
                token=saved_tok,
                use_tls=saved_tls,
                server_spki_pin=saved_pin,
                builtin=False,
                route_all_apps=bool(data.get("route_all_apps", True)),
                enable_chatgpt=legacy_chatgpt,
                enable_claude=legacy_claude,
                enable_instagram=legacy_ig,
                enable_telegram=legacy_tg,
                enable_discord_tcp=legacy_disc,
                enable_books_forums=legacy_books,
                enable_supercell=legacy_supercell,
                extra_tcp_domains=list(extra),
            )
            profiles.append(migrated)
            active_id = migrated.id
        else:
            active_id = BUILTIN_EU_PROFILE_ID

    cfg = AppConfig(
        mode=mode,
        enable_chatgpt=legacy_chatgpt,
        enable_claude=legacy_claude,
        enable_instagram=legacy_ig,
        enable_telegram=legacy_tg,
        enable_discord_tcp=legacy_disc,
        enable_books_forums=legacy_books,
        enable_supercell=legacy_supercell,
        extra_tcp_domains=extra,
        theme=theme,
        config_version=CONFIG_VERSION,
        profiles=profiles,
        active_profile_id=active_id,
        ring_color=str(data.get("ring_color", "emerald")),
        ring_width=int(data.get("ring_width", 3)),
        ring_period_s=int(data.get("ring_period_s", 50)),
        ring_animate=bool(data.get("ring_animate", True)),
        ring_glow=bool(data.get("ring_glow", True)),
        show_timer=bool(data.get("show_timer", True)),
        show_metrics=bool(data.get("show_metrics", True)),
        notify_connect=bool(data.get("notify_connect", True)),
        notify_disconnect=bool(data.get("notify_disconnect", True)),
        notify_mode_change=bool(data.get("notify_mode_change", True)),
        autostart=bool(data.get("autostart", False)),
        debug_mode=bool(data.get("debug_mode", False)),
    )
    return cfg, did_migrate


def load_config_detailed(path: Path | None = None) -> tuple[AppConfig, str]:
    """Load config with idempotent v1->v2 migration. Never overwrites corrupt files with builtin defaults."""
    p = path or settings_path()
    if not p.exists():
        return AppConfig(), ""
    try:
        raw_text = p.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("Корневой объект настроек должен быть JSON-словарем.")
        cfg, did_migrate = _parse_config_dict(data)
        if did_migrate:
            try:
                save_config(cfg, path=p)
            except Exception:
                pass
        return cfg, ""
    except Exception as exc:
        # Preserve corrupt file untouched (and keep a .corrupt backup); NEVER silently overwrite with builtin EU!
        try:
            bak = p.with_suffix(".json.corrupt")
            if p.exists() and not bak.exists():
                bak.write_bytes(p.read_bytes())
        except Exception:
            pass
        return AppConfig(), f"Ошибка чтения настроек ({exc.__class__.__name__}). Файл сохранён без перезаписи."


def load_config(path: Path | None = None) -> AppConfig:
    cfg, _ = load_config_detailed(path=path)
    return cfg


def save_config(cfg: AppConfig, path: Path | None = None) -> None:
    p = path or settings_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    cfg.sync_active_fields()
    data = asdict(cfg)
    data["config_version"] = CONFIG_VERSION
    data["token"] = _encrypt_token(str(data.get("token", "")))
    enc_profiles: list[dict[str, Any]] = []
    for item in data.get("profiles", []):
        if isinstance(item, dict):
            cp = dict(item)
            cp["token"] = _encrypt_token(str(cp.get("token", "")))
            enc_profiles.append(cp)
    data["profiles"] = enc_profiles
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, p)
