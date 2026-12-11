"""Local user settings management (%LOCALAPPDATA%/QuicBraslet/settings.json)."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class AppConfig:
    mode: str = "local"  # "local" works out of the box with zero servers; "online" uses helper server
    eu_endpoint: str = ""  # e.g. "helper.example.com:8443"
    msk_endpoint: str = ""  # optional secondary helper for local Anycast PoP matching
    token: str = ""
    use_tls: bool = True
    extra_tcp_domains: list[str] = field(default_factory=list)

    def has_online_server(self) -> bool:
        return bool(parse_endpoint(self.eu_endpoint) and len(self.token.strip()) >= 8)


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
        return AppConfig(
            mode=mode,
            eu_endpoint=str(data.get("eu_endpoint", "")).strip(),
            msk_endpoint=str(data.get("msk_endpoint", "")).strip(),
            token=str(data.get("token", "")).strip(),
            use_tls=bool(data.get("use_tls", True)),
            extra_tcp_domains=[str(d).strip().lower() for d in extra if str(d).strip()],
        )
    except Exception:
        return AppConfig()


def save_config(cfg: AppConfig) -> None:
    p = settings_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(cfg), ensure_ascii=False, indent=2), encoding="utf-8")
