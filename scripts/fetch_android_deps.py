"""Download official hev-socks5-tunnel.aar v2.21.0 into android/app/libs/."""

from __future__ import annotations

import urllib.request
from pathlib import Path

HEV_AAR_URL = "https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel.aar"
ROOT = Path(__file__).resolve().parent.parent
DST = ROOT / "android" / "app" / "libs" / "hev-socks5-tunnel.aar"


def main() -> int:
    DST.parent.mkdir(parents=True, exist_ok=True)
    if DST.exists() and DST.stat().st_size > 100_000:
        print(f"hev-socks5-tunnel.aar already present: {DST}")
        return 0
    print(f"Downloading {HEV_AAR_URL} ...")
    with urllib.request.urlopen(HEV_AAR_URL, timeout=60) as resp:
        data = resp.read()
    DST.write_bytes(data)
    print(f"Saved {DST} ({len(data) / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
