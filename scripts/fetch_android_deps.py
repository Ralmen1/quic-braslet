"""Download official hev-socks5-tunnel.aar v2.21.0 into android/app/libs/."""

from __future__ import annotations

import hashlib
import urllib.request
from pathlib import Path

HEV_AAR_URL = "https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel.aar"
HEV_AAR_SHA256 = "1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34"
ROOT = Path(__file__).resolve().parent.parent
DST = ROOT / "android" / "app" / "libs" / "hev-socks5-tunnel.aar"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def main() -> int:
    DST.parent.mkdir(parents=True, exist_ok=True)
    if DST.exists() and DST.stat().st_size > 100_000:
        cur_hash = _sha256_bytes(DST.read_bytes())
        if cur_hash == HEV_AAR_SHA256:
            print(f"hev-socks5-tunnel.aar already present (SHA-256 OK): {DST}")
            return 0
        print(f"Cached AAR hash mismatch ({cur_hash}), re-downloading...")
    print(f"Downloading {HEV_AAR_URL} ...")
    with urllib.request.urlopen(HEV_AAR_URL, timeout=60) as resp:
        data = resp.read()
    got_hash = _sha256_bytes(data)
    if got_hash != HEV_AAR_SHA256:
        print(f"ERROR: hev-socks5-tunnel.aar SHA-256 mismatch: got {got_hash}, expected {HEV_AAR_SHA256}")
        return 1
    DST.write_bytes(data)
    print(f"Saved {DST} ({len(data) / 1024:.1f} KB, SHA-256 OK)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
