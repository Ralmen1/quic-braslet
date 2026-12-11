"""Download official WinDivert 2.2.2 (x64) binaries into bin/."""

from __future__ import annotations

import io
import urllib.request
import zipfile
from pathlib import Path

WINDIVERT_URL = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin"


def main() -> int:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    dll = BIN_DIR / "WinDivert.dll"
    sysf = BIN_DIR / "WinDivert64.sys"
    if dll.exists() and sysf.exists():
        print(f"WinDivert already present in {BIN_DIR}")
        return 0

    print(f"Downloading {WINDIVERT_URL} ...")
    with urllib.request.urlopen(WINDIVERT_URL, timeout=60) as resp:
        data = resp.read()

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for member in zf.namelist():
            norm = member.replace("\\", "/")
            if norm.endswith("/x64/WinDivert.dll"):
                dll.write_bytes(zf.read(member))
                print(f"Extracted {dll}")
            elif norm.endswith("/x64/WinDivert64.sys"):
                sysf.write_bytes(zf.read(member))
                print(f"Extracted {sysf}")

    if not (dll.exists() and sysf.exists()):
        print("ERROR: Failed to extract WinDivert.dll / WinDivert64.sys")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
