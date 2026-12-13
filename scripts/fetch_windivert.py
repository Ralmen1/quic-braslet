"""Download official WinDivert 2.2.2 (x64) binaries into bin/."""

from __future__ import annotations

import hashlib
import io
import urllib.request
import zipfile
from pathlib import Path

WINDIVERT_URL = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
WINDIVERT_ZIP_SHA256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
WINDIVERT_DLL_SHA256 = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
WINDIVERT_SYS_SHA256 = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def main() -> int:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    dll = BIN_DIR / "WinDivert.dll"
    sysf = BIN_DIR / "WinDivert64.sys"
    if (dll.is_file() and sysf.is_file()
            and _sha256_bytes(dll.read_bytes()) == WINDIVERT_DLL_SHA256
            and _sha256_bytes(sysf.read_bytes()) == WINDIVERT_SYS_SHA256):
        print("WinDivert cache verified")
        return 0

    print(f"Downloading {WINDIVERT_URL} ...")
    with urllib.request.urlopen(WINDIVERT_URL, timeout=60) as resp:
        data = resp.read()

    zip_hash = _sha256_bytes(data)
    if zip_hash != WINDIVERT_ZIP_SHA256:
        print(f"ERROR: WinDivert zip SHA-256 mismatch: got {zip_hash}, expected {WINDIVERT_ZIP_SHA256}")
        return 1

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for member in zf.namelist():
            norm = member.replace("\\", "/")
            if norm.endswith("/x64/WinDivert.dll"):
                raw = zf.read(member)
                if _sha256_bytes(raw) != WINDIVERT_DLL_SHA256:
                    print("ERROR: WinDivert.dll SHA-256 mismatch!")
                    return 1
                dll.write_bytes(raw)
                print(f"Extracted {dll} (SHA-256 OK)")
            elif norm.endswith("/x64/WinDivert64.sys"):
                raw = zf.read(member)
                if _sha256_bytes(raw) != WINDIVERT_SYS_SHA256:
                    print("ERROR: WinDivert64.sys SHA-256 mismatch!")
                    return 1
                sysf.write_bytes(raw)
                print(f"Extracted {sysf} (SHA-256 OK)")

    if not (dll.exists() and sysf.exists()):
        print("ERROR: Failed to extract WinDivert.dll / WinDivert64.sys")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
