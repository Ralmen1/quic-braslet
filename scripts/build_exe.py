"""Build portable Windows executable dist/QuicBraslet/QuicBraslet.exe (UAC manifest + icon + WinDivert)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
ASSETS_DIR = ROOT / "assets"
DIST_ROOT = ROOT / "dist"
APP_NAME = "QuicBraslet"

EXCLUDE_MODULES = [
    "torch", "torchaudio", "torchvision", "tensorflow", "transformers", "sentence_transformers",
    "scipy", "numpy", "pandas", "matplotlib", "seaborn", "cv2", "PIL", "tkinter",
    "IPython", "ipykernel", "jupyter", "jedi", "parso", "pygame", "selenium", "playwright",
    "spacy", "stanza", "chromadb", "boto3", "botocore", "azure", "sqlalchemy", "fastapi",
    "uvicorn", "starlette", "aiohttp", "aiogram", "telethon", "anthropic", "openai",
    "pytest", "pygments", "rich", "lxml", "babel", "docutils", "sphinx",
    "PyQt6.QtWebEngineCore", "PyQt6.QtWebEngineWidgets", "PyQt6.QtMultimedia",
    "PyQt6.QtMultimediaWidgets", "PyQt6.QtQml", "PyQt6.QtQuick", "PyQt6.QtQuickWidgets",
    "PyQt6.Qt3DCore", "PyQt6.Qt3DRender", "PyQt6.QtBluetooth", "PyQt6.QtNfc",
    "PyQt6.QtPositioning", "PyQt6.QtSensors", "PyQt6.QtSql", "PyQt6.QtDesigner",
    "PyQt6.QtPdf", "PyQt6.QtPdfWidgets", "PyQt6.QtOpenGL", "PyQt6.QtOpenGLWidgets",
    "PyQt6.QtNetwork", "PyQt6.QtDBus", "PyQt6.QtTest",
]


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from src.app_icon import export_ico_file

    icon_path = export_ico_file(ASSETS_DIR / "quicbraslet.ico")
    print(f"Icon exported: {icon_path}")

    dist_dir = DIST_ROOT / APP_NAME
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onedir", "--windowed", "--uac-admin",
        "--name", APP_NAME,
        "--icon", str(icon_path),
        "--distpath", str(DIST_ROOT),
        "--workpath", str(BUILD_DIR),
        "--specpath", str(BUILD_DIR),
        "--paths", str(ROOT),
        "--hidden-import", "cryptography.hazmat.primitives.ciphers.aead",
        "--hidden-import", "cryptography.hazmat.primitives.ciphers.algorithms",
        "--hidden-import", "cryptography.hazmat.primitives.ciphers.modes",
        "--hidden-import", "cryptography.hazmat.primitives.asymmetric.x25519",
    ]
    for mod in EXCLUDE_MODULES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ROOT / "main.py"))

    print(f"Building -> {dist_dir}")
    res = subprocess.run(cmd, cwd=str(ROOT))
    if res.returncode != 0:
        return res.returncode

    dst_bin = dist_dir / "bin"
    dst_bin.mkdir(parents=True, exist_ok=True)
    for fname in ("WinDivert.dll", "WinDivert64.sys"):
        src = ROOT / "bin" / fname
        if not src.exists():
            print(f"ERROR: Missing {src}. Run: python scripts/fetch_windivert.py")
            return 1
        shutil.copy2(src, dst_bin / fname)

    exe_path = dist_dir / f"{APP_NAME}.exe"
    if not exe_path.exists():
        print(f"ERROR: {exe_path} not found")
        return 1

    total_mb = sum(f.stat().st_size for f in dist_dir.rglob("*") if f.is_file()) / (1024 * 1024)
    print(f"Build OK: {exe_path} ({total_mb:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
