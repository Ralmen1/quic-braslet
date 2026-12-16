"""Package native Rust QuicBraslet.exe + verified WinDivert 2.2.2 into QuicBraslet-windows-x64.zip and SHA256SUMS.txt."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import fetch_windivert

RUST_TOOLCHAIN = "1.98.1-x86_64-pc-windows-msvc"
DEFAULT_MANIFEST = ROOT / "rust" / "Cargo.toml"
DEFAULT_EXE = ROOT / "rust" / "target" / "release" / "QuicBraslet.exe"
DEFAULT_BIN_DIR = ROOT / "bin"
DEFAULT_OUTPUT = ROOT / "QuicBraslet-windows-x64.zip"
DEFAULT_APK = ROOT / "QuicBraslet-android.apk"
DEFAULT_SUMS = ROOT / "SHA256SUMS.txt"


def _prefix_variants(raw_path: str | Path) -> list[str]:
    text = str(raw_path).strip()
    if not text:
        return []
    p = Path(text)
    variants: list[str] = []
    for candidate in (text, str(p)):
        norm_bs = candidate.replace("/", "\\").rstrip("\\")
        norm_fs = candidate.replace("\\", "/").rstrip("/")
        for item in (norm_bs, norm_fs):
            if item and item not in variants:
                variants.append(item)
    return variants


def compute_remap_rustflags(root: Path = ROOT) -> list[str]:
    """Build --remap-path-prefix flags dynamically from runtime environment without hardcoding local paths."""
    home = Path.home()
    cargo_home = os.environ.get("CARGO_HOME", "").strip() or str(home / ".cargo")
    user_profile = os.environ.get("USERPROFILE", "").strip()

    mapping_sources: list[tuple[str | Path, str]] = [
        (home, "/user"),
        (cargo_home, "/cargo"),
        (root.resolve(), "/src"),
        (root, "/src"),
    ]
    if user_profile:
        mapping_sources.insert(0, (user_profile, "/user"))

    pairs: list[tuple[str, str]] = []
    seen_from: set[str] = set()
    for src_path, dst_prefix in mapping_sources:
        for variant in _prefix_variants(src_path):
            if variant not in seen_from:
                seen_from.add(variant)
                pairs.append((variant, dst_prefix))

    # rustc evaluates --remap-path-prefix in reverse (last match wins), so sort shortest -> longest.
    pairs.sort(key=lambda item: (len(item[0]), item[0]))
    return [f"--remap-path-prefix={src}={dst}" for src, dst in pairs]


def build_rustflags(existing: str = "", *, root: Path = ROOT) -> str:
    flags = compute_remap_rustflags(root=root)
    formatted = [f'"{flag}"' if any(ch.isspace() for ch in flag) else flag for flag in flags]
    base = existing.strip()
    missing = [flag for flag in formatted if flag not in base]
    if not base:
        return " ".join(missing)
    if not missing:
        return base
    return f"{base} {' '.join(missing)}"


def build_windows_release(
    manifest: Path = DEFAULT_MANIFEST,
    *,
    root: Path = ROOT,
    extra_env: dict[str, str] | None = None,
) -> None:
    if not manifest.is_file():
        raise FileNotFoundError(f"Rust manifest not found: {manifest}")
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    if env.get("CARGO_ENCODED_RUSTFLAGS"):
        existing_parts = [p for p in env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f") if p]
        for flag in compute_remap_rustflags(root=root):
            if flag not in existing_parts:
                existing_parts.append(flag)
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(existing_parts)
    else:
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        env["RUSTFLAGS"] = build_rustflags(env.get("RUSTFLAGS", ""), root=root)
    if os.name == "nt":
        env.setdefault("__COMPAT_LAYER", "RunAsInvoker")

    cmd = (
        ["rustup", "run", RUST_TOOLCHAIN, "cargo", "build", "--release", "--manifest-path", str(manifest)]
        if os.name == "nt" and shutil.which("rustup")
        else ["cargo", "build", "--release", "--manifest-path", str(manifest)]
    )
    res = subprocess.run(cmd, cwd=root, env=env)
    if res.returncode != 0:
        raise RuntimeError(f"cargo build --release failed with exit code {res.returncode}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def ensure_windivert(bin_dir: Path, *, allow_fetch: bool = True) -> tuple[Path, Path]:
    dll = bin_dir / "WinDivert.dll"
    sysf = bin_dir / "WinDivert64.sys"

    def _valid() -> bool:
        return (
            dll.is_file()
            and sysf.is_file()
            and sha256_file(dll) == fetch_windivert.WINDIVERT_DLL_SHA256
            and sha256_file(sysf) == fetch_windivert.WINDIVERT_SYS_SHA256
        )

    if not _valid():
        if allow_fetch and bin_dir.resolve() == fetch_windivert.BIN_DIR.resolve():
            rc = fetch_windivert.main()
            if rc != 0:
                raise RuntimeError("Failed to fetch/verify WinDivert 2.2.2")
        if not _valid():
            raise RuntimeError(
                f"Missing or SHA-256 mismatched WinDivert binaries in {bin_dir}. "
                "Run: python scripts/fetch_windivert.py"
            )
    return dll, sysf


def package_windows(
    *,
    exe_path: Path = DEFAULT_EXE,
    bin_dir: Path = DEFAULT_BIN_DIR,
    output_zip: Path = DEFAULT_OUTPUT,
    allow_fetch: bool = True,
) -> Path:
    if not exe_path.is_file():
        raise FileNotFoundError(
            f"Native Rust binary not found: {exe_path}. "
            "Build it with: rustup run 1.98.1-x86_64-pc-windows-msvc cargo build --release --manifest-path rust/Cargo.toml"
        )
    with exe_path.open("rb") as fh:
        magic = fh.read(2)
    if magic != b"MZ":
        raise ValueError(f"Invalid Windows PE binary (missing MZ header): {exe_path}")

    dll, sysf = ensure_windivert(bin_dir, allow_fetch=allow_fetch)

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".pkg_", suffix=".zip", dir=str(output_zip.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(exe_path, arcname="QuicBraslet.exe")
            zf.write(dll, arcname="bin/WinDivert.dll")
            zf.write(sysf, arcname="bin/WinDivert64.sys")
        os.replace(tmp_path, output_zip)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return output_zip


def write_sha256sums(artifacts: list[Path], sums_path: Path = DEFAULT_SUMS) -> Path:
    lines = [f"{sha256_file(art)}  {art.name}\n" for art in artifacts]
    sums_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sums_", suffix=".txt", dir=str(sums_path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        tmp_path.write_text("".join(lines), encoding="utf-8", newline="\n")
        os.replace(tmp_path, sums_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return sums_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package QuicBraslet Windows x64 ZIP and SHA256SUMS.txt")
    parser.add_argument("--exe", type=Path, default=DEFAULT_EXE, help="Path to release QuicBraslet.exe")
    parser.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN_DIR, help="Directory with WinDivert.dll and WinDivert64.sys")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output ZIP path")
    parser.add_argument("--apk", type=Path, default=None, help="Optional Android APK path to include in SHA256SUMS.txt")
    parser.add_argument("--sums", type=Path, default=DEFAULT_SUMS, help="Output SHA256SUMS.txt path")
    parser.add_argument("--build", action="store_true", help="Build release QuicBraslet.exe with --remap-path-prefix before packaging")
    parser.add_argument("--no-fetch", action="store_true", help="Do not download WinDivert if missing")
    args = parser.parse_args(argv)

    try:
        if args.build:
            build_windows_release(root=ROOT)
        out_zip = package_windows(
            exe_path=args.exe,
            bin_dir=args.bin_dir,
            output_zip=args.output,
            allow_fetch=not args.no_fetch,
        )
        artifacts = [out_zip]
        if args.apk is not None:
            if not args.apk.is_file():
                raise FileNotFoundError(f"Android APK not found: {args.apk}")
            artifacts.append(args.apk)
        elif DEFAULT_APK.is_file():
            artifacts.append(DEFAULT_APK)

        sums_file = write_sha256sums(artifacts, args.sums)
        size_mb = out_zip.stat().st_size / (1024 * 1024)
        print(f"Packaged: {out_zip} ({size_mb:.2f} MB)")
        print(f"Checksums: {sums_file}")
        for art in artifacts:
            print(f"  {sha256_file(art)}  {art.name}")
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
