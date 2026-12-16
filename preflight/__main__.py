"""QuicBraslet preflight CLI: fast automated checks, artifact scanning, and live RU smoke tests."""

from __future__ import annotations

import argparse
import os
import py_compile
import shutil
import subprocess
import sys
from pathlib import Path

from .privacy import ROOT, scan_artifact, scan_source


def _run_py_compile() -> tuple[bool, str]:
    checked = 0
    for folder in ("src", "server", "tests", "scripts", "preflight"):
        base = ROOT / folder
        if not base.is_dir():
            continue
        for py_file in sorted(base.rglob("*.py")):
            py_compile.compile(str(py_file), doraise=True)
            checked += 1
    main_py = ROOT / "main.py"
    if main_py.is_file():
        py_compile.compile(str(main_py), doraise=True)
        checked += 1
    return True, f"{checked} files compiled"


def cmd_source(staged: bool = False) -> int:
    issues = scan_source(staged=staged)
    if issues:
        for item in issues:
            print(f"[BLOCK] {item}")
        print(f"VERDICT: SOURCE PRIVACY BLOCKED ({len(issues)} issue(s))")
        return 1
    print("[PASS] security   source_privacy           0 leaks / 0 forbidden files")
    return 0


def cmd_scan(artifact: str) -> int:
    path = Path(artifact)
    if not path.is_file():
        print(f"[BLOCK] build artifact not found: {artifact}")
        return 1
    issues = scan_artifact(path)
    if issues:
        for item in issues:
            print(f"[BLOCK] {item}")
        print(f"VERDICT: ARTIFACT SCAN BLOCKED ({len(issues)} issue(s))")
        return 1
    print(f"[PASS] artifact   {path.name:24s} integrity, drivers & privacy OK")
    return 0


def cmd_auto() -> int:
    failures: list[str] = []

    try:
        _, detail = _run_py_compile()
        print(f"[PASS] syntax     py_compile               {detail}")
    except Exception as exc:
        print(f"[BLOCK] syntax    py_compile               {exc}")
        failures.append("syntax")

    if cmd_source(staged=False) != 0:
        failures.append("security")

    bin_dll = ROOT / "bin" / "WinDivert.dll"
    bin_sys = ROOT / "bin" / "WinDivert64.sys"
    if bin_dll.exists() or bin_sys.exists():
        res = subprocess.run([sys.executable, str(ROOT / "scripts" / "fetch_windivert.py")], cwd=ROOT)
        if res.returncode != 0:
            print("[BLOCK] build     windivert_sha256         checksum mismatch")
            failures.append("build")
        else:
            print("[PASS] build      windivert_sha256         cached WinDivert verified")

    manifest = ROOT / "rust" / "Cargo.toml"
    if manifest.is_file():
        rust_env = os.environ.copy()
        if os.name == "nt":
            rust_env["__COMPAT_LAYER"] = "RunAsInvoker"
        rust_cmd = (
            ["rustup", "run", "1.98.1-x86_64-pc-windows-msvc", "cargo", "test", "--manifest-path", str(manifest)]
            if os.name == "nt" and shutil.which("rustup")
            else ["cargo", "test", "--manifest-path", str(manifest)]
        )
        res = subprocess.run(rust_cmd, cwd=ROOT, env=rust_env)
        if res.returncode != 0:
            print("[BLOCK] rust       cargo_test               rust/Cargo.toml")
            failures.append("rust")
        else:
            print("[PASS] rust       cargo_test               rust/Cargo.toml OK")

    res = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/test_preflight.py", "tests/test_suite.py"],
        cwd=ROOT,
    )
    if res.returncode != 0:
        print("[BLOCK] tests      pytest                   tests/test_preflight.py tests/test_suite.py")
        failures.append("tests")
    else:
        print("[PASS] tests      pytest                   test_preflight + test_suite OK")

    if failures:
        print(f"VERDICT: PREFLIGHT AUTO BLOCKED ({', '.join(failures)})")
        return 1
    print("VERDICT: PREFLIGHT AUTO PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m preflight", description="QuicBraslet preflight verification")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("auto", help="Run syntax, privacy, WinDivert SHA-256, Rust cargo test & cross-platform pytest suite")

    p_src = sub.add_parser("source", help="Scan repo tracked or staged files for secrets & forbidden artifacts")
    p_src.add_argument("--staged", action="store_true", help="Scan git staged index only")

    p_scan = sub.add_parser("scan", help="Scan built Windows ZIP or Android APK for integrity & leaks")
    p_scan.add_argument("artifact", help="Path to QuicBraslet-windows-x64.zip or QuicBraslet-android.apk")

    p_live = sub.add_parser("live", help="Run real-network RU smoke test (YouTube Chrome CDP + HTTPS services / ADB)")
    p_live.add_argument("--mode", choices=("eu", "local", "private"), default="eu", help="Active QuicBraslet mode")
    p_live.add_argument("--clips", type=int, default=1, help="Number of YouTube videos to verify (1..3)")
    p_live.add_argument("--seconds", type=int, default=20, help="Seconds of continuous video playback per clip")
    p_live.add_argument("--android", action="store_true", help="Inspect connected Android device via ADB + Chrome CDP")
    p_live.add_argument("--prepare", action="store_true", help="Open visible Chrome and wait for Enter before playback")

    args = parser.parse_args(argv)
    if args.cmd == "auto":
        return cmd_auto()
    if args.cmd == "source":
        return cmd_source(staged=args.staged)
    if args.cmd == "scan":
        return cmd_scan(args.artifact)
    if args.cmd == "live":
        from .live import run_live

        return run_live(
            mode=args.mode,
            clips=args.clips,
            seconds=args.seconds,
            android=args.android,
            prepare=args.prepare,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
