"""Verify Android APK signing, package ID, versionCode/versionName, and release flags."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_APK = ROOT / "QuicBraslet-android.apk"


def _app_version() -> str:
    cargo_toml = ROOT / "rust" / "Cargo.toml"
    if cargo_toml.is_file():
        data = tomllib.loads(cargo_toml.read_text("utf-8"))
        ver = str(data.get("package", {}).get("version", "")).strip()
        if ver:
            return ver
    legacy_init = ROOT / "src" / "__init__.py"
    if legacy_init.is_file():
        sys.path.insert(0, str(ROOT))
        import src
        return str(src.APP_VERSION)
    raise RuntimeError("Could not determine expected app version from rust/Cargo.toml")


_SIGNER_SHA256_RE = re.compile(
    r"^(?:Signer #\d+|V\d+\s+Signer:)\s+certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$",
    re.M,
)


def parse_signer_digests(sig_out: str) -> list[str]:
    return sorted({m.lower() for m in _SIGNER_SHA256_RE.findall(sig_out)})


def verify_apk(apk: Path, *, fingerprint: str = "", require_release_signing: bool = False) -> dict[str, str]:
    android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ""
    if not android_home:
        raise RuntimeError("ANDROID_HOME is not set")
    tools_root = Path(android_home) / "build-tools"
    versions = [p for p in tools_root.iterdir() if p.is_dir() and re.fullmatch(r"\d+\.\d+\.\d+", p.name)]
    if not versions:
        raise RuntimeError("Android build-tools not found")
    tools = max(versions, key=lambda p: tuple(map(int, p.name.split("."))))
    signer = tools / ("apksigner.bat" if os.name == "nt" else "apksigner")
    aapt = tools / ("aapt2.exe" if os.name == "nt" else "aapt2")

    def run_tool(*args: str) -> str:
        return subprocess.check_output(args, stderr=subprocess.PIPE, timeout=90).decode("utf-8", "replace")

    sig_out = run_tool(str(signer), "verify", "--print-certs", str(apk))
    signers = parse_signer_digests(sig_out)
    if len(signers) != 1:
        raise AssertionError(f"expected 1 unique APK signer, found {len(signers)}")
    cert_sha = signers[0]

    if require_release_signing:
        if "android debug" in sig_out.lower():
            raise AssertionError("release APK is signed with Android Debug key")
        if fingerprint:
            fp = fingerprint.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", fp) or cert_sha != fp:
                raise AssertionError("APK certificate SHA-256 does not match pinned APK_CERT_SHA256")

    badging = run_tool(str(aapt), "dump", "badging", str(apk))
    m = re.search(
        r"^package:\s+name='com\.quicbraslet\.android'\s+versionCode='(\d+)'\s+versionName='([^']+)'",
        badging,
        re.M,
    )
    if not m:
        raise AssertionError("invalid package/version metadata in AndroidManifest")
    apk_code, apk_ver = m.group(1), m.group(2)

    gradle_txt = (ROOT / "android/app/build.gradle.kts").read_text("utf-8")
    gradle_codes = re.findall(r"versionCode\s*=\s*(\d+)", gradle_txt)
    if gradle_codes != [apk_code]:
        raise AssertionError(f"APK versionCode={apk_code} != build.gradle.kts {gradle_codes}")
    expected_ver = _app_version()
    if apk_ver != expected_ver:
        raise AssertionError(f"APK versionName={apk_ver} != rust/Cargo.toml version={expected_ver}")
    if require_release_signing and "application-debuggable" in badging:
        raise AssertionError("release APK has application-debuggable flag")

    return {"versionCode": apk_code, "versionName": apk_ver, "certSha256": cert_sha}


def main() -> int:
    apk = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_APK
    require_signing = os.environ.get("RELEASE_REQUIRE_SIGNING", "false").lower() == "true"
    fingerprint = os.environ.get("APK_CERT_SHA256", "").strip()
    try:
        info = verify_apk(apk, fingerprint=fingerprint, require_release_signing=require_signing)
        print(
            f"[PASS] android signature + manifest: v{info['versionName']} "
            f"(versionCode={info['versionCode']}, cert={info['certSha256'][:12]}...)"
        )
        return 0
    except Exception as exc:
        print(f"[BLOCK] android build/signature: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
