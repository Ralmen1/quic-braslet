"""Build official hev-socks5-tunnel v2.21.0 AAR for Android 8.0+ (API 26) from SHA-256 verified source."""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

HEV_VERSION = "2.21.0"
HEV_MIN_SDK = 26
HEV_ABIS = ("arm64-v8a", "armeabi-v7a")
HEV_SRC_URL = f"https://github.com/heiher/hev-socks5-tunnel/releases/download/{HEV_VERSION}/hev-socks5-tunnel-{HEV_VERSION}.tar.xz"
HEV_SRC_SHA256 = "c44024187f71ddcda046e719aae4176db53838601c0b76e92457046ef56c59fc"

ROOT = Path(__file__).resolve().parent.parent
DST = ROOT / "android" / "app" / "libs" / "hev-socks5-tunnel.aar"
BUILD_MARKER = f"version={HEV_VERSION}\napi={HEV_MIN_SDK}\nsrc_sha256={HEV_SRC_SHA256}\nabis={','.join(HEV_ABIS)}\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def _elf_android_api(data: bytes) -> int | None:
    idx = data.find(b"Android\x00")
    if idx < 0 or idx + 12 > len(data):
        return None
    return int(struct.unpack_from("<I", data, idx + 8)[0])


def _is_existing_aar_valid(path: Path) -> bool:
    if not path.exists() or path.stat().st_size < 100_000:
        return False
    try:
        with zipfile.ZipFile(path) as zf:
            if "META-INF/quicbraslet-build.txt" not in zf.namelist():
                return False
            if zf.read("META-INF/quicbraslet-build.txt").decode("utf-8", errors="ignore") != BUILD_MARKER:
                return False
            manifest = zf.read("AndroidManifest.xml").decode("utf-8", errors="ignore")
            if f'minSdkVersion="{HEV_MIN_SDK}"' not in manifest:
                return False
            if "classes.jar" not in zf.namelist():
                return False
            for abi in HEV_ABIS:
                so_name = f"jni/{abi}/libhev-socks5-tunnel.so"
                if so_name not in zf.namelist():
                    return False
                so_bytes = zf.read(so_name)
                api = _elf_android_api(so_bytes)
                if api is None or api > HEV_MIN_SDK:
                    return False
        return True
    except Exception:
        return False


def _find_ndk_build() -> Path:
    exe = "ndk-build.cmd" if sys.platform == "win32" else "ndk-build"
    candidates: list[Path] = []
    for env_key in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK_LATEST_HOME", "ANDROID_NDK"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(Path(val) / exe)
    for sdk_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(sdk_key, "").strip()
        if val:
            ndk_dir = Path(val) / "ndk"
            if ndk_dir.is_dir():
                for sub in sorted(ndk_dir.iterdir(), reverse=True):
                    candidates.append(sub / exe)
            candidates.append(Path(val) / "ndk-bundle" / exe)
    if sys.platform == "win32":
        for fallback in (Path(r"E:\vb\sdk\ndk"), Path.home() / "AppData" / "Local" / "Android" / "Sdk" / "ndk"):
            if fallback.is_dir():
                for sub in sorted(fallback.iterdir(), reverse=True):
                    candidates.append(sub / exe)
    else:
        for fallback in (Path("/usr/local/lib/android/sdk/ndk"), Path.home() / "Android" / "Sdk" / "ndk"):
            if fallback.is_dir():
                for sub in sorted(fallback.iterdir(), reverse=True):
                    candidates.append(sub / exe)
    found_in_path = shutil.which(exe)
    if found_in_path:
        candidates.append(Path(found_in_path))
    for c in candidates:
        if c.is_file():
            return c
    raise RuntimeError(
        "Android NDK (ndk-build) not found. Set ANDROID_NDK_HOME or install NDK inside ANDROID_HOME/ndk/."
    )


def _find_java_tool(name: str) -> Path:
    exe = f"{name}.exe" if sys.platform == "win32" else name
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        p = Path(java_home) / "bin" / exe
        if p.is_file():
            return p
    w = shutil.which(exe)
    if w:
        return Path(w)
    raise RuntimeError(f"Java tool '{exe}' not found. Set JAVA_HOME or add JDK bin to PATH.")


def _fetch_verified_tarball(cache_path: Path) -> Path:
    if cache_path.exists():
        if _sha256_bytes(cache_path.read_bytes()) == HEV_SRC_SHA256:
            return cache_path
        cache_path.unlink(missing_ok=True)
    print(f"Downloading {HEV_SRC_URL} ...")
    req = urllib.request.Request(HEV_SRC_URL, headers={"User-Agent": "QuicBraslet-Builder"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        data = resp.read()
    got_hash = _sha256_bytes(data)
    if got_hash != HEV_SRC_SHA256:
        raise RuntimeError(f"hev-socks5-tunnel tarball SHA-256 mismatch: got {got_hash}, expected {HEV_SRC_SHA256}")
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_bytes(data)
    print(f"Verified official source tarball ({len(data) / 1024:.1f} KB, SHA-256 OK)")
    return cache_path


def main() -> int:
    DST.parent.mkdir(parents=True, exist_ok=True)
    if _is_existing_aar_valid(DST):
        print(f"hev-socks5-tunnel.aar already present (v{HEV_VERSION}, API {HEV_MIN_SDK}, verified): {DST}")
        return 0

    ndk_build = _find_ndk_build()
    javac = _find_java_tool("javac")
    jar_tool = _find_java_tool("jar")
    print(f"Using NDK: {ndk_build}")

    cache_tar = ROOT / "build" / f"hev-socks5-tunnel-{HEV_VERSION}.tar.xz"
    tar_path = _fetch_verified_tarball(cache_tar)

    with tempfile.TemporaryDirectory(prefix="qb-hev-") as td:
        tmp = Path(td)
        with tarfile.open(tar_path, "r:xz") as tf:
            # Safe extraction rejecting path traversal
            for member in tf.getmembers():
                dest = (tmp / member.name).resolve()
                if not str(dest).startswith(str(tmp.resolve())):
                    raise RuntimeError(f"Unsafe tar member path: {member.name}")
            if sys.version_info >= (3, 12):
                tf.extractall(tmp, filter="data")
            else:
                tf.extractall(tmp)

        src_dir = tmp / f"hev-socks5-tunnel-{HEV_VERSION}"
        if not src_dir.is_dir():
            raise RuntimeError(f"Expected source directory {src_dir} not found")

        jobs = str(max(2, os.cpu_count() or 4))
        cmd = [
            str(ndk_build),
            f"NDK_PROJECT_PATH={src_dir}",
            f"APP_BUILD_SCRIPT={src_dir / 'Android.mk'}",
            f"NDK_APPLICATION_MK={src_dir / 'Application.mk'}",
            "APP_MODULES=hev-socks5-tunnel",
            f"APP_PLATFORM=android-{HEV_MIN_SDK}",
            f"APP_ABI={' '.join(HEV_ABIS)}",
            "APP_SUPPORT_FLEXIBLE_PAGE_SIZES=true",
            f"-j{jobs}",
        ]
        print(f"Building libhev-socks5-tunnel.so for API {HEV_MIN_SDK} ({', '.join(HEV_ABIS)})...")
        res = subprocess.run(cmd, cwd=str(src_dir))
        if res.returncode != 0:
            return res.returncode

        # Compile official hev.htproxy.TProxyService Java binding class
        cls_dir = tmp / "classes"
        cls_dir.mkdir(parents=True, exist_ok=True)
        tproxy_java = src_dir / "android" / "hev" / "htproxy" / "TProxyService.java"
        if not tproxy_java.is_file():
            raise RuntimeError(f"Missing {tproxy_java}")
        subprocess.run(
            [str(javac), "--release", "8", "-Xlint:-options", "-d", str(cls_dir), str(tproxy_java)],
            check=True,
        )
        classes_jar = tmp / "classes.jar"
        subprocess.run([str(jar_tool), "cf", str(classes_jar), "-C", str(cls_dir), "."], check=True)

        # Verify built .so files target <= HEV_MIN_SDK and have no Android 10+ LIBC_Q/R/S symbols
        built_libs: dict[str, bytes] = {}
        for abi in HEV_ABIS:
            so_path = src_dir / "libs" / abi / "libhev-socks5-tunnel.so"
            if not so_path.is_file():
                raise RuntimeError(f"Missing compiled library: {so_path}")
            so_bytes = so_path.read_bytes()
            api = _elf_android_api(so_bytes)
            if api is None or api > HEV_MIN_SDK:
                raise RuntimeError(f"{abi} ELF Android API={api}, expected <= {HEV_MIN_SDK}")
            for bad_sym in (b"LIBC_P", b"LIBC_Q", b"LIBC_R", b"LIBC_S", b"LIBC_T"):
                if bad_sym in so_bytes:
                    raise RuntimeError(f"{abi} unexpectedly references {bad_sym.decode()} (incompatible with API {HEV_MIN_SDK})")
            built_libs[abi] = so_bytes
            print(f"  Verified {abi}: {len(so_bytes) / 1024:.1f} KB, ELF API={api}")

        manifest_xml = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="hev.socks5.tunnel">\n'
            f'  <uses-sdk android:minSdkVersion="{HEV_MIN_SDK}"/>\n'
            "</manifest>\n"
        )
        proguard_txt = "-keep class hev.htproxy.** { *; }\n"

        tmp_aar = DST.with_suffix(".aar.tmp")
        with zipfile.ZipFile(tmp_aar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", manifest_xml)
            zf.writestr("proguard.txt", proguard_txt)
            zf.writestr("META-INF/quicbraslet-build.txt", BUILD_MARKER)
            zf.write(classes_jar, "classes.jar")
            for abi, data in built_libs.items():
                zf.writestr(f"jni/{abi}/libhev-socks5-tunnel.so", data)
        os.replace(tmp_aar, DST)

    print(f"Built {DST} ({DST.stat().st_size / 1024:.1f} KB, API {HEV_MIN_SDK}+, verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
