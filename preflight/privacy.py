"""Privacy, secret-leak, and build-artifact integrity scanner for QuicBraslet.

No private brand names, personal IPs, or tokens live in this repository.
Local operators can optionally maintain a private blocklist outside git at
%LOCALAPPDATA%\\QuicBraslet\\privacy_blocklist.txt (or QB_PRIVACY_BLOCKLIST).
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import zipfile
from pathlib import Path, PurePosixPath
from typing import Iterator

ROOT = Path(__file__).resolve().parents[1]
WIN_ARCHIVE = "QuicBraslet-windows-x64.zip"
ANDROID_APK = "QuicBraslet-android.apk"

BLOCKED_FILENAMES = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[^/]+)?|settings\.json|private_profile[^/]*|local\.properties|"
    r"id_(?:rsa|ed25519)|[^/]+\.(?:pem|pfx|p12|key|jks|keystore|qbkey|qbproof|log|pcapng?|har|ovpn))$"
)

BLOCKED_REPO_BINARY_EXTS = {".apk", ".aar", ".zip", ".exe", ".dll", ".sys", ".tar", ".gz"}

GENERIC_PATTERNS: dict[str, re.Pattern[bytes]] = {
    "private_key": re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    "cloud_token": re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|\bsk-[A-Za-z0-9_-]{20,})"),
    "phone_ru": re.compile(rb"(?<!\d)\+7[ (.-]*\d{3}[ ).-]*\d{3}[ .-]*\d\d[ .-]*\d\d(?!\d)"),
    "home_path": re.compile(
        rb"(?i)(?:[a-z]:[\\/]+users[\\/]+|/(?:home|users)/)(?!(?:user|username|yourname|example|runner|admin|default|public)\b)[a-z0-9._-]{2,}"
    ),
}

_PRINTABLE_STRINGS = re.compile(rb"[\x20-\x7e]{4,}|(?:[\x20-\x7e]\x00){4,}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def default_blocklist_path() -> Path:
    env_path = os.environ.get("QB_PRIVACY_BLOCKLIST", "").strip()
    if env_path:
        return Path(env_path)
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "QuicBraslet" / "privacy_blocklist.txt"
    return Path.home() / ".config" / "quicbraslet" / "privacy_blocklist.txt"


def load_external_blocklist(path: Path | None = None) -> list[tuple[str, re.Pattern[bytes]]]:
    """Load optional operator-private leak patterns from outside the repository."""
    target = path if path is not None else default_blocklist_path()
    if not target.is_file():
        return []
    patterns: list[tuple[str, re.Pattern[bytes]]] = []
    for idx, raw in enumerate(target.read_text("utf-8", errors="ignore").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("re:"):
            expr = line[3:].strip().encode("utf-8")
        else:
            expr = re.escape(line).encode("utf-8")
        try:
            patterns.append((f"blocklist#{idx}", re.compile(expr, re.IGNORECASE)))
        except re.error:
            continue
    return patterns


def scan_bytes(
    data: bytes,
    *,
    binary: bool = False,
    extra_patterns: list[tuple[str, re.Pattern[bytes]]] | None = None,
) -> Iterator[str]:
    """Yield finding categories without ever echoing the matched secret value."""
    extras = extra_patterns if extra_patterns is not None else load_external_blocklist()
    if binary:
        chunks = [m.group(0).replace(b"\x00", b"") for m in _PRINTABLE_STRINGS.finditer(data)]
        blob = b"\n".join(chunks)
    else:
        blob = data
    for kind, rx in GENERIC_PATTERNS.items():
        if rx.search(blob):
            yield kind
    for kind, rx in extras:
        if rx.search(blob):
            yield kind


def is_forbidden_win_python_member(norm_path: str) -> bool:
    """Return True if a Windows ZIP archive member is a forbidden Python runtime/bytecode file."""
    norm = norm_path.replace("\\", "/").lower().strip("/")
    if not norm:
        return False
    parts = PurePosixPath(norm).parts
    if "_internal" in parts:
        return True
    base = parts[-1]
    if base.endswith((".pyd", ".pyc")):
        return True
    if re.fullmatch(r"python.*\.dll", base):
        return True
    return False


def iter_repo_files(staged: bool = False) -> Iterator[tuple[str, bytes]]:
    cached_raw = subprocess.check_output(["git", "ls-files", "-z", "--cached"], cwd=ROOT)
    names = set(cached_raw.decode("utf-8").split("\0")) - {""}
    if not staged:
        others_raw = subprocess.check_output(
            ["git", "ls-files", "-z", "--others", "--exclude-standard"], cwd=ROOT
        )
        for other in others_raw.decode("utf-8").split("\0"):
            if not other or other == "rust/target" or other.startswith("rust/target/"):
                continue
            names.add(other)
    for name in sorted(names):
        path = ROOT / name
        if path.is_symlink():
            raise ValueError(f"symlink:{name}")
        if BLOCKED_FILENAMES.search(name):
            raise ValueError(f"blocked_file:{name}")
        if path.suffix.lower() in BLOCKED_REPO_BINARY_EXTS:
            raise ValueError(f"blocked_binary:{name}")
        if staged:
            yield name, subprocess.check_output(["git", "show", ":" + name], cwd=ROOT)
        elif path.is_file():
            yield name, path.read_bytes()


def scan_source(
    *,
    staged: bool = False,
    blocklist_path: Path | None = None,
) -> list[str]:
    extras = load_external_blocklist(blocklist_path)
    issues: list[str] = []
    try:
        files = list(iter_repo_files(staged=staged))
    except ValueError as exc:
        return [f"security repo {exc}"]
    for name, data in files:
        if BLOCKED_FILENAMES.search(name):
            issues.append(f"security {name} blocked_filename")
            continue
        is_bin = name.lower().endswith((".png", ".jpg", ".jpeg", ".ico", ".webp")) or (b"\x00" in data[:4096])
        if is_bin:
            for kind in scan_bytes(data, binary=True, extra_patterns=extras):
                issues.append(f"security {name} {kind}")
            continue
        for lineno, line in enumerate(data.splitlines(), start=1):
            for kind in scan_bytes(line, binary=False, extra_patterns=extras):
                issues.append(f"security {name}:{lineno} {kind}")
    return issues


def scan_artifact(path: Path, *, blocklist_path: Path | None = None) -> list[str]:
    """Verify archive safety, required binaries, WinDivert SHA-256, and secret/blocklist leaks."""
    from scripts.fetch_windivert import WINDIVERT_DLL_SHA256, WINDIVERT_SYS_SHA256

    issues: list[str] = []
    extras = load_external_blocklist(blocklist_path)
    is_win = path.suffix.lower() == ".zip"
    required = (
        {"quicbraslet.exe", "bin/windivert.dll", "bin/windivert64.sys"}
        if is_win
        else {"androidmanifest.xml", "classes.dex", "lib/arm64-v8a/libhev-socks5-tunnel.so"}
    )
    drivers = {
        "bin/windivert.dll": WINDIVERT_DLL_SHA256,
        "bin/windivert64.sys": WINDIVERT_SYS_SHA256,
    }
    seen: set[str] = set()
    seen_exact: set[str] = set()

    with zipfile.ZipFile(path) as zf:
        if sum(info.file_size for info in zf.infolist()) > 1024**3:
            return [f"build {path.name} archive_too_large"]
        for info in zf.infolist():
            exact = info.filename.replace("\\", "/")
            norm = exact.lower()
            is_dup = (norm in seen) if is_win else (exact in seen_exact)
            if (
                is_dup
                or exact.startswith("/")
                or ":" in exact
                or ".." in PurePosixPath(exact).parts
                or (info.external_attr >> 28) == 10
            ):
                issues.append(f"security {path.name} unsafe_member:{exact}")
                continue
            seen.add(norm)
            seen_exact.add(exact)
            if BLOCKED_FILENAMES.search(norm):
                issues.append(f"security {path.name} blocked_member:{norm}")
                continue
            if is_win and is_forbidden_win_python_member(norm):
                issues.append(f"security {path.name} forbidden_python_member:{exact}")
                continue
            if info.is_dir():
                continue
            data = zf.read(info)
            if norm in required and not data:
                issues.append(f"build {path.name} empty_required:{norm}")
                continue
            if norm in drivers and sha256_bytes(data) != drivers[norm]:
                issues.append(f"security {path.name} windivert_sha256_mismatch:{norm}")
                continue

            if is_win and norm == "quicbraslet.exe":
                if not data.startswith(b"MZ"):
                    issues.append(f"build {path.name} invalid_pe_header:{norm}")
                for kind in scan_bytes(data, binary=True, extra_patterns=extras):
                    issues.append(f"security {path.name} {norm} {kind}")
            elif not is_win and (re.fullmatch(r"classes\d*\.dex", norm) or norm.endswith((".xml", ".json", ".txt"))):
                for kind in scan_bytes(data, binary=norm.endswith(".dex"), extra_patterns=extras):
                    issues.append(f"security {path.name} {norm} {kind}")
            elif is_win and norm.endswith((".py", ".json", ".txt", ".ini", ".cfg", ".md")):
                for kind in scan_bytes(data, binary=False, extra_patterns=extras):
                    issues.append(f"security {path.name} {norm} {kind}")

    missing = sorted(required - seen)
    for m in missing:
        issues.append(f"build {path.name} missing_required:{m}")
    return issues
