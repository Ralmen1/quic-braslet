"""Self-updater for QuicBraslet (checks GitHub Releases, verifies SHA-256, backs up and replaces EXE safely)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from src import APP_VERSION

REPO_LATEST_API = "https://api.github.com/repos/Ralmen1/quic-braslet/releases/latest"
WINDOWS_ASSET_NAME = "QuicBraslet-windows-x64.zip"
CHECKSUMS_ASSET_NAME = "SHA256SUMS.txt"
MAX_ZIP_FILES = 2500
MAX_ZIP_UNCOMPRESSED_BYTES = 250 * 1024 * 1024


@dataclass(frozen=True)
class UpdateInfo:
    version: str
    tag_name: str
    zip_url: str
    zip_size: int
    notes: str
    html_url: str
    sha256_url: str = ""
    asset_name: str = WINDOWS_ASSET_NAME


@dataclass(frozen=True)
class UpdateCheckResult:
    status: str  # "available" | "current" | "error"
    info: UpdateInfo | None = None
    error: str = ""


def normalize_version(raw: str) -> str:
    s = raw.strip().lstrip("vV")
    s = s.split("-", 1)[0].split("+", 1)[0].strip()
    return s


def parse_version(raw: str) -> tuple[int, ...]:
    norm = normalize_version(raw)
    if not norm:
        return (0,)
    parts: list[int] = []
    for p in norm.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def is_newer_version(latest: str, current: str) -> bool:
    a = parse_version(latest)
    b = parse_version(current)
    n = max(len(a), len(b))
    a_pad = a + (0,) * (n - len(a))
    b_pad = b + (0,) * (n - len(b))
    return a_pad > b_pad


def parse_sha256sums(text: str, asset_name: str) -> str | None:
    target = asset_name.lower()
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            digest = parts[0].strip().lower()
            fname = parts[-1].lstrip("*").strip().lower()
            if (fname == target or fname.endswith("/" + target)) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                return digest
    return None


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def parse_release_payload(data: dict, current_version: str = APP_VERSION) -> UpdateInfo | None:
    tag = str(data.get("tag_name") or "").strip()
    ver = normalize_version(tag)
    if not ver or not is_newer_version(ver, current_version):
        return None

    assets = data.get("assets") or []
    zip_url = ""
    zip_size = 0
    asset_name = WINDOWS_ASSET_NAME
    sha256_url = ""
    for asset in assets:
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if not url:
            continue
        low = name.lower()
        if low == CHECKSUMS_ASSET_NAME.lower():
            sha256_url = url
        elif low == WINDOWS_ASSET_NAME.lower():
            zip_url = url
            zip_size = int(asset.get("size") or 0)
            asset_name = name
        elif not zip_url and low.endswith(".zip"):
            zip_url = url
            zip_size = int(asset.get("size") or 0)
            asset_name = name
    if not zip_url:
        return None

    notes = str(data.get("body") or "").replace("\r\n", "\n").strip()[:600]
    html_url = str(data.get("html_url") or f"https://github.com/Ralmen1/quic-braslet/releases/tag/{tag}")
    return UpdateInfo(
        version=ver,
        tag_name=tag,
        zip_url=zip_url,
        zip_size=zip_size,
        notes=notes,
        html_url=html_url,
        sha256_url=sha256_url,
        asset_name=asset_name,
    )


def check_for_update_detailed(current_version: str = APP_VERSION, timeout: float = 8.0) -> UpdateCheckResult:
    req = urllib.request.Request(
        REPO_LATEST_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"QuicBraslet-Windows/{current_version}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return UpdateCheckResult("error", error=f"HTTP {resp.status}")
            data = json.loads(resp.read().decode("utf-8", "ignore"))
            info = parse_release_payload(data, current_version=current_version)
            if info is not None:
                return UpdateCheckResult("available", info=info)
            return UpdateCheckResult("current")
    except Exception as e:
        return UpdateCheckResult("error", error=str(e))


def check_for_update(current_version: str = APP_VERSION, timeout: float = 8.0) -> UpdateInfo | None:
    res = check_for_update_detailed(current_version=current_version, timeout=timeout)
    return res.info if res.status == "available" else None


def download_update_zip(
    info: UpdateInfo,
    dest_dir: Path | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    timeout: float = 25.0,
) -> Path:
    base = dest_dir if dest_dir is not None else Path(tempfile.gettempdir()) / "QuicBraslet_updates"
    base.mkdir(parents=True, exist_ok=True)
    part_path = base / f"QuicBraslet-{info.version}-{os.getpid()}.zip.part"
    final_path = base / f"QuicBraslet-{info.version}.zip"

    if not info.sha256_url:
        raise RuntimeError("В релизе отсутствует SHA256SUMS.txt — установка без проверки SHA-256 запрещена.")

    sreq = urllib.request.Request(
        info.sha256_url,
        headers={"User-Agent": f"QuicBraslet-Windows-Updater/{APP_VERSION}"},
    )
    with urllib.request.urlopen(sreq, timeout=10.0) as sresp:
        if sresp.status != 200:
            raise RuntimeError(f"Не удалось скачать SHA256SUMS.txt (HTTP {sresp.status}).")
        expected_sha256 = parse_sha256sums(sresp.read().decode("utf-8", "ignore"), info.asset_name)
    if not expected_sha256:
        raise RuntimeError(f"В SHA256SUMS.txt не найдена контрольная сумма для {info.asset_name}.")

    req = urllib.request.Request(
        info.zip_url,
        headers={"User-Agent": f"QuicBraslet-Windows-Updater/{APP_VERSION}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            total = int(resp.headers.get("Content-Length") or info.zip_size or 0)
            got = 0
            with part_path.open("wb") as f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
                    got += len(chunk)
                    if progress_cb:
                        progress_cb(got, max(total, got))

        actual = compute_file_sha256(part_path)
        if actual != expected_sha256:
            raise RuntimeError("Контрольная сумма SHA-256 архива обновления не совпала.")

        if not zipfile.is_zipfile(part_path):
            raise RuntimeError("Скачанный архив обновления повреждён.")

        with zipfile.ZipFile(part_path, "r") as zf:
            names = [n.lower() for n in zf.namelist()]
            if not any(n.endswith("quicbraslet.exe") for n in names):
                raise RuntimeError("В архиве обновления не найден QuicBraslet.exe.")

        if final_path.exists():
            final_path.unlink()
        part_path.replace(final_path)
        return final_path
    except Exception:
        part_path.unlink(missing_ok=True)
        raise


def extract_update_safely(zip_path: Path, stage_dir: Path) -> Path:
    if stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = stage_dir.resolve()
    total_size = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        if len(members) > MAX_ZIP_FILES:
            raise RuntimeError("Слишком много файлов в архиве обновления.")
        for member in members:
            # Reject symlinks inside ZIP
            if ((member.external_attr >> 16) & 0o170000) == 0o120000:
                raise RuntimeError(f"Символическая ссылка в архиве запрещена: {member.filename}")
            total_size += max(0, member.file_size)
            if total_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise RuntimeError("Превышен допустимый размер распаковки обновления.")
            target = (stage_dir / member.filename).resolve()
            if root_resolved not in target.parents and target != root_resolved:
                raise RuntimeError(f"Небезопасный путь в архиве: {member.filename}")
            zf.extract(member, stage_dir)

    if (stage_dir / "QuicBraslet.exe").exists():
        return stage_dir
    for sub in stage_dir.iterdir():
        if sub.is_dir() and (sub / "QuicBraslet.exe").exists():
            return sub
    raise RuntimeError("Не удалось найти QuicBraslet.exe после распаковки обновления.")


def write_windows_update_script(
    payload_dir: Path,
    app_dir: Path,
    exe_path: Path,
    current_pid: int,
    stage_root: Path,
    script_path: Path,
) -> Path:
    # Avoid tasklist | find and timeout: under CREATE_NO_WINDOW / DETACHED_PROCESS
    # find.exe can spawn a visible console window waiting on stdin and hang forever.
    # PowerShell Wait-Process loop + ping fallback runs completely headless.
    # Crucial: Windows kernel service "WinDivert" often keeps bin\WinDivert64.sys locked
    # after app exit; forcing /IS /IT on WinDivert64.sys triggers robocopy exit 8 and
    # falsely rolls back the entire update into an infinite loop. We therefore:
    #   1) Stop WinDivert services cleanly;
    #   2) Back up & replace app files excluding WinDivert64.sys (rolling back only if app files fail);
    #   3) Update bin\WinDivert64.sys separately only if missing or changed (never rolling back the app).
    backup_dir = stage_root / "_backup"
    log_dir = Path(tempfile.gettempdir()) / "QuicBraslet_updates"
    log_path = log_dir / "last_update.log"
    ps_wait = (
        f"for($i=0;$i -lt 30;$i++){{"
        f"if(-not (Get-Process -Id {int(current_pid)} -ErrorAction SilentlyContinue)){{break}};"
        f"Start-Sleep -Milliseconds 500"
        f"}};Start-Sleep -Milliseconds 400"
    )
    bat = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "setlocal\r\n"
        f"if not exist \"{log_dir}\" mkdir \"{log_dir}\" >nul 2>&1\r\n"
        f"echo [%date% %time%] Updating {app_dir} from {payload_dir}> \"{log_path}\"\r\n"
        f"powershell -NoProfile -NonInteractive -WindowStyle Hidden -Command \"{ps_wait}\" >nul 2>&1\r\n"
        "if errorlevel 1 ping -n 3 127.0.0.1 >nul\r\n"
        f"sc stop WinDivert >> \"{log_path}\" 2>&1\r\n"
        f"sc stop WinDivert14 >> \"{log_path}\" 2>&1\r\n"
        f"robocopy \"{app_dir}\" \"{backup_dir}\" /E /XF WinDivert64.sys /R:2 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_path}\" 2>&1\r\n"
        "if errorlevel 8 goto :backup_failed\r\n"
        f"robocopy \"{payload_dir}\" \"{app_dir}\" /E /IS /IT /XF WinDivert64.sys /R:10 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_path}\" 2>&1\r\n"
        "if errorlevel 8 goto :rollback\r\n"
        f"if exist \"{payload_dir}\\bin\\WinDivert64.sys\" robocopy \"{payload_dir}\\bin\" \"{app_dir}\\bin\" WinDivert64.sys /R:3 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_path}\" 2>&1\r\n"
        f"echo [%date% %time%] Update OK>> \"{log_path}\"\r\n"
        f"start \"\" \"{exe_path}\"\r\n"
        f"rmdir /S /Q \"{stage_root}\" >nul 2>&1\r\n"
        "del \"%~f0\" >nul 2>&1\r\n"
        "exit /b 0\r\n"
        ":backup_failed\r\n"
        f"echo [%date% %time%] Backup robocopy failed (errorlevel %errorlevel%), aborting without touching app_dir>> \"{log_path}\"\r\n"
        f"start \"\" \"{exe_path}\"\r\n"
        f"rmdir /S /Q \"{stage_root}\" >nul 2>&1\r\n"
        "del \"%~f0\" >nul 2>&1\r\n"
        "exit /b 1\r\n"
        ":rollback\r\n"
        f"echo [%date% %time%] Robocopy failed (errorlevel %errorlevel%), rolling back>> \"{log_path}\"\r\n"
        f"robocopy \"{backup_dir}\" \"{app_dir}\" /E /IS /IT /XF WinDivert64.sys /R:5 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_path}\" 2>&1\r\n"
        "if errorlevel 8 goto :rollback_failed\r\n"
        f"echo [%date% %time%] Rollback OK>> \"{log_path}\"\r\n"
        f"start \"\" \"{exe_path}\"\r\n"
        f"rmdir /S /Q \"{stage_root}\" >nul 2>&1\r\n"
        "del \"%~f0\" >nul 2>&1\r\n"
        "exit /b 1\r\n"
        ":rollback_failed\r\n"
        f"echo [%date% %time%] Rollback FAILED (errorlevel %errorlevel%), preserving backup at {backup_dir}>> \"{log_path}\"\r\n"
        f"start \"\" \"{exe_path}\"\r\n"
        "exit /b 2\r\n"
    )
    script_path.write_text(bat, encoding="utf-8")
    return script_path


def stage_and_launch_windows_updater(zip_path: Path, app_dir: Path | None = None, exe_path: Path | None = None) -> Path:
    if not getattr(sys, "frozen", False) and app_dir is None:
        raise RuntimeError("Автозамена EXE работает только в собранном QuicBraslet.exe.")
    target_exe = exe_path if exe_path is not None else Path(sys.executable).resolve()
    target_dir = app_dir if app_dir is not None else target_exe.parent
    stage_root = Path(tempfile.mkdtemp(prefix="qb_upd_"))
    payload_dir = extract_update_safely(zip_path, stage_root / "payload")
    script_path = stage_root / "apply_update.bat"
    write_windows_update_script(payload_dir, target_dir, target_exe, os.getpid(), stage_root, script_path)

    flags = 0
    if sys.platform == "win32":
        flags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
    subprocess.Popen(
        ["cmd.exe", "/c", str(script_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )
    return script_path
