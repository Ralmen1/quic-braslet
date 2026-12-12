"""Self-updater for QuicBraslet (checks GitHub Releases, downloads ZIP, replaces EXE and restarts)."""

from __future__ import annotations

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


@dataclass(frozen=True)
class UpdateInfo:
    version: str
    tag_name: str
    zip_url: str
    zip_size: int
    notes: str
    html_url: str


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


def parse_release_payload(data: dict, current_version: str = APP_VERSION) -> UpdateInfo | None:
    tag = str(data.get("tag_name") or "").strip()
    ver = normalize_version(tag)
    if not ver or not is_newer_version(ver, current_version):
        return None

    assets = data.get("assets") or []
    zip_url = ""
    zip_size = 0
    for asset in assets:
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if not url:
            continue
        if name.lower() == WINDOWS_ASSET_NAME.lower() or name.lower().endswith(".zip"):
            zip_url = url
            zip_size = int(asset.get("size") or 0)
            if name.lower() == WINDOWS_ASSET_NAME.lower():
                break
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
    )


def check_for_update(current_version: str = APP_VERSION, timeout: float = 8.0) -> UpdateInfo | None:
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
                return None
            data = json.loads(resp.read().decode("utf-8", "ignore"))
            return parse_release_payload(data, current_version=current_version)
    except Exception:
        return None


def download_update_zip(
    info: UpdateInfo,
    dest_dir: Path | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    timeout: float = 25.0,
) -> Path:
    base = dest_dir if dest_dir is not None else Path(tempfile.gettempdir()) / "QuicBraslet_updates"
    base.mkdir(parents=True, exist_ok=True)
    part_path = base / f"QuicBraslet-{info.version}.zip.part"
    final_path = base / f"QuicBraslet-{info.version}.zip"

    req = urllib.request.Request(
        info.zip_url,
        headers={"User-Agent": f"QuicBraslet-Windows-Updater/{APP_VERSION}"},
    )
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

    if not zipfile.is_zipfile(part_path):
        part_path.unlink(missing_ok=True)
        raise RuntimeError("Скачанный архив обновления повреждён.")

    with zipfile.ZipFile(part_path, "r") as zf:
        names = [n.lower() for n in zf.namelist()]
        if not any(n.endswith("quicbraslet.exe") for n in names):
            part_path.unlink(missing_ok=True)
            raise RuntimeError("В архиве обновления не найден QuicBraslet.exe.")

    if final_path.exists():
        final_path.unlink()
    part_path.replace(final_path)
    return final_path


def extract_update_safely(zip_path: Path, stage_dir: Path) -> Path:
    if stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = stage_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            target = (stage_dir / member.filename).resolve()
            if root_resolved not in target.parents and target != root_resolved:
                raise RuntimeError(f"Небезопасный путь в архиве: {member.filename}")
            zf.extract(member, stage_dir)

    # Support archives packed either at root (QuicBraslet.exe) or inside one top folder (QuicBraslet/QuicBraslet.exe)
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
        f"powershell -NoProfile -NonInteractive -WindowStyle Hidden -Command \"{ps_wait}\" >nul 2>&1\r\n"
        "if errorlevel 1 ping -n 3 127.0.0.1 >nul\r\n"
        f"robocopy \"{payload_dir}\" \"{app_dir}\" /E /IS /IT /R:10 /W:1 /NFL /NDL /NJH /NJS /NC /NS >nul\r\n"
        f"start \"\" \"{exe_path}\"\r\n"
        f"rmdir /S /Q \"{stage_root}\" >nul 2>&1\r\n"
        "del \"%~f0\" >nul 2>&1\r\n"
    )
    script_path.write_text(bat, encoding="utf-8")
    return script_path


def stage_and_launch_windows_updater(zip_path: Path, app_dir: Path | None = None, exe_path: Path | None = None) -> Path:
    if not getattr(sys, "frozen", False) and app_dir is None:
        raise RuntimeError("Автозамена EXE работает только в собранном QuicBraslet.exe.")
    target_exe = exe_path if exe_path is not None else Path(sys.executable).resolve()
    target_dir = app_dir if app_dir is not None else target_exe.parent
    tmp = Path(tempfile.gettempdir())
    stage_root = tmp / "QuicBraslet_update_stage"
    payload_dir = extract_update_safely(zip_path, stage_root)
    script_path = tmp / "quicbraslet_apply_update.bat"
    write_windows_update_script(payload_dir, target_dir, target_exe, os.getpid(), stage_root, script_path)

    flags = 0
    if sys.platform == "win32":
        # Never combine DETACHED_PROCESS with CREATE_NO_WINDOW: on Windows that causes
        # child console utilities to pop up a visible console window and stall on stdin.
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
