"""Windows Task Scheduler autostart helper (runs elevated at logon with zero UAC prompt)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

TASK_NAME = "QuicBrasletAutoStart"
AUTOSTART_ARG = "--autostart"
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def resolve_autostart_command(
    frozen: bool | None = None,
    executable: str | None = None,
    project_root: Path | None = None,
) -> tuple[str, str, str]:
    """Return (command, arguments, working_dir) for scheduled task launch."""
    is_frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    exe = Path(executable or sys.executable).resolve()
    if is_frozen:
        return str(exe), AUTOSTART_ARG, str(exe.parent)

    root = (project_root or Path(__file__).resolve().parent.parent).resolve()
    main_py = root / "main.py"
    pyw = exe.with_name("pythonw.exe")
    cmd = str(pyw) if pyw.exists() else str(exe)
    return cmd, f'"{main_py}" {AUTOSTART_ARG}', str(root)


def build_task_xml(
    command: str,
    arguments: str,
    working_dir: str,
    user_id: str | None = None,
) -> str:
    """Build Task Scheduler 1.2 XML (UTF-16 compatible, battery-safe, no 72h execution cap, RunLevel=HighestAvailable)."""
    uid = user_id
    if uid is None:
        domain = os.environ.get("USERDOMAIN", "").strip()
        user = os.environ.get("USERNAME", "").strip()
        uid = f"{domain}\\{user}" if (domain and user) else user
    uid_xml = f"      <UserId>{xml_escape(uid)}</UserId>\n" if uid else ""
    trig_uid_xml = f"      <UserId>{xml_escape(uid)}</UserId>\n" if uid else ""
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
        "  <RegistrationInfo>\r\n"
        "    <Description>QuicBraslet elevated autostart in system tray (no UAC prompt at logon).</Description>\r\n"
        "  </RegistrationInfo>\r\n"
        "  <Triggers>\r\n"
        "    <LogonTrigger>\r\n"
        "      <Enabled>true</Enabled>\r\n"
        f"{trig_uid_xml}"
        "    </LogonTrigger>\r\n"
        "  </Triggers>\r\n"
        "  <Principals>\r\n"
        '    <Principal id="Author">\r\n'
        f"{uid_xml}"
        "      <LogonType>InteractiveToken</LogonType>\r\n"
        "      <RunLevel>HighestAvailable</RunLevel>\r\n"
        "    </Principal>\r\n"
        "  </Principals>\r\n"
        "  <Settings>\r\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        "    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        "    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        "    <IdleSettings>\r\n"
        "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n"
        "      <RestartOnIdle>false</RestartOnIdle>\r\n"
        "    </IdleSettings>\r\n"
        "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        "    <Enabled>true</Enabled>\r\n"
        "    <Hidden>false</Hidden>\r\n"
        "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        "    <WakeToRun>false</WakeToRun>\r\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        "    <Priority>7</Priority>\r\n"
        "  </Settings>\r\n"
        '  <Actions Context="Author">\r\n'
        "    <Exec>\r\n"
        f"      <Command>{xml_escape(command)}</Command>\r\n"
        f"      <Arguments>{xml_escape(arguments)}</Arguments>\r\n"
        f"      <WorkingDirectory>{xml_escape(working_dir)}</WorkingDirectory>\r\n"
        "    </Exec>\r\n"
        "  </Actions>\r\n"
        "</Task>\r\n"
    )


def is_autostart_enabled(task_name: str = TASK_NAME) -> bool:
    if sys.platform != "win32":
        return False
    try:
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", task_name],
            capture_output=True,
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        return res.returncode == 0
    except Exception:
        return False


def enable_autostart(
    task_name: str = TASK_NAME,
    command: str | None = None,
    arguments: str | None = None,
    working_dir: str | None = None,
) -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Автозапуск поддерживается только в Windows."
    cmd, args, cwd = resolve_autostart_command()
    if command is not None:
        cmd = command
    if arguments is not None:
        args = arguments
    if working_dir is not None:
        cwd = working_dir
    xml_text = build_task_xml(cmd, args, cwd)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="qb_task_", suffix=".xml", delete=False) as tf:
            tmp_path = Path(tf.name)
            tf.write(xml_text.encode("utf-16"))
        res = subprocess.run(
            ["schtasks", "/Create", "/TN", task_name, "/XML", str(tmp_path), "/F"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode == 0:
            return True, ""
        err = (res.stderr or res.stdout or f"code {res.returncode}").strip()
        return False, err[:160]
    except Exception as exc:
        return False, str(exc)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass


def disable_autostart(task_name: str = TASK_NAME) -> tuple[bool, str]:
    if sys.platform != "win32":
        return True, ""
    try:
        if not is_autostart_enabled(task_name):
            return True, ""
        res = subprocess.run(
            ["schtasks", "/Delete", "/TN", task_name, "/F"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode == 0:
            return True, ""
        err = (res.stderr or res.stdout or f"code {res.returncode}").strip()
        return False, err[:160]
    except Exception as exc:
        return False, str(exc)


def sync_autostart_path(enabled_in_cfg: bool, task_name: str = TASK_NAME) -> bool:
    """Refresh scheduled task path (e.g. after EXE update/move) when autostart is active."""
    if sys.platform != "win32":
        return False
    exists = is_autostart_enabled(task_name)
    if not exists and not enabled_in_cfg:
        return False
    if exists:
        ok, _ = enable_autostart(task_name=task_name)
        return ok
    return False
