use std::path::{Path, PathBuf};

pub const TASK_NAME: &str = "QuicBrasletAutoStart";
pub const AUTOSTART_ARG: &str = "--autostart";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn is_windows_admin() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
        unsafe { IsUserAnAdmin() != 0 }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn resolve_autostart_command(executable: Option<&Path>) -> Result<(String, String, String), String> {
    let exe: PathBuf = match executable {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().map_err(|e| e.to_string())?,
    };
    let resolved = exe.canonicalize().unwrap_or(exe);
    let cmd = resolved
        .to_string_lossy()
        .trim_start_matches("\\\\?\\")
        .to_string();
    let wd = resolved
        .parent()
        .map(|p| {
            p.to_string_lossy()
                .trim_start_matches("\\\\?\\")
                .to_string()
        })
        .unwrap_or_else(|| ".".to_string());
    Ok((cmd, AUTOSTART_ARG.to_string(), wd))
}

pub fn current_windows_user_id() -> String {
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    let d = domain.trim();
    let u = user.trim();
    if !d.is_empty() && !u.is_empty() {
        format!("{}\\{}", d, u)
    } else {
        u.to_string()
    }
}

pub fn build_task_xml(
    command: &str,
    arguments: &str,
    working_dir: &str,
    user_id: Option<&str>,
) -> String {
    let owned_uid;
    let uid = match user_id {
        Some(u) => u,
        None => {
            owned_uid = current_windows_user_id();
            &owned_uid
        }
    };
    let uid_xml = if uid.is_empty() {
        String::new()
    } else {
        format!("      <UserId>{}</UserId>\r\n", xml_escape(uid))
    };

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>QuicBraslet elevated autostart in system tray (no UAC prompt at logon).</Description>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
{uid_xml}\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
{uid_xml}\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>true</AllowHardTerminate>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
    <IdleSettings>\r\n\
      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n\
      <RestartOnIdle>false</RestartOnIdle>\r\n\
    </IdleSettings>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>false</Hidden>\r\n\
    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
    <WakeToRun>false</WakeToRun>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
    <Priority>7</Priority>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>{cmd}</Command>\r\n\
      <Arguments>{args}</Arguments>\r\n\
      <WorkingDirectory>{wd}</WorkingDirectory>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n",
        uid_xml = uid_xml,
        cmd = xml_escape(command),
        args = xml_escape(arguments),
        wd = xml_escape(working_dir),
    )
}

pub fn is_autostart_enabled(task_name: &str) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("schtasks")
            .args(["/Query", "/TN", task_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = task_name;
        false
    }
}

pub fn enable_autostart(task_name: &str) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = task_name;
        return Err("Автозапуск поддерживается только в Windows.".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let (cmd, args, wd) = resolve_autostart_command(None)?;
        let xml = build_task_xml(&cmd, &args, &wd, None);

        let tmp_dir = std::env::temp_dir();
        let xml_path = tmp_dir.join(format!("qb_task_{}.xml", std::process::id()));
        let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM
        for unit in xml.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&xml_path, &utf16_bytes).map_err(|e| e.to_string())?;

        let out = std::process::Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                task_name,
                "/XML",
                &xml_path.to_string_lossy(),
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = std::fs::remove_file(&xml_path);

        match out {
            Ok(res) if res.status.success() => Ok(()),
            Ok(res) => {
                let err = String::from_utf8_lossy(&res.stderr).trim().to_string();
                let out_s = String::from_utf8_lossy(&res.stdout).trim().to_string();
                let msg = if !err.is_empty() {
                    err
                } else if !out_s.is_empty() {
                    out_s
                } else {
                    format!("code {:?}", res.status.code())
                };
                Err(msg.chars().take(160).collect())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

pub fn disable_autostart(task_name: &str) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = task_name;
        return Ok(());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if !is_autostart_enabled(task_name) {
            return Ok(());
        }
        let out = std::process::Command::new("schtasks")
            .args(["/Delete", "/TN", task_name, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let out_s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let msg = if !err.is_empty() { err } else { out_s };
            Err(msg.chars().take(160).collect())
        }
    }
}

pub fn sync_autostart_path(enabled_in_cfg: bool) -> bool {
    #[cfg(windows)]
    {
        let exists = is_autostart_enabled(TASK_NAME);
        if !exists && !enabled_in_cfg {
            return false;
        }
        if exists {
            return enable_autostart(TASK_NAME).is_ok();
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = enabled_in_cfg;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_task_xml_escapes_and_sets_highest_runlevel() {
        let xml = build_task_xml(
            "C:\\Program Files\\Quic&Braslet\\QuicBraslet.exe",
            "--autostart",
            "C:\\Program Files\\Quic&Braslet",
            Some("PC\\Tester"),
        );
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(xml.contains("Quic&amp;Braslet"));
        assert!(xml.contains("<UserId>PC\\Tester</UserId>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    }
}
