use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use zip::ZipArchive;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_LATEST_API: &str = "https://api.github.com/repos/Ralmen1/quic-braslet/releases/latest";
pub const REPO_RELEASES_API: &str = "https://api.github.com/repos/Ralmen1/quic-braslet/releases?per_page=10";
pub const WINDOWS_ASSET_NAME: &str = "QuicBraslet-windows-x64.zip";
pub const CHECKSUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
pub const MAX_ZIP_FILES: usize = 2500;
pub const MAX_TOTAL_EXTRACT_BYTES: u64 = 250 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: String,
    pub tag_name: String,
    pub zip_url: String,
    pub zip_size: u64,
    pub notes: String,
    pub html_url: String,
    pub sha256_url: String,
    pub asset_name: String,
    #[serde(default)]
    pub is_prerelease: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub status: String, // "available" | "current" | "error"
    pub info: Option<UpdateInfo>,
    pub error: String,
}

pub fn normalize_version(raw: &str) -> String {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    let s = s.split('+').next().unwrap_or("");
    s.trim().to_string()
}

pub fn parse_version(raw: &str) -> Vec<u64> {
    let norm = normalize_version(raw);
    let core = norm.split('-').next().unwrap_or("").trim();
    if core.is_empty() {
        return vec![0];
    }
    core.split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

fn split_prerelease(raw: &str) -> Option<String> {
    let norm = normalize_version(raw);
    norm.split_once('-')
        .map(|(_, pre)| pre.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ca = parse_version(a);
    let cb = parse_version(b);
    let n = ca.len().max(cb.len());
    for i in 0..n {
        let av = *ca.get(i).unwrap_or(&0);
        let bv = *cb.get(i).unwrap_or(&0);
        match av.cmp(&bv) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    match (split_prerelease(a), split_prerelease(b)) {
        (None, None) => Ordering::Equal,
        // Stable release is always newer than a prerelease of the same core version
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            let sa: Vec<&str> = pa.split('.').collect();
            let sb: Vec<&str> = pb.split('.').collect();
            let m = sa.len().max(sb.len());
            for i in 0..m {
                match (sa.get(i), sb.get(i)) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(xa), Some(xb)) => {
                        let ord = match (xa.parse::<u64>(), xb.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            _ => xa.cmp(xb),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
            Ordering::Equal
        }
    }
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    compare_versions(latest, current) == std::cmp::Ordering::Greater
}

pub fn parse_sha256sums(text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.to_ascii_lowercase();
    let suffix = format!("/{}", target);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let digest = parts[0].trim().to_ascii_lowercase();
            let fname = parts[parts.len() - 1]
                .trim_start_matches('*')
                .trim()
                .to_ascii_lowercase();
            if (fname == target || fname.ends_with(&suffix))
                && digest.len() == 64
                && digest.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Some(digest);
            }
        }
    }
    None
}

#[allow(dead_code)]
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

pub fn parse_release_payload(data: &serde_json::Value, current_version: &str) -> Option<UpdateInfo> {
    let tag = data
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let ver = normalize_version(&tag);
    if ver.is_empty() || !is_newer_version(&ver, current_version) {
        return None;
    }

    let assets = data.get("assets").and_then(|v| v.as_array())?;
    let mut zip_url = String::new();
    let mut zip_size = 0u64;
    let mut asset_name = WINDOWS_ASSET_NAME.to_string();
    let mut sha256_url = String::new();

    for asset in assets {
        let name = asset
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let url = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if url.is_empty() {
            continue;
        }
        let low = name.to_ascii_lowercase();
        if low == CHECKSUMS_ASSET_NAME.to_ascii_lowercase() {
            sha256_url = url;
        } else if low == WINDOWS_ASSET_NAME.to_ascii_lowercase() {
            zip_url = url;
            zip_size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            asset_name = name;
        } else if zip_url.is_empty() && low.ends_with(".zip") {
            zip_url = url;
            zip_size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            asset_name = name;
        }
    }
    if zip_url.is_empty() {
        return None;
    }

    let notes_raw = data
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .replace("\r\n", "\n");
    let notes: String = notes_raw.trim().chars().take(600).collect();
    let html_url = data
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("https://github.com/Ralmen1/quic-braslet/releases/tag/{}", tag));

    let is_prerelease = data
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || split_prerelease(&tag).is_some();

    Some(UpdateInfo {
        version: ver,
        tag_name: tag,
        zip_url,
        zip_size,
        notes,
        html_url,
        sha256_url,
        asset_name,
        is_prerelease,
    })
}

pub fn parse_releases_list_payload(
    data: &serde_json::Value,
    current_version: &str,
    include_prerelease: bool,
) -> Option<UpdateInfo> {
    let arr = data.as_array()?;
    let mut best: Option<UpdateInfo> = None;
    for item in arr {
        if item.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let is_pre = item
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if is_pre && !include_prerelease {
            continue;
        }
        if let Some(info) = parse_release_payload(item, current_version) {
            if info.is_prerelease && !include_prerelease {
                continue;
            }
            let replace = match &best {
                None => true,
                Some(prev) => is_newer_version(&info.version, &prev.version),
            };
            if replace {
                best = Some(info);
            }
        }
    }
    best
}

pub fn check_for_update_detailed(
    current_version: &str,
    timeout_s: u64,
    include_prerelease: bool,
) -> UpdateCheckResult {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_s.max(3)))
        .build();
    let ua = format!("QuicBraslet-Windows/{}", current_version);
    let url = if include_prerelease {
        REPO_RELEASES_API
    } else {
        REPO_LATEST_API
    };
    match agent
        .get(url)
        .set("Accept", "application/vnd.github+json")
        .set("User-Agent", &ua)
        .call()
    {
        Ok(resp) => {
            if resp.status() != 200 {
                return UpdateCheckResult {
                    status: "error".to_string(),
                    info: None,
                    error: format!("HTTP {}", resp.status()),
                };
            }
            match resp.into_json::<serde_json::Value>() {
                Ok(data) => {
                    let parsed = if include_prerelease {
                        parse_releases_list_payload(&data, current_version, true)
                    } else {
                        parse_release_payload(&data, current_version)
                    };
                    match parsed {
                        Some(info) => UpdateCheckResult {
                            status: "available".to_string(),
                            info: Some(info),
                            error: String::new(),
                        },
                        None => UpdateCheckResult {
                            status: "current".to_string(),
                            info: None,
                            error: String::new(),
                        },
                    }
                }
                Err(e) => UpdateCheckResult {
                    status: "error".to_string(),
                    info: None,
                    error: e.to_string(),
                },
            }
        }
        Err(e) => UpdateCheckResult {
            status: "error".to_string(),
            info: None,
            error: e.to_string(),
        },
    }
}

pub fn download_update_zip<F>(
    info: &UpdateInfo,
    dest_dir: Option<&Path>,
    mut progress_cb: F,
) -> Result<PathBuf, String>
where
    F: FnMut(u64, u64),
{
    if info.sha256_url.is_empty() {
        return Err(
            "В релизе отсутствует SHA256SUMS.txt, установка без проверки SHA-256 запрещена."
                .to_string(),
        );
    }
    let base = dest_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("QuicBraslet_updates"));
    fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let part_path = base.join(format!("QuicBraslet-{}-{}.zip.part", info.version, std::process::id()));
    let final_path = base.join(format!("QuicBraslet-{}.zip", info.version));

    let ua = format!("QuicBraslet-Windows-Updater/{}", APP_VERSION);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build();

    let sums_resp = agent
        .get(&info.sha256_url)
        .set("User-Agent", &ua)
        .call()
        .map_err(|e| format!("Не удалось скачать SHA256SUMS.txt: {}", e))?;
    if sums_resp.status() != 200 {
        return Err(format!(
            "Не удалось скачать SHA256SUMS.txt (HTTP {}).",
            sums_resp.status()
        ));
    }
    let sums_text = sums_resp
        .into_string()
        .map_err(|e| format!("Ошибка чтения SHA256SUMS.txt: {}", e))?;
    let expected_sha256 = parse_sha256sums(&sums_text, &info.asset_name).ok_or_else(|| {
        format!(
            "В SHA256SUMS.txt не найдена контрольная сумма для {}.",
            info.asset_name
        )
    })?;

    let download_res = (|| -> Result<PathBuf, String> {
        let resp = agent
            .get(&info.zip_url)
            .set("User-Agent", &ua)
            .call()
            .map_err(|e| format!("Ошибка загрузки архива: {}", e))?;
        let total_hdr = resp
            .header("Content-Length")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let total = total_hdr.max(info.zip_size);
        let mut reader = resp.into_reader();
        let mut out_file = File::create(&part_path).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        let mut got = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            out_file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            hasher.update(&buf[..n]);
            got += n as u64;
            progress_cb(got, total.max(got));
        }
        out_file.flush().map_err(|e| e.to_string())?;
        drop(out_file);

        let actual: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        if actual != expected_sha256 {
            return Err("Контрольная сумма SHA-256 архива обновления не совпала.".to_string());
        }

        // Validate ZIP structure and presence of QuicBraslet.exe
        let zf = File::open(&part_path)
            .map_err(|_| "Скачанный архив обновления поврежден.".to_string())?;
        let mut archive = ZipArchive::new(zf)
            .map_err(|_| "Скачанный архив обновления поврежден.".to_string())?;
        let mut has_exe = false;
        for i in 0..archive.len() {
            if let Ok(entry) = archive.by_index(i) {
                if entry.name().to_ascii_lowercase().ends_with("quicbraslet.exe") {
                    has_exe = true;
                    break;
                }
            }
        }
        if !has_exe {
            return Err("В архиве обновления не найден QuicBraslet.exe.".to_string());
        }
        drop(archive);

        if final_path.exists() {
            let _ = fs::remove_file(&final_path);
        }
        fs::rename(&part_path, &final_path).map_err(|e| e.to_string())?;
        Ok(final_path)
    })();

    if download_res.is_err() {
        let _ = fs::remove_file(&part_path);
    }
    download_res
}

fn is_safe_zip_member_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains(':') {
        return false;
    }
    let normalized = name.replace('\\', "/");
    let p = Path::new(&normalized);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return false,
        }
    }
    true
}

pub fn extract_update_safely(zip_path: &Path, stage_dir: &Path) -> Result<PathBuf, String> {
    extract_update_safely_with_limits(
        zip_path,
        stage_dir,
        MAX_ZIP_FILES,
        MAX_TOTAL_EXTRACT_BYTES,
    )
}

pub fn extract_update_safely_with_limits(
    zip_path: &Path,
    stage_dir: &Path,
    max_files: usize,
    max_total_extract_bytes: u64,
) -> Result<PathBuf, String> {
    if stage_dir.exists() {
        let _ = fs::remove_dir_all(stage_dir);
    }
    fs::create_dir_all(stage_dir).map_err(|e| e.to_string())?;
    let root_resolved = stage_dir.canonicalize().map_err(|e| e.to_string())?;

    let f = File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = ZipArchive::new(f)
        .map_err(|_| "Не удалось открыть архив обновления.".to_string())?;

    if archive.len() > max_files {
        return Err("Слишком много файлов в архиве обновления.".to_string());
    }

    let mut total_declared = 0u64;
    let mut total_written = 0u64;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let raw_name = entry.name().to_string();

        let is_symlink = entry.is_symlink()
            || entry
                .unix_mode()
                .map(|m| (m & 0o170000) == 0o120000)
                .unwrap_or(false);
        if is_symlink {
            return Err(format!(
                "Символическая ссылка в архиве запрещена: {}",
                raw_name
            ));
        }

        if !is_safe_zip_member_name(&raw_name) {
            return Err(format!("Небезопасный путь в архиве: {}", raw_name));
        }
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            return Err(format!("Небезопасный путь в архиве: {}", raw_name));
        };

        total_declared = total_declared.saturating_add(entry.size());
        if total_declared > max_total_extract_bytes {
            return Err("Превышен допустимый размер распаковки обновления.".to_string());
        }

        let target = stage_dir.join(&rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            let canon = target.canonicalize().map_err(|e| e.to_string())?;
            if !canon.starts_with(&root_resolved) {
                return Err(format!("Небезопасный путь в архиве: {}", raw_name));
            }
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                let canon_parent = parent.canonicalize().map_err(|e| e.to_string())?;
                if !canon_parent.starts_with(&root_resolved) {
                    return Err(format!("Небезопасный путь в архиве: {}", raw_name));
                }
            }
            let mut out = File::create(&target).map_err(|e| e.to_string())?;
            let mut buf = [0u8; 65536];
            loop {
                let n = entry.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                total_written = total_written.saturating_add(n as u64);
                if total_written > max_total_extract_bytes {
                    return Err("Превышен допустимый размер распаковки обновления.".to_string());
                }
                out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            }
        }
    }

    if stage_dir.join("QuicBraslet.exe").exists() {
        return Ok(stage_dir.to_path_buf());
    }
    if let Ok(rd) = fs::read_dir(stage_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("QuicBraslet.exe").exists() {
                return Ok(p);
            }
        }
    }
    Err("Не удалось найти QuicBraslet.exe после распаковки обновления.".to_string())
}

fn clean_win_path(p: &Path) -> String {
    p.to_string_lossy().trim_start_matches("\\\\?\\").to_string()
}

pub fn build_windows_update_script(
    payload_dir: &Path,
    app_dir: &Path,
    exe_path: &Path,
    current_pid: u32,
    stage_root: &Path,
) -> String {
    let backup_dir = stage_root.join("_backup");
    let log_dir = std::env::temp_dir().join("QuicBraslet_updates");
    let log_path = log_dir.join("last_update.log");

    let ps_wait = format!(
        "for($i=0;$i -lt 30;$i++){{if(-not (Get-Process -Id {} -ErrorAction SilentlyContinue)){{break}};Start-Sleep -Milliseconds 500}};Start-Sleep -Milliseconds 400",
        current_pid
    );

    let payload_s = clean_win_path(payload_dir);
    let app_s = clean_win_path(app_dir);
    let exe_s = clean_win_path(exe_path);
    let stage_s = clean_win_path(stage_root);
    let backup_s = clean_win_path(&backup_dir);
    let log_dir_s = clean_win_path(&log_dir);
    let log_s = clean_win_path(&log_path);

    format!(
        "@echo off\r\n\
chcp 65001 >nul\r\n\
setlocal\r\n\
if not exist \"{log_dir_s}\" mkdir \"{log_dir_s}\" >nul 2>&1\r\n\
echo [%date% %time%] Updating {app_s} from {payload_s}> \"{log_s}\"\r\n\
powershell -NoProfile -NonInteractive -WindowStyle Hidden -Command \"{ps_wait}\" >nul 2>&1\r\n\
if errorlevel 1 ping -n 3 127.0.0.1 >nul\r\n\
sc stop WinDivert >> \"{log_s}\" 2>&1\r\n\
sc stop WinDivert14 >> \"{log_s}\" 2>&1\r\n\
robocopy \"{app_s}\" \"{backup_s}\" /E /XF WinDivert64.sys /R:2 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_s}\" 2>&1\r\n\
if errorlevel 8 goto :backup_failed\r\n\
robocopy \"{payload_s}\" \"{app_s}\" /E /IS /IT /XF WinDivert64.sys /R:10 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_s}\" 2>&1\r\n\
if errorlevel 8 goto :rollback\r\n\
if exist \"{payload_s}\\bin\\WinDivert64.sys\" robocopy \"{payload_s}\\bin\" \"{app_s}\\bin\" WinDivert64.sys /R:3 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_s}\" 2>&1\r\n\
echo [%date% %time%] Update OK>> \"{log_s}\"\r\n\
start \"\" \"{exe_s}\"\r\n\
rmdir /S /Q \"{stage_s}\" >nul 2>&1\r\n\
del \"%~f0\" >nul 2>&1\r\n\
exit /b 0\r\n\
:backup_failed\r\n\
echo [%date% %time%] Backup robocopy failed (errorlevel %errorlevel%), aborting without touching app_dir>> \"{log_s}\"\r\n\
start \"\" \"{exe_s}\"\r\n\
rmdir /S /Q \"{stage_s}\" >nul 2>&1\r\n\
del \"%~f0\" >nul 2>&1\r\n\
exit /b 1\r\n\
:rollback\r\n\
echo [%date% %time%] Robocopy failed (errorlevel %errorlevel%), rolling back>> \"{log_s}\"\r\n\
robocopy \"{backup_s}\" \"{app_s}\" /E /IS /IT /XF WinDivert64.sys /R:5 /W:1 /NFL /NDL /NJH /NJS /NC /NS >> \"{log_s}\" 2>&1\r\n\
if errorlevel 8 goto :rollback_failed\r\n\
echo [%date% %time%] Rollback OK>> \"{log_s}\"\r\n\
start \"\" \"{exe_s}\"\r\n\
rmdir /S /Q \"{stage_s}\" >nul 2>&1\r\n\
del \"%~f0\" >nul 2>&1\r\n\
exit /b 1\r\n\
:rollback_failed\r\n\
echo [%date% %time%] Rollback FAILED (errorlevel %errorlevel%), preserving backup at {backup_s}>> \"{log_s}\"\r\n\
start \"\" \"{exe_s}\"\r\n\
exit /b 2\r\n"
    )
}

pub fn stage_and_launch_windows_updater(zip_path: &Path) -> Result<PathBuf, String> {
    let exe_path = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| e.to_string())?;
    let app_dir = exe_path
        .parent()
        .ok_or_else(|| "Не удалось определить папку приложения.".to_string())?
        .to_path_buf();

    let stage_root = std::env::temp_dir().join(format!(
        "qb_upd_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let payload_dir = extract_update_safely(zip_path, &stage_root.join("payload"))?;
    let script_path = stage_root.join("apply_update.bat");
    let bat = build_windows_update_script(
        &payload_dir,
        &app_dir,
        &exe_path,
        std::process::id(),
        &stage_root,
    );
    fs::write(&script_path, bat.as_bytes()).map_err(|e| e.to_string())?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        std::process::Command::new("cmd.exe")
            .args(["/c", &clean_win_path(&script_path)])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .map_err(|e| e.to_string())?;
    }

    Ok(script_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("qb_upd_test_{}_{}", tag, ns));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_version_and_sha256sums_parsing() {
        assert!(is_newer_version("v2.0.0", "1.6.1"));
        assert!(is_newer_version("2.0.1", "2.0.0"));
        assert!(!is_newer_version("2.0.0", "2.0.0"));
        assert!(!is_newer_version("1.6.1", "2.0.0"));

        let sums = format!(
            "{}  QuicBraslet-windows-x64.zip\n{} *QuicBraslet-android.apk\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(
            parse_sha256sums(&sums, WINDOWS_ASSET_NAME).as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert!(parse_sha256sums(&sums, "missing.zip").is_none());

        let dir = temp_dir("sha256");
        let fpath = dir.join("sample.bin");
        fs::write(&fpath, b"abc").unwrap();
        assert_eq!(
            compute_file_sha256(&fpath).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_release_payload_parsing() {
        let payload = serde_json::json!({
            "tag_name": "v2.1.0",
            "html_url": "https://github.com/Ralmen1/quic-braslet/releases/tag/v2.1.0",
            "body": "Release notes",
            "assets": [
                {
                    "name": "QuicBraslet-windows-x64.zip",
                    "browser_download_url": "https://example.com/QuicBraslet-windows-x64.zip",
                    "size": 1234567
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://example.com/SHA256SUMS.txt",
                    "size": 256
                }
            ]
        });
        let info = parse_release_payload(&payload, "2.0.0").unwrap();
        assert_eq!(info.version, "2.1.0");
        assert!(!info.sha256_url.is_empty());
        assert!(parse_release_payload(&payload, "2.1.0").is_none());
    }

    #[test]
    fn test_extract_update_safely_blocks_traversal_and_symlinks() {
        let dir = temp_dir("zip");
        let good_zip = dir.join("good.zip");
        {
            let f = File::create(&good_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("QuicBraslet.exe", opts).unwrap();
            zw.write_all(b"MZ_TEST").unwrap();
            zw.start_file("bin/WinDivert.dll", opts).unwrap();
            zw.write_all(b"DLL").unwrap();
            zw.finish().unwrap();
        }
        let stage_ok = dir.join("stage_ok");
        let extracted = extract_update_safely(&good_zip, &stage_ok).unwrap();
        assert!(extracted.join("QuicBraslet.exe").exists());
        assert!(extracted.join("bin/WinDivert.dll").exists());

        // Zip traversal attack
        let bad_zip = dir.join("bad.zip");
        {
            let f = File::create(&bad_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("../evil.txt", opts).unwrap();
            zw.write_all(b"x").unwrap();
            zw.finish().unwrap();
        }
        let stage_bad = dir.join("stage_bad");
        assert!(extract_update_safely(&bad_zip, &stage_bad).is_err());

        // Symlink inside zip
        let sym_zip = dir.join("sym.zip");
        {
            let f = File::create(&sym_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().unix_permissions(0o120777);
            zw.start_file("link", opts).unwrap();
            zw.write_all(b"C:\\Windows").unwrap();
            zw.finish().unwrap();
        }
        let stage_sym = dir.join("stage_sym");
        assert!(extract_update_safely(&sym_zip, &stage_sym).is_err());

        // Cumulative multi-entry actual written bytes limit check
        let multi_zip = dir.join("multi.zip");
        {
            let f = File::create(&multi_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("QuicBraslet.exe", opts).unwrap();
            zw.write_all(&vec![b'A'; 60]).unwrap();
            zw.start_file("bin/WinDivert.dll", opts).unwrap();
            zw.write_all(&vec![b'B'; 60]).unwrap();
            zw.finish().unwrap();
        }
        let stage_lim = dir.join("stage_lim");
        // Individual entries are 60B each (< 100B), but cumulative 120B > 100B limit
        assert!(extract_update_safely_with_limits(&multi_zip, &stage_lim, 10, 100).is_err());
        assert!(extract_update_safely_with_limits(&multi_zip, &stage_lim, 10, 120).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_update_bat_stops_windivert_and_excludes_sys_from_robocopy() {
        let bat = build_windows_update_script(
            Path::new("C:\\Temp\\payload"),
            Path::new("C:\\Program Files\\QuicBraslet"),
            Path::new("C:\\Program Files\\QuicBraslet\\QuicBraslet.exe"),
            4321,
            Path::new("C:\\Temp\\qb_upd"),
        );
        assert!(bat.contains("sc stop WinDivert"));
        assert!(bat.contains("sc stop WinDivert14"));
        assert!(bat.contains("/XF WinDivert64.sys"));
        assert!(bat.contains("Get-Process -Id 4321"));
    }

    #[test]
    fn test_prerelease_semver_and_beta_channel_selection() {
        assert!(is_newer_version("2.0.1-beta.1", "2.0.0"));
        assert!(is_newer_version("2.0.1-beta.2", "2.0.1-beta.1"));
        assert!(is_newer_version("2.0.1-beta.10", "2.0.1-beta.2"));
        assert!(is_newer_version("2.0.1", "2.0.1-beta.10"));
        assert!(!is_newer_version("2.0.1-beta.1", "2.0.1"));
        assert!(!is_newer_version("2.0.1-beta.2", "2.0.1-beta.2"));

        let list = serde_json::json!([
            {
                "tag_name": "v2.0.2-beta.1",
                "draft": true,
                "prerelease": true,
                "assets": [
                    { "name": "QuicBraslet-windows-x64.zip", "browser_download_url": "https://example.com/d.zip", "size": 100 }
                ]
            },
            {
                "tag_name": "v2.0.1-beta.2",
                "draft": false,
                "prerelease": true,
                "body": "Beta test",
                "assets": [
                    { "name": "QuicBraslet-windows-x64.zip", "browser_download_url": "https://example.com/b2.zip", "size": 200 },
                    { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.com/SHA256SUMS.txt", "size": 64 }
                ]
            },
            {
                "tag_name": "v2.0.0",
                "draft": false,
                "prerelease": false,
                "body": "Stable",
                "assets": [
                    { "name": "QuicBraslet-windows-x64.zip", "browser_download_url": "https://example.com/s.zip", "size": 200 }
                ]
            }
        ]);

        // Stable channel skips prereleases
        assert!(parse_releases_list_payload(&list, "2.0.0", false).is_none());
        // Beta channel picks v2.0.1-beta.2 and skips draft v2.0.2-beta.1
        let beta = parse_releases_list_payload(&list, "2.0.0", true).unwrap();
        assert_eq!(beta.version, "2.0.1-beta.2");
        assert!(beta.is_prerelease);
    }
}
