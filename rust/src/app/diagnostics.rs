use quic_braslet::net::{is_quic_loopback_ip, is_tcp_only_loopback_ip};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagCheckItem {
    pub id: String,
    pub label: String,
    pub status: String, // "ok" | "warn" | "fail"
    pub detail: String,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub raw_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagAdvice {
    pub level: String, // "ok" | "warn" | "fail"
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub items: Vec<DiagCheckItem>,
    pub advice: Vec<DiagAdvice>,
    pub copy_text: String,
    pub checked_at: String,
}

#[derive(Debug, Clone)]
pub struct DiagContext {
    pub app_version: String,
    pub is_connected: bool,
    pub active_mode: String,
    pub is_admin: bool,
    pub evo_recipes_count: usize,
    pub local_splits: u64,
    pub stall_breaks: u64,
    pub dns_ignition_used: u64,
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
            {
                return false;
            }
            // CGNAT 100.64.0.0/10
            if o[0] == 100 && (o[1] & 0xC0) == 64 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

fn check_system_proxy_windows() -> Option<String> {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("reg.exe")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyEnable",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if line.contains("ProxyEnable") && (line.contains("0x1") || line.trim().ends_with(" 1")) {
                return Some("Системный прокси Windows включён".to_string());
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn detect_conflicting_processes() -> Vec<String> {
    #[cfg(windows)]
    {
        let out = match std::process::Command::new("tasklist.exe")
            .args(["/NH", "/FO", "CSV"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };
        let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        let known = [
            "winws.exe",
            "goodbyedpi.exe",
            "ciadpi.exe",
            "byedpi.exe",
            "sing-box.exe",
            "xray.exe",
            "v2ray.exe",
            "clash-verge.exe",
        ];
        let mut found = Vec::new();
        for name in known {
            let needle = format!("\"{}\"", name);
            if stdout.contains(&needle) {
                found.push(name.trim_end_matches(".exe").to_string());
            }
        }
        found
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

fn is_braslet_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let s = v4.to_string();
            is_quic_loopback_ip(&s) || is_tcp_only_loopback_ip(&s)
        }
        IpAddr::V6(_) => false,
    }
}

fn classify_dns_ips(ips: &[IpAddr], is_online: bool, ms: u64) -> DiagCheckItem {
    let pub_cnt = ips.iter().copied().filter(|ip| is_public_ip(*ip)).count();
    if pub_cnt > 0 {
        return DiagCheckItem {
            id: "dns".to_string(),
            label: "DNS (youtube.com)".to_string(),
            status: "ok".to_string(),
            detail: format!("OK ({} мс)", ms),
            latency_ms: Some(ms),
            raw_error: format!("resolved {} public addr(s)", pub_cnt),
        };
    }
    if is_online {
        let braslet_cnt = ips
            .iter()
            .copied()
            .filter(|ip| is_braslet_loopback_ip(*ip))
            .count();
        if braslet_cnt > 0 {
            return DiagCheckItem {
                id: "dns".to_string(),
                label: "DNS (youtube.com)".to_string(),
                status: "ok".to_string(),
                detail: format!("OK (мост Браслета, {} мс)", ms),
                latency_ms: Some(ms),
                raw_error: format!("resolved {} braslet loopback addr(s)", braslet_cnt),
            };
        }
    }
    DiagCheckItem {
        id: "dns".to_string(),
        label: "DNS (youtube.com)".to_string(),
        status: "fail".to_string(),
        detail: "Подмена адреса (заглушка)".to_string(),
        latency_ms: Some(ms),
        raw_error: format!("non-public stub IP(s), total={}", ips.len()),
    }
}

fn check_dns_resolution(host: &str, is_online: bool) -> DiagCheckItem {
    let t0 = Instant::now();
    match (host, 443).to_socket_addrs() {
        Ok(addrs) => {
            let ms = t0.elapsed().as_millis() as u64;
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            classify_dns_ips(&ips, is_online, ms)
        }
        Err(e) => DiagCheckItem {
            id: "dns".to_string(),
            label: "DNS (youtube.com)".to_string(),
            status: "fail".to_string(),
            detail: "Нет ответа DNS".to_string(),
            latency_ms: Some(t0.elapsed().as_millis() as u64),
            raw_error: format!("DNS lookup failed: {}", e),
        },
    }
}

fn check_dot_tcp() -> DiagCheckItem {
    let t0 = Instant::now();
    let targets = ["1.1.1.1:853", "8.8.8.8:853", "9.9.9.9:853"];
    let mut last_err = String::new();
    for target in targets {
        if let Ok(addr) = target.parse() {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(2000)) {
                Ok(_) => {
                    let ms = t0.elapsed().as_millis() as u64;
                    return DiagCheckItem {
                        id: "dot".to_string(),
                        label: "Шифрованный DNS (DoT)".to_string(),
                        status: "ok".to_string(),
                        detail: format!("Доступен ({} мс)", ms),
                        latency_ms: Some(ms),
                        raw_error: format!("TCP:853 OK ({})", target),
                    };
                }
                Err(e) => {
                    last_err = format!("{}: {}", target, e);
                }
            }
        }
    }
    DiagCheckItem {
        id: "dot".to_string(),
        label: "Шифрованный DNS (DoT)".to_string(),
        status: "warn".to_string(),
        detail: "Резерв через DoH / TCP:53".to_string(),
        latency_ms: Some(t0.elapsed().as_millis() as u64),
        raw_error: format!("All DoT TCP:853 failed ({})", last_err),
    }
}

fn check_https_service(id: &str, label: &str, url: &str, geo_needs_online: bool, is_online: bool) -> DiagCheckItem {
    let t0 = Instant::now();
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(4000))
        .timeout_read(Duration::from_millis(4000))
        .timeout(Duration::from_millis(6000))
        .redirects(2)
        .build();
    match agent
        .get(url)
        .set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
        .call()
    {
        Ok(resp) => {
            let ms = t0.elapsed().as_millis() as u64;
            let code = resp.status();
            if geo_needs_online && !is_online {
                DiagCheckItem {
                    id: id.to_string(),
                    label: label.to_string(),
                    status: "warn".to_string(),
                    detail: "Нужен Онлайн (геоблок)".to_string(),
                    latency_ms: Some(ms),
                    raw_error: format!("HTTP {} напрямую (без EU-моста сработает геоблок)", code),
                }
            } else {
                DiagCheckItem {
                    id: id.to_string(),
                    label: label.to_string(),
                    status: "ok".to_string(),
                    detail: format!("Открывается ({} мс, HTTP {})", ms, code),
                    latency_ms: Some(ms),
                    raw_error: String::new(),
                }
            }
        }
        Err(ureq::Error::Status(code, _)) => {
            let ms = t0.elapsed().as_millis() as u64;
            if code == 403 || code == 451 {
                DiagCheckItem {
                    id: id.to_string(),
                    label: label.to_string(),
                    status: "fail".to_string(),
                    detail: format!("Геоблок / отказ (HTTP {})", code),
                    latency_ms: Some(ms),
                    raw_error: format!("HTTP {} (региональный блок или антибот)", code),
                }
            } else if geo_needs_online && !is_online {
                DiagCheckItem {
                    id: id.to_string(),
                    label: label.to_string(),
                    status: "warn".to_string(),
                    detail: "Нужен Онлайн (геоблок)".to_string(),
                    latency_ms: Some(ms),
                    raw_error: format!("HTTP {} напрямую (без EU-моста сработает геоблок)", code),
                }
            } else {
                let status = if code < 500 { "ok" } else { "warn" };
                DiagCheckItem {
                    id: id.to_string(),
                    label: label.to_string(),
                    status: status.to_string(),
                    detail: format!("Ответ сервера ({} мс, HTTP {})", ms, code),
                    latency_ms: Some(ms),
                    raw_error: format!("HTTP {}", code),
                }
            }
        }
        Err(ureq::Error::Transport(tr)) => {
            let ms = t0.elapsed().as_millis() as u64;
            let kind = format!("{:?}", tr.kind());
            let msg = tr
                .message()
                .map(|m| m.to_string())
                .unwrap_or_else(|| tr.to_string());
            let short_msg: String = msg.chars().take(160).collect();
            DiagCheckItem {
                id: id.to_string(),
                label: label.to_string(),
                status: "fail".to_string(),
                detail: "Нет ответа / блок".to_string(),
                latency_ms: Some(ms),
                raw_error: format!("{} ({} мс): {}", kind, ms, short_msg),
            }
        }
    }
}

pub fn run_diagnostics(ctx: DiagContext) -> DiagnosticsReport {
    let is_online = ctx.is_connected && ctx.active_mode == "online";
    let (
        dns_item,
        dot_item,
        yt_item,
        dc_item,
        tg_item,
        ig_item,
        x_item,
        rt_item,
        pda_item,
        sc_item,
        sp_item,
        gpt_item,
        gem_item,
        sys_proxy,
        conflicts,
    ) = std::thread::scope(|s| {
        let h_dns = s.spawn(|| check_dns_resolution("www.youtube.com", is_online));
        let h_dot = s.spawn(check_dot_tcp);
        let h_yt = s.spawn(|| {
            check_https_service("youtube", "YouTube", "https://www.youtube.com/generate_204", false, is_online)
        });
        let h_dc = s.spawn(|| {
            check_https_service("discord", "Discord", "https://discord.com/api/v10/gateway", false, is_online)
        });
        let h_tg = s.spawn(|| {
            check_https_service(
                "telegram",
                "Telegram (Cloudflare WSS)",
                "https://www.cloudflare.com/cdn-cgi/trace",
                false,
                is_online,
            )
        });
        let h_ig = s.spawn(|| {
            check_https_service("instagram", "Instagram", "https://www.instagram.com/", false, is_online)
        });
        let h_x = s.spawn(|| check_https_service("x", "X (Twitter)", "https://x.com/", false, is_online));
        let h_rt = s.spawn(|| {
            check_https_service("rutracker", "RuTracker", "https://rutracker.org/forum/index.php", false, is_online)
        });
        let h_pda = s.spawn(|| check_https_service("4pda", "4PDA", "https://4pda.to/", false, is_online));
        let h_sc = s.spawn(|| {
            check_https_service("soundcloud", "SoundCloud", "https://soundcloud.com/", false, is_online)
        });
        let h_sp = s.spawn(|| {
            check_https_service("spotify", "Spotify", "https://open.spotify.com/", true, is_online)
        });
        let h_gpt = s.spawn(|| check_https_service("chatgpt", "ChatGPT", "https://chatgpt.com/", true, is_online));
        let h_gem = s.spawn(|| {
            check_https_service("gemini", "Gemini", "https://gemini.google.com/", true, is_online)
        });
        let h_px = s.spawn(check_system_proxy_windows);
        let h_cf = s.spawn(detect_conflicting_processes);

        (
            h_dns.join().unwrap(),
            h_dot.join().unwrap(),
            h_yt.join().unwrap(),
            h_dc.join().unwrap(),
            h_tg.join().unwrap(),
            h_ig.join().unwrap(),
            h_x.join().unwrap(),
            h_rt.join().unwrap(),
            h_pda.join().unwrap(),
            h_sc.join().unwrap(),
            h_sp.join().unwrap(),
            h_gpt.join().unwrap(),
            h_gem.join().unwrap(),
            h_px.join().unwrap(),
            h_cf.join().unwrap(),
        )
    });

    let items = vec![
        dns_item.clone(),
        dot_item.clone(),
        yt_item.clone(),
        dc_item.clone(),
        tg_item.clone(),
        ig_item.clone(),
        x_item.clone(),
        rt_item.clone(),
        pda_item.clone(),
        sc_item.clone(),
        sp_item.clone(),
        gpt_item.clone(),
        gem_item.clone(),
    ];

    let mut advice = Vec::new();
    if !ctx.is_admin {
        advice.push(DiagAdvice {
            level: "fail".to_string(),
            text: "Запустите QuicBraslet от имени администратора, иначе драйвер WinDivert не сможет перехватывать трафик.".to_string(),
        });
    }
    if !ctx.is_connected {
        advice.push(DiagAdvice {
            level: "warn".to_string(),
            text: "Защита сейчас выключена. Включите QuicBraslet на главном экране и повторите диагностику.".to_string(),
        });
    }
    if let Some(_) = sys_proxy {
        advice.push(DiagAdvice {
            level: "fail".to_string(),
            text: "Включён системный прокси Windows. Отключите его в «Параметры -> Сеть -> Прокси», иначе обход будет конфликтовать.".to_string(),
        });
    }
    if !conflicts.is_empty() {
        advice.push(DiagAdvice {
            level: "warn".to_string(),
            text: format!(
                "Запущены другие обходы/VPN ({}). Закройте их, чтобы не было конфликта драйвера WinDivert.",
                conflicts.join(", ")
            ),
        });
    }
    if dns_item.status != "ok" {
        advice.push(DiagAdvice {
            level: "warn".to_string(),
            text: "Провайдер блокирует или подменяет обычный DNS. При включённом QuicBraslet автоматически работает защищённый DoT/DoH.".to_string(),
        });
    }
    let failed_services = [&yt_item, &dc_item, &tg_item, &ig_item]
        .iter()
        .filter(|x| x.status == "fail")
        .count();
    if ctx.is_connected && failed_services > 0 && advice.is_empty() {
        advice.push(DiagAdvice {
            level: "warn".to_string(),
            text: "Часть сервисов не ответила. Попробуйте запустить Evo-Engine в Настройках или переключить режим (Локальный / Онлайн).".to_string(),
        });
    }
    if advice.is_empty() {
        advice.push(DiagAdvice {
            level: "ok".to_string(),
            text: "Конфликтов в системе не найдено. Если сайт в браузере всё ещё не грузит, отключите встроенный VPN или прокси-расширения браузера.".to_string(),
        });
    }

    let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
    let mode_str = if !ctx.is_connected {
        "Выключен".to_string()
    } else if ctx.active_mode == "online" {
        "Онлайн".to_string()
    } else {
        "Локальный".to_string()
    };

    let mut report_lines = vec![
        format!("QuicBraslet v{} (Windows) | {}", ctx.app_version, now_str),
        format!(
            "Режим: {} | Админ: {} | SysProxy: {} | Конфликты: {}",
            mode_str,
            if ctx.is_admin { "да" } else { "нет" },
            if sys_proxy.is_some() { "ВКЛ" } else { "нет" },
            if conflicts.is_empty() {
                "нет".to_string()
            } else {
                conflicts.join(", ")
            }
        ),
        format!(
            "Счётчики: Evo={} | split={} | stall={} | dns_ign={}",
            ctx.evo_recipes_count, ctx.local_splits, ctx.stall_breaks, ctx.dns_ignition_used
        ),
        "--- Проверки ---".to_string(),
    ];
    for it in &items {
        if !it.raw_error.is_empty() {
            report_lines.push(format!(
                "- {}: [{}] {} | причина: {}",
                it.label,
                it.status.to_uppercase(),
                it.detail,
                it.raw_error
            ));
        } else {
            report_lines.push(format!(
                "- {}: [{}] {}",
                it.label,
                it.status.to_uppercase(),
                it.detail
            ));
        }
    }
    report_lines.push("--- Рекомендации ---".to_string());
    for adv in &advice {
        report_lines.push(format!("* [{}] {}", adv.level.to_uppercase(), adv.text));
    }

    DiagnosticsReport {
        items,
        advice,
        copy_text: report_lines.join("\n"),
        checked_at: now_str,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_is_public_ip_filters_stubs() {
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(142, 250, 74, 206))));
    }

    #[test]
    fn test_classify_dns_ips_accepts_braslet_loopback_only_in_online_mode() {
        let braslet_ips = [
            IpAddr::V4(Ipv4Addr::new(127, 32, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4)),
        ];
        for ip in braslet_ips {
            let online = classify_dns_ips(&[ip], true, 3);
            assert_eq!(online.status, "ok", "online should accept {ip}");
            assert!(online.detail.contains("мост Браслета"));

            let offline = classify_dns_ips(&[ip], false, 3);
            assert_eq!(offline.status, "fail", "non-online should reject {ip}");
            assert_eq!(offline.detail, "Подмена адреса (заглушка)");
        }
    }

    #[test]
    fn test_classify_dns_ips_still_rejects_isp_stubs_in_online_mode() {
        let stub_ips = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        ];
        for ip in stub_ips {
            let online = classify_dns_ips(&[ip], true, 5);
            assert_eq!(online.status, "fail", "online must still reject stub {ip}");
            assert_eq!(online.detail, "Подмена адреса (заглушка)");
        }

        let public_ok = classify_dns_ips(&[IpAddr::V4(Ipv4Addr::new(142, 250, 74, 206))], false, 12);
        assert_eq!(public_ok.status, "ok");
        assert_eq!(public_ok.detail, "OK (12 мс)");
    }
}
