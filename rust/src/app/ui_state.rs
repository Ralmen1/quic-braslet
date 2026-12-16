use chrono::Local;
use quic_braslet::net::redact_secrets;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct RingPhaseController {
    period_s: f64,
    angle: f64,
    last_ts: Option<f64>,
    paused: bool,
    epoch: Instant,
}

impl RingPhaseController {
    pub fn new(period_s: f64, initial_angle: f64) -> Self {
        Self {
            period_s: period_s.clamp(10.0, 100.0),
            angle: initial_angle.rem_euclid(360.0),
            last_ts: None,
            paused: false,
            epoch: Instant::now(),
        }
    }

    pub fn monotonic_now(&self) -> f64 {
        self.epoch.elapsed().as_secs_f64()
    }

    #[allow(dead_code)]
    pub fn angle(&self) -> f64 {
        self.angle
    }

    #[allow(dead_code)]
    pub fn period_s(&self) -> f64 {
        self.period_s
    }

    #[allow(dead_code)]
    pub fn paused(&self) -> bool {
        self.paused
    }

    pub fn tick(&mut self, now: Option<f64>) -> f64 {
        let ts = now.unwrap_or_else(|| self.monotonic_now());
        if self.paused {
            self.last_ts = Some(ts);
            return self.angle;
        }
        let Some(prev) = self.last_ts else {
            self.last_ts = Some(ts);
            return self.angle;
        };
        let dt = ts - prev;
        self.last_ts = Some(ts);
        if dt > 0.0 && dt <= 5.0 {
            self.angle = (self.angle + 360.0 * dt / self.period_s).rem_euclid(360.0);
        }
        self.angle
    }

    pub fn set_period(&mut self, new_period_s: f64, now: Option<f64>) -> f64 {
        self.tick(now);
        self.period_s = new_period_s.clamp(10.0, 100.0);
        self.angle
    }

    pub fn pause(&mut self, now: Option<f64>) -> f64 {
        if !self.paused {
            self.tick(now);
            self.paused = true;
        }
        self.angle
    }

    pub fn resume(&mut self, now: Option<f64>) -> f64 {
        let ts = now.unwrap_or_else(|| self.monotonic_now());
        self.paused = false;
        self.last_ts = Some(ts);
        self.angle
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSample {
    pub ts: f64,
    pub rx_mbps: Option<f64>,
    pub tx_mbps: Option<f64>,
    pub total_mbps: Option<f64>,
    pub window_bytes: Option<u64>,
    pub session_bytes: Option<u64>,
    pub latency_ms: Option<u32>,
}

pub struct TrafficSampler {
    window_s: usize,
    samples: VecDeque<TrafficSample>,
    deltas: VecDeque<(f64, u64)>,
    prev_ts: Option<f64>,
    prev_rx: Option<u64>,
    prev_tx: Option<u64>,
    epoch: Instant,
}

impl TrafficSampler {
    pub fn new(window_seconds: usize) -> Self {
        let win = window_seconds.max(5);
        Self {
            window_s: win,
            samples: VecDeque::with_capacity(win + 1),
            deltas: VecDeque::with_capacity(win + 4),
            prev_ts: None,
            prev_rx: None,
            prev_tx: None,
            epoch: Instant::now(),
        }
    }

    pub fn reset(&mut self) {
        self.samples.clear();
        self.deltas.clear();
        self.prev_ts = None;
        self.prev_rx = None;
        self.prev_tx = None;
    }

    pub fn samples(&self) -> Vec<TrafficSample> {
        self.samples.iter().cloned().collect()
    }

    pub fn latest(&self) -> Option<&TrafficSample> {
        self.samples.back()
    }

    pub fn record(
        &mut self,
        rx_bytes: Option<u64>,
        tx_bytes: Option<u64>,
        latency_ms: Option<u32>,
        now: Option<f64>,
    ) -> TrafficSample {
        let ts = now.unwrap_or_else(|| self.epoch.elapsed().as_secs_f64());
        let (Some(rx_i), Some(tx_i)) = (rx_bytes, tx_bytes) else {
            self.prev_ts = None;
            self.prev_rx = None;
            self.prev_tx = None;
            let sample = TrafficSample {
                ts,
                rx_mbps: None,
                tx_mbps: None,
                total_mbps: None,
                window_bytes: None,
                session_bytes: None,
                latency_ms,
            };
            if self.samples.len() >= self.window_s + 1 {
                self.samples.pop_front();
            }
            self.samples.push_back(sample.clone());
            return sample;
        };

        let session_total = rx_i.saturating_add(tx_i);
        let (rx_mbps, tx_mbps, delta_total) = match (self.prev_ts, self.prev_rx, self.prev_tx) {
            (Some(pts), Some(prx), Some(ptx)) => {
                let dt = ts - pts;
                if dt <= 0.01 || rx_i < prx || tx_i < ptx {
                    (0.0, 0.0, 0u64)
                } else {
                    let d_rx = rx_i - prx;
                    let d_tx = tx_i - ptx;
                    let d_tot = d_rx.saturating_add(d_tx);
                    let r_m = (d_rx as f64 / dt) / 1_048_576.0;
                    let t_m = (d_tx as f64 / dt) / 1_048_576.0;
                    (r_m, t_m, d_tot)
                }
            }
            _ => (0.0, 0.0, 0u64),
        };

        self.prev_ts = Some(ts);
        self.prev_rx = Some(rx_i);
        self.prev_tx = Some(tx_i);

        if self.deltas.len() >= self.window_s + 4 {
            self.deltas.pop_front();
        }
        self.deltas.push_back((ts, delta_total));
        let cutoff = ts - (self.window_s as f64);
        while self.deltas.front().is_some_and(|(t, _)| *t < cutoff) {
            self.deltas.pop_front();
        }
        let window_total: u64 = self.deltas.iter().map(|(_, b)| *b).sum();

        let sample = TrafficSample {
            ts,
            rx_mbps: Some(rx_mbps),
            tx_mbps: Some(tx_mbps),
            total_mbps: Some(rx_mbps + tx_mbps),
            window_bytes: Some(window_total),
            session_bytes: Some(session_total),
            latency_ms,
        };
        if self.samples.len() >= self.window_s + 1 {
            self.samples.pop_front();
        }
        self.samples.push_back(sample.clone());
        sample
    }
}

#[allow(dead_code)]
pub fn format_speed_mbps(val: Option<f64>) -> String {
    let Some(v) = val else {
        return "-".to_string();
    };
    if !v.is_finite() {
        return "-".to_string();
    }
    if v >= 100.0 {
        format!("{:.0} МБ/с", v).replace('.', ",")
    } else {
        format!("{:.1} МБ/с", v).replace('.', ",")
    }
}

#[allow(dead_code)]
pub fn format_bytes_ru(num_bytes: Option<u64>) -> String {
    let Some(b) = num_bytes else {
        return "-".to_string();
    };
    if b >= 1024 * 1024 * 1024 {
        format!("{:.2} ГБ", b as f64 / (1024.0 * 1024.0 * 1024.0)).replace('.', ",")
    } else if b >= 1024 * 1024 {
        format!("{:.2} МБ", b as f64 / (1024.0 * 1024.0)).replace('.', ",")
    } else if b >= 1024 {
        format!("{:.0} КБ", b as f64 / 1024.0)
    } else {
        format!("{} Б", b)
    }
}

#[allow(dead_code)]
pub fn format_latency_ms(ms: Option<u32>) -> String {
    match ms {
        Some(v) => format!("{} мс", v),
        None => "-".to_string(),
    }
}

pub fn format_uptime(sec: u64) -> String {
    let h = sec / 3600;
    let m = (sec % 3600) / 60;
    let s = sec % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub ts: String,
    pub category: String, // "info" | "success" | "warn" | "error"
    pub text: String,
}

pub fn category_label_ru(cat: &str) -> &'static str {
    match cat {
        "all" => "Все",
        "info" => "Инфо",
        "success" => "Успех",
        "warn" => "Внимание",
        "error" => "Ошибки",
        _ => "Инфо",
    }
}

pub fn classify_log_category(msg: &str) -> String {
    let up = msg.to_ascii_uppercase();
    if up.contains("[ОШИБКА]")
        || up.contains("ERROR")
        || up.contains("FAIL")
        || up.contains("TLS_PIN_MISMATCH")
        || up.contains("UNAUTHORIZED")
    {
        return "error".to_string();
    }
    if up.contains("[АВТООТКАТ")
        || up.contains("[DNS/DOH]")
        || up.contains("[СБРОС-КЭША]")
        || up.contains("[STALLBREAK]")
        || up.contains("[EVO-КОНФЛИКТ]")
        || up.contains("WARN")
        || up.contains("ВНИМАНИЕ")
        || up.contains("ПОВТОР")
    {
        return "warn".to_string();
    }
    if up.contains("[ГОТОВО]")
        || up.contains("[НАПРЯМУЮ]")
        || up.contains("ПОДКЛЮЧЕНО")
        || up.contains("СВЯЗЬ ОК")
        || up.contains("ОТВЕТ ЗА")
    {
        return "success".to_string();
    }
    "info".to_string()
}

pub struct LogStore {
    max_entries: usize,
    entries: VecDeque<LogEntry>,
    seq: u64,
}

impl LogStore {
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(50);
        Self {
            max_entries: cap,
            entries: VecDeque::with_capacity(cap),
            seq: 0,
        }
    }

    pub fn append(
        &mut self,
        raw_msg: &str,
        category: Option<&str>,
        secrets: &[&str],
        ts_override: Option<&str>,
    ) -> LogEntry {
        let clean = redact_secrets(raw_msg.trim(), secrets);
        let cat = match category {
            Some(c @ ("info" | "success" | "warn" | "error")) => c.to_string(),
            _ => classify_log_category(&clean),
        };
        let stamp = match ts_override {
            Some(s) => s.to_string(),
            None => Local::now().format("%H:%M:%S").to_string(),
        };
        self.seq += 1;
        let entry = LogEntry {
            seq: self.seq,
            ts: stamp,
            category: cat,
            text: clean,
        };
        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(entry.clone());
        entry
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn all_entries(&self) -> Vec<LogEntry> {
        self.entries.iter().cloned().collect()
    }

    pub fn filter(&self, category: &str, query: &str) -> Vec<LogEntry> {
        let q = query.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                if category != "all" && e.category != category {
                    return false;
                }
                if !q.is_empty()
                    && !e.text.to_ascii_lowercase().contains(&q)
                    && !e.ts.to_ascii_lowercase().contains(&q)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect()
    }

    pub fn format_plain_text(&self, category: &str, query: &str) -> String {
        self.filter(category, query)
            .into_iter()
            .map(|e| format!("[{}] [{}] {}", e.ts, category_label_ru(&e.category), e.text))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub fn is_reduced_motion_enabled() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION,
        };
        let mut enabled: i32 = 1;
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                &mut enabled as *mut i32 as *mut core::ffi::c_void,
                0,
            )
        };
        if ok != 0 {
            return enabled == 0;
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn read_clipboard_text() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HGLOBAL;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, GetClipboardData, OpenClipboard,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
        const CF_UNICODETEXT: u32 = 13;

        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return String::new();
            }
            let mut out = String::new();
            let handle = GetClipboardData(CF_UNICODETEXT);
            if !handle.is_null() {
                let ptr = GlobalLock(handle as HGLOBAL) as *const u16;
                if !ptr.is_null() {
                    let mut len = 0usize;
                    while *ptr.add(len) != 0 && len < 65536 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(ptr, len);
                    out = String::from_utf16_lossy(slice);
                    GlobalUnlock(handle as HGLOBAL);
                }
            }
            CloseClipboard();
            out
        }
    }
    #[cfg(not(windows))]
    {
        String::new()
    }
}

pub fn write_clipboard_text(text: &str) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL};
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
        };
        const CF_UNICODETEXT: u32 = 13;

        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = wide.len() * std::mem::size_of::<u16>();

        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return false;
            }
            EmptyClipboard();
            let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                CloseClipboard();
                return false;
            }
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(hmem);
            let ok = !SetClipboardData(CF_UNICODETEXT, hmem as _).is_null();
            if !ok {
                GlobalFree(hmem);
            }
            CloseClipboard();
            ok
        }
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ring_phase_controller_monotonic_and_sleep_clamp() {
        let mut ctrl = RingPhaseController::new(50.0, 0.0);
        assert_eq!(ctrl.tick(Some(10.0)), 0.0);
        let a1 = ctrl.tick(Some(15.0));
        assert!((a1 - 36.0).abs() < 1e-6);

        // set_period commits elapsed dt with old period first
        let a2 = ctrl.set_period(25.0, Some(20.0));
        assert!((a2 - 72.0).abs() < 1e-6);

        let a3 = ctrl.tick(Some(25.0));
        assert!((a3 - 144.0).abs() < 1e-6);

        // OS sleep jump (>5s) must not teleport dot
        let a4 = ctrl.tick(Some(100.0));
        assert!((a4 - 144.0).abs() < 1e-6);

        // pause & resume
        ctrl.pause(Some(102.0));
        assert!(ctrl.paused());
        let a5 = ctrl.tick(Some(104.0));
        assert!((a5 - ctrl.angle()).abs() < 1e-6);
        ctrl.resume(Some(104.0));
        let a6 = ctrl.tick(Some(109.0));
        assert!(a6 > a5);
        assert_eq!(ctrl.period_s(), 25.0);

        assert_eq!(format_speed_mbps(Some(1.5)), "1,5 МБ/с");
        assert_eq!(format_speed_mbps(None), "-");
        assert_eq!(format_bytes_ru(Some(2048)), "2 КБ");
        assert_eq!(format_latency_ms(Some(35)), "35 мс");
        assert_eq!(format_latency_ms(None), "-");
    }

    #[test]
    fn test_traffic_sampler_30s_window_and_reset_safety() {
        let mut ts = TrafficSampler::new(30);
        let s0 = ts.record(Some(1000), Some(500), Some(40), Some(10.0));
        assert_eq!(s0.rx_mbps, Some(0.0));
        assert_eq!(s0.session_bytes, Some(1500));

        let s1 = ts.record(Some(1000 + 1_048_576), Some(500 + 524_288), Some(42), Some(11.0));
        assert!((s1.rx_mbps.unwrap() - 1.0).abs() < 1e-3);
        assert!((s1.tx_mbps.unwrap() - 0.5).abs() < 1e-3);
        assert_eq!(s1.window_bytes, Some(1_048_576 + 524_288));

        // Counter reset must not spike or underflow
        let s2 = ts.record(Some(100), Some(100), None, Some(12.0));
        assert_eq!(s2.rx_mbps, Some(0.0));
        assert_eq!(s2.tx_mbps, Some(0.0));

        // Unavailable counters in local mode
        let s3 = ts.record(None, None, None, Some(13.0));
        assert!(s3.total_mbps.is_none());
    }

    #[test]
    fn test_log_store_cap_redaction_and_filtering() {
        let mut store = LogStore::new(60);
        for i in 0..80 {
            store.append(
                &format!("AUTH my_secret_999 event {}", i),
                None,
                &["my_secret_999"],
                Some("12:00:00"),
            );
        }
        assert_eq!(store.all_entries().len(), 60);
        for e in store.all_entries() {
            assert!(!e.text.contains("my_secret_999"));
            assert!(e.text.contains("[СКРЫТО]"));
        }

        store.append("[ГОТОВО] Подключено", None, &[], Some("12:01:00"));
        store.append("[ОШИБКА] Таймаут", None, &[], Some("12:02:00"));
        assert_eq!(store.filter("success", "").len(), 1);
        assert_eq!(store.filter("error", "Таймаут").len(), 1);
        assert!(store.filter("error", "не_существует").is_empty());
    }
}
