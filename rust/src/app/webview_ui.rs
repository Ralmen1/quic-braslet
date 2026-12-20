use serde::Serialize;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use tray_icon::menu::MenuEvent;
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
use wry::http::{header::CONTENT_TYPE, Response};
use wry::{WebContext, WebView, WebViewBuilder};

use quic_braslet::net::dns_ignition::probe_resolvers;
use quic_braslet::net::evo_engine::{
    check_conflicts, family_target, parse_evo_code, run_evo_discovery, EvoResult,
};
use quic_braslet::net::{parse_endpoint, test_helper_connection_detailed, BrasletEngine};

use super::autostart::{
    disable_autostart, enable_autostart, is_autostart_enabled, is_windows_admin,
    sync_autostart_path, TASK_NAME,
};
use super::config::{
    build_profile_uri, load_config_detailed, normalize_custom_domains, parse_profile_uri,
    save_config, AppConfig, ServerProfile, ServicesPatch, BUILTIN_EU_PROFILE_ID,
};
use super::qr::encode_qr_svg;
use super::tray::{
    make_window_icon, TrayController, MENU_ID_LOCAL, MENU_ID_ONLINE, MENU_ID_OPEN, MENU_ID_QUIT,
    MENU_ID_TOGGLE, MENU_ID_UPDATES,
};
use super::ui_state::{
    format_uptime, is_reduced_motion_enabled, read_clipboard_text, write_clipboard_text,
    LogStore, RingPhaseController, TrafficSampler,
};
use super::diagnostics::{run_diagnostics, DiagContext, DiagnosticsReport};
use super::updater::{
    check_for_update_detailed, download_update_zip, stage_and_launch_windows_updater,
    UpdateCheckResult, UpdateInfo, APP_VERSION,
};

const UI_INDEX_HTML: &str = include_str!("../../ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../../ui/styles.css");
const UI_APP_JS: &str = include_str!("../../ui/app.js");

#[derive(Debug)]
enum UserEvent {
    Ipc(String),
    Tray(TrayIconEvent),
    Menu(MenuEvent),
    EngineLog(u64, String),
    EngineReady(u64, String),
    EngineError(u64, String),
    StopDone(u64),
    TelemetryTick,
    UpdateChecked(UpdateCheckResult, bool),
    UpdateProgress(u64, u64),
    UpdateDownloadDone(Result<std::path::PathBuf, String>),
    ProbeDone(u64, quic_braslet::net::HelperProbeResult),
    EvoProgress(u64, String),
    EvoDone(u64, EvoResult),
    DnsProbeDone(Vec<(String, Option<u32>)>),
    ConflictsDone(Vec<String>),
    DiagDone(DiagnosticsReport),
    RunningAppsDone(Vec<quic_braslet::net::process_picker::RunningApp>),
    ExePicked(Option<(String, String, String)>),
}

#[derive(Serialize)]
struct ProfileView {
    id: String,
    name: String,
    eu_endpoint: String,
    msk_endpoint: String,
    use_tls: bool,
    effective_use_tls: bool,
    has_spki_pin: bool,
    builtin: bool,
    is_valid: bool,
    route_all_apps: bool,
    enable_chatgpt: bool,
    enable_claude: bool,
    enable_instagram: bool,
    enable_telegram: bool,
    enable_discord_tcp: bool,
    enable_books_forums: bool,
    enable_supercell: bool,
    extra_tcp_domains: Vec<String>,
    extra_apps: Vec<String>,
}

impl From<&ServerProfile> for ProfileView {
    fn from(p: &ServerProfile) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            eu_endpoint: p.eu_endpoint.clone(),
            msk_endpoint: p.msk_endpoint.clone(),
            use_tls: p.use_tls,
            effective_use_tls: p.effective_use_tls(),
            has_spki_pin: !p.effective_spki_pins().is_empty(),
            builtin: p.builtin,
            is_valid: p.is_valid(),
            route_all_apps: p.route_all_apps,
            enable_chatgpt: p.enable_chatgpt,
            enable_claude: p.enable_claude,
            enable_instagram: p.enable_instagram,
            enable_telegram: p.enable_telegram,
            enable_discord_tcp: p.enable_discord_tcp,
            enable_books_forums: p.enable_books_forums,
            enable_supercell: p.enable_supercell,
            extra_tcp_domains: p.extra_tcp_domains.clone(),
            extra_apps: p.extra_apps.clone(),
        }
    }
}

fn set_windows_titlebar_dark(window: &tao::window::Window, dark: bool) {
    #[cfg(windows)]
    {
        use tao::platform::windows::WindowExtWindows;
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        let hwnd = window.hwnd() as windows_sys::Win32::Foundation::HWND;
        let val: i32 = if dark { 1 } else { 0 };
        unsafe {
            let hr = DwmSetWindowAttribute(
                hwnd,
                20, // DWMWA_USE_IMMERSIVE_DARK_MODE
                &val as *const i32 as *const core::ffi::c_void,
                std::mem::size_of::<i32>() as u32,
            );
            if hr != 0 {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    19,
                    &val as *const i32 as *const core::ffi::c_void,
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (window, dark);
    }
}

struct AppState {
    cfg: AppConfig,
    config_load_error: String,
    log_store: LogStore,
    phase_ctrl: RingPhaseController,
    traffic_sampler: TrafficSampler,
    engine: Option<Arc<BrasletEngine>>,
    engine_gen: u64,
    stop_gen: u64,
    stop_in_flight: bool,
    pending_start: bool,
    state: String, // "off" | "connecting" | "connected" | "reconnecting" | "error"
    active_mode: String,
    running_profile_id: Option<String>,
    running_profile_name: String,
    prev_working_profile_id: Option<String>,
    last_error_text: String,
    last_latency_ms: Option<u32>,
    started_at: Option<Instant>,
    pending_update: Option<UpdateInfo>,
    update_check_in_flight: bool,
    diag_in_flight: bool,
    diag_report: Option<DiagnosticsReport>,
    probe_req_id: u64,
    probe_cancel: Option<Arc<AtomicBool>>,
    evo_req_id: u64,
    evo_family: String,
    evo_cancel: Option<Arc<AtomicBool>>,
    quitting: bool,
    window_visible: bool,
    proxy: EventLoopProxy<UserEvent>,
    tray: Option<TrayController>,
}

impl AppState {
    fn new(proxy: EventLoopProxy<UserEvent>, autostart_launch: bool) -> Self {
        let (mut cfg, config_load_error) = load_config_detailed(None);
        #[cfg(windows)]
        {
            let real_auto = is_autostart_enabled(TASK_NAME);
            cfg.autostart = real_auto;
            if real_auto && is_windows_admin() {
                std::thread::Builder::new()
                    .name("autostart-sync".to_string())
                    .spawn(|| {
                        sync_autostart_path(true);
                    })
                    .ok();
            }
        }

        let tray = TrayController::new(&cfg.mode).ok();
        let active_mode = cfg.mode.clone();
        let phase_ctrl = RingPhaseController::new(cfg.ring_period_s as f64, 0.0);

        Self {
            cfg,
            config_load_error,
            log_store: LogStore::new(1000),
            phase_ctrl,
            traffic_sampler: TrafficSampler::new(30),
            engine: None,
            engine_gen: 0,
            stop_gen: 0,
            stop_in_flight: false,
            pending_start: false,
            state: "off".to_string(),
            active_mode,
            running_profile_id: None,
            running_profile_name: String::new(),
            prev_working_profile_id: None,
            last_error_text: String::new(),
            last_latency_ms: None,
            started_at: None,
            pending_update: None,
            update_check_in_flight: false,
            diag_in_flight: false,
            diag_report: None,
            probe_req_id: 0,
            probe_cancel: None,
            evo_req_id: 0,
            evo_family: "youtube".to_string(),
            evo_cancel: None,
            quitting: false,
            window_visible: !autostart_launch,
            proxy,
            tray,
        }
    }

    fn status_summary(&self) -> (String, String, String) {
        let saved_prof = self.cfg.active_profile();
        match self.state.as_str() {
            "connected" => {
                if self.active_mode == "local" {
                    (
                        "Подключено".to_string(),
                        "Локально".to_string(),
                        "Активен локальный режим (без серверов)".to_string(),
                    )
                } else {
                    let target = if self.running_profile_name.is_empty() {
                        saved_prof.name.clone()
                    } else {
                        self.running_profile_name.clone()
                    };
                    let tip = if self.running_profile_id.as_deref() != Some(saved_prof.id.as_str()) {
                        format!(
                            "В сеансе: {}\nВыбран для следующего запуска: {}",
                            target, saved_prof.name
                        )
                    } else {
                        format!("Подключено через профиль: {}", target)
                    };
                    ("Подключено".to_string(), target, tip)
                }
            }
            "connecting" => {
                let target = if self.cfg.mode == "local" {
                    "Локально".to_string()
                } else {
                    saved_prof.name.clone()
                };
                (
                    "Подключение".to_string(),
                    target.clone(),
                    format!("Подключение ({}). Нажми на кольцо для отмены.", target),
                )
            }
            "reconnecting" => {
                let target = if self.cfg.mode == "local" {
                    "Локально".to_string()
                } else {
                    saved_prof.name.clone()
                };
                (
                    "Переподключение".to_string(),
                    target.clone(),
                    format!("Переподключение ({})", target),
                )
            }
            "error" => {
                let target = if self.cfg.mode == "local" {
                    "Локально".to_string()
                } else {
                    saved_prof.name.clone()
                };
                let tip = if self.last_error_text.is_empty() {
                    "Ошибка подключения".to_string()
                } else {
                    self.last_error_text.clone()
                };
                ("Ошибка".to_string(), target, tip)
            }
            _ => {
                let target = if self.cfg.mode == "local" {
                    "Локально".to_string()
                } else {
                    saved_prof.name.clone()
                };
                (
                    "Отключено".to_string(),
                    target.clone(),
                    format!("Готово к запуску ({}). Нажми, чтобы выбрать сервер.", target),
                )
            }
        }
    }

    fn cfg_json(&self) -> Value {
        let profiles: Vec<ProfileView> = self.cfg.profiles.iter().map(ProfileView::from).collect();
        json!({
            "mode": self.cfg.mode,
            "theme": self.cfg.theme,
            "ring_color": self.cfg.ring_color,
            "ring_width": self.cfg.ring_width,
            "ring_period_s": self.cfg.ring_period_s,
            "ring_animate": self.cfg.ring_animate,
            "ring_glow": self.cfg.ring_glow,
            "show_timer": self.cfg.show_timer,
            "show_metrics": self.cfg.show_metrics,
            "notify_connect": self.cfg.notify_connect,
            "notify_disconnect": self.cfg.notify_disconnect,
            "notify_mode_change": self.cfg.notify_mode_change,
            "autostart": self.cfg.autostart,
            "debug_mode": self.cfg.debug_mode,
            "beta_updates": self.cfg.beta_updates,
            "active_profile_id": self.cfg.active_profile_id,
            "profiles": profiles,
            "evo_recipes": self.cfg.evo_recipes,
            "dns_ignition_enabled": self.cfg.dns_ignition_enabled,
            "cf_geo_sticky_enabled": self.cfg.cf_geo_sticky_enabled,
        })
    }

    fn conn_json(&self) -> Value {
        let (word, target, tooltip) = self.status_summary();
        let uptime_text = if self.state == "connected" {
            let sec = self
                .started_at
                .map(|s| s.elapsed().as_secs())
                .unwrap_or(0);
            format_uptime(sec)
        } else if self.state == "connecting" || self.state == "reconnecting" {
            "...".to_string()
        } else {
            "00:00:00".to_string()
        };

        let (bypass_count, bridge_bytes, scope_label, quic_drops, voice_byp, dns_ign, stalls) =
            if self.state == "connected" {
                if let Some(ref eng) = self.engine {
                    let st = eng.get_stats();
                    let br = if self.active_mode == "online" {
                        Some(st.bridge_bytes)
                    } else {
                        None
                    };
                    (
                        st.local_tcp_splits,
                        br,
                        st.traffic_scope,
                        st.local_quic_drops,
                        st.voice_bypassed,
                        st.dns_ignition_used,
                        st.stall_breaks,
                    )
                } else {
                    (0, None, "Не подключено".to_string(), 0, 0, 0, 0)
                }
            } else {
                (0, None, "Не подключено".to_string(), 0, 0, 0, 0)
            };

        let latest = self.traffic_sampler.latest();
        let bridge_label = if self.active_mode == "online" && self.cfg.is_using_public_helper() {
            "EU-мост"
        } else {
            "Мост"
        };

        json!({
            "state": self.state,
            "active_mode": self.active_mode,
            "running_profile_id": self.running_profile_id,
            "running_profile_name": self.running_profile_name,
            "status_word": word,
            "status_target": target,
            "tooltip": tooltip,
            "uptime_text": uptime_text,
            "rx_mbps": latest.and_then(|s| s.rx_mbps),
            "tx_mbps": latest.and_then(|s| s.tx_mbps),
            "latency_ms": self.last_latency_ms,
            "samples": self.traffic_sampler.samples(),
            "bypass_count": bypass_count,
            "bridge_label": bridge_label,
            "bridge_bytes": bridge_bytes,
            "scope_label": scope_label,
            "local_quic_drops": quic_drops,
            "voice_bypassed": voice_byp,
            "dns_ignition_used": dns_ign,
            "stall_breaks": stalls,
        })
    }

    fn push_js(&self, webview: &WebView, payload: &Value) {
        if let Ok(json_s) = serde_json::to_string(payload) {
            let script = format!("window.__qbPush && window.__qbPush({});", json_s);
            let _ = webview.evaluate_script(&script);
        }
    }

    fn push_state_sync(&mut self, webview: &WebView, window: &tao::window::Window) {
        self.sync_tray_and_window(window);
        let phase_deg = self.phase_ctrl.tick(None);
        let msg = json!({
            "type": "state_sync",
            "cfg": self.cfg_json(),
            "conn": self.conn_json(),
            "phase_angle": phase_deg,
            "app_version": APP_VERSION,
            "reduced_motion": is_reduced_motion_enabled(),
            "pending_update": self.pending_update,
            "diag_in_flight": self.diag_in_flight,
            "diag_report": self.diag_report,
        });
        self.push_js(webview, &msg);
    }

    fn sync_tray_and_window(&mut self, window: &tao::window::Window) {
        let (word, target, _) = self.status_summary();
        if let Some(ref mut tc) = self.tray {
            tc.update_state(
                &self.state,
                &self.active_mode,
                &self.cfg.mode,
                &format!("{} ({})", word, target),
            );
        }
        let icon_state = match self.state.as_str() {
            "connected" if self.active_mode == "local" => "local",
            "connected" => "online",
            "connecting" | "reconnecting" => "connecting",
            _ => "off",
        };
        if let Ok(ic) = make_window_icon(icon_state) {
            window.set_window_icon(Some(ic));
        }
        set_windows_titlebar_dark(window, self.cfg.theme != "light");
    }

    fn append_log(&mut self, webview: &WebView, msg: &str, cat: Option<&str>) {
        let secs = self.cfg.all_custom_secrets();
        let refs: Vec<&str> = secs.iter().map(|s| s.as_str()).collect();
        let entry = self.log_store.append(msg, cat, &refs, None);
        self.push_js(
            webview,
            &json!({
                "type": "log_append",
                "entry": entry,
            }),
        );
    }

    fn show_toast(&self, webview: &WebView, message: &str, force: bool) {
        if !force && !self.window_visible {
            return;
        }
        self.push_js(
            webview,
            &json!({
                "type": "toast",
                "message": message,
            }),
        );
    }

    fn save_cfg(&mut self, webview: &WebView) {
        if let Err(e) = save_config(&self.cfg, None) {
            self.append_log(
                webview,
                &format!("[ОШИБКА] Не удалось сохранить настройки: {}", e),
                Some("error"),
            );
            self.show_toast(webview, "Ошибка сохранения настроек", true);
        }
    }

    fn start_engine(&mut self, webview: &WebView, window: &tao::window::Window) {
        if self.cfg.mode == "online" && !self.cfg.has_online_server() {
            self.last_error_text = "Профиль сервера не настроен.".to_string();
            self.state = "error".to_string();
            self.push_state_sync(webview, window);
            self.push_js(webview, &json!({ "type": "open_servers" }));
            return;
        }
        if !is_windows_admin() {
            self.last_error_text = "Для запуска WinDivert нужны права администратора.".to_string();
            self.state = "error".to_string();
            self.append_log(
                webview,
                "[ОШИБКА] Для запуска WinDivert требуется запуск от имени администратора.",
                Some("error"),
            );
            self.push_state_sync(webview, window);
            self.show_toast(webview, "Нужны права администратора", true);
            return;
        }
        if self.stop_in_flight {
            self.pending_start = true;
            if self.state != "reconnecting" {
                self.state = "connecting".to_string();
            }
            self.push_state_sync(webview, window);
            return;
        }

        self.engine_gen += 1;
        let gen = self.engine_gen;
        self.pending_start = false;
        self.last_error_text.clear();
        self.last_latency_ms = None;
        self.started_at = None;
        self.traffic_sampler.reset();
        if self.state != "reconnecting" {
            self.state = "connecting".to_string();
        }
        self.active_mode = self.cfg.mode.clone();
        let prof = self.cfg.active_profile().clone();
        self.running_profile_id = if self.cfg.mode == "online" {
            Some(prof.id.clone())
        } else {
            None
        };
        self.running_profile_name = if self.cfg.mode == "online" {
            prof.name.clone()
        } else {
            "Локально".to_string()
        };
        self.push_state_sync(webview, window);

        let ecfg = self.cfg.to_engine_config();
        let log_msg = if ecfg.mode == "online" {
            format!("Подключение | Онлайн ({})", prof.name)
        } else {
            "Подключение | Локальный".to_string()
        };
        self.append_log(webview, &log_msg, Some("info"));

        let proxy_log = self.proxy.clone();
        let log_cb = Arc::new(move |m: String| {
            let _ = proxy_log.send_event(UserEvent::EngineLog(gen, m));
        });

        match BrasletEngine::new(ecfg, log_cb) {
            Ok(eng) => {
                let eng = Arc::new(eng);
                self.engine = Some(eng.clone());
                let p_ready = self.proxy.clone();
                let p_err = self.proxy.clone();
                let mode_snap = self.active_mode.clone();
                eng.start_background(
                    move || {
                        let _ = p_ready.send_event(UserEvent::EngineReady(gen, mode_snap.clone()));
                    },
                    move |err| {
                        let _ = p_err.send_event(UserEvent::EngineError(gen, err));
                    },
                );
            }
            Err(e) => {
                self.state = "error".to_string();
                self.last_error_text = e.clone();
                self.append_log(webview, &format!("[ОШИБКА] {}", e), Some("error"));
                self.push_state_sync(webview, window);
                self.show_toast(webview, &format!("Ошибка: {}", e), true);
            }
        }
    }

    fn stop_engine(
        &mut self,
        blocking: bool,
        and_start: bool,
        webview: &WebView,
        window: &tao::window::Window,
    ) {
        self.engine_gen += 1;
        let eng = self.engine.take();
        self.pending_start = and_start;
        self.started_at = None;
        self.last_latency_ms = None;
        self.running_profile_id = None;
        self.running_profile_name.clear();

        if !and_start {
            self.state = "off".to_string();
            self.traffic_sampler.reset();
            self.push_state_sync(webview, window);
        }

        let Some(eng) = eng else {
            if !self.stop_in_flight && self.pending_start {
                self.pending_start = false;
                self.start_engine(webview, window);
            }
            return;
        };

        if blocking {
            eng.stop();
            self.stop_in_flight = false;
            if self.pending_start {
                self.pending_start = false;
                self.start_engine(webview, window);
            }
            return;
        }

        self.stop_gen += 1;
        let sgen = self.stop_gen;
        self.stop_in_flight = true;
        let proxy = self.proxy.clone();
        std::thread::Builder::new()
            .name("engine-stop".to_string())
            .spawn(move || {
                eng.stop();
                let _ = proxy.send_event(UserEvent::StopDone(sgen));
            })
            .ok();
    }

    fn toggle_connection(&mut self, webview: &WebView, window: &tao::window::Window) {
        if self.state == "off" || self.state == "error" {
            self.start_engine(webview, window);
        } else {
            let was_connecting = self.state == "connecting" || self.state == "reconnecting";
            self.stop_engine(false, false, webview, window);
            if self.cfg.notify_disconnect {
                self.show_toast(
                    webview,
                    if was_connecting {
                        "Подключение отменено"
                    } else {
                        "Отключено"
                    },
                    false,
                );
            }
        }
    }

    fn reconnect_current(&mut self, webview: &WebView, window: &tao::window::Window) {
        self.state = "reconnecting".to_string();
        self.push_state_sync(webview, window);
        self.stop_engine(false, true, webview, window);
    }

    fn select_mode(&mut self, mode: &str, webview: &WebView, window: &tao::window::Window) {
        let norm = if mode == "online" { "online" } else { "local" };
        if self.cfg.mode == norm {
            return;
        }
        self.cfg.mode = norm.to_string();
        self.save_cfg(webview);
        self.push_state_sync(webview, window);
        if self.cfg.notify_mode_change {
            self.show_toast(
                webview,
                if norm == "online" {
                    "Режим: Онлайн"
                } else {
                    "Режим: Локальный"
                },
                false,
            );
        }
        if matches!(
            self.state.as_str(),
            "connected" | "connecting" | "reconnecting"
        ) {
            if norm == "online" && !self.cfg.has_online_server() {
                self.stop_engine(false, false, webview, window);
                self.push_js(webview, &json!({ "type": "open_servers" }));
                return;
            }
            self.reconnect_current(webview, window);
        }
    }

    fn check_updates_async(&mut self, manual: bool, webview: &WebView) {
        if self.update_check_in_flight {
            if manual {
                self.show_toast(webview, "Проверка обновлений уже выполняется", true);
            }
            return;
        }
        self.update_check_in_flight = true;
        if manual {
            self.show_toast(webview, "Проверяю обновления...", true);
        }
        let proxy = self.proxy.clone();
        let include_beta = self.cfg.beta_updates;
        std::thread::Builder::new()
            .name("upd-check".to_string())
            .spawn(move || {
                let res = check_for_update_detailed(APP_VERSION, 8, include_beta);
                let _ = proxy.send_event(UserEvent::UpdateChecked(res, manual));
            })
            .ok();
    }

    fn restore_window(&mut self, webview: &WebView, window: &tao::window::Window) {
        self.window_visible = true;
        window.set_minimized(false);
        window.set_visible(true);
        window.set_focus();
        self.push_state_sync(webview, window);
    }
}

fn handle_ipc(raw: &str, st: &mut AppState, webview: &WebView, window: &tao::window::Window) {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    let Some(cmd) = val.get("cmd").and_then(|v| v.as_str()) else {
        return;
    };

    match cmd {
        "init" => {
            if !st.config_load_error.is_empty() {
                let err_msg = st.config_load_error.clone();
                st.append_log(webview, &format!("[ОШИБКА] {}", err_msg), Some("error"));
                st.show_toast(webview, "Ошибка чтения settings.json", true);
            }
            st.push_state_sync(webview, window);
            st.push_js(
                webview,
                &json!({
                    "type": "logs_sync",
                    "entries": st.log_store.all_entries(),
                }),
            );
        }
        "toggle_connection" => st.toggle_connection(webview, window),
        "reconnect_now" => st.reconnect_current(webview, window),
        "select_mode" => {
            let m = val.get("mode").and_then(|v| v.as_str()).unwrap_or("local");
            st.select_mode(m, webview, window);
        }
        "set_theme" => {
            let th = val.get("theme").and_then(|v| v.as_str()).unwrap_or("dark");
            st.cfg.theme = if th == "light" {
                "light".to_string()
            } else {
                "dark".to_string()
            };
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
        }
        "update_ring" => {
            if let Some(c) = val.get("ring_color").and_then(|v| v.as_str()) {
                st.cfg.ring_color = c.to_string();
            }
            if let Some(w) = val.get("ring_width").and_then(|v| v.as_u64()) {
                st.cfg.ring_width = w.clamp(1, 6) as u8;
            }
            if let Some(p) = val.get("ring_period_s").and_then(|v| v.as_u64()) {
                st.cfg.ring_period_s = p.clamp(10, 100) as u16;
                st.phase_ctrl.set_period(st.cfg.ring_period_s as f64, None);
            }
            if let Some(a) = val.get("ring_animate").and_then(|v| v.as_bool()) {
                st.cfg.ring_animate = a;
            }
            if let Some(g) = val.get("ring_glow").and_then(|v| v.as_bool()) {
                st.cfg.ring_glow = g;
            }
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
        }
        "update_display" => {
            if let Some(want_auto) = val.get("autostart").and_then(|v| v.as_bool()) {
                #[cfg(windows)]
                {
                    if want_auto && !is_windows_admin() {
                        st.show_toast(
                            webview,
                            "Для автозапуска без UAC запусти от администратора",
                            true,
                        );
                        st.push_state_sync(webview, window);
                        return;
                    }
                    let res = if want_auto {
                        enable_autostart(TASK_NAME)
                    } else {
                        disable_autostart(TASK_NAME)
                    };
                    if let Err(err) = res {
                        let short_err: String = err.chars().take(55).collect();
                        st.show_toast(
                            webview,
                            &format!("Ошибка автозапуска: {}", short_err),
                            true,
                        );
                        st.push_state_sync(webview, window);
                        return;
                    }
                    st.show_toast(
                        webview,
                        if want_auto {
                            "Автозапуск с Windows включен (в трей без UAC)"
                        } else {
                            "Автозапуск с Windows отключен"
                        },
                        false,
                    );
                }
                st.cfg.autostart = want_auto;
                st.save_cfg(webview);
                st.push_state_sync(webview, window);
                return;
            }
            if let Some(th) = val.get("theme").and_then(|v| v.as_str()) {
                st.cfg.theme = if th == "light" {
                    "light".to_string()
                } else {
                    "dark".to_string()
                };
            }
            if let Some(v) = val.get("show_timer").and_then(|v| v.as_bool()) {
                st.cfg.show_timer = v;
            }
            if let Some(v) = val.get("show_metrics").and_then(|v| v.as_bool()) {
                st.cfg.show_metrics = v;
            }
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
        }
        "update_notifications" => {
            if let Some(v) = val.get("notify_connect").and_then(|v| v.as_bool()) {
                st.cfg.notify_connect = v;
            }
            if let Some(v) = val.get("notify_disconnect").and_then(|v| v.as_bool()) {
                st.cfg.notify_disconnect = v;
            }
            if let Some(v) = val.get("notify_mode_change").and_then(|v| v.as_bool()) {
                st.cfg.notify_mode_change = v;
            }
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
        }
        "update_about" => {
            if let Some(v) = val.get("debug_mode").and_then(|v| v.as_bool()) {
                st.cfg.debug_mode = v;
            }
            if let Some(v) = val.get("beta_updates").and_then(|v| v.as_bool()) {
                st.cfg.beta_updates = v;
                if !v {
                    if st.pending_update.as_ref().map(|u| u.is_prerelease).unwrap_or(false) {
                        st.pending_update = None;
                    }
                }
            }
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
        }
        "update_evo_flags" => {
            if let Some(v) = val.get("dns_ignition_enabled").and_then(|v| v.as_bool()) {
                st.cfg.dns_ignition_enabled = v;
            }
            if let Some(v) = val.get("cf_geo_sticky_enabled").and_then(|v| v.as_bool()) {
                st.cfg.cf_geo_sticky_enabled = v;
            }
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
        }
        "test_toast" => {
            st.show_toast(webview, "Проверка | QUIC-Браслет", true);
        }
        "check_updates" => {
            let manual = val.get("manual").and_then(|v| v.as_bool()).unwrap_or(true);
            st.check_updates_async(manual, webview);
        }
        "run_diagnostics" => {
            if st.diag_in_flight {
                return;
            }
            st.diag_in_flight = true;
            st.push_state_sync(webview, window);
            let snap = st.engine.as_ref().map(|e| e.get_stats());
            let ctx = DiagContext {
                app_version: APP_VERSION.to_string(),
                is_connected: st.state == "connected",
                active_mode: st.active_mode.clone(),
                is_admin: is_windows_admin(),
                evo_recipes_count: st.cfg.evo_recipes.len(),
                local_splits: snap.as_ref().map(|s| s.local_tcp_splits).unwrap_or(0),
                stall_breaks: snap.as_ref().map(|s| s.stall_breaks).unwrap_or(0),
                dns_ignition_used: snap.as_ref().map(|s| s.dns_ignition_used).unwrap_or(0),
            };
            let proxy = st.proxy.clone();
            std::thread::Builder::new()
                .name("diag-run".to_string())
                .spawn(move || {
                    let rep = run_diagnostics(ctx);
                    let _ = proxy.send_event(UserEvent::DiagDone(rep));
                })
                .ok();
        }
        "install_update" => {
            let Some(info) = st.pending_update.clone() else {
                return;
            };
            let proxy = st.proxy.clone();
            std::thread::Builder::new()
                .name("upd-dl".to_string())
                .spawn(move || {
                    let proxy_prog = proxy.clone();
                    let res = download_update_zip(&info, None, |got, tot| {
                        let _ = proxy_prog.send_event(UserEvent::UpdateProgress(got, tot));
                    });
                    let _ = proxy.send_event(UserEvent::UpdateDownloadDone(res));
                })
                .ok();
        }
        "copy_text" => {
            let text = val.get("text").and_then(|v| v.as_str()).unwrap_or("");
            if !text.is_empty() {
                write_clipboard_text(text);
                if let Some(t) = val.get("toast").and_then(|v| v.as_str()) {
                    st.show_toast(webview, t, true);
                }
            }
        }
        "read_clipboard_for_new_profile" => {
            let txt = read_clipboard_text();
            st.push_js(
                webview,
                &json!({ "type": "clipboard_text", "text": txt, "only_if_uri": true }),
            );
        }
        "read_clipboard_into_editor" => {
            let txt = read_clipboard_text();
            st.push_js(
                webview,
                &json!({ "type": "clipboard_text", "text": txt, "only_if_uri": false }),
            );
        }
        "import_uri_clipboard" => {
            let clip = read_clipboard_text();
            if clip.trim().is_empty() {
                st.push_js(
                    webview,
                    &json!({
                        "type": "probe_result",
                        "ok": false,
                        "message": "Буфер обмена пуст. Скопируй ссылку quicbraslet:// или нажми +."
                    }),
                );
                return;
            }
            match parse_profile_uri(&clip) {
                Ok(mut prof) => {
                    if let Some(existing) = st.cfg.profiles.iter().find(|p| {
                        !p.builtin && p.eu_endpoint.eq_ignore_ascii_case(&prof.eu_endpoint)
                    }) {
                        prof.id = existing.id.clone();
                    }
                    let pname = prof.name.clone();
                    let pid = prof.id.clone();
                    if st.cfg.upsert_profile(prof).is_ok() {
                        st.cfg.select_profile(&pid);
                        st.save_cfg(webview);
                        st.push_state_sync(webview, window);
                        st.show_toast(webview, &format!("Сервер «{}» добавлен", pname), true);
                    }
                }
                Err(e) => {
                    st.push_js(
                        webview,
                        &json!({ "type": "probe_result", "ok": false, "message": e }),
                    );
                }
            }
        }
        "select_profile" => {
            let pid = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let force_reconn = val
                .get("force_reconnect")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if st
                .cfg
                .get_profile(pid)
                .is_some_and(|p| p.is_valid())
            {
                if force_reconn
                    && st.state == "connected"
                    && st.active_mode == "online"
                    && st.running_profile_id.as_deref() != Some(pid)
                {
                    st.prev_working_profile_id = st.running_profile_id.clone();
                    st.cfg.select_profile(pid);
                    st.save_cfg(webview);
                    st.reconnect_current(webview, window);
                } else {
                    st.cfg.select_profile(pid);
                    let pname = st.cfg.active_profile().name.clone();
                    st.save_cfg(webview);
                    st.show_toast(webview, &format!("Выбран профиль «{}»", pname), false);
                    st.push_state_sync(webview, window);
                }
            }
        }
        "save_profile" => {
            let edit_id = val.get("id").and_then(|v| v.as_str());
            let raw_uri = val.get("uri").and_then(|v| v.as_str()).unwrap_or("").trim();
            let raw_name = val.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();

            let mut err_uri = String::new();
            let mut err_name = String::new();

            let existing = edit_id.and_then(|id| st.cfg.get_profile(id)).cloned();
            let base: Option<ServerProfile> = if !raw_uri.is_empty() {
                match parse_profile_uri(raw_uri) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        err_uri = e;
                        None
                    }
                }
            } else if let Some(ref ex) = existing {
                Some(ex.clone())
            } else {
                err_uri = "Вставь ссылку-подписку вида quicbraslet://v1?...".to_string();
                None
            };

            let final_name = if !raw_name.is_empty() {
                raw_name.to_string()
            } else if let Some(ref b) = base {
                b.name.clone()
            } else {
                String::new()
            };

            if final_name.is_empty() {
                err_name = "Укажи название профиля.".to_string();
            } else if final_name.chars().count() > 40 {
                err_name = "Максимум 40 символов.".to_string();
            } else if final_name.to_lowercase() == "встроенный eu" {
                err_name = "Имя «Встроенный EU» зарезервировано.".to_string();
            } else if st.cfg.profiles.iter().any(|p| {
                Some(p.id.as_str()) != edit_id
                    && p.name.trim().to_lowercase() == final_name.to_lowercase()
            }) {
                err_name = "Профиль с таким названием уже есть.".to_string();
            }

            if !err_uri.is_empty() || !err_name.is_empty() || base.is_none() {
                st.push_js(
                    webview,
                    &json!({
                        "type": "profile_validation_error",
                        "err_uri": err_uri,
                        "err_name": err_name,
                    }),
                );
                return;
            }

            let b = base.unwrap();
            let eff_tls = b.effective_use_tls();
            let new_prof = if let Some(ref ex) = existing {
                ServerProfile {
                    id: ex.id.clone(),
                    name: final_name.clone(),
                    eu_endpoint: b.eu_endpoint,
                    msk_endpoint: b.msk_endpoint,
                    token: b.token,
                    use_tls: eff_tls,
                    server_spki_pin: b.server_spki_pin,
                    builtin: false,
                    route_all_apps: if !raw_uri.is_empty() {
                        b.route_all_apps
                    } else {
                        ex.route_all_apps
                    },
                    enable_chatgpt: ex.enable_chatgpt,
                    enable_claude: ex.enable_claude,
                    enable_instagram: ex.enable_instagram,
                    enable_telegram: ex.enable_telegram,
                    enable_discord_tcp: ex.enable_discord_tcp,
                    enable_books_forums: ex.enable_books_forums,
                    enable_supercell: ex.enable_supercell,
                    extra_tcp_domains: ex.extra_tcp_domains.clone(),
                    extra_apps: ex.extra_apps.clone(),
                }
            } else {
                ServerProfile {
                    name: final_name.clone(),
                    ..b
                }
            };

            let was_active = st.state == "connected"
                && st.active_mode == "online"
                && st.running_profile_id.as_deref() == Some(new_prof.id.as_str());
            let net_changed = existing.as_ref().is_some_and(|old| {
                old.eu_endpoint != new_prof.eu_endpoint
                    || old.msk_endpoint != new_prof.msk_endpoint
                    || old.token != new_prof.token
                    || old.use_tls != new_prof.use_tls
                    || old.server_spki_pin != new_prof.server_spki_pin
            });

            if st.cfg.upsert_profile(new_prof).is_ok() {
                if was_active && !net_changed {
                    st.running_profile_name = final_name.clone();
                }
                st.save_cfg(webview);
                st.show_toast(webview, &format!("Профиль «{}» сохранен", final_name), false);
                st.push_state_sync(webview, window);
                st.push_js(
                    webview,
                    &json!({
                        "type": "profile_saved_done",
                        "name": final_name,
                        "ask_reconnect": was_active && net_changed,
                    }),
                );
            }
        }
        "delete_profile" => {
            let pid = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let was_running = st.state == "connected"
                && st.active_mode == "online"
                && st.running_profile_id.as_deref() == Some(pid);
            if st.cfg.delete_profile(pid, BUILTIN_EU_PROFILE_ID) {
                st.save_cfg(webview);
                st.show_toast(webview, "Профиль удален", false);
                st.push_state_sync(webview, window);
                st.push_js(
                    webview,
                    &json!({
                        "type": "profile_deleted_done",
                        "ask_reconnect": was_running,
                    }),
                );
            }
        }
        "probe_cancel" => {
            st.probe_req_id += 1;
            if let Some(ref c) = st.probe_cancel {
                c.store(true, Ordering::Relaxed);
            }
            st.probe_cancel = None;
        }
        "probe_profile" => {
            let uri_raw = val.get("uri").and_then(|v| v.as_str()).unwrap_or("").trim();
            let pid = val.get("id").and_then(|v| v.as_str());
            let prof_opt = if !uri_raw.is_empty() {
                parse_profile_uri(uri_raw).ok()
            } else {
                pid.and_then(|id| st.cfg.get_profile(id)).cloned()
            };
            let Some(prof) = prof_opt else {
                st.push_js(
                    webview,
                    &json!({
                        "type": "probe_result",
                        "ok": false,
                        "message": "Укажи корректный профиль или ссылку quicbraslet://"
                    }),
                );
                return;
            };
            let Some((host, port)) = parse_endpoint(&prof.eu_endpoint, 8443) else {
                st.push_js(
                    webview,
                    &json!({
                        "type": "probe_result",
                        "ok": false,
                        "message": "Неверный формат адреса сервера."
                    }),
                );
                return;
            };

            if let Some(ref c) = st.probe_cancel {
                c.store(true, Ordering::Relaxed);
            }
            st.probe_req_id += 1;
            let req_id = st.probe_req_id;
            let cancel = Arc::new(AtomicBool::new(false));
            st.probe_cancel = Some(cancel.clone());

            let tok = prof.token.trim().to_string();
            let use_tls = prof.effective_use_tls();
            let pins = prof.effective_spki_pins();
            let proxy = st.proxy.clone();

            std::thread::Builder::new()
                .name("probe-srv".to_string())
                .spawn(move || {
                    let res = test_helper_connection_detailed(
                        &host,
                        port,
                        &tok,
                        use_tls,
                        5000,
                        &pins,
                        Some(cancel),
                    );
                    let _ = proxy.send_event(UserEvent::ProbeDone(req_id, res));
                })
                .ok();
        }
        "get_profile_qr" => {
            let pid = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(prof) = st.cfg.get_profile(pid) {
                match build_profile_uri(prof) {
                    Ok(uri) => match encode_qr_svg(&uri, 220) {
                        Ok(svg) => {
                            st.push_js(
                                webview,
                                &json!({
                                    "type": "qr_ready",
                                    "name": prof.name,
                                    "uri": uri,
                                    "svg": svg,
                                }),
                            );
                        }
                        Err(e) => st.show_toast(webview, &e, true),
                    },
                    Err(e) => st.show_toast(webview, &e, true),
                }
            }
        }
        "save_services" => {
            let Some(patch_obj) = val.get("patch") else {
                return;
            };
            let route_all = patch_obj
                .get("route_all_apps")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let extra_raw = patch_obj
                .get("extra_tcp_domains_raw")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let (valid_doms, invalid_doms) = normalize_custom_domains(extra_raw);
            if !route_all && !invalid_doms.is_empty() {
                let preview = invalid_doms
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                st.push_js(
                    webview,
                    &json!({
                        "type": "services_error",
                        "message": format!("Некорректные домены: {}", preview),
                    }),
                );
                return;
            }
            let extra_apps = patch_obj.get("extra_apps").and_then(|v| v.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            });
            let patch = ServicesPatch {
                route_all_apps: Some(route_all),
                enable_chatgpt: patch_obj.get("enable_chatgpt").and_then(|v| v.as_bool()),
                enable_claude: patch_obj.get("enable_claude").and_then(|v| v.as_bool()),
                enable_instagram: patch_obj.get("enable_instagram").and_then(|v| v.as_bool()),
                enable_telegram: patch_obj.get("enable_telegram").and_then(|v| v.as_bool()),
                enable_discord_tcp: patch_obj.get("enable_discord_tcp").and_then(|v| v.as_bool()),
                enable_books_forums: patch_obj.get("enable_books_forums").and_then(|v| v.as_bool()),
                enable_supercell: patch_obj.get("enable_supercell").and_then(|v| v.as_bool()),
                extra_tcp_domains: if invalid_doms.is_empty() {
                    Some(valid_doms)
                } else {
                    None
                },
                extra_apps,
            };
            if !st.cfg.update_active_profile_services(&patch) {
                st.show_toast(
                    webview,
                    "Настройки встроенного сервера нельзя изменить",
                    true,
                );
                return;
            }
            let pname = st.cfg.active_profile().name.clone();
            st.save_cfg(webview);
            st.show_toast(
                webview,
                &format!("Настройки профиля «{}» сохранены", pname),
                false,
            );
            st.push_state_sync(webview, window);
            st.push_js(
                webview,
                &json!({
                    "type": "services_saved_done",
                    "ask_reconnect": st.state == "connected" && st.active_mode == "online",
                }),
            );
        }
        "ring_paused" => {
            let paused = val.get("paused").and_then(|v| v.as_bool()).unwrap_or(false);
            if paused {
                st.phase_ctrl.pause(None);
            } else {
                st.phase_ctrl.resume(None);
            }
        }
        "clear_logs" => {
            st.log_store.clear();
        }
        "copy_logs" => {
            let cat = val.get("category").and_then(|v| v.as_str()).unwrap_or("all");
            let q = val.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let txt = st.log_store.format_plain_text(cat, q);
            write_clipboard_text(&txt);
            let lines = if txt.is_empty() { 0 } else { txt.lines().count() };
            st.show_toast(webview, &format!("Скопировано строк: {}", lines), true);
        }
        "list_running_apps" => {
            let proxy = st.proxy.clone();
            std::thread::Builder::new()
                .name("list-running-apps".to_string())
                .spawn(move || {
                    let apps = quic_braslet::net::process_picker::list_running_apps();
                    let _ = proxy.send_event(UserEvent::RunningAppsDone(apps));
                })
                .ok();
        }
        "pick_exe_file" => {
            let proxy = st.proxy.clone();
            std::thread::Builder::new()
                .name("pick-exe-file".to_string())
                .spawn(move || {
                    let res = quic_braslet::net::process_picker::pick_exe_file();
                    let _ = proxy.send_event(UserEvent::ExePicked(res));
                })
                .ok();
        }
        "evo_check_conflicts" => {
            let proxy = st.proxy.clone();
            std::thread::Builder::new()
                .name("evo-conflicts".to_string())
                .spawn(move || {
                    let c = check_conflicts();
                    let _ = proxy.send_event(UserEvent::ConflictsDone(c));
                })
                .ok();
        }
        "evo_probe_dns" => {
            let proxy = st.proxy.clone();
            std::thread::Builder::new()
                .name("evo-dns-probe".to_string())
                .spawn(move || {
                    let res = probe_resolvers();
                    let _ = proxy.send_event(UserEvent::DnsProbeDone(res));
                })
                .ok();
        }
        "evo_cancel" => {
            let fam = val
                .get("family")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| st.evo_family.clone());
            if let Some(cancelled_res) = cancel_active_evo(&mut st.evo_req_id, &mut st.evo_cancel, &fam) {
                st.append_log(webview, "[EVO] Автоподбор отменен пользователем.", Some("warn"));
                st.push_js(
                    webview,
                    &json!({ "type": "evo_done", "result": cancelled_res }),
                );
            }
        }
        "evo_run" => {
            let fam = val.get("family").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            if let Some(ref c) = st.evo_cancel {
                c.store(true, Ordering::Relaxed);
            }
            st.evo_req_id += 1;
            st.evo_family = fam.clone();
            let req_id = st.evo_req_id;
            let cancel = Arc::new(AtomicBool::new(false));
            st.evo_cancel = Some(cancel.clone());
            let exclusions = st.engine.as_ref().map(|e| e.port_exclusions());
            let proxy = st.proxy.clone();

            if let Err(err) = std::thread::Builder::new()
                .name("evo-discovery".to_string())
                .spawn(move || {
                    let p_prog = proxy.clone();
                    let res = run_evo_discovery(&fam, exclusions, cancel, move |line| {
                        let _ = p_prog.send_event(UserEvent::EvoProgress(req_id, line));
                    });
                    let _ = proxy.send_event(UserEvent::EvoDone(req_id, res));
                })
            {
                st.evo_cancel = None;
                st.append_log(webview, &format!("[EVO] {err}"), Some("warn"));
                st.push_js(webview, &json!({"type":"evo_done","result":{
                    "family":st.evo_family,"status":"LOCAL_ERROR","best_code":"",
                    "verified_2_of_2":false,"score":0,"ms":0,"candidates":[],"conflicts":[]
                }}));
            }
        }
        "evo_save_recipe" => {
            let Some((fam, _, _)) = val.get("family").and_then(|v| v.as_str()).and_then(family_target) else {
                st.show_toast(webview, "Неизвестное семейство Evo", true);
                return;
            };
            let code = val.get("code").and_then(|v| v.as_str()).unwrap_or("").trim();
            match parse_evo_code(code) {
                Ok(g) => {
                    let canon = g.code();
                    st.cfg.evo_recipes.insert(fam.to_string(), canon.clone());
                    if let Some(ref eng) = st.engine {
                        eng.update_evo_recipe(fam, &canon);
                    }
                    st.save_cfg(webview);
                    st.push_state_sync(webview, window);
                    st.show_toast(webview, &format!("Рецепт {} сохранен", fam), true);
                }
                Err(e) => {
                    st.show_toast(webview, &format!("Неверный рецепт: {}", e), true);
                }
            }
        }
        "evo_clear_recipe" => {
            let Some((fam, _, _)) = val.get("family").and_then(|v| v.as_str()).and_then(family_target) else {
                st.show_toast(webview, "Неизвестное семейство Evo", true);
                return;
            };
            st.cfg.evo_recipes.remove(fam);
            let suffix = format!(":{}", fam);
            st.cfg.evo_recipes.retain(|k, _| !k.ends_with(&suffix));
            if let Some(ref eng) = st.engine {
                eng.update_evo_recipe(fam, "");
            }
            st.save_cfg(webview);
            st.push_state_sync(webview, window);
            st.show_toast(webview, &format!("Рецепт {} сброшен", fam), true);
        }
        _ => {}
    }
}

fn cancel_active_evo(
    evo_req_id: &mut u64,
    evo_cancel: &mut Option<Arc<AtomicBool>>,
    family: &str,
) -> Option<EvoResult> {
    *evo_req_id += 1;
    let was_running = if let Some(c) = evo_cancel.take() {
        c.store(true, Ordering::Relaxed);
        true
    } else {
        false
    };
    if !was_running {
        return None;
    }
    Some(EvoResult {
        family: family.to_string(),
        status: "CANCELLED".to_string(),
        best_code: String::new(),
        score: 0.0,
        verified_2_of_2: false,
        ms: 0,
        candidates: Vec::new(),
        conflicts: Vec::new(),
    })
}

fn serve_embedded_asset(path: &str) -> Response<Cow<'static, [u8]>> {
    let clean = path.trim_start_matches('/');
    let (mime, body): (&str, &[u8]) = match clean {
        "" | "index.html" => ("text/html; charset=utf-8", UI_INDEX_HTML.as_bytes()),
        "styles.css" => ("text/css; charset=utf-8", UI_STYLES_CSS.as_bytes()),
        "app.js" => (
            "application/javascript; charset=utf-8",
            UI_APP_JS.as_bytes(),
        ),
        _ => ("text/plain; charset=utf-8", b"Not Found"),
    };
    let status = if mime.starts_with("text/plain") { 404 } else { 200 };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, mime)
        .body(Cow::Borrowed(body))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"" as &[u8])))
}

fn parse_dotted_version(name: &str) -> Option<Vec<u32>> {
    let mut parts = Vec::new();
    for seg in name.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u32>().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

fn find_webview2_in_roots(roots: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    let mut best: Option<(Vec<u32>, std::path::PathBuf)> = None;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        if root.join("msedgewebview2.exe").is_file() && best.is_none() {
            best = Some((Vec::new(), root.clone()));
        }
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if !path.is_dir() || !path.join("msedgewebview2.exe").is_file() {
                continue;
            }
            let fname = ent.file_name();
            let Some(ver) = parse_dotted_version(&fname.to_string_lossy()) else {
                continue;
            };
            let is_newer = match &best {
                None => true,
                Some((cur_ver, _)) => ver > *cur_ver,
            };
            if is_newer {
                best = Some((ver, path));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn find_installed_webview2_dir() -> Option<std::path::PathBuf> {
    let mut roots = Vec::new();
    for env_key in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(env_key) {
            let p = std::path::PathBuf::from(base);
            roots.push(p.join("Microsoft").join("EdgeWebView").join("Application"));
        }
    }
    if let Some(found) = find_webview2_in_roots(&roots) {
        return Some(found);
    }
    let mut edge_roots = Vec::new();
    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = std::env::var_os(env_key) {
            let p = std::path::PathBuf::from(base);
            edge_roots.push(p.join("Microsoft").join("Edge").join("Application"));
        }
    }
    find_webview2_in_roots(&edge_roots)
}

#[cfg(windows)]
fn show_startup_error_box(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let text_w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_startup_error_box(_title: &str, _text: &str) {}

pub fn run(autostart_launch: bool) -> i32 {
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    {
        let p_tray = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |ev| {
            let _ = p_tray.send_event(UserEvent::Tray(ev));
        }));
        let p_menu = proxy.clone();
        MenuEvent::set_event_handler(Some(move |ev| {
            let _ = p_menu.send_event(UserEvent::Menu(ev));
        }));
    }

    let mut st = AppState::new(proxy.clone(), autostart_launch);

    let window = WindowBuilder::new()
        .with_title("QUIC-Браслет")
        .with_inner_size(LogicalSize::new(394.0, 520.0))
        .with_min_inner_size(LogicalSize::new(360.0, 480.0))
        .with_visible(!autostart_launch || st.tray.is_none())
        .with_window_icon(make_window_icon("off").ok())
        .build(&event_loop)
        .expect("window");

    set_windows_titlebar_dark(&window, st.cfg.theme != "light");

    let udf_dir = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("QuicBraslet")
        .join("WebView2");
    let _ = std::fs::create_dir_all(&udf_dir);
    let mut web_ctx = WebContext::new(Some(udf_dir));

    let build_wv = |ctx: &mut WebContext| {
        let ipc_proxy = proxy.clone();
        WebViewBuilder::with_web_context(ctx)
            .with_custom_protocol("qb".to_string(), |_id, req| {
                let path = req.uri().path();
                serve_embedded_asset(path)
            })
            .with_url("http://qb.app/index.html")
            .with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(UserEvent::Ipc(req.into_body()));
            })
            .build(&window)
    };

    let webview = match build_wv(&mut web_ctx) {
        Ok(wv) => wv,
        Err(first_err) => {
            let mut retry_res = Err(first_err);
            if std::env::var_os("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER").is_none() {
                if let Some(dir) = find_installed_webview2_dir() {
                    std::env::set_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", &dir);
                    retry_res = build_wv(&mut web_ctx);
                }
            }
            match retry_res {
                Ok(wv) => wv,
                Err(err) => {
                    show_startup_error_box(
                        "QUIC-Браслет - ошибка запуска WebView2",
                        &format!(
                            "Не удалось запустить встроенный интерфейс (Microsoft Edge WebView2 Runtime).\n\nУстановите Microsoft Edge WebView2 Runtime и перезапустите приложение.\n\nДетали: {}",
                            err
                        ),
                    );
                    return 1;
                }
            }
        }
    };

    // 1-second telemetry ticker thread
    {
        let p_tick = proxy.clone();
        std::thread::Builder::new()
            .name("ui-telemetry".to_string())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                if p_tick.send_event(UserEvent::TelemetryTick).is_err() {
                    break;
                }
            })
            .ok();
    }

    // Silent update check 2.5s after launch
    {
        let p_upd = proxy.clone();
        let include_beta = st.cfg.beta_updates;
        std::thread::Builder::new()
            .name("upd-startup".to_string())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(2500));
                let res = check_for_update_detailed(APP_VERSION, 8, include_beta);
                let _ = p_upd.send_event(UserEvent::UpdateChecked(res, false));
            })
            .ok();
    }

    if autostart_launch && is_windows_admin() {
        st.start_engine(&webview, &window);
    }

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if st.quitting || st.state == "off" || st.tray.is_none() {
                    st.quitting = true;
                    st.stop_engine(true, false, &webview, &window);
                    st.tray.take();
                    *control_flow = ControlFlow::Exit;
                } else {
                    st.window_visible = false;
                    window.set_visible(false);
                }
            }
            Event::WindowEvent {
                event: WindowEvent::Focused(_),
                ..
            } => {
                st.sync_tray_and_window(&window);
            }
            Event::UserEvent(ue) => match ue {
                UserEvent::Ipc(raw) => handle_ipc(&raw, &mut st, &webview, &window),
                UserEvent::Tray(ev) => match ev {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        st.restore_window(&webview, &window);
                    }
                    _ => {}
                },
                UserEvent::Menu(ev) => match ev.id.as_ref() {
                    MENU_ID_OPEN => st.restore_window(&webview, &window),
                    MENU_ID_TOGGLE => st.toggle_connection(&webview, &window),
                    MENU_ID_LOCAL => st.select_mode("local", &webview, &window),
                    MENU_ID_ONLINE => st.select_mode("online", &webview, &window),
                    MENU_ID_UPDATES => {
                        st.restore_window(&webview, &window);
                        st.check_updates_async(true, &webview);
                    }
                    MENU_ID_QUIT => {
                        st.quitting = true;
                        st.stop_engine(true, false, &webview, &window);
                        st.tray.take();
                        *control_flow = ControlFlow::Exit;
                    }
                    _ => {}
                },
                UserEvent::EngineLog(gen, msg) => {
                    if gen == st.engine_gen {
                        st.append_log(&webview, &msg, None);
                    }
                }
                UserEvent::EngineReady(gen, mode) => {
                    if gen != st.engine_gen {
                        return;
                    }
                    st.state = "connected".to_string();
                    st.active_mode = mode.clone();
                    st.started_at = Some(Instant::now());
                    if mode == "online" {
                        st.prev_working_profile_id = st.running_profile_id.clone();
                    }
                    let ready_msg = if mode == "online" {
                        "Подключено | Онлайн".to_string()
                    } else {
                        "Подключено | Локальный".to_string()
                    };
                    st.append_log(&webview, &ready_msg, Some("success"));
                    if st.cfg.notify_connect {
                        let target = if st.running_profile_name.is_empty() {
                            "Локально".to_string()
                        } else {
                            st.running_profile_name.clone()
                        };
                        st.show_toast(&webview, &format!("Подключено | {}", target), false);
                    }
                    st.push_state_sync(&webview, &window);
                }
                UserEvent::EngineError(gen, err) => {
                    if gen != st.engine_gen {
                        return;
                    }
                    let prev_prof_id = st.prev_working_profile_id.clone();
                    let failed_prof_id = st.running_profile_id.clone();
                    st.engine = None;
                    st.state = "error".to_string();
                    st.started_at = None;
                    st.last_latency_ms = None;
                    st.running_profile_id = None;
                    st.last_error_text = err.clone();
                    st.append_log(&webview, &format!("[ОШИБКА] {}", err), Some("error"));
                    st.push_state_sync(&webview, &window);

                    if st.cfg.mode == "online" {
                        if let (Some(prev_id), Some(fail_id)) = (prev_prof_id, failed_prof_id) {
                            if prev_id != fail_id && st.cfg.get_profile(&prev_id).is_some() {
                                st.cfg.select_profile(&prev_id);
                                st.save_cfg(&webview);
                                let prev_name = st.cfg.active_profile().name.clone();
                                st.push_state_sync(&webview, &window);
                                st.push_js(
                                    &webview,
                                    &json!({
                                        "type": "rollback_offer",
                                        "err": err,
                                        "prev_name": prev_name,
                                    }),
                                );
                                return;
                            }
                        }
                    }
                    let short: String = err.chars().take(70).collect();
                    st.show_toast(&webview, &format!("Ошибка: {}", short), true);
                }
                UserEvent::StopDone(sgen) => {
                    if sgen != st.stop_gen {
                        return;
                    }
                    st.stop_in_flight = false;
                    if st.pending_start {
                        st.pending_start = false;
                        st.start_engine(&webview, &window);
                    }
                }
                UserEvent::TelemetryTick => {
                    if st.state == "connected" {
                        if let Some(ref eng) = st.engine {
                            let est = eng.get_stats();
                            st.last_latency_ms = est.latency_ms;
                            st.traffic_sampler.record(
                                est.rx_bytes,
                                est.tx_bytes,
                                est.latency_ms,
                                None,
                            );
                            st.sync_tray_and_window(&window);
                            if st.window_visible {
                                st.push_js(
                                    &webview,
                                    &json!({
                                        "type": "telemetry",
                                        "conn": st.conn_json(),
                                    }),
                                );
                            }
                        }
                    }
                }
                UserEvent::UpdateChecked(res, manual) => {
                    st.update_check_in_flight = false;
                    match res.status.as_str() {
                        "available" => {
                            if let Some(info) = res.info {
                                st.pending_update = Some(info.clone());
                                st.push_state_sync(&webview, &window);
                                if manual {
                                    st.push_js(
                                        &webview,
                                        &json!({ "type": "confirm_update", "info": info }),
                                    );
                                }
                            }
                        }
                        "error" => {
                            if manual {
                                let short: String = res.error.chars().take(50).collect();
                                st.show_toast(
                                    &webview,
                                    &format!("Ошибка проверки: {}", short),
                                    true,
                                );
                            }
                        }
                        _ => {
                            if manual {
                                st.show_toast(
                                    &webview,
                                    &format!("Актуальная версия v{}", APP_VERSION),
                                    true,
                                );
                            }
                        }
                    }
                }
                UserEvent::UpdateProgress(got, tot) => {
                    st.push_js(
                        &webview,
                        &json!({
                            "type": "update_progress",
                            "got": got,
                            "total": tot,
                        }),
                    );
                }
                UserEvent::UpdateDownloadDone(res) => match res {
                    Ok(zip_path) => {
                        st.stop_engine(true, false, &webview, &window);
                        match stage_and_launch_windows_updater(&zip_path) {
                            Ok(_) => {
                                st.quitting = true;
                                st.tray.take();
                                *control_flow = ControlFlow::Exit;
                            }
                            Err(e) => {
                                st.push_js(
                                    &webview,
                                    &json!({ "type": "update_error", "message": e }),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        st.push_js(
                            &webview,
                            &json!({ "type": "update_error", "message": e }),
                        );
                    }
                },
                UserEvent::DiagDone(rep) => {
                    st.diag_in_flight = false;
                    st.diag_report = Some(rep);
                    st.push_state_sync(&webview, &window);
                }
                UserEvent::ProbeDone(req_id, res) => {
                    if req_id != st.probe_req_id {
                        return;
                    }
                    st.probe_cancel = None;
                    st.push_js(
                        &webview,
                        &json!({
                            "type": "probe_result",
                            "ok": res.ok,
                            "category": res.category,
                            "message": res.message,
                        }),
                    );
                }
                UserEvent::EvoProgress(req_id, line) => {
                    if req_id == st.evo_req_id {
                        st.append_log(&webview, &line, None);
                        st.push_js(
                            &webview,
                            &json!({ "type": "evo_progress", "line": line }),
                        );
                    }
                }
                UserEvent::EvoDone(req_id, res) => {
                    if req_id != st.evo_req_id {
                        return;
                    }
                    st.evo_cancel = None;
                    if res.can_auto_save() {
                        st.cfg
                            .evo_recipes
                            .insert(res.family.clone(), res.best_code.clone());
                        if let Some(ref eng) = st.engine {
                            eng.update_evo_recipe(&res.family, &res.best_code);
                        }
                        st.save_cfg(&webview);
                        st.push_state_sync(&webview, &window);
                        st.show_toast(
                            &webview,
                            &format!("Рецепт {} сохранен ({})", res.family, res.best_code),
                            true,
                        );
                    }
                    st.push_js(
                        &webview,
                        &json!({ "type": "evo_done", "result": res }),
                    );
                }
                UserEvent::DnsProbeDone(results) => {
                    st.push_js(
                        &webview,
                        &json!({ "type": "dns_probe_done", "results": results }),
                    );
                }
                UserEvent::ConflictsDone(conflicts) => {
                    st.push_js(
                        &webview,
                        &json!({ "type": "conflicts_done", "conflicts": conflicts }),
                    );
                }
                UserEvent::RunningAppsDone(apps) => {
                    st.push_js(
                        &webview,
                        &json!({ "type": "running_apps_done", "apps": apps }),
                    );
                }
                UserEvent::ExePicked(res) => {
                    if let Some((exe, path, icon)) = res {
                        st.push_js(
                            &webview,
                            &json!({ "type": "exe_picked", "exe": exe, "path": path, "icon": icon }),
                        );
                    }
                }
            },
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_emoji(s: &str) -> bool {
        s.chars().any(|c| {
            let cp = c as u32;
            (0x1F300..=0x1FAFF).contains(&cp)
                || (0x2600..=0x27BF).contains(&cp)
                || cp == 0xFE0F
        })
    }

    #[test]
    fn test_evo_cancel_resets_state_and_emits_cancelled_result() {
        let mut req_id = 5u64;
        let flag = Arc::new(AtomicBool::new(false));
        let mut cancel_slot = Some(flag.clone());

        let res = cancel_active_evo(&mut req_id, &mut cancel_slot, "youtube")
            .expect("must emit cancelled result when active");
        assert_eq!(req_id, 6);
        assert!(flag.load(Ordering::Relaxed));
        assert!(cancel_slot.is_none());
        assert_eq!(res.family, "youtube");
        assert_eq!(res.status, "CANCELLED");
        assert!(!res.verified_2_of_2);

        // Idempotent second cancel when nothing is running
        assert!(cancel_active_evo(&mut req_id, &mut cancel_slot, "youtube").is_none());

        // UI JS must also reset state.evo.running on evo_cancel
        assert!(UI_APP_JS.contains("state.evo.running = false;"));
        assert!(UI_APP_JS.contains("cmd: \"evo_cancel\""));
    }

    #[test]
    fn test_embedded_ui_assets_zero_emoji_and_zero_em_dash() {
        for (name, content) in [
            ("index.html", UI_INDEX_HTML),
            ("styles.css", UI_STYLES_CSS),
            ("app.js", UI_APP_JS),
            ("config.rs", include_str!("config.rs")),
            ("dpapi.rs", include_str!("dpapi.rs")),
            ("qr.rs", include_str!("qr.rs")),
            ("updater.rs", include_str!("updater.rs")),
            ("autostart.rs", include_str!("autostart.rs")),
            ("ui_state.rs", include_str!("ui_state.rs")),
            ("tray.rs", include_str!("tray.rs")),
        ] {
            assert!(!content.is_empty(), "{} must not be empty", name);
            assert!(!has_emoji(content), "{} must contain zero emoji", name);
            assert!(
                !content.contains('\u{2014}'),
                "{} must contain zero em-dash",
                name
            );
        }
    }

    #[test]
    fn test_find_webview2_in_roots_picks_highest_valid_version() {
        let base = std::env::temp_dir().join(format!(
            "qb_wv2_test_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let r1 = base.join("r1");
        let r2 = base.join("r2");
        let v_old = r1.join("99.0.1000.1");
        let v_new = r1.join("159.0.4402.55");
        let v_no_exe = r1.join("999.0.0.1");
        let v_mid = r2.join("158.0.4370.61");
        let v_junk = r1.join("SetupMetrics");
        for d in [&v_old, &v_new, &v_no_exe, &v_mid, &v_junk] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(v_old.join("msedgewebview2.exe"), b"MZ").unwrap();
        std::fs::write(v_new.join("msedgewebview2.exe"), b"MZ").unwrap();
        std::fs::write(v_mid.join("msedgewebview2.exe"), b"MZ").unwrap();

        let found = find_webview2_in_roots(&[r1.clone(), r2.clone()]);
        assert_eq!(found, Some(v_new));
        assert_eq!(find_webview2_in_roots(&[base.join("missing")]), None);

        let _ = std::fs::remove_dir_all(&base);
    }
}
