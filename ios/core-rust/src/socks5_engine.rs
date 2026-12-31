//! Low-memory RFC 1928 SOCKS5 TCP + UDP engine for iOS `NEPacketTunnelProvider`.
//!
//! - Virtual DNS (`198.18.0.2:53` and any UDP/TCP port 53): SecureDNS (DoT/DoH + EU helper fallback),
//!   clean direct resolution for `.ru`/`.xn--p1ai`/`.su`/LAN, spoofed IP rejection.
//! - TCP (`443`, `80`, and all ports in `route_all_apps`): SNI/HTTP Host + GREASE ECH (`0xFE0D`)
//!   detection, SSRF/NAT64 protection (`is_public_unicast_ip`), `AutonomousFlowBrain` v3.2 neural
//!   critic + Thompson Sampling, SPKI-pinned TLS EU Bridge (`TCP_BRIDGE`), and local TLS ClientHello
//!   split bypass with automatic pre-commit fallback to EU Bridge.
//! - UDP (`443` QUIC drop for bridged/blocked hosts; direct `IP_BOUND_IF` relay for other UDP).

use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

use crate::ios_socket::{connect_outbound_tcp, create_outbound_udp, outbound_iface};
use crate::net::autonomous_brain::{
    is_shared_ech_outer_name, AutonomousFlowBrain, CompletedFlowSample, FlowTermination,
    RouteChoice, TelemetryKey,
};
use crate::net::protocol::{
    build_dns_a_multi_response, build_dns_empty_noerror, build_dns_servfail, extract_http_host,
    has_ech_extension, parse_dns_question, parse_dns_response_info, split_http_first_chunk,
    transform_client_hello_split,
};
use crate::net::relay_client::{
    open_helper_tcp_bridge_async_typed_with_mark, pipe_full_duplex_with_dpi_outcome_with_config,
    read_tls_client_hello_and_sni_with_timeout, ClientHelloReadStatus, DpiPipeConfig,
    HelperStream, PipeDpiOutcome, TokenRelayClient,
};
use crate::net::secure_dns::SecureDnsResolver;
use crate::net::types::{
    default_public_ai_domains, domain_matches, is_local_infra_or_direct, is_public_unicast_ip,
    is_public_unicast_ipv4, is_ru_excluded, is_tcp_bridge_domain, is_telegram_dc_ip,
    parse_endpoint, redact_secrets, write_all_flush_timeout, PortExclusions,
    DEFAULT_TCP_BRIDGE_SUFFIXES, GEO_FORCE_RELAY_ONLY_SUFFIXES, GOOGLE_SEARCH_BYPASS_SKIP,
    PRE_PIPE_WRITE_TIMEOUT, PUBLIC_EU_ENDPOINT, PUBLIC_EU_SPKI_PINS, PUBLIC_QUIC_TOKEN,
};

const TELEGRAM_BRIDGE_SUFFIXES: &[&str] = &[
    "telegram.org",
    "t.me",
    "telegram.me",
    "tdesktop.com",
    "telegra.ph",
    "telesco.pe",
    "cdn-telegram.org",
    "telegram-cdn.org",
    "fragment.com",
];

const SUPERCELL_GAME_PORT: u16 = 9339;
const SUPERCELL_BRIDGE_SUFFIXES: &[&str] = &[
    "brawlstarsgame.com",
    "brawlstars.com",
    "supercell.com",
    "supercell.net",
    "supercellid.com",
    "supercellcdn.com",
    "supercellgames.com",
    "clashroyaleapp.com",
    "clashroyale.com",
    "clashofclans.com",
    "clash.com",
    "boombeach.com",
    "haydaygame.com",
    "hayday.com",
    "squadbusters.com",
    "sc-static.net",
];

const MAX_CONCURRENT_CONNS: usize = 320;
const MAX_LOG_LINES: usize = 200;
const DNS_LRU_CAP: usize = 512;
const VIRTUAL_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const DIRECT_PUBLIC_DNS_SERVERS: &[&str] = &["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"];
const HELPER_BRIDGE_ALLOWED_PORTS: &[u16] = &[80, 443, 2053, 2083, 2087, 2096, 8443, 9339];
const APPLE_DIRECT_INFRA_SUFFIXES: &[&str] = &["push.apple.com"];
const UDP_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const HELPER_OPEN_TIMEOUT: Duration = Duration::from_secs(7);

fn default_mode() -> String {
    "online".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IosCoreConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub helper_endpoint: String,
    #[serde(default)]
    pub helper_token: String,
    #[serde(default)]
    pub helper_spki_pin: String,
    #[serde(default = "default_true")]
    pub helper_use_tls: bool,
    #[serde(default)]
    pub msk_endpoint: String,
    #[serde(default)]
    pub msk_spki_pin: String,
    #[serde(default)]
    pub route_all_apps: bool,
    #[serde(default)]
    pub extra_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_telegram: bool,
    #[serde(default = "default_true")]
    pub enable_tg_cf_relays: bool,
    #[serde(default)]
    pub socks_username: String,
    #[serde(default)]
    pub socks_password: String,
    #[serde(default)]
    pub status_port: u16,
    #[serde(default)]
    pub status_token: String,
    #[serde(default)]
    pub system_dns: Vec<String>,
    #[serde(default)]
    pub debug_mode: bool,
    #[cfg(test)]
    #[serde(skip)]
    pub allow_loopback_target_for_test: bool,
    #[cfg(test)]
    #[serde(skip)]
    pub override_direct_connect_for_test: Option<SocketAddr>,
    #[cfg(test)]
    #[serde(skip)]
    pub override_direct_dns_for_test: Option<SocketAddr>,
}

impl Default for IosCoreConfig {
    fn default() -> Self {
        Self {
            mode: "local".to_string(),
            helper_endpoint: String::new(),
            helper_token: String::new(),
            helper_spki_pin: String::new(),
            helper_use_tls: true,
            msk_endpoint: String::new(),
            msk_spki_pin: String::new(),
            route_all_apps: false,
            extra_domains: Vec::new(),
            enable_telegram: true,
            enable_tg_cf_relays: true,
            socks_username: String::new(),
            socks_password: String::new(),
            status_port: 0,
            status_token: String::new(),
            system_dns: Vec::new(),
            debug_mode: false,
            #[cfg(test)]
            allow_loopback_target_for_test: false,
            #[cfg(test)]
            override_direct_connect_for_test: None,
            #[cfg(test)]
            override_direct_dns_for_test: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ResolvedHelperEndpoint {
    host: String,
    port: u16,
    spki_pins: Vec<String>,
    use_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreStatusSnapshot {
    pub running: bool,
    pub mode: String,
    pub socks_port: u16,
    pub outbound_ifindex: u32,
    pub active_conns: u64,
    pub total_conns: u64,
    pub bridge_conns: u64,
    pub local_bypass_conns: u64,
    pub direct_conns: u64,
    pub dns_queries: u64,
    pub quic_dropped: u64,
    pub brain_model_sha: String,
    pub brain_model_loaded: bool,
    pub brain_flows: u64,
    pub brain_auto_bridge_hosts: usize,
    pub helper_connected: bool,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub logs: Vec<String>,
}

pub struct LogRing {
    lines: Mutex<VecDeque<String>>,
    throttle: Mutex<HashMap<String, Instant>>,
    extra_secrets: Vec<String>,
}

impl LogRing {
    pub fn new(extra_secrets: Vec<String>) -> Self {
        Self {
            lines: Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)),
            throttle: Mutex::new(HashMap::new()),
            extra_secrets,
        }
    }

    pub fn push(&self, raw: &str) {
        let refs: Vec<&str> = self.extra_secrets.iter().map(String::as_str).collect();
        let clean = redact_secrets(raw, &refs);
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        let line = format!("[{:02}:{:02}:{:02}] {}", h, m, s, clean);
        let mut guard = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    pub fn push_throttled(&self, key: &str, raw: &str, min_gap: Duration) {
        let now = Instant::now();
        {
            let mut map = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = map.get(key) {
                if now.duration_since(*prev) < min_gap {
                    return;
                }
            }
            if map.len() > 256 {
                map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
            }
            map.insert(key.to_string(), now);
        }
        self.push(raw);
    }

    pub fn clear(&self) {
        let mut guard = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
        let mut map = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
    }

    pub fn snapshot(&self) -> Vec<String> {
        let guard = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    }
}

pub struct Socks5Engine {
    cfg: IosCoreConfig,
    is_online: bool,
    is_public_helper: bool,
    public_ai_domains: Vec<String>,
    primary_helper: Option<ResolvedHelperEndpoint>,
    msk_helper: Option<ResolvedHelperEndpoint>,
    helper_token: String,
    route_all_apps: bool,
    extra_domains: Vec<String>,
    direct_dns_servers: Vec<SocketAddr>,
    relay_client: Mutex<Option<Arc<TokenRelayClient>>>,
    secure_dns: Arc<SecureDnsResolver>,
    brain: Mutex<AutonomousFlowBrain>,
    ip_to_host: Mutex<LruCache<IpAddr, String>>,
    conn_sem: Arc<Semaphore>,
    socks_port: u16,
    running: AtomicBool,
    active_conns: AtomicU64,
    total_conns: AtomicU64,
    bridge_conns: AtomicU64,
    local_bypass_conns: AtomicU64,
    direct_conns: AtomicU64,
    dns_queries: AtomicU64,
    quic_dropped: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    helper_ok_seen: AtomicBool,
    logs: Arc<LogRing>,
    shutdown_tx: watch::Sender<bool>,
}

fn normalize_spki_pin(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped: String = trimmed
        .chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if stripped.is_empty() {
        "INVALID_SPKI_PIN".to_string()
    } else {
        stripped
    }
}

fn is_valid_spki_pin(pin: &str) -> bool {
    pin.len() == 64 && pin.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_forbidden_dns_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Never allow loopback, virtual tunnel DNS, or filtered upstream DNS prefixes
    (o[0] == 77 && o[1] == 88 && o[2] == 8)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] == 127
        || o[0] == 0
}

fn now_unix_s() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn is_ru_or_local_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    is_ru_excluded(&h) || is_local_infra_or_direct(&h)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl Socks5Engine {
    pub async fn start(cfg: IosCoreConfig) -> Result<(Arc<Self>, u16), String> {
        crate::ensure_crypto_provider();

        let mode_norm = if cfg.mode.eq_ignore_ascii_case("online") {
            "online".to_string()
        } else {
            "local".to_string()
        };
        let is_online = mode_norm == "online";

        let mut helper_ep_str = cfg.helper_endpoint.trim().to_string();
        let mut helper_tok = cfg.helper_token.trim().to_string();
        let mut helper_pin = normalize_spki_pin(&cfg.helper_spki_pin);
        let mut helper_tls = cfg.helper_use_tls;

        if is_online && helper_ep_str.is_empty() && helper_tok.is_empty() {
            helper_ep_str = PUBLIC_EU_ENDPOINT.to_string();
            helper_tok = PUBLIC_QUIC_TOKEN.to_string();
            helper_tls = true;
        }

        let pub_ep = parse_endpoint(PUBLIC_EU_ENDPOINT, 8443);
        let parsed_eu = if helper_ep_str.is_empty() {
            None
        } else {
            let parsed = parse_endpoint(&helper_ep_str, 8443)
                .ok_or_else(|| "Некорректный адрес EU-сервера".to_string())?;
            Some(parsed)
        };

        let is_public_helper = parsed_eu.is_some()
            && parsed_eu == pub_ep
            && helper_tok == PUBLIC_QUIC_TOKEN;

        if is_online {
            if parsed_eu.is_none() {
                return Err("Для онлайн-режима требуется адрес EU-сервера".to_string());
            }
            if helper_tok.len() < 8
                || helper_tok
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err("Некорректный токен сервера (минимум 8 символов без пробелов)".to_string());
            }
            if !helper_pin.is_empty() && !is_valid_spki_pin(&helper_pin) {
                return Err("Некорректный SPKI-пин EU-сервера (требуется 64 hex-символа)".to_string());
            }
        }

        let primary_helper = parsed_eu.map(|(host, port)| {
            let pins = if is_public_helper {
                PUBLIC_EU_SPKI_PINS.iter().map(|s| (*s).to_string()).collect()
            } else if !helper_pin.is_empty() {
                vec![helper_pin.clone()]
            } else {
                Vec::new()
            };
            let use_tls = if is_public_helper || !pins.is_empty() {
                true
            } else {
                helper_tls
            };
            ResolvedHelperEndpoint {
                host,
                port,
                spki_pins: pins,
                use_tls,
            }
        });

        let msk_pin = normalize_spki_pin(&cfg.msk_spki_pin);
        if !msk_pin.is_empty() && !is_valid_spki_pin(&msk_pin) {
            return Err("Некорректный SPKI-пин MSK-сервера (требуется 64 hex-символа)".to_string());
        }
        let msk_helper = if !cfg.msk_endpoint.trim().is_empty() && !is_public_helper {
            let (mhost, mport) = parse_endpoint(cfg.msk_endpoint.trim(), 8443)
                .ok_or_else(|| "Некорректный адрес резервного MSK-сервера".to_string())?;
            let pins = if !msk_pin.is_empty() {
                vec![msk_pin]
            } else if mhost.parse::<IpAddr>().is_ok() {
                primary_helper
                    .as_ref()
                    .map(|p| p.spki_pins.clone())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let use_tls = if !pins.is_empty() { true } else { helper_tls };
            Some(ResolvedHelperEndpoint {
                host: mhost,
                port: mport,
                spki_pins: pins,
                use_tls,
            })
        } else {
            None
        };

        let mut direct_dns_servers = Vec::new();
        #[cfg(test)]
        if let Some(ov) = cfg.override_direct_dns_for_test {
            direct_dns_servers.push(ov);
        }
        for raw in &cfg.system_dns {
            if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
                if !is_forbidden_dns_ip(ip) {
                    let sa = SocketAddr::new(IpAddr::V4(ip), 53);
                    if !direct_dns_servers.contains(&sa) {
                        direct_dns_servers.push(sa);
                    }
                }
            }
        }
        for raw in DIRECT_PUBLIC_DNS_SERVERS {
            if let Ok(sa) = raw.parse::<SocketAddr>() {
                if !direct_dns_servers.contains(&sa) {
                    direct_dns_servers.push(sa);
                }
            }
        }

        let mut secrets = Vec::new();
        if !helper_tok.is_empty() && helper_tok != PUBLIC_QUIC_TOKEN {
            secrets.push(helper_tok.clone());
        }
        if !cfg.socks_password.is_empty() {
            secrets.push(cfg.socks_password.clone());
        }
        if !cfg.status_token.is_empty() {
            secrets.push(cfg.status_token.clone());
        }
        let logs = Arc::new(LogRing::new(secrets));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Ошибка запуска локального SOCKS5: {}", e))?;
        let socks_port = listener
            .local_addr()
            .map_err(|e| format!("Ошибка получения порта SOCKS5: {}", e))?
            .port();

        let route_all_apps = is_online && !is_public_helper && cfg.route_all_apps;
        let extra_domains: Vec<String> = if is_public_helper {
            Vec::new()
        } else {
            cfg.extra_domains
                .iter()
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect()
        };

        let brain = AutonomousFlowBrain::new_embedded();
        let brain_sha = brain.model_sha256_short();
        let brain_loaded = brain.model_loaded();
        let secure_dns = Arc::new(SecureDnsResolver::new(PortExclusions::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut normalized_cfg = cfg;
        normalized_cfg.mode = mode_norm;
        if !helper_pin.is_empty() {
            normalized_cfg.helper_spki_pin = std::mem::take(&mut helper_pin);
        }

        let engine = Arc::new(Self {
            cfg: normalized_cfg,
            is_online,
            is_public_helper,
            public_ai_domains: default_public_ai_domains(),
            primary_helper,
            msk_helper,
            helper_token: helper_tok,
            route_all_apps,
            extra_domains,
            direct_dns_servers,
            relay_client: Mutex::new(None),
            secure_dns,
            brain: Mutex::new(brain),
            ip_to_host: Mutex::new(LruCache::new(NonZeroUsize::new(DNS_LRU_CAP).unwrap())),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
            socks_port,
            running: AtomicBool::new(true),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            bridge_conns: AtomicU64::new(0),
            local_bypass_conns: AtomicU64::new(0),
            direct_conns: AtomicU64::new(0),
            dns_queries: AtomicU64::new(0),
            quic_dropped: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            helper_ok_seen: AtomicBool::new(false),
            logs,
            shutdown_tx,
        });

        engine.logs.push(&format!(
            "Ядро QuicBraslet iOS запущено: режим={}, SOCKS5=127.0.0.1:{}, модель={}, ifindex={}",
            engine.cfg.mode,
            socks_port,
            if brain_loaded {
                brain_sha.as_str()
            } else {
                "нет"
            },
            outbound_iface()
        ));

        // Optional persistent relay control channel for DNS fallback in Online mode
        if engine.is_online {
            #[cfg(test)]
            let spawn_ctrl_relay = !engine.cfg.allow_loopback_target_for_test;
            #[cfg(not(test))]
            let spawn_ctrl_relay = true;
            if spawn_ctrl_relay {
                if let Some(primary) = engine.primary_helper.clone() {
                    let eng_bg = engine.clone();
                    let tok = engine.helper_token.clone();
                    let log_ring = engine.logs.clone();
                    tokio::task::spawn_blocking(move || {
                        let log_cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |m| {
                            log_ring.push(&m);
                        });
                        match TokenRelayClient::connect_pinned(
                            "EU",
                            &primary.host,
                            primary.port,
                            None,
                            &tok,
                            primary.use_tls,
                            HELPER_OPEN_TIMEOUT,
                            &primary.spki_pins,
                            true,
                            Some(log_cb),
                            None,
                        ) {
                            Ok(relay) => {
                                eng_bg.helper_ok_seen.store(true, Ordering::Relaxed);
                                eng_bg.logs.push(&format!(
                                    "[EU] Контрольный канал подключен: {}:{}",
                                    primary.host, primary.port
                                ));
                                *eng_bg.relay_client.lock().unwrap_or_else(|e| e.into_inner()) =
                                    Some(relay);
                            }
                            Err(err) => {
                                eng_bg.logs.push(&format!(
                                    "[EU] Ошибка контрольного канала: {}",
                                    err
                                ));
                            }
                        }
                    });
                }
            }
        }

        let eng_accept = engine.clone();
        let sd_socks = shutdown_rx.clone();
        tokio::spawn(async move {
            eng_accept.accept_loop(listener, sd_socks).await;
        });

        // Authenticated loopback HTTP status endpoint (127.0.0.1:<status_port>) so iOS app
        // reliably receives live stats and logs even under KSign wildcard provisioning profiles.
        if engine.cfg.status_port > 0 && engine.cfg.status_token.len() >= 16 {
            if let Ok(status_listener) = bind_loopback_reuse(engine.cfg.status_port) {
                let eng_status = engine.clone();
                let sd_status = shutdown_rx;
                tokio::spawn(async move {
                    eng_status.accept_status_http_loop(status_listener, sd_status).await;
                });
            }
        }

        Ok((engine, socks_port))
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(relay) = self
            .relay_client
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            relay.close();
        }
        self.logs.push("Ядро QuicBraslet iOS остановлено.");
    }

    pub fn clear_logs(&self) {
        self.logs.clear();
    }

    pub fn status_snapshot(&self) -> CoreStatusSnapshot {
        let now_s = now_unix_s();
        let (brain_sha, brain_stats) = {
            let b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
            (b.model_sha256_short(), b.stats_snapshot(now_s))
        };
        let relay_connected = self
            .relay_client
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|r| r.is_connected());
        CoreStatusSnapshot {
            running: self.running.load(Ordering::Acquire),
            mode: self.cfg.mode.clone(),
            socks_port: self.socks_port,
            outbound_ifindex: outbound_iface(),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            bridge_conns: self.bridge_conns.load(Ordering::Relaxed),
            local_bypass_conns: self.local_bypass_conns.load(Ordering::Relaxed),
            direct_conns: self.direct_conns.load(Ordering::Relaxed),
            dns_queries: self.dns_queries.load(Ordering::Relaxed),
            quic_dropped: self.quic_dropped.load(Ordering::Relaxed),
            brain_model_sha: brain_sha,
            brain_model_loaded: brain_stats.model_loaded,
            brain_flows: brain_stats.flows_evaluated,
            brain_auto_bridge_hosts: brain_stats.active_bridged_hosts,
            helper_connected: relay_connected || self.helper_ok_seen.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            logs: self.logs.snapshot(),
        }
    }

    fn is_target_ip_allowed(&self, ip: IpAddr) -> bool {
        #[cfg(test)]
        {
            is_public_unicast_ip(ip) || (self.cfg.allow_loopback_target_for_test && ip.is_loopback())
        }
        #[cfg(not(test))]
        {
            is_public_unicast_ip(ip)
        }
    }

    fn cache_ip_host(&self, ip: IpAddr, host: &str) {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        let mut cache = self.ip_to_host.lock().unwrap_or_else(|e| e.into_inner());
        cache.put(ip, clean);
    }

    fn lookup_cached_host(&self, ip: IpAddr) -> Option<String> {
        let mut cache = self.ip_to_host.lock().unwrap_or_else(|e| e.into_inner());
        cache.get(&ip).cloned()
    }

    fn bridge_allowed_for_host_and_port(&self, host: &str, port: u16) -> bool {
        if !self.is_online || self.primary_helper.is_none() {
            return false;
        }
        if !HELPER_BRIDGE_ALLOWED_PORTS.contains(&port) {
            return false;
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !h.is_empty() && domain_matches(&h, APPLE_DIRECT_INFRA_SUFFIXES) {
            return false;
        }
        if !self.is_public_helper {
            return true;
        }
        if h.is_empty() {
            return false;
        }
        self.public_ai_domains.iter().any(|suffix| {
            let s = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
            !s.is_empty() && (h == s || h.ends_with(&format!(".{}", s)))
        })
    }

    fn is_explicit_bridge_host(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || is_ru_or_local_host(&h) || domain_matches(&h, APPLE_DIRECT_INFRA_SUFFIXES) {
            return false;
        }
        if self.is_public_helper {
            return self.bridge_allowed_for_host_and_port(&h, 443);
        }
        if self.route_all_apps {
            return true;
        }
        if !self.extra_domains.is_empty() && is_tcp_bridge_domain(&h, &self.extra_domains, None) {
            return true;
        }
        domain_matches(&h, DEFAULT_TCP_BRIDGE_SUFFIXES)
            || domain_matches(&h, GEO_FORCE_RELAY_ONLY_SUFFIXES)
            || domain_matches(&h, SUPERCELL_BRIDGE_SUFFIXES)
            || (self.cfg.enable_telegram && domain_matches(&h, TELEGRAM_BRIDGE_SUFFIXES))
    }

    fn is_google_search_skip_host(host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        !h.is_empty() && domain_matches(&h, GOOGLE_SEARCH_BYPASS_SKIP)
    }

    fn should_drop_quic(&self, dst_ip: IpAddr, host_opt: Option<&str>) -> bool {
        if self.cfg.enable_telegram && is_telegram_dc_ip(dst_ip) {
            return true;
        }
        if let Some(host) = host_opt {
            if is_ru_or_local_host(host) {
                return false;
            }
            if self.is_online && self.is_explicit_bridge_host(host) {
                return true;
            }
            if self.route_all_apps {
                return true;
            }
            let pref = {
                let b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
                b.posterior_bridge_preference(host, now_unix_s())
            };
            if pref > 0.55 {
                return true;
            }
            // Drop QUIC for non-RU hosts so Safari/YouTube/apps use TCP+TLS bypass cleanly
            return true;
        }
        // Unknown IP on UDP:443 in route_all_apps -> drop QUIC so TCP+TLS goes through EU bridge
        self.route_all_apps
    }

    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let permit = match self.conn_sem.clone().try_acquire_owned() {
                                Ok(p) => p,
                                Err(_) => {
                                    drop(stream);
                                    continue;
                                }
                            };
                            let eng = self.clone();
                            let sd = shutdown_rx.clone();
                            tokio::spawn(async move {
                                eng.active_conns.fetch_add(1, Ordering::Relaxed);
                                eng.total_conns.fetch_add(1, Ordering::Relaxed);
                                eng.clone().handle_socks5_client(stream, sd).await;
                                eng.active_conns.fetch_sub(1, Ordering::Relaxed);
                                drop(permit);
                            });
                        }
                        Err(_) => {
                            if !self.running.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    }

    async fn handle_socks5_client(
        self: Arc<Self>,
        mut cli: TcpStream,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        // 1. RFC 1928 Greeting
        let mut hdr = [0u8; 2];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut hdr))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return;
        }
        if hdr[0] != 0x05 {
            return;
        }
        let nmethods = hdr[1] as usize;
        if nmethods == 0 {
            return;
        }
        let mut methods = vec![0u8; nmethods];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut methods))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return;
        }

        let require_auth = !self.cfg.socks_username.is_empty() && !self.cfg.socks_password.is_empty();
        if require_auth {
            if !methods.contains(&0x02) {
                let _ = cli.write_all(&[0x05, 0xFF]).await;
                return;
            }
            if cli.write_all(&[0x05, 0x02]).await.is_err() {
                return;
            }
            if !self.verify_rfc1929_auth(&mut cli).await {
                return;
            }
        } else if methods.contains(&0x00) {
            if cli.write_all(&[0x05, 0x00]).await.is_err() {
                return;
            }
        } else {
            let _ = cli.write_all(&[0x05, 0xFF]).await;
            return;
        }

        // 2. RFC 1928 Request
        let mut req_hdr = [0u8; 4];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut req_hdr))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return;
        }
        if req_hdr[0] != 0x05 || req_hdr[2] != 0x00 {
            let _ = send_socks5_reply(&mut cli, 0x01, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            return;
        }
        let cmd = req_hdr[1];
        let atyp = req_hdr[3];
        let Some((target, dst_port)) = read_socks5_target(&mut cli, atyp).await else {
            let _ = send_socks5_reply(&mut cli, 0x08, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            return;
        };

        match cmd {
            0x01 => self.handle_tcp_connect(cli, target, dst_port).await,
            0x03 => self.handle_udp_associate(cli, shutdown_rx).await,
            _ => {
                let _ =
                    send_socks5_reply(&mut cli, 0x07, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            }
        }
    }

    async fn verify_rfc1929_auth(&self, cli: &mut TcpStream) -> bool {
        let mut v_ulen = [0u8; 2];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut v_ulen))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return false;
        }
        if v_ulen[0] != 0x01 {
            let _ = cli.write_all(&[0x01, 0x01]).await;
            return false;
        }
        let mut user = vec![0u8; v_ulen[1] as usize];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut user))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return false;
        }
        let mut plen = [0u8; 1];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut plen))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return false;
        }
        let mut pass = vec![0u8; plen[0] as usize];
        if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut pass))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return false;
        }
        let ok = constant_time_eq(&user, self.cfg.socks_username.as_bytes())
            && constant_time_eq(&pass, self.cfg.socks_password.as_bytes());
        if ok {
            cli.write_all(&[0x01, 0x00]).await.is_ok()
        } else {
            let _ = cli.write_all(&[0x01, 0x01]).await;
            false
        }
    }

    async fn handle_tcp_connect(self: Arc<Self>, mut cli: TcpStream, target: SocksTarget, port: u16) {
        if port == 0 {
            let _ = send_socks5_reply(&mut cli, 0x02, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            return;
        }

        // Virtual or remote TCP:53 DNS
        let is_virtual_dns = matches!(target, SocksTarget::Ip(IpAddr::V4(v4)) if v4 == VIRTUAL_DNS_IPV4);
        if port == 53 || is_virtual_dns {
            if is_virtual_dns || matches!(target, SocksTarget::Ip(ip) if self.is_target_ip_allowed(ip)) {
                if send_socks5_reply(&mut cli, 0x00, SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await
                    .is_err()
                {
                    return;
                }
                self.handle_tcp_dns_stream(cli).await;
            } else {
                let _ =
                    send_socks5_reply(&mut cli, 0x02, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            }
            return;
        }

        // SSRF / non-public IP check up-front for IP literals
        let (dst_ip_opt, socks_domain_opt) = match target {
            SocksTarget::Ip(ip) => {
                if !self.is_target_ip_allowed(ip) {
                    let _ = send_socks5_reply(&mut cli, 0x02, SocketAddr::from(([0, 0, 0, 0], 0)))
                        .await;
                    return;
                }
                (Some(ip), None)
            }
            SocksTarget::Domain(dom) => {
                let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if clean.is_empty() || clean.len() > 253 {
                    let _ = send_socks5_reply(&mut cli, 0x02, SocketAddr::from(([0, 0, 0, 0], 0)))
                        .await;
                    return;
                }
                if let Ok(ip) = clean.parse::<IpAddr>() {
                    if !self.is_target_ip_allowed(ip) {
                        let _ =
                            send_socks5_reply(&mut cli, 0x02, SocketAddr::from(([0, 0, 0, 0], 0)))
                                .await;
                        return;
                    }
                    (Some(ip), None)
                } else {
                    (None, Some(clean))
                }
            }
        };

        // Acknowledge SOCKS5 CONNECT so client sends ClientHello / HTTP request immediately
        if send_socks5_reply(&mut cli, 0x00, SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .is_err()
        {
            return;
        }

        let personal_bridge_available =
            self.is_online && !self.is_public_helper && self.primary_helper.is_some();

        // Fast path for Supercell game protocol (Brawl Stars, Clash of Clans, Clash Royale) on TCP:9339:
        // Supercell uses binary Pepper/NaCl (no TLS SNI) and geo-blocks Russian IPs, so on a personal
        // EU server we immediately bridge TCP:9339 by real target IP/host with zero ClientHello peek delay.
        if port == SUPERCELL_GAME_PORT && personal_bridge_available {
            let sc_target = dst_ip_opt
                .map(|ip| ip.to_string())
                .or_else(|| socks_domain_opt.clone())
                .unwrap_or_default();
            if !sc_target.is_empty() {
                let sc_key = match dst_ip_opt {
                    Some(IpAddr::V4(v4)) => TelemetryKey::from_raw_ipv4(v4).brain_key().into_owned(),
                    _ => sc_target.clone(),
                };
                self.log_route_event(
                    &format!("sc:{}", sc_target),
                    &format!("[SUPERCELL] {}:9339 -> личный EU-мост", sc_target),
                );
                if let Some((up, _guard, _resolved)) =
                    self.open_helper_bridge_stream(&sc_target, SUPERCELL_GAME_PORT).await
                {
                    self.serve_opened_eu_bridge(cli, up, &[], false, &sc_key, true)
                        .await;
                    return;
                }
            }
        }

        // Fast path for Telegram DC IPs (IPv4 & IPv6):
        // - Personal EU server: dial actual DC IP directly via TCP_BRIDGE (0 peek delay, never hijacked
        //   by Fake-TLS cover SNI).
        // - Built-in Public EU server (allowlists AI domains only) or Local mode: serve via Zero-VPS
        //   Telegram IPv6 + MTProto-over-WebSocket (/apiws) bridge!
        let is_tg_dc = dst_ip_opt.is_some_and(is_telegram_dc_ip) && self.cfg.enable_telegram;
        if is_tg_dc {
            if let Some(tg_ip) = dst_ip_opt {
                if personal_bridge_available && HELPER_BRIDGE_ALLOWED_PORTS.contains(&port) {
                    let tg_host = tg_ip.to_string();
                    let tg_key = match tg_ip {
                        IpAddr::V4(v4) => TelemetryKey::from_raw_ipv4(v4).brain_key().into_owned(),
                        IpAddr::V6(_) => tg_host.clone(),
                    };
                    self.log_route_event(
                        &format!("tg:{}", tg_host),
                        &format!("[TG] {}:{} -> личный EU-мост", tg_host, port),
                    );
                    if let Some((up, _guard, _resolved)) =
                        self.open_helper_bridge_stream(&tg_host, port).await
                    {
                        self.serve_opened_eu_bridge(cli, up, &[], false, &tg_key, true)
                            .await;
                        return;
                    }
                }
                let dc_id = crate::tg_ws::infer_dc_from_ip(tg_ip);
                let kws_host = format!("kws{}.web.telegram.org", dc_id);
                let kws_ips = self.resolve_host_ipv4s(&kws_host).await;
                let handled = crate::tg_ws::serve_telegram_zero_vps(
                    cli,
                    tg_ip,
                    port,
                    kws_ips,
                    self.cfg.enable_tg_cf_relays,
                    &self.tx_bytes,
                    &self.rx_bytes,
                    |msg| self.log_route_event(&format!("tgws:dc{}", dc_id), msg),
                )
                .await;
                if handled {
                    self.local_bypass_conns.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.log_route_event(
                        &format!("tgfail:dc{}", dc_id),
                        &format!("[TG] DC{} не удалось подключить (проверь CF-релеи в Настройках)", dc_id),
                    );
                }
                return;
            }
        }

        let peek_timeout = if matches!(port, 80 | 443 | 2053 | 2083 | 2087 | 2096 | 8080 | 8443) {
            Duration::from_millis(1200)
        } else if matches!(port, 5222 | 5228) {
            Duration::from_millis(400)
        } else {
            Duration::from_millis(250)
        };

        let (initial, sni_opt, _status) =
            read_tls_client_hello_and_sni_with_timeout(&mut cli, peek_timeout).await;
        let is_tls_ch = initial.len() >= 6
            && initial[0] == 0x16
            && initial[1] == 0x03
            && initial[2] <= 0x04;
        let has_ech = is_tls_ch && has_ech_extension(&initial);
        let http_host = if !is_tls_ch {
            extract_http_host(&initial)
        } else {
            None
        };
        let cached_dns_host = dst_ip_opt.and_then(|ip| self.lookup_cached_host(ip));

        // Preserve real SNI over stale N:1 DNS cache (including GREASE ECH 0xFE0D), while falling
        // back to DNS host when SNI is absent or a shared ECH outer cover name.
        let sni_clean = sni_opt
            .as_deref()
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let resolved_host: Option<String> = match (sni_clean.as_deref(), has_ech) {
            (Some(s), _) if !is_shared_ech_outer_name(s) => Some(s.to_string()),
            _ => http_host
                .or(socks_domain_opt.clone())
                .or(cached_dns_host)
                .or(sni_clean),
        };

        let is_ru_direct = !is_tg_dc
            && resolved_host
                .as_deref()
                .is_some_and(is_ru_or_local_host);
        let is_google_skip_direct = !self.route_all_apps
            && !is_tg_dc
            && resolved_host
                .as_deref()
                .is_some_and(Self::is_google_search_skip_host);

        let telemetry_key = if let Some(ref h) = resolved_host {
            TelemetryKey::domain_normalized(h).unwrap_or_else(|| match dst_ip_opt {
                Some(IpAddr::V4(v4)) => TelemetryKey::from_raw_ipv4(v4),
                _ => TelemetryKey::from_raw_ipv4(Ipv4Addr::UNSPECIFIED),
            })
        } else if let Some(IpAddr::V4(v4)) = dst_ip_opt {
            TelemetryKey::from_raw_ipv4(v4)
        } else {
            TelemetryKey::from_raw_ipv4(Ipv4Addr::UNSPECIFIED)
        };
        let brain_key_str = telemetry_key.brain_key().into_owned();

        let dial_host_for_bridge = if is_tg_dc {
            dst_ip_opt.map(|ip| ip.to_string()).unwrap_or_default()
        } else {
            resolved_host
                .clone()
                .or_else(|| dst_ip_opt.map(|ip| ip.to_string()))
                .unwrap_or_default()
        };

        // Decide whether EU Bridge is permitted for this host and port
        let bridge_available = self.bridge_allowed_for_host_and_port(&dial_host_for_bridge, port);
        let explicit_bridge = bridge_available
            && !is_ru_direct
            && !is_google_skip_direct
            && (is_tg_dc
                || self.route_all_apps
                || resolved_host
                    .as_deref()
                    .is_some_and(|h| self.is_explicit_bridge_host(h)));

        let brain_wants_bridge =
            if bridge_available && !is_ru_direct && !is_google_skip_direct && !explicit_bridge {
                let mut b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
                let dec = b.select_route(&brain_key_str, now_unix_s(), true, false);
                dec.choice == RouteChoice::Bridge
            } else {
                false
            };

        if (explicit_bridge || brain_wants_bridge) && !dial_host_for_bridge.is_empty() {
            let tag = if brain_wants_bridge && !explicit_bridge {
                "BRAIN->EU"
            } else {
                "EU"
            };
            self.log_route_event(
                &format!("bridge:{}", dial_host_for_bridge),
                &format!("[{}] {}:{}", tag, dial_host_for_bridge, port),
            );
            if let Some((up, _guard, _resolved)) =
                self.open_helper_bridge_stream(&dial_host_for_bridge, port).await
            {
                self.serve_opened_eu_bridge(
                    cli,
                    up,
                    &initial,
                    is_tls_ch,
                    &brain_key_str,
                    explicit_bridge,
                )
                .await;
                return;
            }
            // Bridge refused or temporarily unavailable BEFORE committing any bytes:
            // fall through cleanly to direct/local bypass instead of dropping the connection!
        }

        // Resolve IPv4/IPv6 for direct/local-bypass connection
        let connect_addr = match self
            .resolve_direct_connect_addr(dst_ip_opt, resolved_host.as_deref(), port)
            .await
        {
            Some(sa) => sa,
            None => {
                // If local DNS failed in Online mode, fall back to EU bridge using hostname
                if bridge_available && !is_ru_direct && !dial_host_for_bridge.is_empty() {
                    let _ = self
                        .serve_via_eu_bridge(
                            cli,
                            &dial_host_for_bridge,
                            port,
                            &initial,
                            is_tls_ch,
                            &brain_key_str,
                            false,
                        )
                        .await;
                }
                return;
            }
        };

        // Direct passthrough for RU / local infra / Google Search / Apple Push / non-HTTP(S) ports
        let is_non_bridge_port = !HELPER_BRIDGE_ALLOWED_PORTS.contains(&port);
        let is_apple_direct = resolved_host
            .as_deref()
            .is_some_and(|h| domain_matches(h, APPLE_DIRECT_INFRA_SUFFIXES));
        if is_ru_direct || is_google_skip_direct || is_non_bridge_port || is_apple_direct {
            if self.cfg.debug_mode {
                let label = resolved_host.as_deref().unwrap_or("direct");
                self.logs.push(&format!("[DIRECT] {}:{}", label, port));
            }
            self.serve_direct_passthrough(cli, connect_addr, &initial)
                .await;
            return;
        }

        // Local TLS ClientHello split bypass (or HTTP split) with automatic pre-commit EU bridge fallback
        self.serve_local_bypass_with_fallback(
            cli,
            connect_addr,
            &dial_host_for_bridge,
            port,
            &initial,
            is_tls_ch,
            &brain_key_str,
            bridge_available,
        )
        .await;
    }

    async fn resolve_direct_connect_addr(
        &self,
        dst_ip_opt: Option<IpAddr>,
        host_opt: Option<&str>,
        port: u16,
    ) -> Option<SocketAddr> {
        #[cfg(test)]
        if let Some(ov) = self.cfg.override_direct_connect_for_test {
            return Some(ov);
        }
        if let Some(ip) = dst_ip_opt {
            if self.is_target_ip_allowed(ip) {
                return Some(SocketAddr::new(ip, port));
            }
            return None;
        }
        let host = host_opt?;
        let ips = self.resolve_host_ipv4s(host).await;
        for raw in ips {
            if let Ok(v4) = raw.parse::<Ipv4Addr>() {
                let ip = IpAddr::V4(v4);
                if self.is_target_ip_allowed(ip) {
                    self.cache_ip_host(ip, host);
                    return Some(SocketAddr::new(ip, port));
                }
            }
        }
        None
    }

    async fn serve_direct_passthrough(&self, cli: TcpStream, addr: SocketAddr, initial: &[u8]) {
        let Ok(mut up) = connect_outbound_tcp(addr, TCP_CONNECT_TIMEOUT).await else {
            return;
        };
        self.direct_conns.fetch_add(1, Ordering::Relaxed);
        if !initial.is_empty() {
            if write_all_flush_timeout(&mut up, initial, PRE_PIPE_WRITE_TIMEOUT)
                .await
                .is_err()
            {
                return;
            }
            self.tx_bytes
                .fetch_add(initial.len() as u64, Ordering::Relaxed);
        }
        let (mut cli_r, mut cli_w) = cli.into_split();
        let (mut up_r, mut up_w) = up.into_split();
        let t1 = tokio::io::copy(&mut cli_r, &mut up_w);
        let t2 = tokio::io::copy(&mut up_r, &mut cli_w);
        let (r1, r2) = tokio::join!(t1, t2);
        if let Ok(n) = r1 {
            self.tx_bytes.fetch_add(n, Ordering::Relaxed);
        }
        if let Ok(n) = r2 {
            self.rx_bytes.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_via_eu_bridge(
        &self,
        cli: TcpStream,
        target_host: &str,
        target_port: u16,
        initial: &[u8],
        is_tls: bool,
        brain_key: &str,
        is_explicit_bridge: bool,
    ) -> bool {
        let Some((up, _guard, _resolved)) =
            self.open_helper_bridge_stream(target_host, target_port).await
        else {
            return false;
        };
        self.serve_opened_eu_bridge(cli, up, initial, is_tls, brain_key, is_explicit_bridge)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_opened_eu_bridge(
        &self,
        cli: TcpStream,
        mut up: HelperStream,
        initial: &[u8],
        is_tls: bool,
        brain_key: &str,
        is_explicit_bridge: bool,
    ) -> bool {
        let started = Instant::now();
        self.helper_ok_seen.store(true, Ordering::Relaxed);
        self.bridge_conns.fetch_add(1, Ordering::Relaxed);

        if !initial.is_empty() {
            if write_all_flush_timeout(&mut up, initial, PRE_PIPE_WRITE_TIMEOUT)
                .await
                .is_err()
            {
                return false;
            }
            self.tx_bytes
                .fetch_add(initial.len() as u64, Ordering::Relaxed);
        }

        let (tx_pipe, rx_pipe, server_hello_seen, first_rx_ms, rst_seen) =
            pipe_helper_stream_bidir(cli, up, is_tls).await;
        self.tx_bytes.fetch_add(tx_pipe, Ordering::Relaxed);
        self.rx_bytes.fetch_add(rx_pipe, Ordering::Relaxed);

        let dur_ms = (started.elapsed().as_secs_f64() * 1000.0) as f32;
        let termination = if rx_pipe == 0 && rst_seen {
            FlowTermination::UpstreamResetOrEof
        } else {
            FlowTermination::Normal
        };
        let sample = CompletedFlowSample {
            client_ip_v4: u32::from(Ipv4Addr::LOCALHOST),
            bytes_down: rx_pipe,
            bytes_up: (initial.len() as u64).saturating_add(tx_pipe),
            active_duration_ms: dur_ms,
            tail_idle_ms: 0.0,
            ttfb_ms: first_rx_ms.unwrap_or(dur_ms),
            tls_ok: server_hello_seen || rx_pipe >= 64,
            peer_closed_first: rx_pipe == 0,
            rst_seen,
            route_is_bridge: true,
            now_s: now_unix_s(),
            wan_paused: false,
            sample_weight_scale: 1.0,
            termination,
            protocol_block_confirmed: false,
        };
        {
            let mut b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
            let _ = b.observe_flow_with_mode(brain_key, sample, is_explicit_bridge);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_local_bypass_with_fallback(
        &self,
        cli: TcpStream,
        connect_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
        initial: &[u8],
        is_tls: bool,
        brain_key: &str,
        bridge_available: bool,
    ) {
        let started = Instant::now();
        let up_res = connect_outbound_tcp(connect_addr, TCP_CONNECT_TIMEOUT).await;
        let Ok(mut up) = up_res else {
            self.observe_local_failure(
                brain_key,
                initial.len() as u64,
                started.elapsed(),
                FlowTermination::UpstreamTimeout,
                false,
            );
            if bridge_available && !target_host.is_empty() {
                let _ = self
                    .serve_via_eu_bridge(
                        cli,
                        target_host,
                        target_port,
                        initial,
                        is_tls,
                        brain_key,
                        false,
                    )
                    .await;
            }
            return;
        };

        // Send initial ClientHello / HTTP with DPI split
        let mut tls_record_split_used = false;
        let send_res = if is_tls && !initial.is_empty() {
            let split = transform_client_hello_split(initial, 0x0300, 0x0304, true);
            if split.len() > initial.len() {
                tls_record_split_used = true;
                let first_rec_len = 5 + u16::from_be_bytes([split[3], split[4]]) as usize;
                let cut = first_rec_len.min(split.len());
                let r1 =
                    write_all_flush_timeout(&mut up, &split[..cut], PRE_PIPE_WRITE_TIMEOUT).await;
                if r1.is_ok() && cut < split.len() {
                    write_all_flush_timeout(&mut up, &split[cut..], PRE_PIPE_WRITE_TIMEOUT).await
                } else {
                    r1
                }
            } else if initial.len() > 2 {
                let r1 =
                    write_all_flush_timeout(&mut up, &initial[..2], PRE_PIPE_WRITE_TIMEOUT).await;
                if r1.is_ok() {
                    write_all_flush_timeout(&mut up, &initial[2..], PRE_PIPE_WRITE_TIMEOUT).await
                } else {
                    r1
                }
            } else {
                write_all_flush_timeout(&mut up, initial, PRE_PIPE_WRITE_TIMEOUT).await
            }
        } else if !initial.is_empty() && target_port == 80 {
            let (p1, p2) = split_http_first_chunk(initial);
            let r1 = write_all_flush_timeout(&mut up, &p1, PRE_PIPE_WRITE_TIMEOUT).await;
            if r1.is_ok() && !p2.is_empty() {
                write_all_flush_timeout(&mut up, &p2, PRE_PIPE_WRITE_TIMEOUT).await
            } else {
                r1
            }
        } else if !initial.is_empty() {
            write_all_flush_timeout(&mut up, initial, PRE_PIPE_WRITE_TIMEOUT).await
        } else {
            Ok(())
        };

        if send_res.is_err() {
            self.observe_local_failure(
                brain_key,
                initial.len() as u64,
                started.elapsed(),
                FlowTermination::UpstreamResetOrEof,
                true,
            );
            if bridge_available && !target_host.is_empty() {
                let _ = self
                    .serve_via_eu_bridge(
                        cli,
                        target_host,
                        target_port,
                        initial,
                        is_tls,
                        brain_key,
                        false,
                    )
                    .await;
            }
            return;
        }

        // Pre-commit handshake probe: read first response chunk from upstream before committing
        // to the client stream, so if strict servers reject SPLIT_0300_0304 with a TLS Alert (0x15)
        // or DPI resets/drops/stalls the ClientHello, we seamlessly retry plain direct or EU Bridge!
        if !initial.is_empty() && (bridge_available || (is_tls && tls_record_split_used)) {
            let mut first_resp = vec![0u8; 4096];
            let probe_timeout = Duration::from_millis(2800);
            match tokio::time::timeout(probe_timeout, up.read(&mut first_resp)).await {
                Ok(Ok(n)) if n > 0 && !(is_tls && tls_record_split_used && first_resp[0] == 0x15) => {
                    first_resp.truncate(n);
                    self.local_bypass_conns.fetch_add(1, Ordering::Relaxed);
                    self.tx_bytes
                        .fetch_add(initial.len() as u64, Ordering::Relaxed);
                    self.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    let mut cli_w = cli;
                    if write_all_flush_timeout(&mut cli_w, &first_resp, PRE_PIPE_WRITE_TIMEOUT)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let cfg = DpiPipeConfig {
                        is_tls,
                        detect_pre_hello: false,
                        tls_record_split_used,
                    };
                    let (outcome, mut tel) = pipe_full_duplex_with_dpi_outcome_with_config(
                        cli_w, up, None, None, None, cfg,
                    )
                    .await;
                    tel.rx_total = tel.rx_total.saturating_add(n as u64);
                    if first_resp.len() >= 6 && first_resp[0] == 0x16 && first_resp[5] == 0x02 {
                        tel.server_hello_seen = true;
                    }
                    self.tx_bytes.fetch_add(tel.tx_total, Ordering::Relaxed);
                    self.rx_bytes.fetch_add(
                        tel.rx_total.saturating_sub(n as u64),
                        Ordering::Relaxed,
                    );
                    let sample = build_brain_sample(
                        initial.len() as u64,
                        &outcome,
                        &tel,
                        started.elapsed(),
                        false,
                    );
                    let mut b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = b.observe_flow_with_mode(brain_key, sample, false);
                    return;
                }
                Ok(Ok(n)) if n > 0 => {
                    // Server sent a TLS Alert (0x15) rejecting SPLIT_0300_0304 (e.g. Google/Meta).
                    // Never commit the alert to Safari/app: retry clean unsplit direct TLS first,
                    // then fall back to EU Bridge if blocked!
                    drop(up);
                    self.log_route_event(
                        &format!("split_alert:{}", target_host),
                        &format!("[SPLIT->DIRECT] {}:{} (TLS Alert)", target_host, target_port),
                    );
                    if let Ok(mut plain_up) = connect_outbound_tcp(connect_addr, TCP_CONNECT_TIMEOUT).await {
                        if write_all_flush_timeout(&mut plain_up, initial, PRE_PIPE_WRITE_TIMEOUT)
                            .await
                            .is_ok()
                        {
                            let mut plain_resp = vec![0u8; 4096];
                            if let Ok(Ok(pn)) = tokio::time::timeout(
                                Duration::from_millis(2500),
                                plain_up.read(&mut plain_resp),
                            )
                            .await
                            {
                                if pn > 0 && plain_resp[0] != 0x15 {
                                    plain_resp.truncate(pn);
                                    self.direct_conns.fetch_add(1, Ordering::Relaxed);
                                    self.tx_bytes
                                        .fetch_add(initial.len() as u64, Ordering::Relaxed);
                                    self.rx_bytes.fetch_add(pn as u64, Ordering::Relaxed);
                                    let mut cli_w = cli;
                                    if write_all_flush_timeout(
                                        &mut cli_w,
                                        &plain_resp,
                                        PRE_PIPE_WRITE_TIMEOUT,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                    let (mut cli_r, mut cli_w2) = cli_w.into_split();
                                    let (mut up_r, mut up_w) = plain_up.into_split();
                                    let (r1, r2) = tokio::join!(
                                        tokio::io::copy(&mut cli_r, &mut up_w),
                                        tokio::io::copy(&mut up_r, &mut cli_w2)
                                    );
                                    if let Ok(tx) = r1 {
                                        self.tx_bytes.fetch_add(tx, Ordering::Relaxed);
                                    }
                                    if let Ok(rx) = r2 {
                                        self.rx_bytes.fetch_add(rx, Ordering::Relaxed);
                                    }
                                    return;
                                }
                            }
                        }
                    }
                    self.observe_local_failure(
                        brain_key,
                        initial.len() as u64,
                        started.elapsed(),
                        FlowTermination::UpstreamResetOrEof,
                        true,
                    );
                    if bridge_available && !target_host.is_empty() {
                        self.log_route_event(
                            &format!("fallback:{}", target_host),
                            &format!("[SPLIT->EU] {}:{}", target_host, target_port),
                        );
                        let _ = self
                            .serve_via_eu_bridge(
                                cli,
                                target_host,
                                target_port,
                                initial,
                                is_tls,
                                brain_key,
                                false,
                            )
                            .await;
                    }
                    return;
                }
                Ok(Ok(_)) => {
                    drop(up);
                    self.observe_local_failure(
                        brain_key,
                        initial.len() as u64,
                        started.elapsed(),
                        FlowTermination::UpstreamResetOrEof,
                        false,
                    );
                    if bridge_available && !target_host.is_empty() {
                        self.log_route_event(
                            &format!("fallback:{}", target_host),
                            &format!("[SPLIT->EU] {}:{} (EOF)", target_host, target_port),
                        );
                        let _ = self
                            .serve_via_eu_bridge(
                                cli,
                                target_host,
                                target_port,
                                initial,
                                is_tls,
                                brain_key,
                                false,
                            )
                            .await;
                    }
                    return;
                }
                Ok(Err(_)) => {
                    drop(up);
                    self.observe_local_failure(
                        brain_key,
                        initial.len() as u64,
                        started.elapsed(),
                        FlowTermination::UpstreamResetOrEof,
                        true,
                    );
                    if bridge_available && !target_host.is_empty() {
                        self.log_route_event(
                            &format!("fallback:{}", target_host),
                            &format!("[SPLIT->EU] {}:{} (RST)", target_host, target_port),
                        );
                        let _ = self
                            .serve_via_eu_bridge(
                                cli,
                                target_host,
                                target_port,
                                initial,
                                is_tls,
                                brain_key,
                                false,
                            )
                            .await;
                    }
                    return;
                }
                Err(_) => {
                    drop(up);
                    self.observe_local_failure(
                        brain_key,
                        initial.len() as u64,
                        started.elapsed(),
                        FlowTermination::UpstreamTimeout,
                        false,
                    );
                    if bridge_available && !target_host.is_empty() {
                        self.log_route_event(
                            &format!("fallback:{}", target_host),
                            &format!("[SPLIT->EU] {}:{} (таймаут)", target_host, target_port),
                        );
                        let _ = self
                            .serve_via_eu_bridge(
                                cli,
                                target_host,
                                target_port,
                                initial,
                                is_tls,
                                brain_key,
                                false,
                            )
                            .await;
                    }
                    return;
                }
            }
        }

        // Pure Local mode (or empty initial): pipe directly
        self.local_bypass_conns.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes
            .fetch_add(initial.len() as u64, Ordering::Relaxed);
        let cfg = DpiPipeConfig {
            is_tls,
            detect_pre_hello: is_tls,
            tls_record_split_used,
        };
        let (outcome, tel) =
            pipe_full_duplex_with_dpi_outcome_with_config(cli, up, None, None, None, cfg).await;
        self.tx_bytes.fetch_add(tel.tx_total, Ordering::Relaxed);
        self.rx_bytes.fetch_add(tel.rx_total, Ordering::Relaxed);
        let sample = build_brain_sample(
            initial.len() as u64,
            &outcome,
            &tel,
            started.elapsed(),
            false,
        );
        let mut b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
        let _ = b.observe_flow_with_mode(brain_key, sample, false);
    }

    fn observe_local_failure(
        &self,
        brain_key: &str,
        bytes_up: u64,
        elapsed: Duration,
        termination: FlowTermination,
        rst_seen: bool,
    ) {
        let dur_ms = (elapsed.as_secs_f64() * 1000.0) as f32;
        let sample = CompletedFlowSample {
            client_ip_v4: u32::from(Ipv4Addr::LOCALHOST),
            bytes_down: 0,
            bytes_up,
            active_duration_ms: dur_ms,
            tail_idle_ms: 0.0,
            ttfb_ms: dur_ms,
            tls_ok: false,
            peer_closed_first: true,
            rst_seen,
            route_is_bridge: false,
            now_s: now_unix_s(),
            wan_paused: false,
            sample_weight_scale: 1.0,
            termination,
            protocol_block_confirmed: false,
        };
        let mut b = self.brain.lock().unwrap_or_else(|e| e.into_inner());
        let _ = b.observe_flow_with_mode(brain_key, sample, false);
    }

    async fn open_helper_bridge_stream(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Option<crate::net::relay_client::HelperTcpBridgeStream> {
        let primary = self.primary_helper.as_ref()?;
        let res = open_helper_tcp_bridge_async_typed_with_mark(
            &primary.host,
            primary.port,
            &self.helper_token,
            target_host,
            target_port,
            primary.use_tls,
            &primary.spki_pins,
            HELPER_OPEN_TIMEOUT,
            None,
            None,
        )
        .await;
        match res {
            Ok(stream) => Some(stream),
            Err(primary_err) => {
                if let Some(msk) = self.msk_helper.as_ref() {
                    if let Ok(stream) = open_helper_tcp_bridge_async_typed_with_mark(
                        &msk.host,
                        msk.port,
                        &self.helper_token,
                        target_host,
                        target_port,
                        msk.use_tls,
                        &msk.spki_pins,
                        HELPER_OPEN_TIMEOUT,
                        None,
                        None,
                    )
                    .await
                    {
                        return Some(stream);
                    }
                }
                if self.cfg.debug_mode {
                    self.logs
                        .push(&format!("[ERR] Мост ({}:{}): {}", target_host, target_port, primary_err));
                } else {
                    self.logs.push_throttled(
                        "err:bridge",
                        &format!("[ERR] Мост ({}:{}): {}", target_host, target_port, primary_err),
                        Duration::from_secs(6),
                    );
                }
                None
            }
        }
    }

    fn log_route_event(&self, key: &str, msg: &str) {
        if self.cfg.debug_mode {
            self.logs.push(msg);
        } else {
            self.logs
                .push_throttled(key, msg, Duration::from_secs(20));
        }
    }

    // --- DNS Resolution Pipeline (UDP:53 + TCP:53) ---

    async fn resolve_host_ipv4s(&self, host: &str) -> Vec<String> {
        let relay_ref = self
            .relay_client
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let (Some(ips), _) = self.secure_dns.resolve_ipv4(host, relay_ref).await {
            return ips;
        }
        Vec::new()
    }

    async fn handle_dns_wire_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.dns_queries.fetch_add(1, Ordering::Relaxed);
        let (_txid, qname, qtype, qclass, q_end, arcount) = parse_dns_question(query)?;
        if qclass != 1 {
            return self.forward_direct_udp_dns(query).await;
        }
        let has_edns = arcount > 0;
        let clean_name = qname.trim().trim_end_matches('.').to_ascii_lowercase();

        // Keep RU / local domains direct over physical interface DNS
        if is_ru_or_local_host(&clean_name) {
            if let Some(resp) = self.forward_direct_udp_dns(query).await {
                if let Some((_, rcode, _, _, ips)) = parse_dns_response_info(&resp) {
                    if rcode == 0 {
                        for ip_str in ips {
                            if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                                self.cache_ip_host(IpAddr::V4(v4), &clean_name);
                            }
                        }
                    }
                }
                return Some(resp);
            }
            if qtype == 1 {
                let ips = self.resolve_host_ipv4s(&clean_name).await;
                if !ips.is_empty() {
                    for ip_str in &ips {
                        if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                            self.cache_ip_host(IpAddr::V4(v4), &clean_name);
                        }
                    }
                    return build_dns_a_multi_response(query, q_end, &ips, 120, has_edns);
                }
            }
            return Some(build_dns_servfail(query, q_end));
        }

        // Foreign / blocked / route-all domain
        match qtype {
            1 => {
                // A record via SecureDNS (DoT/DoH + EU helper fallback)
                let relay_ref = self
                    .relay_client
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let (Some(ips), _) = self
                    .secure_dns
                    .resolve_ipv4(&clean_name, relay_ref)
                    .await
                {
                    let public_ips: Vec<String> = ips
                        .into_iter()
                        .filter(|s| s.parse::<Ipv4Addr>().is_ok_and(is_public_unicast_ipv4))
                        .collect();
                    if !public_ips.is_empty() {
                        for ip_str in &public_ips {
                            if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                                self.cache_ip_host(IpAddr::V4(v4), &clean_name);
                            }
                        }
                        return build_dns_a_multi_response(
                            query,
                            q_end,
                            &public_ips,
                            120,
                            has_edns,
                        );
                    }
                }
                // Last-resort direct UDP DNS with strict public-IP validation
                if let Some(resp) = self.forward_direct_udp_dns(query).await {
                    if let Some((_, rcode, _, _, ips)) = parse_dns_response_info(&resp) {
                        if rcode == 0
                            && !ips.is_empty()
                            && ips
                                .iter()
                                .all(|s| s.parse::<Ipv4Addr>().is_ok_and(is_public_unicast_ipv4))
                        {
                            for ip_str in ips {
                                if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                                    self.cache_ip_host(IpAddr::V4(v4), &clean_name);
                                }
                            }
                            return Some(resp);
                        }
                    }
                }
                Some(build_dns_servfail(query, q_end))
            }
            28 | 65 => {
                // Suppress AAAA / HTTPS(SVCB) for non-RU hosts to guarantee IPv4 TCP+TLS routing
                // without QUIC/H3 stalls or IPv6 leaks on iOS.
                Some(build_dns_empty_noerror(query, q_end, has_edns))
            }
            _ => self.forward_direct_udp_dns(query).await,
        }
    }

    async fn forward_direct_udp_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        let sock = create_outbound_udp(false).ok()?;
        let mut buf = vec![0u8; 2048];
        for &dns_addr in self.direct_dns_servers.iter().take(2) {
            if sock.send_to(query, dns_addr).await.is_err() {
                continue;
            }
            if let Ok(Ok((n, _from))) =
                tokio::time::timeout(Duration::from_millis(1200), sock.recv_from(&mut buf)).await
            {
                if n >= 12 {
                    buf.truncate(n);
                    return Some(buf);
                }
            }
        }
        None
    }

    async fn handle_tcp_dns_stream(&self, mut cli: TcpStream) {
        let mut len_buf = [0u8; 2];
        for _ in 0..8 {
            if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut len_buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_none()
            {
                break;
            }
            let qlen = u16::from_be_bytes(len_buf) as usize;
            if !(12..=4096).contains(&qlen) {
                break;
            }
            let mut query = vec![0u8; qlen];
            if tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut query))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_none()
            {
                break;
            }
            let Some(resp) = self.handle_dns_wire_query(&query).await else {
                break;
            };
            if resp.len() > u16::MAX as usize {
                break;
            }
            let rlen = (resp.len() as u16).to_be_bytes();
            if cli.write_all(&rlen).await.is_err() || cli.write_all(&resp).await.is_err() {
                break;
            }
            let _ = cli.flush().await;
        }
    }

    // --- RFC 1928 UDP ASSOCIATE ---

    async fn handle_udp_associate(
        self: Arc<Self>,
        mut ctrl_tcp: TcpStream,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let Ok(client_udp) = UdpSocket::bind("127.0.0.1:0").await else {
            let _ = send_socks5_reply(&mut ctrl_tcp, 0x01, SocketAddr::from(([0, 0, 0, 0], 0)))
                .await;
            return;
        };
        let Ok(bound_addr) = client_udp.local_addr() else {
            return;
        };
        if send_socks5_reply(&mut ctrl_tcp, 0x00, bound_addr)
            .await
            .is_err()
        {
            return;
        }

        let outbound_v4 = create_outbound_udp(false).ok().map(Arc::new);
        let outbound_v6 = create_outbound_udp(true).ok().map(Arc::new);
        let client_udp = Arc::new(client_udp);
        let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let (assoc_done_tx, assoc_done_rx) = watch::channel(false);

        // Spawn reverse relay readers for outbound_v4 and outbound_v6 -> client_udp
        if let Some(ref out4) = outbound_v4 {
            let out4_c = out4.clone();
            let cli_u = client_udp.clone();
            let peer_c = client_peer.clone();
            let mut done_r = assoc_done_rx.clone();
            let rx_ctr = self.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        biased;
                        _ = done_r.changed() => break,
                        res = out4_c.recv_from(&mut buf) => {
                            let Ok((n, from)) = res else { break };
                            let Some(c_peer) = *peer_c.lock().unwrap_or_else(|e| e.into_inner()) else {
                                continue;
                            };
                            let frame = encode_socks5_udp_packet(from, &buf[..n]);
                            if cli_u.send_to(&frame, c_peer).await.is_ok() {
                                rx_ctr.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            });
        }
        if let Some(ref out6) = outbound_v6 {
            let out6_c = out6.clone();
            let cli_u = client_udp.clone();
            let peer_c = client_peer.clone();
            let mut done_r = assoc_done_rx.clone();
            let rx_ctr = self.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        biased;
                        _ = done_r.changed() => break,
                        res = out6_c.recv_from(&mut buf) => {
                            let Ok((n, from)) = res else { break };
                            let Some(c_peer) = *peer_c.lock().unwrap_or_else(|e| e.into_inner()) else {
                                continue;
                            };
                            let frame = encode_socks5_udp_packet(from, &buf[..n]);
                            if cli_u.send_to(&frame, c_peer).await.is_ok() {
                                rx_ctr.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            });
        }

        let mut udp_buf = vec![0u8; 4096];
        let mut tcp_buf = [0u8; 16];
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                tcp_res = ctrl_tcp.read(&mut tcp_buf) => {
                    match tcp_res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                udp_res = tokio::time::timeout(UDP_RELAY_IDLE_TIMEOUT, client_udp.recv_from(&mut udp_buf)) => {
                    let Ok(Ok((n, src_addr))) = udp_res else {
                        break;
                    };
                    if !src_addr.ip().is_loopback() {
                        continue;
                    }
                    *client_peer.lock().unwrap_or_else(|e| e.into_inner()) = Some(src_addr);

                    let Some((target, dst_port, payload)) = parse_socks5_udp_packet(&udp_buf[..n]) else {
                        continue;
                    };

                    let is_virtual_dns = matches!(target, SocksTarget::Ip(IpAddr::V4(v4)) if v4 == VIRTUAL_DNS_IPV4);
                    if dst_port == 53 || is_virtual_dns {
                        let query_owned = payload.to_vec();
                        let reply_src = match target {
                            SocksTarget::Ip(ip) => SocketAddr::new(ip, dst_port),
                            SocksTarget::Domain(_) => SocketAddr::new(IpAddr::V4(VIRTUAL_DNS_IPV4), 53),
                        };
                        let eng = self.clone();
                        let cli_u = client_udp.clone();
                        tokio::spawn(async move {
                            if let Some(resp) = eng.handle_dns_wire_query(&query_owned).await {
                                let frame = encode_socks5_udp_packet(reply_src, &resp);
                                let _ = cli_u.send_to(&frame, src_addr).await;
                            }
                        });
                        continue;
                    }

                    // Resolve destination IP
                    let dst_addr_opt = match target {
                        SocksTarget::Ip(ip) => {
                            if self.is_target_ip_allowed(ip) {
                                Some(SocketAddr::new(ip, dst_port))
                            } else {
                                None
                            }
                        }
                        SocksTarget::Domain(ref dom) => {
                            let ips = self.resolve_host_ipv4s(dom).await;
                            ips.into_iter().find_map(|s| {
                                let v4 = s.parse::<Ipv4Addr>().ok()?;
                                let ip = IpAddr::V4(v4);
                                if self.is_target_ip_allowed(ip) {
                                    self.cache_ip_host(ip, dom);
                                    Some(SocketAddr::new(ip, dst_port))
                                } else {
                                    None
                                }
                            })
                        }
                    };
                    let Some(dst_addr) = dst_addr_opt else {
                        continue;
                    };

                    // Drop QUIC (UDP:443) for bridged/blocked/non-RU hosts so iOS apps switch to TCP+TLS
                    if dst_port == 443 {
                        let host_hint = match target {
                            SocksTarget::Domain(ref d) => Some(d.clone()),
                            SocksTarget::Ip(ip) => self.lookup_cached_host(ip),
                        };
                        if self.should_drop_quic(dst_addr.ip(), host_hint.as_deref()) {
                            self.quic_dropped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    // Relay direct UDP over physical interface (IP_BOUND_IF)
                    let send_res = match dst_addr {
                        SocketAddr::V4(_) => {
                            if let Some(ref s4) = outbound_v4 {
                                s4.send_to(payload, dst_addr).await
                            } else {
                                continue;
                            }
                        }
                        SocketAddr::V6(_) => {
                            if let Some(ref s6) = outbound_v6 {
                                s6.send_to(payload, dst_addr).await
                            } else {
                                continue;
                            }
                        }
                    };
                    if send_res.is_ok() {
                        self.tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                }
            }
        }

        let _ = assoc_done_tx.send(true);
        let _ = assoc_done_rx.borrow();
    }

    async fn accept_status_http_loop(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    if let Ok((stream, peer)) = res {
                        if !peer.ip().is_loopback() {
                            drop(stream);
                            continue;
                        }
                        let eng = self.clone();
                        tokio::spawn(async move {
                            eng.handle_status_http_client(stream).await;
                        });
                    }
                }
            }
        }
    }

    async fn handle_status_http_client(self: Arc<Self>, mut cli: TcpStream) {
        let mut req_buf = vec![0u8; 4096];
        let mut total = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while total < req_buf.len() {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return;
            }
            match tokio::time::timeout(rem, cli.read(&mut req_buf[total..])).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        let Ok(head) = std::str::from_utf8(&req_buf[..total]) else {
            return;
        };
        let mut lines = head.split("\r\n");
        let first_line = lines.next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");

        let mut token_ok = false;
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("x-qb-token") {
                    token_ok = constant_time_eq(v.trim().as_bytes(), self.cfg.status_token.as_bytes());
                }
            }
        }

        if !token_ok {
            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden";
            let _ = cli.write_all(resp.as_bytes()).await;
            return;
        }

        if method == "GET" && path == "/status" {
            let snap = self.status_snapshot();
            let body = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = cli.write_all(resp.as_bytes()).await;
        } else if method == "POST" && path == "/clear_logs" {
            self.clear_logs();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            let _ = cli.write_all(resp.as_bytes()).await;
        } else {
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            let _ = cli.write_all(resp.as_bytes()).await;
        }
        let _ = cli.flush().await;
    }
}

fn bind_loopback_reuse(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    let addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    sock.bind(&addr.into())?;
    sock.listen(16)?;
    sock.set_nonblocking(true)?;
    let std_l: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_l)
}

async fn pipe_helper_stream_bidir(
    cli: TcpStream,
    up: HelperStream,
    is_tls: bool,
) -> (u64, u64, bool, Option<f32>, bool) {
    let started = Instant::now();
    let (mut cli_r, mut cli_w) = cli.into_split();
    let (mut up_r, mut up_w) = tokio::io::split(up);
    let idle = Duration::from_secs(300);
    let (abort_tx, abort_rx) = watch::channel(false);
    let mut abort_c2u = abort_rx.clone();
    let mut abort_u2c = abort_rx;

    let c2u = async {
        let mut buf = vec![0u8; 32768];
        let mut total = 0u64;
        loop {
            let read_res = tokio::select! {
                biased;
                _ = abort_c2u.changed() => {
                    if *abort_c2u.borrow() {
                        break;
                    }
                    continue;
                }
                r = tokio::time::timeout(idle, cli_r.read(&mut buf)) => r,
            };
            let Ok(Ok(n)) = read_res else {
                let _ = abort_tx.send(true);
                break;
            };
            if n == 0 {
                let _ = tokio::time::timeout(Duration::from_secs(5), up_w.flush()).await;
                let _ = tokio::time::timeout(Duration::from_secs(5), up_w.shutdown()).await;
                break;
            }
            // Always flush after write_all so tokio_rustls never leaves the tail of a large
            // HTTP/2 photo/video upload stuck inside its internal TLS write buffer!
            let write_ok = tokio::time::timeout(idle, async {
                up_w.write_all(&buf[..n]).await?;
                up_w.flush().await
            })
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some();
            if !write_ok {
                let _ = abort_tx.send(true);
                break;
            }
            total = total.saturating_add(n as u64);
        }
        total
    };

    let u2c = async {
        let mut buf = vec![0u8; 32768];
        let mut total = 0u64;
        let mut first_rx_ms: Option<f32> = None;
        let mut server_hello = false;
        let mut rst = false;
        loop {
            let read_res = tokio::select! {
                biased;
                _ = abort_u2c.changed() => {
                    if *abort_u2c.borrow() {
                        break;
                    }
                    continue;
                }
                r = tokio::time::timeout(idle, up_r.read(&mut buf)) => r,
            };
            match read_res {
                Ok(Ok(0)) => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), cli_w.flush()).await;
                    let _ = tokio::time::timeout(Duration::from_secs(5), cli_w.shutdown()).await;
                    break;
                }
                Ok(Ok(n)) => {
                    if first_rx_ms.is_none() {
                        first_rx_ms = Some((started.elapsed().as_secs_f64() * 1000.0) as f32);
                        if is_tls && n >= 6 && buf[0] == 0x16 && buf[5] == 0x02 {
                            server_hello = true;
                        }
                    }
                    let write_ok = tokio::time::timeout(idle, async {
                        cli_w.write_all(&buf[..n]).await?;
                        cli_w.flush().await
                    })
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some();
                    if !write_ok {
                        let _ = abort_tx.send(true);
                        break;
                    }
                    total = total.saturating_add(n as u64);
                }
                Ok(Err(e)) => {
                    if e.kind() == std::io::ErrorKind::ConnectionReset {
                        rst = true;
                    }
                    let _ = abort_tx.send(true);
                    break;
                }
                Err(_) => {
                    let _ = abort_tx.send(true);
                    break;
                }
            }
        }
        (total, server_hello, first_rx_ms, rst)
    };

    let (tx, (rx, sh, first_rx, rst)) = tokio::join!(c2u, u2c);
    (tx, rx, sh, first_rx, rst)
}

fn build_brain_sample(
    initial_up: u64,
    outcome: &PipeDpiOutcome,
    tel: &crate::net::relay_client::PipeTelemetry,
    elapsed: Duration,
    route_is_bridge: bool,
) -> CompletedFlowSample {
    let total_ms = (elapsed.as_secs_f64() * 1000.0) as f32;
    let rst_seen = tel.rst_seen || matches!(outcome, PipeDpiOutcome::PreHelloRst { .. });
    let termination = match outcome {
        PipeDpiOutcome::Normal => tel.termination,
        PipeDpiOutcome::PreHelloRst { .. } | PipeDpiOutcome::SplitIncompatible { .. } => {
            FlowTermination::UpstreamResetOrEof
        }
        PipeDpiOutcome::PreHelloTimeout { .. }
        | PipeDpiOutcome::PostHelloStall { .. }
        | PipeDpiOutcome::PostHelloUploadStall { .. } => FlowTermination::UpstreamTimeout,
    };
    CompletedFlowSample {
        client_ip_v4: u32::from(Ipv4Addr::LOCALHOST),
        bytes_down: tel.rx_total,
        bytes_up: initial_up.saturating_add(tel.tx_total),
        active_duration_ms: if tel.active_duration_ms > 0.0 {
            tel.active_duration_ms
        } else {
            total_ms
        },
        tail_idle_ms: tel.tail_idle_ms,
        ttfb_ms: if tel.first_rx_ms > 0.0 {
            tel.first_rx_ms
        } else {
            total_ms
        },
        tls_ok: tel.server_hello_seen || tel.rx_total >= 64,
        peer_closed_first: tel.peer_closed_first || !matches!(outcome, PipeDpiOutcome::Normal),
        rst_seen,
        route_is_bridge,
        now_s: now_unix_s(),
        wan_paused: false,
        sample_weight_scale: 1.0,
        termination,
        protocol_block_confirmed: false,
    }
}

#[derive(Debug, Clone)]
enum SocksTarget {
    Ip(IpAddr),
    Domain(String),
}

async fn read_socks5_target(cli: &mut TcpStream, atyp: u8) -> Option<(SocksTarget, u16)> {
    let target = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut b))
                .await
                .ok()?
                .ok()?;
            SocksTarget::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut len))
                .await
                .ok()?
                .ok()?;
            let mut dom = vec![0u8; len[0] as usize];
            tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut dom))
                .await
                .ok()?
                .ok()?;
            let s = String::from_utf8(dom).ok()?;
            SocksTarget::Domain(s)
        }
        0x04 => {
            let mut b = [0u8; 16];
            tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut b))
                .await
                .ok()?
                .ok()?;
            SocksTarget::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => return None,
    };
    let mut port_b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut port_b))
        .await
        .ok()?
        .ok()?;
    let port = u16::from_be_bytes(port_b);
    Some((target, port))
}

async fn send_socks5_reply(
    cli: &mut TcpStream,
    rep: u8,
    bind: SocketAddr,
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(22);
    out.push(0x05);
    out.push(rep);
    out.push(0x00);
    match bind {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    cli.write_all(&out).await?;
    cli.flush().await
}

fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(SocksTarget, u16, &[u8])> {
    if pkt.len() < 10 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
        return None;
    }
    let atyp = pkt[3];
    let (target, pos) = match atyp {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            (SocksTarget::Ip(IpAddr::V4(ip)), 8)
        }
        0x03 => {
            let len = pkt[4] as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let dom = std::str::from_utf8(&pkt[5..5 + len]).ok()?.to_string();
            (SocksTarget::Domain(dom), 5 + len)
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&pkt[4..20]);
            (SocksTarget::Ip(IpAddr::V6(Ipv6Addr::from(arr))), 20)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some((target, port, &pkt[pos + 2..]))
}

fn encode_socks5_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

#[allow(dead_code)]
fn _assert_client_hello_status_used(_: ClientHelloReadStatus) {}
