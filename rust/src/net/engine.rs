use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::evo_engine::parse_evo_code;
use super::local_tls_proxy::{LocalTlsProxy, TrackedTlsProxyIps};
use super::quic_core::{
    extract_crypto_from_quic_initial, extract_sni_from_reasm, has_ech_extension, StreamReassembler,
};
use super::quic_proxy::{extract_ggc_cluster_key, QuicBoosterProxy};
use super::relay_client::{TlsRecordStreamTracker, TokenRelayClient, TokenSniBridge};
use super::secure_dns::SecureDnsResolver;
use super::stun_voice::{
    build_discord_voice_decoy, is_stun_voice_port, StunVoiceTracker, STUN_VOICE_DEC_REPEATS,
};
use super::tg_ws_bridge::{
    is_telegram_dc_ipv4, PersonalBridgeConfig, TelegramWsServer,
};
use super::types::{
    domain_matches, is_braslet_domain, is_cf_geo_sticky_host, is_local_infra_or_direct,
    is_local_tcp_bypass, is_managed_domain, is_stun_excluded_host, parse_endpoint, safe_log,
    EngineConfig, EngineStats, LoopbackIpAllocator, PortExclusions, DIRECT_LOCAL_TCP_ONLY_SUFFIXES,
    DNS_IGNITION_ZONE, GEO_FORCE_RELAY_ONLY_SUFFIXES, GOOGLE_ANYCAST_SUFFIXES, LOCAL_LOOPBACK_IP,
    LOCAL_TCP_ONLY_IP, LOCAL_TLS_PROXY_PORT, ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES,
    SERVICE_DOMAIN_GROUPS, SUPERCELL_GAME_PORT, TG_PROXY_PORT, UNICAST_BRASLET_QUIC_SUFFIXES,
};
use super::windivert::{
    build_dns_a_multi_response, build_dns_a_response, build_dns_empty_noerror,
    build_dns_https_h3_response, build_ipv4_icmp_port_unreachable, build_ipv4_udp_packet,
    build_ipv6_tcp_rst_ack_packet, build_ipv6_udp_packet, build_local_tcp_strategy_packets,
    build_stall_watch_filter, build_tcp_rst_ack_exact, build_tcp_rst_ack_packet,
    build_tls_proxy_filter, ensure_tg_firewall_rule, get_fake_tls_record, is_clean_dns_a_response,
    main_divert_filter, make_inbound_addr, parse_dns_a_answers, parse_dns_question,
    parse_dns_response_info, parse_ipv4_tcp_tls, parse_ipv4_tcp_truncated_tls_header,
    parse_ipv4_udp, parse_ipv6_tcp_tls, parse_ipv6_udp, LocalTcpStrategyManager, WinDivertAddress,
    WinDivertDll, FLAG_OUTBOUND, FLAG_TCP_CHECKSUM, WINDIVERT_FLAG_NONE, WINDIVERT_LAYER_NETWORK,
};

const PREWARM_LOCAL_TLS_PROXY_SUFFIXES: &[&str] = &[
    "googlevideo.com",
    "xn--ngstr-lra8j.com",
    "youtube.com",
    "youtu.be",
    "youtubei.googleapis.com",
    "jnn-pa.googleapis.com",
    "ytimg.com",
    "ggpht.com",
    "yt3.googleusercontent.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "facebook.com",
    "fbsbx.com",
    "rutracker.org",
    "rutracker.cc",
    "rutracker.wiki",
    "rutor.info",
    "rutor.is",
    "nnmclub.to",
    "nnm-club.me",
    "kinozal.tv",
    "kinozal.me",
    "rustorka.com",
    "tapochek.net",
    "4pda.to",
    "flibusta.is",
    "ntc.party",
    "x.com",
    "twitter.com",
    "twimg.com",
    "cloudfront.hls.ttvnw.net",
];

#[derive(Clone)]
struct RawStallWatchEntry {
    srv_ip: Ipv4Addr,
    cli_ip: Ipv4Addr,
    cli_port: u16,
    sni: String,
    sh_seq_end: u32,
    last_srv_seq_end: u32,
    last_srv_ack: u32,
    bytes_after_sh: usize,
    tracker: TlsRecordStreamTracker,
    created_at: Instant,
    last_rx_at: Instant,
    out_addr: WinDivertAddress,
}

struct StallWatchTable {
    entries: HashMap<(String, u16), RawStallWatchEntry>,
    generation: u64,
}

impl StallWatchTable {
    const MAX_WATCHES: usize = 16;
    const WATCH_TTL_S: f64 = 10.0;
    const STALL_BAND_MIN: usize = 12_000;
    const STALL_BAND_MAX: usize = 32_768;

    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            generation: 0,
        }
    }

    fn insert(&mut self, entry: RawStallWatchEntry) {
        let key = (entry.srv_ip.to_string(), entry.cli_port);
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= Self::MAX_WATCHES {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.created_at)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest);
                }
            }
            self.generation += 1;
        }
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, srv_ip: &str, cli_port: u16) -> bool {
        let key = (srv_ip.to_string(), cli_port);
        if self.entries.remove(&key).is_some() {
            self.generation += 1;
            true
        } else {
            false
        }
    }

    fn remove_by_ip(&mut self, srv_ip: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|(ip, _), _| ip != srv_ip);
        if self.entries.len() != before {
            self.generation += 1;
            true
        } else {
            false
        }
    }

    fn list_keys(&self) -> (u64, Vec<(String, u16)>) {
        (self.generation, self.entries.keys().cloned().collect())
    }
}

type PendingDnsKey = (String, u16, String, [u8; 2]);

#[derive(Clone)]
struct PendingDnsEntry {
    cli_ip: String,
    cli_port: u16,
    dns_ip: String,
    qname: String,
    query_payload: Vec<u8>,
    q_end: usize,
    has_edns: bool,
    is_v6: bool,
    out_addr: WinDivertAddress,
    created_at: Instant,
}

struct EngineRuntime {
    dll: Arc<WinDivertDll>,
    main_handle: Mutex<Option<isize>>,
    // Dedicated outbound LocalTlsProxy handle (alternates priority 103 <-> 104 for zero-drop hot-swap)
    proxy_handle: Mutex<Option<isize>>,
    proxy_prio: Mutex<i16>,
    proxy_rebuild_lock: Mutex<()>,
    last_proxy_gen: Mutex<u64>,
    proxy_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    // Dedicated inbound StallWatch handle (alternates priority 101 <-> 102, completely isolated from LocalTlsProxy)
    stall_handle: Mutex<Option<isize>>,
    stall_prio: Mutex<i16>,
    stall_rebuild_lock: Mutex<()>,
    last_stall_gen: Mutex<u64>,
    stall_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    maint_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    maint_wakeup: (Mutex<bool>, Condvar),
    send_lock: Mutex<()>,
    dns_rt: Mutex<Option<tokio::runtime::Runtime>>,
    relay_eu: Mutex<Option<Arc<TokenRelayClient>>>,
    relay_msk: Mutex<Option<Arc<TokenRelayClient>>>,
    quic_proxy: Mutex<Option<Arc<QuicBoosterProxy>>>,
    sni_bridge: Mutex<Option<Arc<TokenSniBridge>>>,
    tg_bridge: Mutex<Option<Arc<TelegramWsServer>>>,
    local_tls_proxy: Mutex<Option<Arc<LocalTlsProxy>>>,
}

pub struct BrasletEngine {
    config: EngineConfig,
    mode: String,
    public_hybrid: bool,
    route_all_apps: bool,
    helper_hosts: HashSet<String>,
    log_cb: Arc<dyn Fn(String) + Send + Sync>,

    exclusions: PortExclusions,
    secure_dns: Arc<SecureDnsResolver>,
    pending_dns: Arc<Mutex<HashMap<PendingDnsKey, PendingDnsEntry>>>,
    evo_recipes: Arc<Mutex<HashMap<String, String>>>,
    tracked_tls_ips: TrackedTlsProxyIps,
    local_tls_proxy_active: AtomicBool,
    tls_orig_ports: Arc<Mutex<HashMap<(String, u16), u16>>>,
    tls_reflected_flows: Mutex<HashMap<(String, u16), Instant>>,
    stall_watches: Arc<Mutex<StallWatchTable>>,

    running: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    cancel_flag: Arc<AtomicBool>,
    started_at: Mutex<Option<Instant>>,
    ip_id: AtomicU16,

    runtime: Mutex<Option<Arc<EngineRuntime>>>,

    // Shared routing & conntrack state
    quic_ip_pool: Mutex<LoopbackIpAllocator>,
    tcp_ip_pool: Mutex<LoopbackIpAllocator>,
    tcp_strategy_mgr: Mutex<LocalTcpStrategyManager>,
    stun_tracker: Mutex<StunVoiceTracker>,
    ip_sni_cache: Mutex<HashMap<String, (String, Instant)>>,
    stale_rst_attempts: Mutex<HashMap<(String, String), (usize, Instant)>>,
    doh_warned: Mutex<HashSet<String>>,
    local_tcp_seen: Mutex<HashSet<String>>,
    local_quic_pending: Mutex<HashMap<(String, u16, String, u16), (StreamReassembler, Instant)>>,
    local_quic_drop_flows: Mutex<HashMap<(String, u16, String, u16), (Instant, usize)>>,
    dynamic_quic_domains: Mutex<HashMap<String, Instant>>,
    quic_incompatible_domains: Mutex<HashMap<String, Instant>>,
    bridge_bypass_hosts: Mutex<HashMap<String, Instant>>,
    tg_orig_port: Mutex<HashMap<(String, u16), u16>>,

    pub total_dns_h3: AtomicU64,
    pub total_dns_aaaa_drop: AtomicU64,
    pub total_dns_a: AtomicU64,
    pub total_stale_rst: AtomicU64,
    pub total_voice_bypassed: AtomicU64,
    pub total_local_tcp_splits: AtomicU64,
    pub total_local_quic_drops: AtomicU64,
    pub total_stall_breaks: AtomicU64,
}

impl BrasletEngine {
    pub fn new(
        cfg: EngineConfig,
        log_cb: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<Self, String> {
        crate::ensure_crypto_provider();
        let mode = if cfg.mode == "online" {
            "online".to_string()
        } else {
            "local".to_string()
        };
        let public_hybrid = mode == "online" && cfg.is_public_helper;
        let route_all_apps = mode == "online" && !public_hybrid && cfg.route_all_apps;

        let mut helper_hosts = HashSet::new();
        for raw_ep in [&cfg.eu_endpoint, &cfg.msk_endpoint] {
            if let Some((h, _)) = parse_endpoint(raw_ep, 8443) {
                if !h.is_empty() {
                    helper_hosts.insert(h.to_ascii_lowercase().trim_end_matches('.').to_string());
                }
            }
        }

        let evo_map = Arc::new(Mutex::new(cfg.evo_recipes.clone()));
        let exclusions = PortExclusions::new();
        let secure_dns = Arc::new(SecureDnsResolver::new(exclusions.clone()));
        Ok(Self {
            config: cfg,
            mode,
            public_hybrid,
            route_all_apps,
            helper_hosts,
            log_cb,
            exclusions,
            secure_dns,
            pending_dns: Arc::new(Mutex::new(HashMap::new())),
            evo_recipes: evo_map,
            tracked_tls_ips: TrackedTlsProxyIps::new(),
            local_tls_proxy_active: AtomicBool::new(false),
            tls_orig_ports: Arc::new(Mutex::new(HashMap::new())),
            tls_reflected_flows: Mutex::new(HashMap::new()),
            stall_watches: Arc::new(Mutex::new(StallWatchTable::new())),
            running: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(false)),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            started_at: Mutex::new(None),
            ip_id: AtomicU16::new(100),
            runtime: Mutex::new(None),
            quic_ip_pool: Mutex::new(LoopbackIpAllocator::new(32, LOCAL_LOOPBACK_IP, 128)),
            tcp_ip_pool: Mutex::new(LoopbackIpAllocator::new(64, LOCAL_TCP_ONLY_IP, 256)),
            tcp_strategy_mgr: Mutex::new(LocalTcpStrategyManager::new()),
            stun_tracker: Mutex::new(StunVoiceTracker::new()),
            ip_sni_cache: Mutex::new(HashMap::new()),
            stale_rst_attempts: Mutex::new(HashMap::new()),
            doh_warned: Mutex::new(HashSet::new()),
            local_tcp_seen: Mutex::new(HashSet::new()),
            local_quic_pending: Mutex::new(HashMap::new()),
            local_quic_drop_flows: Mutex::new(HashMap::new()),
            dynamic_quic_domains: Mutex::new(HashMap::new()),
            quic_incompatible_domains: Mutex::new(HashMap::new()),
            bridge_bypass_hosts: Mutex::new(HashMap::new()),
            tg_orig_port: Mutex::new(HashMap::new()),
            total_dns_h3: AtomicU64::new(0),
            total_dns_aaaa_drop: AtomicU64::new(0),
            total_dns_a: AtomicU64::new(0),
            total_stale_rst: AtomicU64::new(0),
            total_voice_bypassed: AtomicU64::new(0),
            total_local_tcp_splits: AtomicU64::new(0),
            total_local_quic_drops: AtomicU64::new(0),
            total_stall_breaks: AtomicU64::new(0),
        })
    }

    pub fn port_exclusions(&self) -> PortExclusions {
        self.exclusions.clone()
    }

    pub fn update_evo_recipe(&self, family: &str, code: &str) {
        let mut map = self.evo_recipes.lock().unwrap();
        if code.trim().is_empty() {
            map.remove(family);
        } else {
            map.insert(family.to_string(), code.trim().to_string());
        }
    }

    fn log(&self, msg: &str) {
        safe_log(msg, Some(&self.log_cb));
    }

    fn next_ip_id(&self) -> u16 {
        self.ip_id.fetch_add(1, Ordering::Relaxed)
    }

    fn is_helper_host(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        self.helper_hosts.contains(h)
    }

    fn is_dns_ignition_passthrough(&self, qname: &str, qtype: u16) -> bool {
        if qtype == 16 {
            return true;
        }
        let h = qname.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        h == DNS_IGNITION_ZONE || h.ends_with(&format!(".{}", DNS_IGNITION_ZONE))
    }

    pub fn should_protect_dns(&self, qname: &str) -> bool {
        let h = qname.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        if h.is_empty()
            || !h.contains('.')
            || self.is_helper_host(h)
            || is_local_infra_or_direct(h)
            || is_stun_excluded_host(h)
            || self.is_dns_ignition_passthrough(h, 1)
        {
            return false;
        }
        if is_local_tcp_bypass(h) || is_braslet_domain(h) {
            return true;
        }
        let pub_refs: Vec<&str> = self
            .config
            .public_ai_domains
            .iter()
            .map(|s| s.as_str())
            .collect();
        if !pub_refs.is_empty() && domain_matches(h, &pub_refs) {
            return true;
        }
        let active = if self.config.active_tcp_domains.is_empty() {
            None
        } else {
            Some(self.config.active_tcp_domains.as_slice())
        };
        is_managed_domain(h, &[], active)
    }

    fn is_quic_incompatible(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        let now = Instant::now();
        let mut map = self.quic_incompatible_domains.lock().unwrap();
        if let Some(&ts) = map.get(h) {
            if now.duration_since(ts).as_secs_f64() < QuicBoosterProxy::INCOMPATIBLE_TTL_S {
                return true;
            }
            map.remove(h);
        }
        if let Some(ck) = extract_ggc_cluster_key(h) {
            if let Some(&ts) = map.get(&ck) {
                if now.duration_since(ts).as_secs_f64() < QuicBoosterProxy::INCOMPATIBLE_TTL_S {
                    return true;
                }
                map.remove(&ck);
            }
        }
        if h.ends_with(".googlevideo.com") || h.ends_with(".xn--ngstr-lra8j.com") {
            if let Some(&ts) = map.get("*.googlevideo.com") {
                if now.duration_since(ts).as_secs_f64() < QuicBoosterProxy::INCOMPATIBLE_TTL_S {
                    return true;
                }
                map.remove("*.googlevideo.com");
            }
        }
        false
    }

    fn mark_quic_incompatible(&self, host: &str) {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.').to_string();
        if h.is_empty() {
            return;
        }
        let now = Instant::now();
        {
            let mut map = self.quic_incompatible_domains.lock().unwrap();
            if map.len() >= 512 {
                map.clear();
            }
            map.insert(h.clone(), now);
        }
        self.dynamic_quic_domains.lock().unwrap().remove(&h);
    }

    fn is_bridge_bypassed(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        let now = Instant::now();
        let mut map = self.bridge_bypass_hosts.lock().unwrap();
        if let Some(&ts) = map.get(h) {
            if now.duration_since(ts).as_secs_f64() < 180.0 {
                return true;
            }
            map.remove(h);
        }
        if let Some(ck) = extract_ggc_cluster_key(h) {
            if let Some(&ts) = map.get(&ck) {
                if now.duration_since(ts).as_secs_f64() < 180.0 {
                    return true;
                }
                map.remove(&ck);
            }
        }
        false
    }

    fn mark_bridge_unreachable(&self, host: &str) {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.').to_string();
        if h.is_empty() {
            return;
        }
        let now = Instant::now();
        let ck = extract_ggc_cluster_key(&h);
        {
            let mut bb = self.bridge_bypass_hosts.lock().unwrap();
            if bb.len() >= 256 {
                bb.clear();
            }
            bb.insert(h.clone(), now);
            if let Some(ref c) = ck {
                bb.insert(c.clone(), now);
            }
        }
        let mut qi = self.quic_incompatible_domains.lock().unwrap();
        qi.insert(h, now);
        if let Some(c) = ck {
            qi.insert(c, now);
        }
    }

    fn has_msk_relay(&self) -> bool {
        let rt_opt = self.runtime.lock().unwrap().clone();
        if let Some(rt) = rt_opt {
            return rt.relay_msk.lock().unwrap().is_some();
        }
        false
    }

    fn is_google_anycast_without_msk(&self, host: &str) -> bool {
        if self.has_msk_relay() {
            return false;
        }
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        domain_matches(h, GOOGLE_ANYCAST_SUFFIXES) && !h.contains("googlevideo.com")
    }

    fn is_eligible_dynamic_quic(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        if h.is_empty() || !h.contains('.') || self.is_helper_host(h) || is_local_infra_or_direct(h)
        {
            return false;
        }
        if domain_matches(h, DIRECT_LOCAL_TCP_ONLY_SUFFIXES) {
            return false;
        }
        if super::types::GOOGLE_SEARCH_BYPASS_SKIP.contains(&h)
            || domain_matches(h, ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES)
        {
            return false;
        }
        let geo_exempt = is_cf_geo_sticky_host(h, self.config.cf_geo_sticky_enabled);
        if (!geo_exempt && domain_matches(h, GEO_FORCE_RELAY_ONLY_SUFFIXES))
            || self.is_google_anycast_without_msk(h)
        {
            return false;
        }
        if self.public_hybrid {
            // In public_hybrid mode, parent web pages resolve to public IPs; dynamically moving random
            // subresource CDNs onto 127.32.x.y loopback triggers Chrome 142+ LocalNetworkAccessPermissionDenied.
            return false;
        }
        if self.is_quic_incompatible(h) {
            return false;
        }
        true
    }

    pub fn should_use_quic_braslet_dns(&self, host: &str) -> bool {
        if self.mode != "online" {
            return false;
        }
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        if h.is_empty() || self.is_helper_host(h) || is_local_infra_or_direct(h) {
            return false;
        }
        if domain_matches(h, DIRECT_LOCAL_TCP_ONLY_SUFFIXES) {
            return false;
        }
        if self.is_quic_incompatible(h) {
            return false;
        }
        if is_cf_geo_sticky_host(h, self.config.cf_geo_sticky_enabled) {
            return true;
        }
        if domain_matches(h, GEO_FORCE_RELAY_ONLY_SUFFIXES) {
            return false;
        }
        if self.is_google_anycast_without_msk(h) {
            return false;
        }
        if self.public_hybrid {
            let pub_refs: Vec<&str> = self
                .config
                .public_ai_domains
                .iter()
                .map(|s| s.as_str())
                .collect();
            if domain_matches(h, &pub_refs) {
                return false;
            }
        }
        if domain_matches(h, UNICAST_BRASLET_QUIC_SUFFIXES) {
            // Chrome 142-159+ Local Network Access (LNA) blocks public-origin pages (e.g. www.youtube.com
            // or discord.com on a real public IPv4) from fetching subresources resolving to 127.0.0.0/8
            // loopback with `LocalNetworkAccessPermissionDenied` (`net::ERR_FAILED`).
            // Keep googlevideo.com on real public IPv4 (LocalTlsProxy SPLIT_0300_0304) unless MSK relay
            // also routes www.youtube.com via QUIC loopback; in personal EU mode without MSK,
            // both www.youtube.com and googlevideo.com share 127.64.x.y (loopback -> loopback).
            if h.contains("googlevideo.com") && !self.has_msk_relay() {
                return false;
            }
            if h.ends_with("discordapp.com") || h.ends_with("discordapp.net") {
                let discord_on_loopback =
                    !self.public_hybrid && self.should_use_tcp_only_dns("discord.com");
                if !discord_on_loopback {
                    return false;
                }
            }
            return true;
        }
        if self.has_msk_relay() && is_braslet_domain(h) {
            return true;
        }
        let mut dyn_map = self.dynamic_quic_domains.lock().unwrap();
        if let Some(&ts) = dyn_map.get(h) {
            if ts.elapsed().as_secs_f64() < 1800.0 {
                return true;
            }
            dyn_map.remove(h);
        }
        false
    }

    pub fn should_use_tcp_only_dns(&self, host: &str) -> bool {
        if self.mode != "online" {
            return false;
        }
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        if h.is_empty()
            || self.is_helper_host(h)
            || is_local_infra_or_direct(h)
            || is_stun_excluded_host(h)
        {
            return false;
        }
        if domain_matches(h, DIRECT_LOCAL_TCP_ONLY_SUFFIXES) {
            return false;
        }
        if is_cf_geo_sticky_host(h, self.config.cf_geo_sticky_enabled)
            && !self.is_quic_incompatible(h)
        {
            return false;
        }
        if self.is_bridge_bypassed(h) {
            return false;
        }
        if self.public_hybrid {
            let pub_refs: Vec<&str> = self
                .config
                .public_ai_domains
                .iter()
                .map(|s| s.as_str())
                .collect();
            return !pub_refs.is_empty() && domain_matches(h, &pub_refs);
        }
        if self.route_all_apps {
            return !domain_matches(h, ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES);
        }
        let active = if self.config.active_tcp_domains.is_empty() {
            None
        } else {
            Some(self.config.active_tcp_domains.as_slice())
        };
        is_managed_domain(h, &[], active)
    }

    fn is_online_loopback_domain(&self, host: &str) -> bool {
        if self.mode != "online" || is_local_infra_or_direct(host) || self.is_helper_host(host) {
            return false;
        }
        self.should_use_quic_braslet_dns(host) || self.should_use_tcp_only_dns(host)
    }

    fn allocate_quic_loopback_ip(&self, host: &str) -> String {
        let rt_opt = self.runtime.lock().unwrap().clone();
        let pool = self.quic_ip_pool.lock().unwrap();
        if let Some(rt) = rt_opt {
            let qp = rt.quic_proxy.lock().unwrap().clone();
            let sb = rt.sni_bridge.lock().unwrap().clone();
            if qp.is_some() || sb.is_some() {
                return pool.allocate(
                    host,
                    Some(|ip: &str| {
                        if let Some(ref s) = sb {
                            if !s.ensure_listen_ip(ip, &[]) {
                                return false;
                            }
                        }
                        if let Some(ref q) = qp {
                            if !q.ensure_listen_ip(ip) {
                                return false;
                            }
                        }
                        true
                    }),
                );
            }
        }
        pool.allocate::<fn(&str) -> bool>(host, None)
    }

    fn allocate_tcp_loopback_ip(&self, host: &str) -> String {
        let rt_opt = self.runtime.lock().unwrap().clone();
        let needs_supercell = !self.public_hybrid
            && (self.route_all_apps || self.config.enable_supercell)
            && SERVICE_DOMAIN_GROUPS
                .iter()
                .find(|(k, _)| *k == "supercell")
                .map(|(_, list)| domain_matches(host, list))
                .unwrap_or(false);
        let extra_ports: &[u16] = if needs_supercell {
            &[SUPERCELL_GAME_PORT]
        } else {
            &[]
        };
        let pool = self.tcp_ip_pool.lock().unwrap();
        if let Some(rt) = rt_opt {
            let sb_opt = rt.sni_bridge.lock().unwrap().clone();
            if let Some(sb) = sb_opt {
                let ip = pool.allocate(host, Some(|cand: &str| sb.ensure_listen_ip(cand, extra_ports)));
                if !extra_ports.is_empty() {
                    sb.ensure_listen_ip(&ip, extra_ports);
                }
                return ip;
            }
        }
        pool.allocate::<fn(&str) -> bool>(host, None)
    }

    fn lookup_loopback_host(&self, ip: &str) -> Option<String> {
        if let Some(h) = self.tcp_ip_pool.lock().unwrap().resolve_ip(ip) {
            return Some(h);
        }
        self.quic_ip_pool.lock().unwrap().resolve_ip(ip)
    }

    pub fn build_dns_reply_if_boosted(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let (_txid, qname, qtype, qclass, q_end, arcount) = parse_dns_question(payload)?;
        if qclass != 1 {
            return None;
        }
        if self.is_dns_ignition_passthrough(&qname, qtype) {
            return None;
        }
        if self.is_helper_host(&qname) || is_local_infra_or_direct(&qname) || is_stun_excluded_host(&qname)
        {
            return None;
        }
        let has_edns = arcount > 0;

        if self.mode == "local" {
            if (is_local_tcp_bypass(&qname)
                || (self.secure_dns.is_poisoned() && self.should_protect_dns(&qname)))
                && (qtype == 28 || qtype == 65)
            {
                self.total_dns_aaaa_drop.fetch_add(1, Ordering::Relaxed);
                return Some(build_dns_empty_noerror(payload, q_end, has_edns));
            }
            return None;
        }

        if self.should_use_quic_braslet_dns(&qname) {
            if qtype == 1 {
                self.total_dns_a.fetch_add(1, Ordering::Relaxed);
                let ip = self.allocate_quic_loopback_ip(&qname);
                return build_dns_a_response(payload, q_end, &ip, 15, has_edns);
            }
            if qtype == 65 {
                self.total_dns_h3.fetch_add(1, Ordering::Relaxed);
                return Some(build_dns_https_h3_response(payload, q_end, has_edns));
            }
            if qtype == 28 {
                self.total_dns_aaaa_drop.fetch_add(1, Ordering::Relaxed);
                return Some(build_dns_empty_noerror(payload, q_end, has_edns));
            }
            return None;
        }

        if self.should_use_tcp_only_dns(&qname) {
            if qtype == 1 {
                self.total_dns_a.fetch_add(1, Ordering::Relaxed);
                let ip = self.allocate_tcp_loopback_ip(&qname);
                return build_dns_a_response(payload, q_end, &ip, 15, has_edns);
            }
            if qtype == 28 || qtype == 65 {
                self.total_dns_aaaa_drop.fetch_add(1, Ordering::Relaxed);
                return Some(build_dns_empty_noerror(payload, q_end, has_edns));
            }
            return None;
        }

        if (is_local_tcp_bypass(&qname)
            || (self.secure_dns.is_poisoned() && self.should_protect_dns(&qname)))
            && (qtype == 28 || qtype == 65)
        {
            self.total_dns_aaaa_drop.fetch_add(1, Ordering::Relaxed);
            return Some(build_dns_empty_noerror(payload, q_end, has_edns));
        }

        None
    }

    pub fn get_stats(&self) -> EngineStats {
        let rt_opt = self.runtime.lock().unwrap().clone();
        let (qp, sb, tg, lp, lat_ms) = if let Some(rt) = rt_opt {
            let q = rt.quic_proxy.lock().unwrap().clone();
            let s = rt.sni_bridge.lock().unwrap().clone();
            let t = rt.tg_bridge.lock().unwrap().clone();
            let l = rt.local_tls_proxy.lock().unwrap().clone();
            let lat = if self.mode == "online" {
                rt.relay_eu
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|r| r.connect_rtt_ms())
            } else {
                None
            };
            (q, s, t, l, lat)
        } else {
            (None, None, None, None, None)
        };

        let d_kb = qp
            .as_ref()
            .map(|q| {
                (q.direct_tx_total.load(Ordering::Relaxed)
                    + q.direct_rx_total.load(Ordering::Relaxed)) as f64
                    / 1024.0
            })
            .unwrap_or(0.0);
        let r_kb = qp
            .as_ref()
            .map(|q| {
                (q.relay_tx_total.load(Ordering::Relaxed)
                    + q.relay_rx_total.load(Ordering::Relaxed)) as f64
                    / 1024.0
            })
            .unwrap_or(0.0);
        let pct = if d_kb + r_kb > 0.0 {
            100.0 * d_kb / (d_kb + r_kb)
        } else {
            0.0
        };
        let rx_b = qp
            .as_ref()
            .map(|q| {
                q.direct_rx_total.load(Ordering::Relaxed) + q.relay_rx_total.load(Ordering::Relaxed)
            })
            .unwrap_or(0)
            + sb.as_ref()
                .map(|s| {
                    s.rx_bytes.load(Ordering::Relaxed) + s.local_rx_bytes.load(Ordering::Relaxed)
                })
                .unwrap_or(0)
            + tg.as_ref()
                .map(|t| t.rx_bytes.load(Ordering::Relaxed))
                .unwrap_or(0);
        let tx_b = qp
            .as_ref()
            .map(|q| {
                q.direct_tx_total.load(Ordering::Relaxed) + q.relay_tx_total.load(Ordering::Relaxed)
            })
            .unwrap_or(0)
            + sb.as_ref()
                .map(|s| {
                    s.tx_bytes.load(Ordering::Relaxed) + s.local_tx_bytes.load(Ordering::Relaxed)
                })
                .unwrap_or(0)
            + tg.as_ref()
                .map(|t| t.tx_bytes.load(Ordering::Relaxed))
                .unwrap_or(0);
        let bridge_b = sb
            .as_ref()
            .map(|s| s.total_bytes.load(Ordering::Relaxed))
            .unwrap_or(0)
            + qp.as_ref()
                .map(|q| {
                    q.relay_rx_total.load(Ordering::Relaxed)
                        + q.relay_tx_total.load(Ordering::Relaxed)
                })
                .unwrap_or(0);
        let tg_has = tg
            .as_ref()
            .map(|t| t.rx_bytes.load(Ordering::Relaxed) + t.tx_bytes.load(Ordering::Relaxed) > 0)
            .unwrap_or(false);
        let has_counters = self.mode == "online" || tg_has;
        let running = self.running.load(Ordering::Relaxed);
        let uptime_s = if running {
            self.started_at
                .lock()
                .unwrap()
                .map(|s| s.elapsed().as_secs())
                .unwrap_or(0)
        } else {
            0
        };
        let stall_breaks = self.total_stall_breaks.load(Ordering::Relaxed)
            + lp.as_ref()
                .map(|p| p.stall_breaks.load(Ordering::Relaxed))
                .unwrap_or(0)
            + sb.as_ref()
                .map(|s| s.stall_breaks.load(Ordering::Relaxed))
                .unwrap_or(0);

        EngineStats {
            mode: self.mode.clone(),
            running,
            ready: self.ready.load(Ordering::Relaxed),
            uptime_s,
            direct_kb: d_kb,
            relay_kb: r_kb,
            direct_pct: pct,
            quic_flows: qp
                .as_ref()
                .map(|q| q.total_flows_created.load(Ordering::Relaxed))
                .unwrap_or(0),
            quic_direct_flows: qp
                .as_ref()
                .map(|q| q.total_switched_direct.load(Ordering::Relaxed))
                .unwrap_or(0),
            quic_fallbacks: qp
                .as_ref()
                .map(|q| q.total_fallbacks.load(Ordering::Relaxed))
                .unwrap_or(0),
            quic_resets: qp
                .as_ref()
                .map(|q| q.total_resets_intercepted.load(Ordering::Relaxed))
                .unwrap_or(0),
            tcp_conns: sb
                .as_ref()
                .map(|s| s.total_conns.load(Ordering::Relaxed))
                .unwrap_or(0),
            tcp_kb: sb
                .as_ref()
                .map(|s| s.total_bytes.load(Ordering::Relaxed) as f64 / 1024.0)
                .unwrap_or(0.0),
            bridge_bytes: bridge_b,
            rx_bytes: if has_counters { Some(rx_b) } else { None },
            tx_bytes: if has_counters { Some(tx_b) } else { None },
            has_traffic_counters: has_counters,
            traffic_scope: if self.mode == "online" {
                "Трафик моста / прокси".to_string()
            } else if has_counters {
                "Трафик Telegram WS".to_string()
            } else {
                "Не измеряется в локальном режиме".to_string()
            },
            latency_ms: lat_ms,
            local_tcp_splits: self.total_local_tcp_splits.load(Ordering::Relaxed),
            local_quic_drops: self.total_local_quic_drops.load(Ordering::Relaxed),
            voice_bypassed: self.total_voice_bypassed.load(Ordering::Relaxed),
            dns_ignition_used: qp
                .as_ref()
                .map(|q| q.dns_ignition_used.load(Ordering::Relaxed))
                .unwrap_or(0),
            stall_breaks,
        }
    }

    pub fn start_background<F1, F2>(self: &Arc<Self>, on_ready: F1, on_error: F2)
    where
        F1: FnOnce() + Send + 'static,
        F2: FnOnce(String) + Send + 'static,
    {
        let me = self.clone();
        std::thread::Builder::new()
            .name(format!("braslet-{}", self.mode))
            .spawn(move || {
                if let Err(e) = me.start_blocking(on_ready) {
                    let was_cancelled = me.cancel_flag.load(Ordering::Relaxed);
                    me.stop();
                    if !was_cancelled {
                        on_error(e);
                    }
                }
            })
            .ok();
    }

    fn start_blocking<F1>(self: &Arc<Self>, on_ready: F1) -> Result<(), String>
    where
        F1: FnOnce(),
    {
        if self.cancel_flag.load(Ordering::Relaxed) {
            return Ok(());
        }
        let dll = Arc::new(WinDivertDll::load(None)?);
        let rt = Arc::new(EngineRuntime {
            dll: dll.clone(),
            main_handle: Mutex::new(None),
            proxy_handle: Mutex::new(None),
            proxy_prio: Mutex::new(103),
            proxy_rebuild_lock: Mutex::new(()),
            last_proxy_gen: Mutex::new(0),
            proxy_thread: Mutex::new(None),
            stall_handle: Mutex::new(None),
            stall_prio: Mutex::new(101),
            stall_rebuild_lock: Mutex::new(()),
            last_stall_gen: Mutex::new(0),
            stall_thread: Mutex::new(None),
            maint_thread: Mutex::new(None),
            maint_wakeup: (Mutex::new(false), Condvar::new()),
            send_lock: Mutex::new(()),
            dns_rt: Mutex::new(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .thread_name("dns-secure")
                    .build()
                    .ok(),
            ),
            relay_eu: Mutex::new(None),
            relay_msk: Mutex::new(None),
            quic_proxy: Mutex::new(None),
            sni_bridge: Mutex::new(None),
            tg_bridge: Mutex::new(None),
            local_tls_proxy: Mutex::new(None),
        });
        *self.runtime.lock().unwrap() = Some(rt.clone());

        // Start LocalTlsProxy (0.0.0.0:34434) for SPLIT_0300_0304 + ECH 0xfe0d + Evo tls_* + StallBreak
        let me_sb = self.clone();
        let ltp = LocalTlsProxy::new(
            LOCAL_TLS_PROXY_PORT,
            self.exclusions.clone(),
            self.tls_orig_ports.clone(),
            self.evo_recipes.clone(),
            Some(Arc::new(move |sni, fails| {
                if fails >= 3 && me_sb.mode == "online" {
                    me_sb.log(&format!(
                        "[STALLBREAK] {} не отвечает локально после {} попыток",
                        sni, fails
                    ));
                }
            })),
            Some(self.log_cb.clone()),
        );
        if let Err(e) = ltp.start() {
            self.local_tls_proxy_active.store(false, Ordering::Relaxed);
            self.log(&format!("[TLS-ПРОКСИ] Предупреждение: {}", e));
        } else {
            self.local_tls_proxy_active.store(true, Ordering::Relaxed);
            *rt.local_tls_proxy.lock().unwrap() = Some(ltp);
        }

        // Start Telegram bridge (0.0.0.0:34433)
        if self.config.enable_telegram {
            ensure_tg_firewall_rule(TG_PROXY_PORT);
            let pb = if self.mode == "online" && !self.public_hybrid {
                parse_endpoint(&self.config.eu_endpoint, 8443).and_then(|(h, p)| {
                    let tok = self.config.token.trim().to_string();
                    if tok.len() >= 8 {
                        let pins = self.config.spki_pins.clone();
                        let tls_on = if !pins.is_empty() {
                            true
                        } else {
                            self.config.use_tls
                        };
                        Some(PersonalBridgeConfig {
                            helper_host: h,
                            helper_port: p,
                            token: tok,
                            use_tls: tls_on,
                            spki_pins: pins,
                        })
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            let tg = TelegramWsServer::new(
                TG_PROXY_PORT,
                pb,
                Some(self.exclusions.clone()),
                Some(self.log_cb.clone()),
            );
            if let Err(e) = tg.start() {
                self.log(&format!("[TELEGRAM] Предупреждение: {}", e));
            } else {
                *rt.tg_bridge.lock().unwrap() = Some(tg);
            }
        }

        if self.cancel_flag.load(Ordering::Relaxed) {
            return Ok(());
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let _ = std::process::Command::new("netsh")
                .args(["interface", "tcp", "set", "global", "timestamps=enabled"])
                .creation_flags(0x0800_0000)
                .output();
        }
        get_fake_tls_record("www.google.com");
        get_fake_tls_record("ya.ru");

        if self.mode == "online" {
            let (eu_host, eu_port) = parse_endpoint(&self.config.eu_endpoint, 8443).ok_or_else(
                || {
                    "Для Онлайн-режима укажи адрес сервера-помощника и токен (минимум 8 символов) в Настройках сервера.".to_string()
                },
            )?;
            let tok = self.config.token.trim().to_string();
            if tok.len() < 8 {
                return Err("Для Онлайн-режима укажи токен (минимум 8 символов).".to_string());
            }
            let pins = self.config.spki_pins.clone();
            let use_tls = if !pins.is_empty() {
                true
            } else {
                self.config.use_tls
            };

            self.log(&format!(
                "[1/4] Подключаю основной помощник ({}:{})...",
                eu_host, eu_port
            ));
            let rel_eu = match TokenRelayClient::connect(
                "EU",
                &eu_host,
                eu_port,
                &tok,
                use_tls,
                Duration::from_secs(8),
                &pins,
                true,
                Some(self.log_cb.clone()),
                Some(self.exclusions.clone()),
            ) {
                Ok(r) => {
                    self.log("      Основной помощник подключен.");
                    Some(r)
                }
                Err(e) => {
                    if self.config.dns_ignition_enabled {
                        self.log(&format!(
                            "      Основной помощник недоступен ({}) -> резерв DNS-Ignition активен.",
                            e
                        ));
                        None
                    } else {
                        return Err(e);
                    }
                }
            };
            *rt.relay_eu.lock().unwrap() = rel_eu.clone();

            let rel_msk = if let Some((mh, mp)) = parse_endpoint(&self.config.msk_endpoint, 8443) {
                self.log(&format!(
                    "[2/4] Подключаю доп. помощник для Google Anycast ({}:{})...",
                    mh, mp
                ));
                match TokenRelayClient::connect(
                    "MSK",
                    &mh,
                    mp,
                    &tok,
                    use_tls,
                    Duration::from_secs(8),
                    &[],
                    true,
                    Some(self.log_cb.clone()),
                    Some(self.exclusions.clone()),
                ) {
                    Ok(r) => {
                        self.log("      Дополнительный помощник подключен.");
                        Some(r)
                    }
                    Err(e) => {
                        self.log(&format!(
                            "      Доп. помощник недоступен ({}), работаю через основной.",
                            e
                        ));
                        None
                    }
                }
            } else {
                self.log("[2/4] Дополнительный помощник не указан, работаю через основной.");
                None
            };
            *rt.relay_msk.lock().unwrap() = rel_msk.clone();

            let me_incomp = self.clone();
            let qp = QuicBoosterProxy::new(
                LOCAL_LOOPBACK_IP,
                443,
                "",
                0,
                220,
                self.public_hybrid,
                self.config.dns_ignition_enabled,
                self.config.cf_geo_sticky_enabled,
                Some(self.exclusions.clone()),
                Some(self.log_cb.clone()),
                Some(Arc::new(move |h| me_incomp.mark_quic_incompatible(h))),
            )?;
            qp.start_with_relays(rel_eu.clone(), rel_msk);
            let iface = if qp.bind_ip.is_empty() {
                "auto".to_string()
            } else {
                qp.bind_ip.clone()
            };
            *rt.quic_proxy.lock().unwrap() = Some(qp);

            let me_lookup = self.clone();
            let me_unreach = self.clone();
            let bdoms = if self.config.is_public_helper {
                Some(self.config.public_ai_domains.clone())
            } else {
                None
            };
            let sb = TokenSniBridge::new(
                LOCAL_LOOPBACK_IP,
                &eu_host,
                eu_port,
                &tok,
                use_tls,
                pins,
                bdoms,
                rel_eu,
                Some(Arc::new(move |ip| me_lookup.lookup_loopback_host(ip))),
                Some(Arc::new(move |h| me_unreach.mark_bridge_unreachable(h))),
                None,
                Some(self.log_cb.clone()),
                Some(self.exclusions.clone()),
                self.evo_recipes.clone(),
            );
            sb.start(&[LOCAL_TCP_ONLY_IP], &[443, 80])?;
            *rt.sni_bridge.lock().unwrap() = Some(sb);
            self.log(&format!(
                "      Движок готов (прямой интерфейс: {}, без MITM).",
                iface
            ));
            self.log("[4/4] Включаю перехват WinDivert (DNS + STUN + LocalTlsProxy)...");
        } else {
            self.log("[1/2] Включаю TCP Timestamps (RFC 7323 PAWS) + SPLIT_0300_0304...");
            self.log("[2/2] Включаю локальный перехват WinDivert (PAWS + SNI + STUN)...");
        }

        let flt = main_divert_filter();
        let h = dll.open(&flt, WINDIVERT_LAYER_NETWORK, 100, WINDIVERT_FLAG_NONE)?;
        *rt.main_handle.lock().unwrap() = Some(h);
        self.running.store(true, Ordering::Relaxed);
        self.ready.store(true, Ordering::Relaxed);
        *self.started_at.lock().unwrap() = Some(Instant::now());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let _ = std::process::Command::new("ipconfig")
                .arg("/flushdns")
                .creation_flags(0x0800_0000)
                .output();
        }

        let me_maint = self.clone();
        let rt_maint = rt.clone();
        if let Ok(jh) = std::thread::Builder::new()
            .name("engine-maint".to_string())
            .spawn(move || me_maint.maintenance_loop(rt_maint))
        {
            *rt.maint_thread.lock().unwrap() = Some(jh);
        }

        if self.mode == "online" {
            self.log("[ГОТОВО] Онлайн-режим активен: QUIC-Браслет (прямой IP) + TCP-мост IPv4.");
        } else {
            self.log("[ГОТОВО] Локальный режим активен (без серверов).");
        }

        if !self.cancel_flag.load(Ordering::Relaxed) {
            on_ready();
        }

        self.recv_loop(rt, h);
        Ok(())
    }

    pub fn stop(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.running.store(false, Ordering::Relaxed);
        self.ready.store(false, Ordering::Relaxed);
        self.local_tls_proxy_active.store(false, Ordering::Relaxed);

        let rt_opt = self.runtime.lock().unwrap().take();
        if let Some(rt) = rt_opt {
            {
                let (lock, cvar) = &rt.maint_wakeup;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }
            // Shutdown + close WinDivert handles FIRST (lock send_lock around main_handle take so async DNS tasks never send on a closed handle!)
            let main_h = {
                let _g = rt.send_lock.lock().unwrap();
                rt.main_handle.lock().unwrap().take()
            };
            if let Some(h) = main_h {
                rt.dll.close(h);
            }
            if let Some(drt) = rt.dns_rt.lock().unwrap().take() {
                drt.shutdown_background();
            }
            self.pending_dns.lock().unwrap().clear();
            let proxy_h = rt.proxy_handle.lock().unwrap().take();
            if let Some(ph) = proxy_h {
                rt.dll.close(ph);
            }
            let stall_h = rt.stall_handle.lock().unwrap().take();
            if let Some(sh) = stall_h {
                rt.dll.close(sh);
            }

            // Join maint_thread, proxy_thread & stall_thread now that WinDivertShutdown unblocked recv
            let cur_id = std::thread::current().id();
            let maint_th = rt.maint_thread.lock().unwrap().take();
            if let Some(mt) = maint_th {
                if mt.thread().id() != cur_id {
                    let _ = mt.join();
                }
            }
            // Close any handles reopened concurrently right before maint_thread exited
            let proxy_h2 = rt.proxy_handle.lock().unwrap().take();
            if let Some(ph) = proxy_h2 {
                rt.dll.close(ph);
            }
            let stall_h2 = rt.stall_handle.lock().unwrap().take();
            if let Some(sh) = stall_h2 {
                rt.dll.close(sh);
            }
            let proxy_th = rt.proxy_thread.lock().unwrap().take();
            if let Some(pt) = proxy_th {
                if pt.thread().id() != cur_id {
                    let _ = pt.join();
                }
            }
            let stall_th = rt.stall_thread.lock().unwrap().take();
            if let Some(st) = stall_th {
                if st.thread().id() != cur_id {
                    let _ = st.join();
                }
            }

            // Stop all local proxy/bridge servers and wait for their sockets to unbind cleanly
            let sb_opt = rt.sni_bridge.lock().unwrap().take();
            if let Some(sb) = sb_opt {
                sb.stop();
            }
            let lp_opt = rt.local_tls_proxy.lock().unwrap().take();
            if let Some(lp) = lp_opt {
                lp.stop();
            }
            let tg_opt = rt.tg_bridge.lock().unwrap().take();
            if let Some(tg) = tg_opt {
                tg.stop();
            }
            let qp_opt = rt.quic_proxy.lock().unwrap().take();
            if let Some(qp) = qp_opt {
                qp.stop();
            }
            let r_eu = rt.relay_eu.lock().unwrap().take();
            if let Some(r) = r_eu {
                r.close();
            }
            let r_msk = rt.relay_msk.lock().unwrap().take();
            if let Some(r) = r_msk {
                r.close();
            }

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("ipconfig")
                    .arg("/flushdns")
                    .creation_flags(0x0800_0000)
                    .output();
            }
        }
    }

    fn inject_packet(
        &self,
        rt: &EngineRuntime,
        handle: isize,
        pkt: &mut [u8],
        addr: &WinDivertAddress,
        calc_cksum: bool,
        bad_tcp_cksum: bool,
    ) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        let mut send_addr = *addr;
        if calc_cksum || bad_tcp_cksum {
            rt.dll.calc_checksums(pkt, &mut send_addr);
        }
        if bad_tcp_cksum && pkt.len() >= 40 && (pkt[0] >> 4) == 4 && pkt[9] == 6 {
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl >= 20 && pkt.len() >= ihl + 18 {
                pkt[ihl + 16] ^= 0xFF;
                send_addr.flags &= !FLAG_TCP_CHECKSUM;
            }
        }
        let _g = rt.send_lock.lock().unwrap();
        if self.running.load(Ordering::Relaxed) {
            rt.dll.send(handle, pkt, &send_addr);
        }
    }

    fn inject_main_packet(
        &self,
        rt: &EngineRuntime,
        pkt: &mut [u8],
        addr: &WinDivertAddress,
        calc_cksum: bool,
    ) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        let mut send_addr = *addr;
        if calc_cksum {
            rt.dll.calc_checksums(pkt, &mut send_addr);
        }
        let _g = rt.send_lock.lock().unwrap();
        if self.running.load(Ordering::Relaxed) {
            if let Some(h) = *rt.main_handle.lock().unwrap() {
                rt.dll.send(h, pkt, &send_addr);
            }
        }
    }

    fn pass_packet(&self, rt: &EngineRuntime, handle: isize, pkt: &[u8], addr: &WinDivertAddress) {
        let _g = rt.send_lock.lock().unwrap();
        if self.running.load(Ordering::Relaxed) {
            rt.dll.send(handle, pkt, addr);
        }
    }

    fn is_packet_excluded(&self, pkt: &[u8]) -> bool {
        if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 {
            return false;
        }
        let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        match pkt[9] {
            6 => self.exclusions.contains_tcp(sport) || self.exclusions.contains_tcp(dport),
            17 => self.exclusions.contains_udp(sport) || self.exclusions.contains_udp(dport),
            _ => false,
        }
    }

    fn recv_loop(self: &Arc<Self>, rt: Arc<EngineRuntime>, h: isize) {
        let mut buf = vec![0u8; 65535];
        let mut addr = WinDivertAddress::default();
        let mut consecutive_errs = 0u32;

        while self.running.load(Ordering::Relaxed) {
            let Some(n) = rt.dll.recv(h, &mut buf, &mut addr) else {
                if !self.running.load(Ordering::Relaxed) {
                    break;
                }
                consecutive_errs += 1;
                if consecutive_errs > 32 {
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            };
            consecutive_errs = 0;
            if n == 0 {
                continue;
            }
            let pkt = &buf[..n];

            // Always honor PortExclusions first so Evo-Engine / LocalTlsProxy / DnsIgnition pass untouched!
            if self.is_packet_excluded(pkt) {
                self.pass_packet(&rt, h, pkt, &addr);
                continue;
            }

            // Inbound passive branch
            if (addr.flags & FLAG_OUTBOUND) == 0 {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
                    if pkt[9] == 6 {
                        self.observe_inbound_tcp(pkt, &addr);
                    } else if pkt[9] == 17 && self.observe_inbound_dns_v4(&rt, pkt, &addr) {
                        continue;
                    }
                }
                self.pass_packet(&rt, h, pkt, &addr);
                continue;
            }

            let ip_ver = pkt[0] >> 4;
            if ip_ver == 6 {
                if let Some((src16, sport, dst16, dport, payload)) = parse_ipv6_udp(pkt) {
                    if dport == 53 {
                        if let Some(resp_dns) = self.build_dns_reply_if_boosted(payload) {
                            let mut resp = build_ipv6_udp_packet(
                                &dst16, dport, &src16, sport, &resp_dns, 64,
                            );
                            let in_addr = make_inbound_addr(&addr, true);
                            self.inject_packet(&rt, h, &mut resp, &in_addr, true, false);
                            continue;
                        }
                        if self.handle_protected_outbound_dns_v6(
                            &rt, h, &src16, sport, &dst16, payload, &addr,
                        ) {
                            continue;
                        }
                    } else if dport == 443 {
                        let s_ip = std::net::Ipv6Addr::from(src16).to_string();
                        let d_ip = std::net::Ipv6Addr::from(dst16).to_string();
                        if self.handle_local_quic_udp(&rt, h, &s_ip, sport, &d_ip, 443, payload, None, None) {
                            continue;
                        }
                    }
                } else if pkt.len() >= 105 && pkt[6] == 6 && self.handle_ipv6_tcp_fallback(&rt, h, pkt, &addr) {
                    continue;
                }
                self.pass_packet(&rt, h, pkt, &addr);
                continue;
            }

            if ip_ver != 4 {
                self.pass_packet(&rt, h, pkt, &addr);
                continue;
            }

            let proto = pkt[9];
            if proto == 17 {
                if let Some((src_ip, src_port, dst_ip, dst_port, payload)) = parse_ipv4_udp(pkt) {
                    if dst_port == 53 {
                        if let Some(resp_dns) = self.build_dns_reply_if_boosted(payload) {
                            if let Some(mut resp_pkt) = build_ipv4_udp_packet(
                                &dst_ip, dst_port, &src_ip, src_port, &resp_dns, self.next_ip_id(), 64,
                            ) {
                                let in_addr = make_inbound_addr(&addr, false);
                                self.inject_packet(&rt, h, &mut resp_pkt, &in_addr, true, false);
                                continue;
                            }
                        }
                        if self.handle_protected_outbound_dns_v4(
                            &rt, h, &src_ip, src_port, &dst_ip, payload, &addr,
                        ) {
                            continue;
                        }
                        self.pass_packet(&rt, h, pkt, &addr);
                        continue;
                    }
                    if is_stun_voice_port(dst_port) {
                        self.handle_stun_voice_udp(
                            &rt, h, &src_ip, src_port, &dst_ip, dst_port, payload, &addr,
                        );
                        self.pass_packet(&rt, h, pkt, &addr);
                        continue;
                    }
                    if dst_port == 443
                        && self.handle_local_quic_udp(
                            &rt,
                            h,
                            &src_ip,
                            src_port,
                            &dst_ip,
                            dst_port,
                            payload,
                            Some(pkt),
                            Some(&addr),
                        )
                    {
                        continue;
                    }
                }
            } else if proto == 6 {
                if rt.tg_bridge.lock().unwrap().is_some()
                    && self.handle_telegram_tcp_reflect(&rt, h, pkt, &addr)
                {
                    continue;
                }
                if self.mode == "online" && self.handle_stale_tcp_reset(&rt, h, pkt, &addr) {
                    continue;
                }
                if self.handle_local_tcp_bypass(&rt, h, pkt, &addr) {
                    continue;
                }
            }

            self.pass_packet(&rt, h, pkt, &addr);
        }
    }

    /// Dedicated LocalTlsProxy outbound reflection loop.
    /// Drains all already-queued packets cleanly until `shutdown_recv` causes `recv` to return None,
    /// guaranteeing zero packet loss during alternating-priority filter hot-swaps!
    fn proxy_recv_loop(self: Arc<Self>, rt: Arc<EngineRuntime>, ph: isize) {
        let mut buf = vec![0u8; 65535];
        let mut addr = WinDivertAddress::default();
        loop {
            let Some(n) = rt.dll.recv(ph, &mut buf, &mut addr) else {
                break;
            };
            if n == 0 || !self.running.load(Ordering::Relaxed) {
                continue;
            }
            let pkt = &buf[..n];
            if self.is_packet_excluded(pkt) {
                self.pass_packet(&rt, ph, pkt, &addr);
                continue;
            }
            if (addr.flags & FLAG_OUTBOUND) != 0 && self.handle_tls_proxy_reflect(&rt, ph, pkt, &addr)
            {
                continue;
            }
            self.pass_packet(&rt, ph, pkt, &addr);
        }
    }

    /// Dedicated inbound StallWatch observation loop (isolated from LocalTlsProxy).
    fn stall_recv_loop(self: Arc<Self>, rt: Arc<EngineRuntime>, sh: isize) {
        let mut buf = vec![0u8; 65535];
        let mut addr = WinDivertAddress::default();
        loop {
            let Some(n) = rt.dll.recv(sh, &mut buf, &mut addr) else {
                break;
            };
            if n == 0 || !self.running.load(Ordering::Relaxed) {
                continue;
            }
            let pkt = &buf[..n];
            if !self.is_packet_excluded(pkt)
                && (addr.flags & FLAG_OUTBOUND) == 0
                && pkt.len() >= 40
                && (pkt[0] >> 4) == 4
                && pkt[9] == 6
            {
                self.update_stall_watch_inbound(pkt);
            }
            self.pass_packet(&rt, sh, pkt, &addr);
        }
    }

    fn handle_tls_proxy_reflect(
        &self,
        rt: &EngineRuntime,
        dh: isize,
        pkt: &[u8],
        out_addr: &WinDivertAddress,
    ) -> bool {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return false;
        }
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let tcp_flags = pkt[ihl + 13];
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();

        if src_port != LOCAL_TLS_PROXY_PORT
            && matches!(dst_port, 443 | 2053 | 2083 | 2087 | 2096 | 8443)
        {
            // SYN-gated reflection: ONLY reflect connections whose initial SYN was routed to LocalTlsProxy,
            // so mid-playback `tracked_tls_ips.insert(ip)` NEVER hijacks or kills already-established direct TCP flows!
            let is_pure_syn = (tcp_flags & 0x12) == 0x02;
            let flow_key = (dst_ip.clone(), src_port);
            let now = Instant::now();
            let should_reflect = if is_pure_syn && self.tracked_tls_ips.contains(&dst_ip) {
                self.tracked_tls_ips.touch(&dst_ip);
                {
                    let mut flows = self.tls_reflected_flows.lock().unwrap();
                    if flows.len() > 4096 {
                        flows.retain(|_, ts| now.duration_since(*ts).as_secs_f64() < 180.0);
                    }
                    flows.insert(flow_key.clone(), now);
                }
                {
                    let mut map = self.tls_orig_ports.lock().unwrap();
                    if map.len() > 4096 {
                        map.clear();
                    }
                    map.insert(flow_key, dst_port);
                }
                true
            } else {
                let mut flows = self.tls_reflected_flows.lock().unwrap();
                if let Some(ts) = flows.get_mut(&flow_key) {
                    *ts = now;
                    true
                } else {
                    false
                }
            };
            if !should_reflect {
                return false;
            }
            let mut ref_pkt = pkt.to_vec();
            let (s0, s1, s2, s3) = (pkt[12], pkt[13], pkt[14], pkt[15]);
            let (d0, d1, d2, d3) = (pkt[16], pkt[17], pkt[18], pkt[19]);
            ref_pkt[12..16].copy_from_slice(&[d0, d1, d2, d3]);
            ref_pkt[16..20].copy_from_slice(&[s0, s1, s2, s3]);
            ref_pkt[ihl + 2..ihl + 4].copy_from_slice(&LOCAL_TLS_PROXY_PORT.to_be_bytes());
            let in_addr = make_inbound_addr(out_addr, false);
            self.inject_packet(rt, dh, &mut ref_pkt, &in_addr, true, false);
            return true;
        }

        if src_port == LOCAL_TLS_PROXY_PORT {
            let flow_key = (dst_ip, dst_port);
            {
                let mut flows = self.tls_reflected_flows.lock().unwrap();
                if let Some(ts) = flows.get_mut(&flow_key) {
                    *ts = Instant::now();
                }
            }
            let orig_dp = self
                .tls_orig_ports
                .lock()
                .unwrap()
                .get(&flow_key)
                .copied()
                .unwrap_or(443);
            let mut ref_pkt = pkt.to_vec();
            let (s0, s1, s2, s3) = (pkt[12], pkt[13], pkt[14], pkt[15]);
            let (d0, d1, d2, d3) = (pkt[16], pkt[17], pkt[18], pkt[19]);
            ref_pkt[12..16].copy_from_slice(&[d0, d1, d2, d3]);
            ref_pkt[16..20].copy_from_slice(&[s0, s1, s2, s3]);
            ref_pkt[ihl..ihl + 2].copy_from_slice(&orig_dp.to_be_bytes());
            let in_addr = make_inbound_addr(out_addr, false);
            self.inject_packet(rt, dh, &mut ref_pkt, &in_addr, true, false);
            return true;
        }

        false
    }

    fn update_stall_watch_inbound(&self, pkt: &[u8]) {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if pkt.len() < ihl + 20 {
            return;
        }
        let thl = (((pkt[ihl + 12] >> 4) & 0x0F) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        let end_pos = total_len.min(pkt.len());
        if end_pos < ihl + thl {
            return;
        }
        let payload = &pkt[ihl + thl..end_pos];
        let payload_len = payload.len();
        if payload_len == 0 {
            return;
        }
        let srv_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
        if self.tracked_tls_ips.contains(&srv_ip) {
            self.stall_watches.lock().unwrap().remove_by_ip(&srv_ip);
            return;
        }
        let cli_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let seq = u32::from_be_bytes(pkt[ihl + 4..ihl + 8].try_into().unwrap());
        let ack = u32::from_be_bytes(pkt[ihl + 8..ihl + 12].try_into().unwrap());
        let seq_end = seq.wrapping_add(payload_len as u32);

        let mut tbl = self.stall_watches.lock().unwrap();
        let key = (srv_ip.clone(), cli_port);
        let remove_now = if let Some(entry) = tbl.entries.get_mut(&key) {
            if seq == entry.last_srv_seq_end {
                entry.tracker.feed(payload);
                entry.bytes_after_sh = entry.bytes_after_sh.saturating_add(payload_len);
                entry.last_srv_seq_end = seq_end;
            } else if seq_end != entry.sh_seq_end && seq != entry.sh_seq_end.wrapping_sub(payload_len as u32) {
                // Out-of-order or retransmit segment: avoid false mid-record stall on desynced sequence
                let adv = seq_end.wrapping_sub(entry.last_srv_seq_end) as i32;
                if adv > 0 && adv < 65_536 {
                    entry.tracker.desynced = true;
                    entry.bytes_after_sh = entry.bytes_after_sh.saturating_add(adv as usize);
                    entry.last_srv_seq_end = seq_end;
                }
            }
            entry.last_srv_ack = ack;
            entry.last_rx_at = Instant::now();
            entry.bytes_after_sh > StallWatchTable::STALL_BAND_MAX
        } else {
            false
        };
        if remove_now {
            tbl.remove(&srv_ip, cli_port);
        }
    }

    fn should_route_via_local_tls_proxy(&self, sni: &str, ch_bytes: &[u8]) -> Option<&'static str> {
        if has_ech_extension(ch_bytes) {
            return Some("ech_0xfe0d");
        }
        let h = sni.trim().to_ascii_lowercase();
        let fam = if h.contains("instagram") || h.contains("fbcdn") || h.contains("facebook") {
            "meta"
        } else if h.contains("discord") {
            "discord"
        } else if h.contains("rutracker") || h.contains("cloudflare") {
            "ech"
        } else {
            "youtube"
        };
        let recipes = self.evo_recipes.lock().unwrap();
        for (k, code) in recipes.iter() {
            if k == fam || k.ends_with(&format!(":{}", fam)) {
                if let Ok(g) = parse_evo_code(code) {
                    if g.split_mode.starts_with("tls_") {
                        return Some("evo_tls_recipe");
                    }
                }
            }
        }
        None
    }

    fn handle_telegram_tcp_reflect(
        &self,
        rt: &EngineRuntime,
        h: isize,
        pkt_bytes: &[u8],
        out_addr: &WinDivertAddress,
    ) -> bool {
        if pkt_bytes.len() < 40 || (pkt_bytes[0] >> 4) != 4 || pkt_bytes[9] != 6 {
            return false;
        }
        let ihl = ((pkt_bytes[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt_bytes.len() < ihl + 20 {
            return false;
        }
        let src_port = u16::from_be_bytes([pkt_bytes[ihl], pkt_bytes[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt_bytes[ihl + 2], pkt_bytes[ihl + 3]]);
        let dst_ip = Ipv4Addr::new(pkt_bytes[16], pkt_bytes[17], pkt_bytes[18], pkt_bytes[19]).to_string();

        if src_port != TG_PROXY_PORT
            && matches!(dst_port, 443 | 80 | 5222)
            && is_telegram_dc_ipv4(&dst_ip)
        {
            {
                let mut map = self.tg_orig_port.lock().unwrap();
                if map.len() > 4096 {
                    map.clear();
                }
                map.insert((dst_ip, src_port), dst_port);
            }
            let mut ref_pkt = pkt_bytes.to_vec();
            let (s0, s1, s2, s3) = (pkt_bytes[12], pkt_bytes[13], pkt_bytes[14], pkt_bytes[15]);
            let (d0, d1, d2, d3) = (pkt_bytes[16], pkt_bytes[17], pkt_bytes[18], pkt_bytes[19]);
            ref_pkt[12..16].copy_from_slice(&[d0, d1, d2, d3]);
            ref_pkt[16..20].copy_from_slice(&[s0, s1, s2, s3]);
            ref_pkt[ihl + 2..ihl + 4].copy_from_slice(&TG_PROXY_PORT.to_be_bytes());
            let in_addr = make_inbound_addr(out_addr, false);
            self.inject_packet(rt, h, &mut ref_pkt, &in_addr, true, false);
            return true;
        }

        if src_port == TG_PROXY_PORT {
            let orig_dp = self
                .tg_orig_port
                .lock()
                .unwrap()
                .get(&(dst_ip, dst_port))
                .copied()
                .unwrap_or(443);
            let mut ref_pkt = pkt_bytes.to_vec();
            let (s0, s1, s2, s3) = (pkt_bytes[12], pkt_bytes[13], pkt_bytes[14], pkt_bytes[15]);
            let (d0, d1, d2, d3) = (pkt_bytes[16], pkt_bytes[17], pkt_bytes[18], pkt_bytes[19]);
            ref_pkt[12..16].copy_from_slice(&[d0, d1, d2, d3]);
            ref_pkt[16..20].copy_from_slice(&[s0, s1, s2, s3]);
            ref_pkt[ihl..ihl + 2].copy_from_slice(&orig_dp.to_be_bytes());
            let in_addr = make_inbound_addr(out_addr, false);
            self.inject_packet(rt, h, &mut ref_pkt, &in_addr, true, false);
            return true;
        }

        false
    }

    fn observe_inbound_tcp(&self, pkt_bytes: &[u8], in_addr: &WinDivertAddress) {
        let now = Instant::now();
        let res = self.tcp_strategy_mgr.lock().unwrap().on_inbound_tcp(pkt_bytes, now);
        if let Some((kind, sni, detail)) = res {
            match kind {
                "rst_switch" => {
                    self.log(&format!(
                        "[АВТО-СТРАТЕГИЯ] {}: сброс RST -> переключаю на {}",
                        sni, detail
                    ));
                }
                "alert_switch" => {
                    self.log(&format!(
                        "[АВТО-СТРАТЕГИЯ] {}: TLS Alert -> переключаю на {}",
                        sni, detail
                    ));
                }
                "confirmed" => {
                    self.log(&format!("[АВТО-СТРАТЕГИЯ] {}: подтверждена {}", sni, detail));
                }
                _ => {}
            }
        }

        // Register raw StallBreak watch on ServerHello (0x16 ... 0x02) on port 443
        if pkt_bytes.len() >= 46 && (pkt_bytes[0] >> 4) == 4 && pkt_bytes[9] == 6 {
            let ihl = ((pkt_bytes[0] & 0x0F) as usize) * 4;
            if ihl >= 20 && pkt_bytes.len() >= ihl + 20 {
                let thl = (((pkt_bytes[ihl + 12] >> 4) & 0x0F) as usize) * 4;
                let total_len = u16::from_be_bytes([pkt_bytes[2], pkt_bytes[3]]) as usize;
                let end_pos = total_len.min(pkt_bytes.len());
                let srv_port = u16::from_be_bytes([pkt_bytes[ihl], pkt_bytes[ihl + 1]]);
                if srv_port == 443 && end_pos >= ihl + thl + 6 {
                    let payload = &pkt_bytes[ihl + thl..end_pos];
                    if payload[0] == 0x16 && payload[5] == 0x02 {
                        let srv_ip = Ipv4Addr::new(
                            pkt_bytes[12],
                            pkt_bytes[13],
                            pkt_bytes[14],
                            pkt_bytes[15],
                        );
                        if self.tracked_tls_ips.contains(&srv_ip.to_string()) {
                            return;
                        }
                        let cli_ip = Ipv4Addr::new(
                            pkt_bytes[16],
                            pkt_bytes[17],
                            pkt_bytes[18],
                            pkt_bytes[19],
                        );
                        let cli_port = u16::from_be_bytes([pkt_bytes[ihl + 2], pkt_bytes[ihl + 3]]);
                        let srv_seq =
                            u32::from_be_bytes(pkt_bytes[ihl + 4..ihl + 8].try_into().unwrap());
                        let cli_ack =
                            u32::from_be_bytes(pkt_bytes[ihl + 8..ihl + 12].try_into().unwrap());
                        let sh_seq_end = srv_seq.wrapping_add(payload.len() as u32);
                        let sni = self
                            .lookup_bypass_sni_for_ip(&srv_ip.to_string())
                            .unwrap_or_else(|| srv_ip.to_string());
                        if is_local_tcp_bypass(&sni) {
                            let mut out_a = *in_addr;
                            out_a.flags |= FLAG_OUTBOUND;
                            let mut tracker = TlsRecordStreamTracker::new();
                            tracker.feed(payload);
                            let prev_gen = {
                                let mut tbl = self.stall_watches.lock().unwrap();
                                let g = tbl.generation;
                                tbl.insert(RawStallWatchEntry {
                                    srv_ip,
                                    cli_ip,
                                    cli_port,
                                    sni,
                                    sh_seq_end,
                                    last_srv_seq_end: sh_seq_end,
                                    last_srv_ack: cli_ack,
                                    bytes_after_sh: payload.len(),
                                    tracker,
                                    created_at: now,
                                    last_rx_at: now,
                                    out_addr: out_a,
                                });
                                tbl.generation != g
                            };
                            if prev_gen {
                                self.notify_dyn_change();
                            }
                        }
                    }
                }
            }
        }
    }

    fn prewarm_dns_ips(&self, qname: &str, ips: &[String]) {
        if qname.is_empty() || ips.is_empty() {
            return;
        }
        let bypass_ok = !self.is_helper_host(qname) && is_local_tcp_bypass(qname);
        let prewarm_ltp = bypass_ok
            && self.local_tls_proxy_active.load(Ordering::Relaxed)
            && !self.is_online_loopback_domain(qname)
            && domain_matches(qname, PREWARM_LOCAL_TLS_PROXY_SUFFIXES);
        let mut prewarmed_any = false;
        for ip in ips.iter().take(8) {
            self.record_ip_sni(ip, qname, bypass_ok);
            // Pre-warm LocalTlsProxy (SPLIT_0300_0304, full-duplex, MLKEM768+ECH native) for DPI-blocked
            // video/media/social domains right when DNS A arrives so Chrome's very first TCP SYN succeeds
            // with 0 RSTs and 0 raw-PAWS timeouts, while staying on real public IPv4 (100% Chrome 159 LNA safe!).
            if prewarm_ltp
                && !self.is_helper_host(ip)
                && self.tracked_tls_ips.insert(ip, "dns_split")
            {
                self.stall_watches.lock().unwrap().remove_by_ip(ip);
                prewarmed_any = true;
            }
        }
        if prewarmed_any {
            self.notify_dyn_change();
        }
    }

    fn build_dns_reply_packet(&self, entry: &PendingDnsEntry, resp_dns: &[u8]) -> Option<Vec<u8>> {
        if entry.is_v6 {
            let src: std::net::Ipv6Addr = entry.dns_ip.parse().ok()?;
            let dst: std::net::Ipv6Addr = entry.cli_ip.parse().ok()?;
            Some(build_ipv6_udp_packet(&src.octets(), 53, &dst.octets(), entry.cli_port, resp_dns, 64))
        } else {
            build_ipv4_udp_packet(&entry.dns_ip, 53, &entry.cli_ip, entry.cli_port, resp_dns, self.next_ip_id(), 64)
        }
    }

    fn build_dns_query_packet(&self, entry: &PendingDnsEntry) -> Option<Vec<u8>> {
        if entry.is_v6 {
            let src: std::net::Ipv6Addr = entry.cli_ip.parse().ok()?;
            let dst: std::net::Ipv6Addr = entry.dns_ip.parse().ok()?;
            Some(build_ipv6_udp_packet(&src.octets(), entry.cli_port, &dst.octets(), 53, &entry.query_payload, 64))
        } else {
            build_ipv4_udp_packet(&entry.cli_ip, entry.cli_port, &entry.dns_ip, 53, &entry.query_payload, self.next_ip_id(), 64)
        }
    }

    /// Resolve `entry.qname` via encrypted DNS and answer the client.
    /// - `fallback_raw_inbound`: intercepted ISP reply to re-inject when encrypted DNS cannot do better.
    /// - `query_was_dropped`: the original outbound query was swallowed, so on failure it is re-sent and on
    ///   NXDOMAIN/NODATA an explicit NXDOMAIN is synthesized (otherwise the app would hang until timeout).
    fn spawn_secure_dns_reply(
        self: &Arc<Self>,
        rt: &Arc<EngineRuntime>,
        entry: PendingDnsEntry,
        fallback_raw_inbound: Option<(Vec<u8>, WinDivertAddress)>,
        mark_poisoned_on_success: bool,
        query_was_dropped: bool,
    ) {
        let handle_opt = rt.dns_rt.lock().unwrap().as_ref().map(|r| r.handle().clone());
        let Some(rt_handle) = handle_opt else {
            if query_was_dropped {
                if let Some(mut q_pkt) = self.build_dns_query_packet(&entry) {
                    self.inject_main_packet(rt, &mut q_pkt, &entry.out_addr, true);
                }
            }
            return;
        };
        let me = self.clone();
        let rt_c = rt.clone();
        rt_handle.spawn(async move {
            let relay_eu = if me.mode == "online" {
                rt_c.relay_eu.lock().unwrap().clone()
            } else {
                None
            };
            let (res, _via) = me.secure_dns.resolve_ipv4(&entry.qname, relay_eu).await;
            if !me.running.load(Ordering::Relaxed) {
                return;
            }
            let in_addr = make_inbound_addr(&entry.out_addr, entry.is_v6);
            if let Some(ref ips) = res {
                if !ips.is_empty() {
                    if mark_poisoned_on_success && me.secure_dns.mark_poisoned() {
                        me.log(&format!(
                            "[DNS-ЗАЩИТА] Провайдер блокирует/подменяет обычный DNS ({}) -> перехожу на шифрованный DoT/DoH",
                            entry.qname
                        ));
                    }
                    me.prewarm_dns_ips(&entry.qname, ips);
                    if let Some(resp_dns) = build_dns_a_multi_response(
                        &entry.query_payload,
                        entry.q_end,
                        ips,
                        120,
                        entry.has_edns,
                    ) {
                        if let Some(mut resp_pkt) = me.build_dns_reply_packet(&entry, &resp_dns) {
                            me.inject_main_packet(&rt_c, &mut resp_pkt, &in_addr, true);
                            return;
                        }
                    }
                }
            }
            if let Some((mut raw_in, raw_addr)) = fallback_raw_inbound {
                me.inject_main_packet(&rt_c, &mut raw_in, &raw_addr, false);
                return;
            }
            if !query_was_dropped {
                // Plain query is still in flight (watchdog path): let the ISP answer arrive on its own
                return;
            }
            match res {
                Some(_) => {
                    // Encrypted resolver says NXDOMAIN/NODATA: answer right away
                    let mut nx = build_dns_empty_noerror(&entry.query_payload, entry.q_end, entry.has_edns);
                    if nx.len() > 3 {
                        nx[3] = (nx[3] & 0xF0) | 3;
                    }
                    if let Some(mut resp_pkt) = me.build_dns_reply_packet(&entry, &nx) {
                        me.inject_main_packet(&rt_c, &mut resp_pkt, &in_addr, true);
                    }
                }
                None => {
                    // Every encrypted path failed: re-send the original plain query so the app does not hang
                    if let Some(mut q_pkt) = me.build_dns_query_packet(&entry) {
                        me.inject_main_packet(&rt_c, &mut q_pkt, &entry.out_addr, true);
                    }
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_protected_outbound_dns_v4(
        self: &Arc<Self>,
        rt: &Arc<EngineRuntime>,
        h: isize,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        payload: &[u8],
        addr: &WinDivertAddress,
    ) -> bool {
        let Some((txid, qname, qtype, qclass, q_end, arcount)) = parse_dns_question(payload) else {
            return false;
        };
        if qclass != 1 || qtype != 1 || !self.should_protect_dns(&qname) {
            return false;
        }
        let has_edns = arcount > 0;

        // 1) Instant cached encrypted DNS hit (<0.1ms)
        if let Some(ips) = self.secure_dns.cached_ips(&qname) {
            self.prewarm_dns_ips(&qname, &ips);
            if let Some(resp_dns) = build_dns_a_multi_response(payload, q_end, &ips, 120, has_edns) {
                if let Some(mut resp_pkt) = build_ipv4_udp_packet(
                    dst_ip,
                    53,
                    src_ip,
                    src_port,
                    &resp_dns,
                    self.next_ip_id(),
                    64,
                ) {
                    let in_addr = make_inbound_addr(addr, false);
                    self.inject_packet(rt, h, &mut resp_pkt, &in_addr, true, false);
                    return true;
                }
            }
        }

        let entry = PendingDnsEntry {
            cli_ip: src_ip.to_string(),
            cli_port: src_port,
            dns_ip: dst_ip.to_string(),
            qname: qname.clone(),
            query_payload: payload.to_vec(),
            q_end,
            has_edns,
            is_v6: false,
            out_addr: *addr,
            created_at: Instant::now(),
        };

        // 2) ISP already known to block/poison UDP:53 -> drop plain query and resolve directly via DoT/DoH!
        if self.secure_dns.is_poisoned() {
            self.spawn_secure_dns_reply(rt, entry, None, false, true);
            return true;
        }

        // 3) Normal ISP fast-path: pass plain UDP:53 untouched AND arm a 700ms silence/poisoning watchdog
        let key: PendingDnsKey = (src_ip.to_string(), src_port, dst_ip.to_string(), txid);
        {
            let mut map = self.pending_dns.lock().unwrap();
            if map.len() >= 128 {
                let now = Instant::now();
                map.retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(5));
            }
            map.insert(key.clone(), entry);
        }
        let handle_opt = rt.dns_rt.lock().unwrap().as_ref().map(|r| r.handle().clone());
        if let Some(rt_handle) = handle_opt {
            let me = self.clone();
            let rt_c = rt.clone();
            rt_handle.spawn(async move {
                tokio::time::sleep(Duration::from_millis(700)).await;
                if !me.running.load(Ordering::Relaxed) {
                    return;
                }
                let entry_opt = me.pending_dns.lock().unwrap().remove(&key);
                if let Some(pending) = entry_opt {
                    me.spawn_secure_dns_reply(&rt_c, pending, None, true, false);
                }
            });
        }
        false
    }

    /// IPv6 transport for DNS (common on dual-stack Beeline / Rostelecom / MGTS home routers):
    /// only cached answers and already-detected UDP:53 poisoning are handled here, because inbound
    /// IPv6 replies are not observed (no watchdog, so no false "poisoned" verdicts).
    #[allow(clippy::too_many_arguments)]
    fn handle_protected_outbound_dns_v6(
        self: &Arc<Self>,
        rt: &Arc<EngineRuntime>,
        h: isize,
        src16: &[u8; 16],
        sport: u16,
        dst16: &[u8; 16],
        payload: &[u8],
        addr: &WinDivertAddress,
    ) -> bool {
        let Some((_txid, qname, qtype, qclass, q_end, arcount)) = parse_dns_question(payload) else {
            return false;
        };
        if qclass != 1 || qtype != 1 || !self.should_protect_dns(&qname) {
            return false;
        }
        let has_edns = arcount > 0;
        if let Some(ips) = self.secure_dns.cached_ips(&qname) {
            self.prewarm_dns_ips(&qname, &ips);
            if let Some(resp_dns) = build_dns_a_multi_response(payload, q_end, &ips, 120, has_edns) {
                let mut resp = build_ipv6_udp_packet(dst16, 53, src16, sport, &resp_dns, 64);
                let in_addr = make_inbound_addr(addr, true);
                self.inject_packet(rt, h, &mut resp, &in_addr, true, false);
                return true;
            }
        }
        if !self.secure_dns.is_poisoned() {
            return false;
        }
        let entry = PendingDnsEntry {
            cli_ip: std::net::Ipv6Addr::from(*src16).to_string(),
            cli_port: sport,
            dns_ip: std::net::Ipv6Addr::from(*dst16).to_string(),
            qname,
            query_payload: payload.to_vec(),
            q_end,
            has_edns,
            is_v6: true,
            out_addr: *addr,
            created_at: Instant::now(),
        };
        self.spawn_secure_dns_reply(rt, entry, None, false, true);
        true
    }

    /// Observes inbound IPv4 UDP:53 responses.
    /// Returns true if a poisoned/failed response for a tracked protected domain was intercepted and dropped
    /// (replaced asynchronously via DoT/DoH).
    fn observe_inbound_dns_v4(
        self: &Arc<Self>,
        rt: &Arc<EngineRuntime>,
        pkt_bytes: &[u8],
        in_addr: &WinDivertAddress,
    ) -> bool {
        let Some((sip, sport, dip, dport, payload)) = parse_ipv4_udp(pkt_bytes) else {
            return false;
        };
        if sport != 53 {
            return false;
        }
        if let Some((txid, _rcode, qname, qtype, _all_ips)) = parse_dns_response_info(payload) {
            if qtype == 1 {
                let key: PendingDnsKey = (dip.clone(), dport, sip.clone(), txid);
                let pending_opt = self.pending_dns.lock().unwrap().remove(&key);
                if let Some(pending) = pending_opt {
                    if is_clean_dns_a_response(payload) {
                        if let Some((_qn, ips)) = parse_dns_a_answers(payload) {
                            self.prewarm_dns_ips(&qname, &ips);
                        }
                        return false;
                    }
                    // Poisoned / NXDOMAIN / SERVFAIL / REFUSED / empty / spoofed stub IP ->
                    // suppress poisoned reply and verify via encrypted DoT/DoH!
                    self.spawn_secure_dns_reply(
                        rt,
                        pending,
                        Some((pkt_bytes.to_vec(), *in_addr)),
                        true,
                        false,
                    );
                    return true;
                }
            }
        }
        let Some((qname, ips)) = parse_dns_a_answers(payload) else {
            return false;
        };
        self.prewarm_dns_ips(&qname, &ips);
        false
    }

    pub fn record_ip_sni(&self, dst_ip: &str, sni: &str, bypass_ok: bool) {
        let now = Instant::now();
        let mut cache = self.ip_sni_cache.lock().unwrap();
        if cache.len() >= 512 && !cache.contains_key(dst_ip) {
            if let Some(k) = cache.keys().next().cloned() {
                cache.remove(&k);
            }
        }
        if !bypass_ok {
            cache.insert(dst_ip.to_string(), (String::new(), now));
            return;
        }
        if let Some((prev_sni, ts)) = cache.get(dst_ip) {
            if prev_sni.is_empty() && now.duration_since(*ts).as_secs_f64() < 600.0 {
                return;
            }
        }
        cache.insert(dst_ip.to_string(), (sni.to_string(), now));
    }

    fn lookup_bypass_sni_for_ip(&self, dst_ip: &str) -> Option<String> {
        let mut cache = self.ip_sni_cache.lock().unwrap();
        let (sni, ts) = cache.get(dst_ip)?.clone();
        if ts.elapsed().as_secs_f64() > 600.0 {
            cache.remove(dst_ip);
            return None;
        }
        if sni.is_empty() {
            None
        } else {
            Some(sni)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_stun_voice_udp(
        &self,
        rt: &EngineRuntime,
        h: isize,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
        out_addr: &WinDivertAddress,
    ) {
        let now = Instant::now();
        let newly_seen = {
            let mut tr = self.stun_tracker.lock().unwrap();
            tr.should_inject(src_ip, src_port, dst_ip, dst_port, payload, now)
        };
        let Some(newly) = newly_seen else {
            return;
        };
        let decoy = build_discord_voice_decoy();
        for _ in 0..STUN_VOICE_DEC_REPEATS {
            if let Some(mut dpkt) = build_ipv4_udp_packet(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                &decoy,
                self.next_ip_id(),
                64,
            ) {
                self.inject_packet(rt, h, &mut dpkt, out_addr, true, false);
            }
        }
        self.total_voice_bypassed.fetch_add(1, Ordering::Relaxed);
        if newly {
            self.log(&format!(
                "[STUN/ГОЛОС] Обход для звонка ({}:{}) -> локально",
                dst_ip, dst_port
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_local_quic_udp(
        &self,
        rt: &EngineRuntime,
        h: isize,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
        orig_pkt: Option<&[u8]>,
        out_addr: Option<&WinDivertAddress>,
    ) -> bool {
        if payload.is_empty() {
            return false;
        }
        let now = Instant::now();
        let key = (src_ip.to_string(), src_port, dst_ip.to_string(), dst_port);
        if self.local_quic_drop_flows.lock().unwrap().contains_key(&key) {
            return self.drop_local_quic_flow(rt, h, key, now, orig_pkt, out_addr);
        }
        if (payload[0] & 0x80) == 0 {
            return false;
        }
        let chunks = extract_crypto_from_quic_initial(payload);
        if chunks.is_empty() {
            return false;
        }
        let sni = {
            let mut pend = self.local_quic_pending.lock().unwrap();
            let entry = pend
                .entry(key.clone())
                .or_insert_with(|| (StreamReassembler::new(), now));
            for (off, cdata) in chunks {
                entry.0.add(off, &cdata);
            }
            if let Some(s) = extract_sni_from_reasm(&entry.0) {
                pend.remove(&key);
                s
            } else {
                if self.mode == "local" && orig_pkt.is_some() {
                    if let Some(cached_sni) = self.lookup_bypass_sni_for_ip(dst_ip) {
                        if is_local_tcp_bypass(&cached_sni) {
                            pend.remove(&key);
                            return self.drop_local_quic_flow(rt, h, key, now, orig_pkt, out_addr);
                        }
                    }
                }
                return false;
            }
        };

        if orig_pkt.is_some() && !self.is_helper_host(&sni) {
            self.record_ip_sni(dst_ip, &sni, is_local_tcp_bypass(&sni));
        }
        if self.is_helper_host(&sni) || is_local_infra_or_direct(&sni) || is_stun_excluded_host(&sni)
        {
            return false;
        }
        if self.mode == "online"
            && !self.is_online_loopback_domain(&sni)
            && self.is_eligible_dynamic_quic(&sni)
        {
            let inserted = {
                let mut dyn_map = self.dynamic_quic_domains.lock().unwrap();
                if dyn_map.contains_key(&sni) {
                    false
                } else {
                    if dyn_map.len() >= 256 {
                        if let Some(k) = dyn_map.keys().next().cloned() {
                            dyn_map.remove(&k);
                        }
                    }
                    dyn_map.insert(sni.clone(), now);
                    true
                }
            };
            if inserted {
                self.log(&format!(
                    "[ДИНАМ-QUIC] {} -> подключён к QUIC-Браслету (RFC 9000)",
                    sni
                ));
            }
            return self.drop_local_quic_flow(rt, h, key, now, orig_pkt, out_addr);
        }
        if is_local_tcp_bypass(&sni) || (self.mode == "online" && self.is_online_loopback_domain(&sni))
        {
            return self.drop_local_quic_flow(rt, h, key, now, orig_pkt, out_addr);
        }
        false
    }

    fn drop_local_quic_flow(
        &self,
        rt: &EngineRuntime,
        h: isize,
        key: (String, u16, String, u16),
        now: Instant,
        orig_pkt: Option<&[u8]>,
        out_addr: Option<&WinDivertAddress>,
    ) -> bool {
        let send_icmp = {
            let mut map = self.local_quic_drop_flows.lock().unwrap();
            let prev_cnt = map.get(&key).map(|(_, c)| *c).unwrap_or(0);
            if orig_pkt.is_some() && out_addr.is_some() && prev_cnt < 3 {
                map.insert(key, (now, prev_cnt + 1));
                true
            } else {
                map.insert(key, (now, prev_cnt));
                false
            }
        };
        self.total_local_quic_drops.fetch_add(1, Ordering::Relaxed);
        if send_icmp {
            if let (Some(opkt), Some(oaddr)) = (orig_pkt, out_addr) {
                if let Some(mut icmp) = build_ipv4_icmp_port_unreachable(opkt, self.next_ip_id()) {
                    let in_addr = make_inbound_addr(oaddr, false);
                    self.inject_packet(rt, h, &mut icmp, &in_addr, true, false);
                }
            }
        }
        true
    }

    fn handle_ipv6_tcp_fallback(
        &self,
        rt: &EngineRuntime,
        h: isize,
        pkt_bytes: &[u8],
        out_addr: &WinDivertAddress,
    ) -> bool {
        let Some((_sip, _sp, dst_ip, _dp, sni)) = parse_ipv6_tcp_tls(pkt_bytes) else {
            return false;
        };
        if self.is_helper_host(&sni) || is_local_infra_or_direct(&sni) || is_stun_excluded_host(&sni)
        {
            return false;
        }
        let needs_v4 =
            (self.mode == "online" && self.is_online_loopback_domain(&sni)) || is_local_tcp_bypass(&sni);
        if !needs_v4 {
            return false;
        }
        let now = Instant::now();
        let key = (format!("v6:{}", sni), dst_ip.clone());
        let count = {
            let mut map = self.stale_rst_attempts.lock().unwrap();
            let (mut cnt, mut first) = map.get(&key).copied().unwrap_or((0, now));
            if now.duration_since(first).as_secs_f64() > 60.0 {
                cnt = 0;
                first = now;
            }
            if cnt >= 4 {
                return false;
            }
            if map.len() > 1024 {
                map.clear();
            }
            map.insert(key, (cnt + 1, first));
            cnt
        };
        if let Some(mut rst) = build_ipv6_tcp_rst_ack_packet(pkt_bytes) {
            let in_addr = make_inbound_addr(out_addr, true);
            self.inject_packet(rt, h, &mut rst, &in_addr, true, false);
            self.total_stale_rst.fetch_add(1, Ordering::Relaxed);
            if count == 0 {
                self.log(&format!(
                    "[IPv6->IPv4] {} ({}) -> перевод на защищённый IPv4",
                    sni, dst_ip
                ));
            }
            return true;
        }
        false
    }

    fn handle_stale_tcp_reset(
        &self,
        rt: &EngineRuntime,
        h: isize,
        pkt_bytes: &[u8],
        out_addr: &WinDivertAddress,
    ) -> bool {
        let Some(parsed) = parse_ipv4_tcp_tls(pkt_bytes) else {
            return false;
        };
        if !self.is_online_loopback_domain(&parsed.sni) {
            return false;
        }
        let now = Instant::now();
        let key = (parsed.sni.clone(), parsed.dst_ip.clone());
        let count = {
            let mut map = self.stale_rst_attempts.lock().unwrap();
            let (mut cnt, mut first) = map.get(&key).copied().unwrap_or((0, now));
            if now.duration_since(first).as_secs_f64() > 60.0 {
                cnt = 0;
                first = now;
            }
            if cnt >= 2 {
                let mut warned = self.doh_warned.lock().unwrap();
                if warned.len() < 512 && warned.insert(parsed.sni.clone()) {
                    self.log(&format!(
                        "[DNS/DoH] {} идёт мимо системного DNS ({}). Для EU-моста отключи Secure DNS (DoH) в браузере.",
                        parsed.sni, parsed.dst_ip
                    ));
                }
                return false;
            }
            if map.len() > 1024 {
                map.clear();
            }
            map.insert(key, (cnt + 1, first));
            cnt
        };
        if let Some(mut rst) = build_tcp_rst_ack_packet(pkt_bytes) {
            let in_addr = make_inbound_addr(out_addr, false);
            self.inject_packet(rt, h, &mut rst, &in_addr, true, false);
        }
        self.total_stale_rst.fetch_add(1, Ordering::Relaxed);
        if count == 0 {
            self.log(&format!(
                "[СБРОС-КЭША] {} ({}) -> обнови вкладку (F5)",
                parsed.sni, parsed.dst_ip
            ));
        }
        true
    }

    fn handle_local_tcp_bypass(
        self: &Arc<Self>,
        rt: &Arc<EngineRuntime>,
        h: isize,
        pkt_bytes: &[u8],
        out_addr: &WinDivertAddress,
    ) -> bool {
        let now = Instant::now();
        let (ihl, thl, sip, sp, dst_ip, dp, payload, sni, sni_mid) =
            if let Some(p) = parse_ipv4_tcp_tls(pkt_bytes) {
                let bypass_ok = !self.is_helper_host(&p.sni) && is_local_tcp_bypass(&p.sni);
                self.record_ip_sni(&p.dst_ip, &p.sni, bypass_ok);
                if !bypass_ok {
                    return false;
                }
                // Check if this ClientHello has ECH (0xfe0d) or Evo tls_* recipe -> reflect via LocalTlsProxy!
                if rt.local_tls_proxy.lock().unwrap().is_some()
                    && !self.is_helper_host(&p.dst_ip)
                    && !self.tracked_tls_ips.contains(&p.dst_ip)
                {
                    if let Some(reason) = self.should_route_via_local_tls_proxy(&p.sni, &p.payload[5..]) {
                        if self.tracked_tls_ips.insert(&p.dst_ip, reason) {
                            self.stall_watches.lock().unwrap().remove_by_ip(&p.dst_ip);
                            self.sync_proxy_handle(rt);
                            self.notify_dyn_change();
                            self.log(&format!(
                                "[TLS-ПРОКСИ] {} ({}) -> включён SPLIT_0300_0304 ({})",
                                p.sni, p.dst_ip, reason
                            ));
                        }
                        if let Some(mut rst) = build_tcp_rst_ack_packet(pkt_bytes) {
                            let in_addr = make_inbound_addr(out_addr, false);
                            self.inject_packet(rt, h, &mut rst, &in_addr, true, false);
                            return true;
                        }
                    }
                }
                (
                    p.ihl,
                    p.thl,
                    p.src_ip,
                    p.src_port,
                    p.dst_ip,
                    p.dst_port,
                    p.payload,
                    p.sni,
                    p.sni_mid,
                )
            } else if let Some((ihl, thl, sip, sp, dst_ip, dp, payload)) =
                parse_ipv4_tcp_truncated_tls_header(pkt_bytes)
            {
                let Some(cached_sni) = self.lookup_bypass_sni_for_ip(&dst_ip) else {
                    return false;
                };
                if !is_local_tcp_bypass(&cached_sni) {
                    return false;
                }
                // Chrome MLKEM768 ClientHello (>1460B) spans 2 TCP segments so raw WinDivert cannot
                // cut SNI in segment 2 -> promote cleanly to LocalTlsProxy (SPLIT_0300_0304).
                let has_ltp = rt.local_tls_proxy.lock().unwrap().is_some();
                if has_ltp && !self.is_helper_host(&dst_ip) && !self.tracked_tls_ips.contains(&dst_ip)
                {
                    if self.tracked_tls_ips.insert(&dst_ip, "mlkem_split") {
                        self.stall_watches.lock().unwrap().remove_by_ip(&dst_ip);
                        self.sync_proxy_handle(rt);
                        self.notify_dyn_change();
                        self.log(&format!(
                            "[TLS-ПРОКСИ] {} ({}) -> включён SPLIT_0300_0304 (MLKEM768)",
                            cached_sni, dst_ip
                        ));
                    }
                    if let Some(mut rst) = build_tcp_rst_ack_packet(pkt_bytes) {
                        let in_addr = make_inbound_addr(out_addr, false);
                        self.inject_packet(rt, h, &mut rst, &in_addr, true, false);
                        return true;
                    }
                }
                let mid = if payload.len() > 4 { 2 } else { 1 };
                (ihl, thl, sip, sp, dst_ip, dp, payload, cached_sni, mid)
            } else {
                return false;
            };

        let seq = u32::from_be_bytes(pkt_bytes[ihl + 4..ihl + 8].try_into().unwrap());
        let (strategy, auto_ttl, switched) = self
            .tcp_strategy_mgr
            .lock()
            .unwrap()
            .on_outbound_client_hello(&sip, sp, &dst_ip, dp, seq, &sni, now);

        let pkts = build_local_tcp_strategy_packets(
            strategy,
            pkt_bytes,
            ihl,
            thl,
            payload,
            &sni,
            sni_mid,
            || self.next_ip_id(),
            auto_ttl,
        );
        for (mut p, bad_ck) in pkts {
            self.inject_packet(rt, h, &mut p, out_addr, true, bad_ck);
        }
        self.total_local_tcp_splits.fetch_add(1, Ordering::Relaxed);
        if switched {
            self.log(&format!(
                "[АВТО-СТРАТЕГИЯ] {} ({}): ретрансмит -> переключаю на {}",
                sni, dst_ip, strategy
            ));
        } else {
            let mut seen = self.local_tcp_seen.lock().unwrap();
            if seen.len() < 2048 && seen.insert(sni.clone()) {
                self.log(&format!("[ЛОКАЛ-TCP] {} ({}) -> {}", sni, dst_ip, strategy));
            }
        }
        true
    }

    fn notify_dyn_change(&self) {
        let rt_opt = self.runtime.lock().unwrap().clone();
        if let Some(rt) = rt_opt {
            let (lock, cvar) = &rt.maint_wakeup;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
    }

    /// Zero-drop atomic hot-swap for LocalTlsProxy outbound reflection handle.
    /// Alternates WinDivert priority (103 <-> 104) and uses `shutdown_recv` so `old_thread` drains
    /// every already-queued packet before closing, and NEVER shares a handle with StallWatch churn!
    fn sync_proxy_handle(self: &Arc<Self>, rt: &Arc<EngineRuntime>) {
        let _rebuild_guard = rt.proxy_rebuild_lock.lock().unwrap();
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        let (ip_gen, tracked_ips) = self.tracked_tls_ips.snapshot();
        {
            let last = *rt.last_proxy_gen.lock().unwrap();
            let has_ph = rt.proxy_handle.lock().unwrap().is_some();
            let need_ph = !tracked_ips.is_empty();
            if last == ip_gen && has_ph == need_ph {
                return;
            }
        }

        if let Some(flt) = build_tls_proxy_filter(LOCAL_TLS_PROXY_PORT, &tracked_ips) {
            let next_prio = {
                let p = *rt.proxy_prio.lock().unwrap();
                if p == 103 { 104 } else { 103 }
            };
            if let Ok(new_ph) =
                rt.dll
                    .open(&flt, WINDIVERT_LAYER_NETWORK, next_prio, WINDIVERT_FLAG_NONE)
            {
                if !self.running.load(Ordering::Relaxed) {
                    rt.dll.close(new_ph);
                    return;
                }
                *rt.proxy_prio.lock().unwrap() = next_prio;
                let old_ph = rt.proxy_handle.lock().unwrap().replace(new_ph);
                let me_p = self.clone();
                let rt_p = rt.clone();
                let new_thread = std::thread::Builder::new()
                    .name("windivert-tls-proxy".to_string())
                    .spawn(move || me_p.proxy_recv_loop(rt_p, new_ph))
                    .ok();
                let old_thread = {
                    let mut pt_guard = rt.proxy_thread.lock().unwrap();
                    std::mem::replace(&mut *pt_guard, new_thread)
                };
                let mut old_closed = false;
                if let Some(oph) = old_ph {
                    if !rt.dll.shutdown_recv(oph) {
                        rt.dll.close_raw(oph);
                        old_closed = true;
                    }
                }
                if let Some(ot) = old_thread {
                    if ot.thread().id() != std::thread::current().id() {
                        let _ = ot.join();
                    }
                }
                if !old_closed {
                    if let Some(oph) = old_ph {
                        rt.dll.close_raw(oph);
                    }
                }
                *rt.last_proxy_gen.lock().unwrap() = ip_gen;
            }
        } else {
            let old_ph = rt.proxy_handle.lock().unwrap().take();
            let old_thread = rt.proxy_thread.lock().unwrap().take();
            let mut old_closed = false;
            if let Some(oph) = old_ph {
                if !rt.dll.shutdown_recv(oph) {
                    rt.dll.close_raw(oph);
                    old_closed = true;
                }
            }
            if let Some(ot) = old_thread {
                if ot.thread().id() != std::thread::current().id() {
                    let _ = ot.join();
                }
            }
            if !old_closed {
                if let Some(oph) = old_ph {
                    rt.dll.close_raw(oph);
                }
            }
            *rt.last_proxy_gen.lock().unwrap() = ip_gen;
        }
    }

    /// Zero-drop atomic hot-swap for inbound StallWatch observation handle (priority 101 <-> 102).
    /// Completely isolated from `proxy_handle` (103 <-> 104) so ephemeral ServerHello watches never disturb LocalTlsProxy!
    fn sync_stall_handle(self: &Arc<Self>, rt: &Arc<EngineRuntime>) {
        let _rebuild_guard = rt.stall_rebuild_lock.lock().unwrap();
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        let (st_gen, stall_keys) = self.stall_watches.lock().unwrap().list_keys();
        {
            let last = *rt.last_stall_gen.lock().unwrap();
            let has_sh = rt.stall_handle.lock().unwrap().is_some();
            let need_sh = !stall_keys.is_empty();
            if last == st_gen && has_sh == need_sh {
                return;
            }
        }

        if let Some(flt) = build_stall_watch_filter(&stall_keys) {
            let next_prio = {
                let p = *rt.stall_prio.lock().unwrap();
                if p == 101 { 102 } else { 101 }
            };
            if let Ok(new_sh) =
                rt.dll
                    .open(&flt, WINDIVERT_LAYER_NETWORK, next_prio, WINDIVERT_FLAG_NONE)
            {
                if !self.running.load(Ordering::Relaxed) {
                    rt.dll.close(new_sh);
                    return;
                }
                *rt.stall_prio.lock().unwrap() = next_prio;
                let old_sh = rt.stall_handle.lock().unwrap().replace(new_sh);
                let me_s = self.clone();
                let rt_s = rt.clone();
                let new_thread = std::thread::Builder::new()
                    .name("windivert-stall-watch".to_string())
                    .spawn(move || me_s.stall_recv_loop(rt_s, new_sh))
                    .ok();
                let old_thread = {
                    let mut st_guard = rt.stall_thread.lock().unwrap();
                    std::mem::replace(&mut *st_guard, new_thread)
                };
                let mut old_closed = false;
                if let Some(osh) = old_sh {
                    if !rt.dll.shutdown_recv(osh) {
                        rt.dll.close_raw(osh);
                        old_closed = true;
                    }
                }
                if let Some(ot) = old_thread {
                    if ot.thread().id() != std::thread::current().id() {
                        let _ = ot.join();
                    }
                }
                if !old_closed {
                    if let Some(osh) = old_sh {
                        rt.dll.close_raw(osh);
                    }
                }
                *rt.last_stall_gen.lock().unwrap() = st_gen;
            }
        } else {
            let old_sh = rt.stall_handle.lock().unwrap().take();
            let old_thread = rt.stall_thread.lock().unwrap().take();
            let mut old_closed = false;
            if let Some(osh) = old_sh {
                if !rt.dll.shutdown_recv(osh) {
                    rt.dll.close_raw(osh);
                    old_closed = true;
                }
            }
            if let Some(ot) = old_thread {
                if ot.thread().id() != std::thread::current().id() {
                    let _ = ot.join();
                }
            }
            if !old_closed {
                if let Some(osh) = old_sh {
                    rt.dll.close_raw(osh);
                }
            }
            *rt.last_stall_gen.lock().unwrap() = st_gen;
        }
    }

    fn maintenance_loop(self: Arc<Self>, rt: Arc<EngineRuntime>) {
        while self.running.load(Ordering::Relaxed) {
            {
                let (lock, cvar) = &rt.maint_wakeup;
                let mut woke = lock.lock().unwrap();
                if !*woke && self.running.load(Ordering::Relaxed) {
                    let (guard, _) = cvar.wait_timeout(woke, Duration::from_millis(250)).unwrap();
                    woke = guard;
                }
                *woke = false;
            }
            if !self.running.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();

            self.tcp_strategy_mgr.lock().unwrap().cleanup(now);
            self.tracked_tls_ips.cleanup();
            {
                let mut flows = self.tls_reflected_flows.lock().unwrap();
                let mut expired = Vec::new();
                flows.retain(|k, ts| {
                    let keep = now.duration_since(*ts).as_secs_f64() <= 300.0;
                    if !keep {
                        expired.push(k.clone());
                    }
                    keep
                });
                if !expired.is_empty() {
                    let mut orig = self.tls_orig_ports.lock().unwrap();
                    for k in expired {
                        orig.remove(&k);
                    }
                }
            }

            // Evaluate raw StallBreak timers: ONLY fire on genuine mid-TLS-record TSPU cut
            // (never on completed 16KB HTTP responses sitting idle on keep-alive!)
            let mut triggered_stalls = Vec::new();
            {
                let mut tbl = self.stall_watches.lock().unwrap();
                let mut to_remove = Vec::new();
                for (key, entry) in &tbl.entries {
                    let is_mid_rec_stall = entry.tracker.is_incomplete_record()
                        && (StallWatchTable::STALL_BAND_MIN..=StallWatchTable::STALL_BAND_MAX)
                            .contains(&entry.bytes_after_sh)
                        && now.duration_since(entry.last_rx_at).as_secs_f64() >= 3.0;
                    if is_mid_rec_stall {
                        triggered_stalls.push(entry.clone());
                        to_remove.push(key.clone());
                    } else if now.duration_since(entry.created_at).as_secs_f64()
                        > StallWatchTable::WATCH_TTL_S
                    {
                        to_remove.push(key.clone());
                    }
                }
                if !to_remove.is_empty() {
                    for k in to_remove {
                        tbl.entries.remove(&k);
                    }
                    tbl.generation += 1;
                }
            }

            if !triggered_stalls.is_empty() {
                for entry in &triggered_stalls {
                    let srv_ip_str = entry.srv_ip.to_string();
                    self.tracked_tls_ips.insert(&srv_ip_str, "stallbreak");
                    self.stall_watches.lock().unwrap().remove_by_ip(&srv_ip_str);
                }
                self.sync_proxy_handle(&rt);

                let mh_opt = *rt.main_handle.lock().unwrap();
                if let Some(mh) = mh_opt {
                    for entry in triggered_stalls {
                        let mut rst = build_tcp_rst_ack_exact(
                            entry.srv_ip,
                            443,
                            entry.cli_ip,
                            entry.cli_port,
                            entry.last_srv_seq_end,
                            entry.last_srv_ack,
                            self.next_ip_id(),
                        );
                        let in_addr = make_inbound_addr(&entry.out_addr, false);
                        self.inject_packet(&rt, mh, &mut rst, &in_addr, true, false);
                        self.total_stall_breaks.fetch_add(1, Ordering::Relaxed);
                        let next_strat = self.tcp_strategy_mgr.lock().unwrap().rotate_domain(&entry.sni);
                        self.log(&format!(
                            "[STALLBREAK] {} ({}) завис на {} Б -> RST + SPLIT_0300_0304 ({})",
                            entry.sni, entry.srv_ip, entry.bytes_after_sh, next_strat
                        ));
                    }
                }
            }

            // Independently sync proxy handle (103/104) and stall-watch handle (101/102)
            self.sync_proxy_handle(&rt);
            self.sync_stall_handle(&rt);

            self.local_quic_pending
                .lock()
                .unwrap()
                .retain(|_, (_, ts)| now.duration_since(*ts).as_secs_f64() <= 5.0);
            self.local_quic_drop_flows
                .lock()
                .unwrap()
                .retain(|_, (ts, _)| now.duration_since(*ts).as_secs_f64() <= 30.0);
            self.quic_incompatible_domains
                .lock()
                .unwrap()
                .retain(|_, ts| now.duration_since(*ts).as_secs_f64() <= QuicBoosterProxy::INCOMPATIBLE_TTL_S);
            self.bridge_bypass_hosts
                .lock()
                .unwrap()
                .retain(|_, ts| now.duration_since(*ts).as_secs_f64() <= 180.0);
            self.dynamic_quic_domains
                .lock()
                .unwrap()
                .retain(|_, ts| now.duration_since(*ts).as_secs_f64() <= 1800.0);
            self.ip_sni_cache
                .lock()
                .unwrap()
                .retain(|_, (_, ts)| now.duration_since(*ts).as_secs_f64() <= 600.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::dns_ignition::build_dns_query;
    use crate::net::types::is_tcp_only_loopback_ip;

    #[test]
    fn test_dns_bypass_stun_geo_sticky_and_ignition_passthrough() {
        let mut cfg = EngineConfig::default();
        cfg.mode = "online".to_string();
        cfg.cf_geo_sticky_enabled = true;

        let eng = BrasletEngine::new(cfg, Arc::new(|_| {})).unwrap();

        // 1) DNS-Ignition zone & TXT qtype==16 MUST pass through untouched
        for qn in ["ping.ab12.q.rutrakcer.com", "q.rutrakcer.com"] {
            let q_txt = build_dns_query(0x1111, qn, 16).unwrap();
            assert!(eng.build_dns_reply_if_boosted(&q_txt).is_none());
            let q_a = build_dns_query(0x1112, qn, 1).unwrap();
            assert!(eng.build_dns_reply_if_boosted(&q_a).is_none());
        }
        let q_txt_other = build_dns_query(0x1113, "example.com", 16).unwrap();
        assert!(eng.build_dns_reply_if_boosted(&q_txt_other).is_none());

        // 2) STUN/TURN/WebRTC hosts MUST be excluded from 127.64.x.y and AAAA suppression
        for stun in [
            "stun.l.google.com",
            "stun1.l.google.com",
            "turn.whatsapp.com",
            "g.whatsapp.net",
            "stun.services.mozilla.com",
        ] {
            for qt in [1u16, 28, 65] {
                let q = build_dns_query(0x2222, stun, qt).unwrap();
                assert!(
                    eng.build_dns_reply_if_boosted(&q).is_none(),
                    "STUN host {} qtype {} must pass through",
                    stun,
                    qt
                );
            }
        }

        // 3) Cloudflare Geo-Sticky hosts: first-party CF_GEO_STICKY_HOSTS get 127.32.x.y + HTTPS h3
        //    (cdnjs.cloudflare.com is excluded so Chrome 142+ LNA never blocks public sites loading cdnjs!)
        for host in [
            "claude.ai",
            "api.openai.com",
            "auth.openai.com",
            "platform.openai.com",
            "www.cloudflare.com",
        ] {
            let qa = build_dns_query(0x3331, host, 1).unwrap();
            let ra = eng.build_dns_reply_if_boosted(&qa).unwrap();
            let ip = Ipv4Addr::new(ra[ra.len() - 15], ra[ra.len() - 14], ra[ra.len() - 13], ra[ra.len() - 12]);
            // Note: EDNS0 OPT adds 11 bytes at the end, so IPv4 is right before EDNS0 OPT (at -15..-11)
            let ip_str = ip.to_string();
            assert!(
                ip_str.starts_with("127.32.") || ip_str == "127.0.0.3",
                "{} got {}",
                host,
                ip_str
            );
            let q65 = build_dns_query(0x3332, host, 65).unwrap();
            let r65 = eng.build_dns_reply_if_boosted(&q65).unwrap();
            // Answer count == 1 with h3 ALPN
            assert_eq!(u16::from_be_bytes([r65[6], r65[7]]), 1);
            assert!(eng.should_use_quic_braslet_dns(host));
            assert!(!eng.should_use_tcp_only_dns(host));
        }

        // 4) Chrome 142-159+ Local Network Access (LNA) parity in public_hybrid (builtin_eu):
        //    www.youtube.com & discord.com resolve to real public IPv4 -> googlevideo.com & Discord CDNs
        //    MUST NOT resolve to 127.32.x.y loopback (which causes LocalNetworkAccessPermissionDenied!).
        assert!(!eng.should_use_quic_braslet_dns("rr2---sn-c5niuxaxjvh-045l.googlevideo.com"));
        assert!(!eng.should_use_tcp_only_dns("rr2---sn-c5niuxaxjvh-045l.googlevideo.com"));
        assert!(!eng.should_use_quic_braslet_dns("cdn.discordapp.com"));
        assert!(!eng.should_use_quic_braslet_dns("media.discordapp.net"));
        assert!(!eng.should_use_quic_braslet_dns("cdnjs.cloudflare.com"));
        let q_gv_a = build_dns_query(0x4441, "rr2---sn-c5niuxaxjvh-045l.googlevideo.com", 1).unwrap();
        assert!(eng.build_dns_reply_if_boosted(&q_gv_a).is_none());
        let q_gv_65 = build_dns_query(0x4442, "rr2---sn-c5niuxaxjvh-045l.googlevideo.com", 65).unwrap();
        let r_gv_65 = eng.build_dns_reply_if_boosted(&q_gv_65).unwrap();
        // HTTPS/SVCB returns empty NOERROR so Chrome goes straight to IPv4 H2 via LocalTlsProxy!
        assert_eq!(u16::from_be_bytes([r_gv_65[6], r_gv_65[7]]), 0);

        // Verify route_all_apps = true still honors CF_GEO_STICKY_HOSTS
        let mut cfg_all = EngineConfig::default();
        cfg_all.mode = "online".to_string();
        cfg_all.is_public_helper = false;
        cfg_all.route_all_apps = true;
        cfg_all.cf_geo_sticky_enabled = true;
        let eng_all = BrasletEngine::new(cfg_all, Arc::new(|_| {})).unwrap();
        for host in ["www.cloudflare.com", "claude.ai", "api.openai.com"] {
            assert!(eng_all.should_use_quic_braslet_dns(host));
            assert!(!eng_all.should_use_tcp_only_dns(host));
        }

        // 4) chatgpt.com and api.anthropic.com remain strictly on TCP_BRIDGE (127.64.x.y, empty qtype=65)
        for tcp_host in ["chatgpt.com", "api.anthropic.com"] {
            let qa = build_dns_query(0x4441, tcp_host, 1).unwrap();
            let ra = eng.build_dns_reply_if_boosted(&qa).unwrap();
            let ip = Ipv4Addr::new(ra[ra.len() - 15], ra[ra.len() - 14], ra[ra.len() - 13], ra[ra.len() - 12]).to_string();
            assert!(is_tcp_only_loopback_ip(&ip), "{} got {}", tcp_host, ip);
            let q65 = build_dns_query(0x4442, tcp_host, 65).unwrap();
            let r65 = eng.build_dns_reply_if_boosted(&q65).unwrap();
            assert_eq!(u16::from_be_bytes([r65[6], r65[7]]), 0);
        }
    }

    #[test]
    fn test_port_exclusions_and_stall_watch_bounds() {
        let cfg = EngineConfig::default();
        let eng = BrasletEngine::new(cfg, Arc::new(|_| {})).unwrap();
        let ex = eng.port_exclusions();
        {
            let _g = ex.guard_tcp(45123);
            let mut pkt = vec![0x45, 0x00, 0x00, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 168, 1, 2, 1, 1, 1, 1];
            pkt.extend_from_slice(&45123u16.to_be_bytes());
            pkt.extend_from_slice(&443u16.to_be_bytes());
            pkt.extend_from_slice(&[0u8; 16]);
            assert!(eng.is_packet_excluded(&pkt));
        }
        let mut pkt2 = vec![0x45, 0x00, 0x00, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 168, 1, 2, 1, 1, 1, 1];
        pkt2.extend_from_slice(&45123u16.to_be_bytes());
        pkt2.extend_from_slice(&443u16.to_be_bytes());
        pkt2.extend_from_slice(&[0u8; 16]);
        assert!(!eng.is_packet_excluded(&pkt2));

        let mut tbl = StallWatchTable::new();
        for i in 0..25u16 {
            tbl.insert(RawStallWatchEntry {
                srv_ip: Ipv4Addr::new(8, 8, 8, 8),
                cli_ip: Ipv4Addr::new(192, 168, 1, 2),
                cli_port: 50000 + i,
                sni: "example.com".to_string(),
                sh_seq_end: 100,
                last_srv_seq_end: 100,
                last_srv_ack: 200,
                bytes_after_sh: 100,
                tracker: TlsRecordStreamTracker::new(),
                created_at: Instant::now(),
                last_rx_at: Instant::now(),
                out_addr: WinDivertAddress::default(),
            });
        }
        assert!(tbl.entries.len() <= StallWatchTable::MAX_WATCHES);
    }

    #[test]
    fn test_tracked_tls_ips_skip_stall_watch_and_purge() {
        let cfg = EngineConfig::default();
        let eng = BrasletEngine::new(cfg, Arc::new(|_| {})).unwrap();
        let srv_ip = Ipv4Addr::new(104, 16, 132, 229);
        let cli_ip = Ipv4Addr::new(192, 168, 1, 50);

        // Build synthetic inbound TCP ServerHello packet from srv_ip:443 -> cli_ip:51234
        let mut sh_pkt = vec![0u8; 40 + 6];
        sh_pkt[0] = 0x45;
        let tot_len = (sh_pkt.len() as u16).to_be_bytes();
        sh_pkt[2..4].copy_from_slice(&tot_len);
        sh_pkt[9] = 6; // TCP
        sh_pkt[12..16].copy_from_slice(&srv_ip.octets());
        sh_pkt[16..20].copy_from_slice(&cli_ip.octets());
        sh_pkt[20..22].copy_from_slice(&443u16.to_be_bytes());
        sh_pkt[22..24].copy_from_slice(&51234u16.to_be_bytes());
        sh_pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        sh_pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
        sh_pkt[32] = 0x50; // data offset = 20 bytes
        sh_pkt[40] = 0x16; // TLS Handshake
        sh_pkt[45] = 0x02; // ServerHello

        // Record SNI so is_local_tcp_bypass(sni) is true
        eng.record_ip_sni(&srv_ip.to_string(), "discord.com", true);
        let addr = WinDivertAddress::default();

        // Untracked IP SHOULD insert into stall_watches
        eng.observe_inbound_tcp(&sh_pkt, &addr);
        assert_eq!(eng.stall_watches.lock().unwrap().entries.len(), 1);

        // Promoting IP to tracked_tls_ips + remove_by_ip clears existing stall watches
        assert!(eng.tracked_tls_ips.insert(&srv_ip.to_string(), "ech_0xfe0d"));
        assert!(eng.stall_watches.lock().unwrap().remove_by_ip(&srv_ip.to_string()));
        assert_eq!(eng.stall_watches.lock().unwrap().entries.len(), 0);

        // Subsequent reflected ServerHello from tracked_tls_ips MUST NOT re-insert into stall_watches!
        eng.observe_inbound_tcp(&sh_pkt, &addr);
        assert_eq!(eng.stall_watches.lock().unwrap().entries.len(), 0);
    }
}
