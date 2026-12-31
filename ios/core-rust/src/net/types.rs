use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

pub const PUBLIC_EU_ENDPOINT: &str = "95.182.96.140:8443";
pub const PUBLIC_QUIC_TOKEN: &str = "public-quic-braslet-2026";
pub const PUBLIC_EU_SPKI_PINS: &[&str] = &[
    "dcecdc44f7d1ad52b6efa16f44519d73f88e14bb08620e899e2ac3b983d08953",
];
pub const DNS_IGNITION_ZONE: &str = "q.rutrakcer.com";

pub const LOCAL_LOOPBACK_IP: &str = "127.0.0.3";
pub const LOCAL_TCP_ONLY_IP: &str = "127.0.0.4";
pub const QUIC_LOOPBACK_PREFIX: &str = "127.32.";
pub const TCP_ONLY_LOOPBACK_PREFIX: &str = "127.64.";
pub const TG_PROXY_PORT: u16 = 34433;
pub const LOCAL_TLS_PROXY_PORT: u16 = 34434;
pub const APP_BRIDGE_PROXY_PORT: u16 = 34435;
pub const SUPERCELL_GAME_PORT: u16 = 9339;

pub const ANYCAST_REHOME_MAP: &[(&str, &[&str])] = &[
    ("claude.ai", &["104.18.32.47", "172.66.0.243"]),
    (
        "api.openai.com",
        &["172.66.0.243", "162.159.140.245", "104.18.32.47"],
    ),
    (
        "auth.openai.com",
        &["104.18.32.47", "172.66.0.243", "162.159.140.245"],
    ),
    (
        "platform.openai.com",
        &["104.18.32.47", "172.66.0.243", "162.159.140.245"],
    ),
];

pub const CF_GEO_STICKY_HOSTS: &[&str] = &[
    "claude.ai",
    "api.openai.com",
    "auth.openai.com",
    "platform.openai.com",
    "www.cloudflare.com",
];

pub const CF_GEO_STICKY_EXEMPT_HOSTS: &[&str] = &[
    "claude.ai",
    "api.openai.com",
    "auth.openai.com",
    "platform.openai.com",
];

pub const SERVICE_DOMAIN_GROUPS: &[(&str, &[&str])] = &[
    (
        "chatgpt",
        &[
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "cdn.auth0.com",
        ],
    ),
    (
        "claude",
        &[
            "claude.ai",
            "claude.com",
            "anthropic.com",
            "claudeusercontent.com",
        ],
    ),
    (
        "ai_extra",
        &[
            "gemini.google.com",
            "gemini.google",
            "gemini.gstatic.com",
            "content-push.googleapis.com",
            "contribution.usercontent.google.com",
            "robinfrontend-pa.googleapis.com",
            "push.clients6.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "alkalimakersuite-pa.clients6.google.com",
            "proactivebackend-pa.googleapis.com",
            "grok.com",
            "x.ai",
            "perplexity.ai",
            "copilot.microsoft.com",
            "character.ai",
            "poe.com",
            "cursor.com",
        ],
    ),
    (
        "geo_unblock",
        &[
            "deepl.com",
            "grammarly.com",
            "miro.com",
            "intel.com",
            "open.spotify.com",
            "spotify.com",
            "netflix.com",
            "canva.com",
            "notion.so",
            "proton.me",
            "protonmail.com",
            "web.whatsapp.com",
            "whatsapp.net",
            "7tv.app",
            "tuta.com",
            "hetzner.com",
            "zona.media",
        ],
    ),
    (
        "instagram",
        &[
            "instagram.com",
            "cdninstagram.com",
            "fbcdn.net",
            "facebook.com",
            "fbsbx.com",
        ],
    ),
    (
        "telegram",
        &[
            "telegram.org",
            "t.me",
            "tdesktop.com",
            "telegra.ph",
            "telesco.pe",
            "telegram.me",
        ],
    ),
    (
        "discord_tcp",
        &[
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
        ],
    ),
    (
        "books_forums",
        &[
            "flibusta.is",
            "ntc.party",
            "rutor.info",
            "rutor.is",
            "rutracker.org",
            "rutracker.cc",
            "rutracker.wiki",
            "nnmclub.to",
            "nnm-club.me",
            "kinozal.tv",
            "kinozal.me",
            "rustorka.com",
            "tapochek.net",
            "4pda.to",
            "nyaa.si",
        ],
    ),
    (
        "supercell",
        &[
            "brawlstarsgame.com",
            "supercell.com",
            "supercell.net",
            "supercellid.com",
            "clashroyaleapp.com",
            "clashofclans.com",
            "boombeach.com",
            "haydaygame.com",
            "squadbusters.com",
            "supercellgames.com",
        ],
    ),
    (
        "twitch",
        &[
            "twitch.tv",
            "ttvnw.net",
            "jtvnw.net",
            "twitchcdn.net",
            "live-video.net",
        ],
    ),
];

pub const UNICAST_BRASLET_QUIC_SUFFIXES: &[&str] = &[
    "googlevideo.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "x.com",
    "twitter.com",
    "twimg.com",
];

pub const BRASLET_QUIC_SUFFIXES: &[&str] = &[
    "rutracker.org",
    "rutracker.cc",
    "rutracker.wiki",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "ggpht.com",
    "yt3.googleusercontent.com",
    "youtubei.googleapis.com",
    "jnn-pa.googleapis.com",
    "googlevideo.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "x.com",
    "twitter.com",
    "twimg.com",
];

pub const DEFAULT_TCP_BRIDGE_SUFFIXES: &[&str] = &[
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth0.openai.com",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "flibusta.is",
    "ntc.party",
    "rutor.info",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
];

pub const DIRECT_LOCAL_TCP_ONLY_SUFFIXES: &[&str] = &[];

pub const RU_EXCLUDE_SUFFIXES: &[&str] = &[
    ".ru",
    ".su",
    ".xn--p1ai",
    ".by",
    "yandex.com",
    "yandex.net",
    "yastatic.net",
    "vk.com",
    "vk.me",
    "vkuservideo.net",
    "userapi.com",
];

pub const GOOGLE_SEARCH_BYPASS_SKIP: &[&str] = &[
    "www.google.com",
    "google.com",
    "clients1.google.com",
    "clients2.google.com",
];

// Retired v1.3.6 Twitch PAWS workaround: LocalTlsProxy uses clean SPLIT_0300_0304 and Russian ISPs
// now IP/TCP-block Twitch HLS edges (video-weaver.*.hls.ttvnw.net), so Twitch must not be forced direct.
pub const DIRECT_PASSTHROUGH_SUFFIXES: &[&str] = &[];

pub const LOCAL_INFRA_SKIP_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".arpa",
    ".localhost",
    "msftconnecttest.com",
    "msftncsi.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "pool.ntp.org",
    "time.windows.com",
    "windowsupdate.com",
    "update.microsoft.com",
];

pub const BYPASS_EXCLUDED_EXES: &[&str] = &[
    // Other local VPN / proxy cores (prevent double-interception & RST loops)
    "xray.exe",
    "v2ray.exe",
    "sing-box.exe",
    "mihomo.exe",
    "clash.exe",
    "clash-meta.exe",
    "happd.exe",
    "happ.exe",
    "nekobox_core.exe",
    "tun2socks.exe",
    "hysteria.exe",
    "amneziawg.exe",
    "wireguard.exe",
    "tailscaled.exe",
];

pub const ROUTE_ALL_GAME_CDN_SKIP_SUFFIXES: &[&str] = &[
    "steamcontent.com",
    "steamserver.net",
    "valve.net",
    "riotgames.com",
    "pvp.net",
    "battle.net",
    "blizzard.com",
    "xboxlive.com",
    "playstation.net",
    "nintendo.net",
];

pub const GEO_POST_HEADER_SUFFIXES: &[&str] = &["googlevideo.com", "xn--ngstr-lra8j.com"];

pub const GEO_FORCE_RELAY_ONLY_SUFFIXES: &[&str] = &[
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "chatgpt.com",
    "openai.com",
    "gemini.google",
    "gemini.google.com",
    "aistudio.google.com",
    "content-push.googleapis.com",
    "contribution.usercontent.google.com",
    "robinfrontend-pa.googleapis.com",
    "push.clients6.google.com",
    "grok.com",
    "x.ai",
    "perplexity.ai",
    "copilot.microsoft.com",
    "spotify.com",
    "deepl.com",
    "netflix.com",
    "canva.com",
    "notion.so",
    "twitch.tv",
    "ttvnw.net",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "facebook.com",
    "facebook.net",
    "fbsbx.com",
    "threads.net",
    "whatsapp.com",
    "whatsapp.net",
    "meta.com",
];

pub const GOOGLE_ANYCAST_SUFFIXES: &[&str] = &[
    "youtube.com",
    "ytimg.com",
    "ggpht.com",
    "googleusercontent.com",
    "gstatic.com",
    "googleapis.com",
    "google.com",
    "youtu.be",
];

pub const STUN_EXCLUSION_PREFIXES: &[&str] = &["stun.", "turn."];

pub const STUN_EXCLUSION_HOSTS: &[&str] = &[
    "g.whatsapp.net",
    "stun.l.google.com",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
    "stun.services.mozilla.com",
    "global.stun.twilio.com",
    "stun.whatsapp.com",
    "turn.whatsapp.com",
    "relay.web.whatsapp.com",
];

pub const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "com.br", "com.mx",
    "com.tr", "com.ua", "com.cn", "com.tw", "com.hk", "com.sg", "co.jp", "ne.jp", "or.jp",
    "co.kr", "co.in", "co.il", "co.nz", "co.za",
];

const CERT_FAMILY_GROUPS: &[(&str, &[&str])] = &[
    (
        "__google__",
        &[
            "google.com",
            "youtube.com",
            "youtu.be",
            "googleapis.com",
            "gstatic.com",
            "ytimg.com",
            "ggpht.com",
            "googlevideo.com",
            "googleusercontent.com",
            "gvt1.com",
            "gvt2.com",
            "withgoogle.com",
            "android.com",
        ],
    ),
    (
        "__github__",
        &[
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "github.io",
        ],
    ),
    (
        "__meta__",
        &[
            "facebook.com",
            "fbcdn.net",
            "instagram.com",
            "cdninstagram.com",
            "whatsapp.com",
            "whatsapp.net",
            "threads.net",
        ],
    ),
    ("__x__", &["x.com", "twitter.com", "twimg.com", "t.co"]),
    (
        "__discord__",
        &[
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "discord.gg",
            "discord.media",
        ],
    ),
    (
        "__openai__",
        &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
        ],
    ),
    (
        "__anthropic__",
        &[
            "claude.ai",
            "claude.com",
            "anthropic.com",
            "claudeusercontent.com",
        ],
    ),
    (
        "__cloudflare__",
        &[
            "cloudflare.com",
            "cloudflare-dns.com",
            "workers.dev",
            "pages.dev",
        ],
    ),
];

fn default_true_cfg() -> bool {
    true
}

fn default_dpi_net_v2_mode_off() -> String {
    "off".to_string()
}

pub fn normalize_dpi_net_v2_mode(raw: &str, fallback: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => "off".to_string(),
        "shadow" => "shadow".to_string(),
        "on" => "on".to_string(),
        _ => match fallback.trim().to_ascii_lowercase().as_str() {
            "off" => "off".to_string(),
            "shadow" => "shadow".to_string(),
            "on" => "on".to_string(),
            _ => "off".to_string(),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub mode: String,
    pub eu_endpoint: String,
    pub msk_endpoint: String,
    pub token: String,
    pub use_tls: bool,
    pub spki_pins: Vec<String>,
    #[serde(default)]
    pub msk_spki_pins: Vec<String>,
    pub route_all_apps: bool,
    pub is_public_helper: bool,
    pub active_tcp_domains: Vec<String>,
    #[serde(default)]
    pub extra_tcp_domains: Vec<String>,
    #[serde(default)]
    pub custom_direct_domains: Vec<String>,
    pub extra_apps: Vec<String>,
    pub public_ai_domains: Vec<String>,
    #[serde(default)]
    pub use_legacy_static_lists: bool,
    #[serde(default)]
    pub enable_telegram_dc_redirect: bool,
    pub enable_telegram: bool,
    pub enable_supercell: bool,
    pub dns_ignition_enabled: bool,
    pub cf_geo_sticky_enabled: bool,
    #[serde(default = "default_true_cfg")]
    pub dpi_net_auto_bridge: bool,
    #[serde(default = "default_dpi_net_v2_mode_off")]
    pub dpi_net_v2_mode: String,
    pub evo_recipes: HashMap<String, String>,
    pub debug_mode: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            mode: "local".to_string(),
            eu_endpoint: PUBLIC_EU_ENDPOINT.to_string(),
            msk_endpoint: String::new(),
            token: PUBLIC_QUIC_TOKEN.to_string(),
            use_tls: true,
            spki_pins: PUBLIC_EU_SPKI_PINS.iter().map(|s| s.to_string()).collect(),
            msk_spki_pins: Vec::new(),
            route_all_apps: false,
            is_public_helper: true,
            active_tcp_domains: Vec::new(),
            extra_tcp_domains: Vec::new(),
            custom_direct_domains: Vec::new(),
            extra_apps: Vec::new(),
            public_ai_domains: Vec::new(),
            use_legacy_static_lists: false,
            enable_telegram_dc_redirect: false,
            enable_telegram: false,
            enable_supercell: false,
            dns_ignition_enabled: true,
            cf_geo_sticky_enabled: false,
            dpi_net_auto_bridge: true,
            dpi_net_v2_mode: "off".to_string(),
            evo_recipes: HashMap::new(),
            debug_mode: false,
        }
    }
}

pub fn default_public_ai_domains() -> Vec<String> {
    let mut out = Vec::new();
    for grp in ["chatgpt", "claude", "ai_extra", "books_forums"] {
        if let Some((_, list)) = SERVICE_DOMAIN_GROUPS.iter().find(|(k, _)| *k == grp) {
            for &d in *list {
                if !out.iter().any(|x| x == d) {
                    out.push(d.to_string());
                }
            }
        }
    }
    if !out.iter().any(|x| x == "telegra.ph") {
        out.push("telegra.ph".to_string());
    }
    if let Some((_, list)) = SERVICE_DOMAIN_GROUPS.iter().find(|(k, _)| *k == "geo_unblock") {
        for &d in *list {
            if !out.iter().any(|x| x == d) {
                out.push(d.to_string());
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStats {
    pub mode: String,
    pub running: bool,
    pub ready: bool,
    pub uptime_s: u64,
    pub direct_kb: f64,
    pub relay_kb: f64,
    pub direct_pct: f64,
    pub quic_flows: u64,
    pub quic_direct_flows: u64,
    pub quic_fallbacks: u64,
    pub quic_resets: u64,
    pub tcp_conns: u64,
    pub tcp_kb: f64,
    pub bridge_bytes: u64,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub has_traffic_counters: bool,
    pub traffic_scope: String,
    pub latency_ms: Option<u32>,
    pub local_tcp_splits: u64,
    pub local_quic_drops: u64,
    pub voice_bypassed: u64,
    pub dns_ignition_used: u64,
    pub stall_breaks: u64,
    #[serde(default)]
    pub autonomous_brain: super::autonomous_brain::BrainStatsSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperProbeResult {
    pub ok: bool,
    pub category: String,
    pub rtt_ms: Option<u32>,
    pub used_tls: bool,
    pub dns_ok: bool,
    pub message: String,
}

#[derive(Clone, Default)]
pub struct PortExclusions {
    pub tcp_ports: Arc<RwLock<HashSet<u16>>>,
    pub udp_ports: Arc<RwLock<HashSet<u16>>>,
}

impl PortExclusions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_tcp(&self, port: u16) {
        if port > 0 {
            if let Ok(mut g) = self.tcp_ports.write() {
                g.insert(port);
            }
        }
    }

    pub fn remove_tcp(&self, port: u16) {
        if let Ok(mut g) = self.tcp_ports.write() {
            g.remove(&port);
        }
    }

    pub fn contains_tcp(&self, port: u16) -> bool {
        self.tcp_ports
            .read()
            .map(|g| g.contains(&port))
            .unwrap_or(false)
    }

    pub fn add_udp(&self, port: u16) {
        if port > 0 {
            if let Ok(mut g) = self.udp_ports.write() {
                g.insert(port);
            }
        }
    }

    pub fn remove_udp(&self, port: u16) {
        if let Ok(mut g) = self.udp_ports.write() {
            g.remove(&port);
        }
    }

    pub fn contains_udp(&self, port: u16) -> bool {
        self.udp_ports
            .read()
            .map(|g| g.contains(&port))
            .unwrap_or(false)
    }

    pub fn guard_tcp(&self, port: u16) -> PortGuard {
        self.add_tcp(port);
        PortGuard {
            exclusions: self.clone(),
            port,
            is_tcp: true,
        }
    }

    pub fn guard_udp(&self, port: u16) -> PortGuard {
        self.add_udp(port);
        PortGuard {
            exclusions: self.clone(),
            port,
            is_tcp: false,
        }
    }
}

pub struct PortGuard {
    exclusions: PortExclusions,
    port: u16,
    is_tcp: bool,
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        if self.is_tcp {
            self.exclusions.remove_tcp(self.port);
        } else {
            self.exclusions.remove_udp(self.port);
        }
    }
}

pub fn domain_matches(host: str_ref!(), suffixes: &[&str]) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    for &s in suffixes {
        let s_low = s.trim().to_ascii_lowercase();
        let s_low = s_low.trim_end_matches('.');
        if s_low.is_empty() {
            continue;
        }
        if s_low.starts_with('.') {
            if h.ends_with(s_low) {
                return true;
            }
        } else if h == s_low || h.ends_with(&format!(".{}", s_low)) {
            return true;
        }
    }
    false
}

macro_rules! str_ref {
    () => {
        &str
    };
}
use str_ref;

pub fn is_ru_excluded(host: &str) -> bool {
    domain_matches(host, RU_EXCLUDE_SUFFIXES)
}

pub fn is_braslet_domain(host: &str) -> bool {
    !is_ru_excluded(host) && domain_matches(host, BRASLET_QUIC_SUFFIXES)
}

pub fn is_tcp_bridge_domain(
    host: &str,
    extra_domains: &[String],
    active_domains: Option<&[String]>,
) -> bool {
    if is_ru_excluded(host) || is_braslet_domain(host) {
        return false;
    }
    if let Some(active) = active_domains {
        if active.is_empty() {
            return false;
        }
        let refs: Vec<&str> = active.iter().map(|s| s.as_str()).collect();
        return domain_matches(host, &refs);
    }
    if domain_matches(host, DEFAULT_TCP_BRIDGE_SUFFIXES) {
        return true;
    }
    if !extra_domains.is_empty() {
        let refs: Vec<&str> = extra_domains.iter().map(|s| s.as_str()).collect();
        return domain_matches(host, &refs);
    }
    false
}

pub fn is_managed_domain(
    host: &str,
    extra_domains: &[String],
    active_domains: Option<&[String]>,
) -> bool {
    is_braslet_domain(host) || is_tcp_bridge_domain(host, extra_domains, active_domains)
}

pub const HEAVY_GAME_DOWNLOAD_CDN_SKIP_SUFFIXES: &[&str] = &[
    "steamcontent.com",
    "steamserver.net",
    "valve.net",
];

pub fn is_local_infra_only(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h.is_empty() || !h.contains('.') {
        return true;
    }
    domain_matches(h, LOCAL_INFRA_SKIP_SUFFIXES)
}

pub fn is_local_infra_or_direct(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h.is_empty() || !h.contains('.') {
        return true;
    }
    is_ru_excluded(h)
        || domain_matches(h, DIRECT_PASSTHROUGH_SUFFIXES)
        || domain_matches(h, LOCAL_INFRA_SKIP_SUFFIXES)
}

pub fn is_local_tcp_bypass(sni: &str) -> bool {
    let h = sni.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    !(h.is_empty()
        || is_local_infra_or_direct(h)
        || GOOGLE_SEARCH_BYPASS_SKIP.contains(&h)
        || domain_matches(h, HEAVY_GAME_DOWNLOAD_CDN_SKIP_SUFFIXES))
}

pub fn is_bypass_excluded_exe(exe: &str) -> bool {
    let e = exe.trim().to_ascii_lowercase();
    !e.is_empty() && BYPASS_EXCLUDED_EXES.contains(&e.as_str())
}

pub fn evo_family_for_host(host: &str) -> Option<&'static str> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h.is_empty() {
        return None;
    }
    if domain_matches(
        h,
        &[
            "youtube.com",
            "youtu.be",
            "ytimg.com",
            "ggpht.com",
            "googlevideo.com",
            "xn--ngstr-lra8j.com",
            "yt3.googleusercontent.com",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
        ],
    ) {
        return Some("youtube");
    }
    if domain_matches(
        h,
        &[
            "instagram.com",
            "cdninstagram.com",
            "fbcdn.net",
            "facebook.com",
            "facebook.net",
            "fbsbx.com",
            "threads.net",
            "whatsapp.com",
            "whatsapp.net",
            "meta.com",
        ],
    ) {
        return Some("meta");
    }
    if domain_matches(
        h,
        &[
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
        ],
    ) {
        return Some("discord");
    }
    if domain_matches(
        h,
        &[
            "rutracker.org",
            "rutracker.cc",
            "rutracker.wiki",
            "rutor.info",
            "rutor.is",
            "cloudflare.com",
            "cloudflare-ech.com",
        ],
    ) {
        return Some("ech");
    }
    None
}

pub fn is_stun_excluded_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h.is_empty() {
        return false;
    }
    for &p in STUN_EXCLUSION_PREFIXES {
        if h.starts_with(p) {
            return true;
        }
    }
    for &exact in STUN_EXCLUSION_HOSTS {
        if h == exact || h.ends_with(&format!(".{}", exact)) {
            return true;
        }
    }
    false
}

pub fn is_cf_geo_sticky_exempt(host: &str, cf_geo_sticky_enabled: bool) -> bool {
    if !cf_geo_sticky_enabled {
        return false;
    }
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    CF_GEO_STICKY_EXEMPT_HOSTS
        .iter()
        .any(|&d| h == d || h.ends_with(&format!(".{}", d)))
}

pub fn is_cf_geo_sticky_host(host: &str, cf_geo_sticky_enabled: bool) -> bool {
    if !cf_geo_sticky_enabled {
        return false;
    }
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    CF_GEO_STICKY_HOSTS
        .iter()
        .any(|&d| h == d || h.ends_with(&format!(".{}", d)))
}

pub fn lookup_anycast_rehome(host: &str) -> Option<&'static [&'static str]> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    for &(k, ips) in ANYCAST_REHOME_MAP {
        if h == k {
            return Some(ips);
        }
    }
    None
}

pub fn is_quic_loopback_ip(ip: &str) -> bool {
    ip == LOCAL_LOOPBACK_IP || ip.starts_with(QUIC_LOOPBACK_PREFIX)
}

pub fn is_tcp_only_loopback_ip(ip: &str) -> bool {
    ip == LOCAL_TCP_ONLY_IP || ip.starts_with(TCP_ONLY_LOOPBACK_PREFIX)
}

pub fn is_public_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 {
        return false;
    }
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false;
    }
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false; // CGNAT 100.64.0.0/10
    }
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return false;
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19 || (o[1] == 51 && o[2] == 100)) {
        return false;
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    true
}

/// Canonical IANA Special-Purpose Registry check for IPv6 addresses (RFC 6890 / RFC 8190 / RFC 9637).
/// Delegates IPv4-mapped (`::ffff:0:0/96`) and RFC 6052 Well-Known NAT64 (`64:ff9b::/96`)
/// embedded IPv4 addresses to `is_public_unicast_ipv4`.
pub fn is_public_unicast_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_unicast_ipv4(v4);
    }
    let s = ip.segments();
    // RFC 6052 Well-Known NAT64 64:ff9b::/96 -> inspect embedded IPv4
    if s[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        return is_public_unicast_ipv4(v4);
    }
    // ::, ::1, and RFC 4291 deprecated IPv4-compatible ::/96
    if ip.is_unspecified() || ip.is_loopback() || s[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // RFC 2765 SIIT IPv4-translated ::ffff:0:0:0/96
    if s[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return false;
    }
    // RFC 8215 Local-Use NAT64 64:ff9b:1::/48
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return false;
    }
    // RFC 6666 Discard-Only 100::/64
    if s[0..4] == [0x0100, 0, 0, 0] {
        return false;
    }
    // RFC 4380 Teredo 2001::/32
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return false;
    }
    // RFC 5180 Benchmarking 2001:2::/48
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return false;
    }
    // RFC 4843 ORCHIDv1 2001:10::/28 and RFC 7343 ORCHIDv2 2001:20::/28
    if s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020) {
        return false;
    }
    // RFC 3849 Documentation 2001:db8::/32
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // RFC 3056 6to4 2002::/16
    if s[0] == 0x2002 {
        return false;
    }
    // RFC 9637 Documentation 3fff::/20
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000 {
        return false;
    }
    // RFC 4193 ULA fc00::/7, RFC 4291 Link-Local fe80::/10, RFC 3879 Site-Local fec0::/10, Multicast ff00::/8
    if (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || ip.is_multicast()
    {
        return false;
    }
    true
}

/// Canonical globally-reachable unicast IP check across IPv4 and IPv6 (IANA RFC 6890 / RFC 9637).
pub fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_unicast_ipv4(v4),
        IpAddr::V6(v6) => is_public_unicast_ipv6(v6),
    }
}

pub fn parse_endpoint(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let mut s = raw.trim();
    if s.is_empty() || s.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    if let Some((head, _)) = s.split_once('/') {
        s = head;
    }
    s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        let end = s.find(']')?;
        if end < 2 {
            return None;
        }
        let host = s[1..end].trim();
        host.parse::<Ipv6Addr>().ok()?;
        let rest = &s[end + 1..];
        if rest.is_empty() {
            return Some((host.to_string(), default_port));
        }
        let port_str = rest.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    if s.matches(':').count() > 1 {
        s.parse::<Ipv6Addr>().ok()?;
        return Some((s.to_string(), default_port));
    }
    if let Some((host, port_s)) = s.rsplit_once(':') {
        let port: u16 = port_s.parse().ok()?;
        let host = host.trim();
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    Some((s.to_string(), default_port))
}

pub fn redact_secrets(text: &str, extra_secrets: &[&str]) -> String {
    let mut out = text.to_string();

    // Scrub AUTH <tok>
    let mut result = String::with_capacity(out.len());
    let mut i = 0;
    let bytes = out.as_bytes();
    while i < bytes.len() {
        if bytes[i..].len() >= 5 && bytes[i..i + 4].eq_ignore_ascii_case(b"AUTH") && bytes[i + 4].is_ascii_whitespace()
        {
            result.push_str(&out[i..i + 4]);
            i += 4;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                result.push(bytes[i] as char);
                i += 1;
            }
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            result.push_str("[СКРЫТО]");
        } else {
            let ch = out[i..].chars().next().unwrap();
            result.push(ch);
            i += ch.len_utf8();
        }
    }
    out = result;

    // Scrub dpapi:<blob> and ksgcm:<blob>
    for prefix in ["dpapi:", "ksgcm:"] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(prefix) {
            let pos = search_from + rel;
            let start = pos + prefix.len();
            let mut end = start;
            for ch in out[start..].chars() {
                if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '_' | '-') {
                    end += ch.len_utf8();
                } else {
                    break;
                }
            }
            if end > start {
                out.replace_range(start..end, "[СКРЫТО]");
                search_from = start + "[СКРЫТО]".len();
            } else {
                search_from = start;
            }
        }
    }

    // Scrub ?token=... / &token=...
    for pat in ["?token=", "&token="] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].to_ascii_lowercase().find(pat) {
            let pos = search_from + rel + pat.len();
            let mut end = pos;
            for ch in out[pos..].chars() {
                if ch == '&' || ch.is_whitespace() {
                    break;
                }
                end += ch.len_utf8();
            }
            if end > pos {
                out.replace_range(pos..end, "[СКРЫТО]");
                search_from = pos + "[СКРЫТО]".len();
            } else {
                search_from = pos;
            }
        }
    }

    for &sec in extra_secrets {
        let s = sec.trim();
        if s.len() >= 6 && s != PUBLIC_QUIC_TOKEN && out.contains(s) {
            out = out.replace(s, "[СКРЫТО]");
        }
    }

    out
}

pub fn cert_family(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h.is_empty() {
        return String::new();
    }
    for &(fam_name, suffixes) in CERT_FAMILY_GROUPS {
        for &s in suffixes {
            if h == s || h.ends_with(&format!(".{}", s)) {
                return fam_name.to_string();
            }
        }
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() >= 3 {
        let tail2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if MULTI_PART_PUBLIC_SUFFIXES.contains(&tail2.as_str()) {
            return parts[parts.len() - 3..].join(".");
        }
    }
    if parts.len() >= 2 {
        return parts[parts.len() - 2..].join(".");
    }
    h.to_string()
}

struct LoopbackAllocState {
    next_idx: usize,
    host_to_ip: HashMap<String, String>,
    ip_to_host: HashMap<String, String>,
    lru_order: VecDeque<String>,
    ip_recent_families: HashMap<String, HashMap<String, Instant>>,
}

pub struct LoopbackIpAllocator {
    pub second_octet: u8,
    pub fallback_ip: String,
    pub max_ips: usize,
    state: Mutex<LoopbackAllocState>,
}

impl LoopbackIpAllocator {
    pub const RECENT_FAMILY_TTL_S: f64 = 600.0;

    pub fn new(second_octet: u8, fallback_ip: &str, max_ips: usize) -> Self {
        Self {
            second_octet,
            fallback_ip: fallback_ip.to_string(),
            max_ips: max_ips.max(1),
            state: Mutex::new(LoopbackAllocState {
                next_idx: 0,
                host_to_ip: HashMap::new(),
                ip_to_host: HashMap::new(),
                lru_order: VecDeque::new(),
                ip_recent_families: HashMap::new(),
            }),
        }
    }

    fn candidate_ip(&self, idx: usize) -> String {
        let third = (idx / 250) % 255;
        let fourth = (idx % 250) + 1;
        format!("127.{}.{}.{}", self.second_octet, third, fourth)
    }

    pub fn allocate<F>(&self, host: &str, mut bind_fn: Option<F>) -> String
    where
        F: FnMut(&str) -> bool,
    {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.').to_string();
        if h.is_empty() {
            return self.fallback_ip.clone();
        }
        let now = Instant::now();
        let fam = cert_family(&h);
        let mut st = self.state.lock().unwrap();

        if let Some(existing) = st.host_to_ip.get(&h).cloned() {
            if let Some(pos) = st.lru_order.iter().position(|x| x == &existing) {
                st.lru_order.remove(pos);
            }
            st.lru_order.push_back(existing.clone());
            st.ip_recent_families
                .entry(existing.clone())
                .or_default()
                .insert(fam, now);
            return existing;
        }

        if st.ip_to_host.len() < self.max_ips {
            for _ in 0..4 {
                let ip = self.candidate_ip(st.next_idx);
                st.next_idx += 1;
                if st.ip_to_host.contains_key(&ip) {
                    continue;
                }
                if let Some(ref mut f) = bind_fn {
                    if !f(&ip) {
                        continue;
                    }
                }
                st.host_to_ip.insert(h.clone(), ip.clone());
                st.ip_to_host.insert(ip.clone(), h);
                st.lru_order.push_back(ip.clone());
                let mut fams = HashMap::new();
                fams.insert(fam, now);
                st.ip_recent_families.insert(ip.clone(), fams);
                return ip;
            }
            return self.fallback_ip.clone();
        }

        let mut chosen_ip: Option<String> = None;
        let mut fallback_lru_ip: Option<String> = None;
        let lru_snapshot: Vec<String> = st.lru_order.iter().cloned().collect();
        for ip in &lru_snapshot {
            let cur_host = match st.ip_to_host.get(ip) {
                Some(ch) => ch.clone(),
                None => continue,
            };
            let cur_fam = cert_family(&cur_host);
            let fams = st.ip_recent_families.entry(ip.clone()).or_default();
            fams.retain(|_, ts| now.duration_since(*ts).as_secs_f64() < Self::RECENT_FAMILY_TTL_S);
            if cur_fam != fam && !fams.contains_key(&fam) {
                chosen_ip = Some(ip.clone());
                break;
            }
            if fallback_lru_ip.is_none() && cur_fam != fam {
                fallback_lru_ip = Some(ip.clone());
            }
        }
        let chosen = chosen_ip
            .or(fallback_lru_ip)
            .or_else(|| lru_snapshot.first().cloned())
            .unwrap_or_else(|| self.fallback_ip.clone());

        if let Some(old_host) = st.ip_to_host.get(&chosen).cloned() {
            st.host_to_ip.remove(&old_host);
        }
        st.host_to_ip.insert(h.clone(), chosen.clone());
        st.ip_to_host.insert(chosen.clone(), h);
        if let Some(pos) = st.lru_order.iter().position(|x| x == &chosen) {
            st.lru_order.remove(pos);
        }
        st.lru_order.push_back(chosen.clone());
        st.ip_recent_families
            .entry(chosen.clone())
            .or_default()
            .insert(fam, now);
        chosen
    }

    pub fn resolve_ip(&self, ip: &str) -> Option<String> {
        self.state.lock().unwrap().ip_to_host.get(ip).cloned()
    }
}

/// Return `true` if `path` exists and is a symbolic link or Windows NTFS reparse point
/// (junction / mount point). Missing paths return `false`.
pub fn is_path_symlink_or_reparse(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn is_apple_system_root_symlink(ancestor: &std::path::Path) -> bool {
    let expected_target = match ancestor.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    matches!(
        std::fs::read_link(ancestor).ok().and_then(|p| p.to_str().map(str::to_string)),
        Some(ref t) if t == expected_target || t == format!("/{expected_target}")
    )
}

/// Reject any filesystem path if the target itself or ANY existing ancestor directory is a
/// symbolic link or Windows NTFS reparse point (junction / mount point).
pub fn ensure_no_symlink_or_reparse_in_path(path: &std::path::Path) -> std::io::Result<()> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if is_apple_system_root_symlink(ancestor) {
            continue;
        }
        if is_path_symlink_or_reparse(ancestor) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlink or reparse point in path: {}",
                    ancestor.display()
                ),
            ));
        }
    }
    Ok(())
}


pub const TG_EXCLUDE_IPV4_HOSTS: &[&str] = &[
    "149.154.164.13",
    "149.154.166.110",
    "149.154.167.99",
];

pub fn is_telegram_dc_ipv4(ip: Ipv4Addr) -> bool {
    let canon = ip.to_string();
    if TG_EXCLUDE_IPV4_HOSTS.contains(&canon.as_str()) {
        return false;
    }
    let [a, b, c, _] = ip.octets();
    (a == 149 && b == 154 && (160..=175).contains(&c))
        || (a == 91 && b == 108 && ((4..=23).contains(&c) || (56..=59).contains(&c)))
        || (a == 91 && b == 105 && (192..=193).contains(&c))
        || (a == 95 && b == 161 && (64..=79).contains(&c))
        || (a == 185 && b == 76 && c == 151)
}

pub fn is_telegram_dc_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] == 0x2001 && s[1] == 0x0b28 && (0xf23c..=0xf23f).contains(&s[2]))
        || (s[0] == 0x2001 && s[1] == 0x067c && s[2] == 0x04e8)
        || (s[0] == 0x2a0a && s[1] == 0xf280)
}

pub fn is_telegram_dc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_telegram_dc_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_telegram_dc_ipv4(v4);
            }
            is_telegram_dc_ipv6(v6)
        }
    }
}

pub fn open_regular_file_no_follow_read(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    ensure_no_symlink_or_reparse_in_path(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("expected regular file: {}", path.display()),
            ));
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("expected regular file: {}", path.display()),
            ));
        }
        std::fs::File::open(path)
    }
}

pub fn read_bounded_regular_file_no_follow(
    path: &std::path::Path,
    max_bytes: u64,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let file = open_regular_file_no_follow_read(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {} byte limit", max_bytes),
        ));
    }
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)?;
    if (raw.len() as u64) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {} byte limit", max_bytes),
        ));
    }
    Ok(raw)
}
pub fn safe_log(msg: &str, log_cb: Option<&Arc<dyn Fn(String) + Send + Sync>>) {
    if let Some(cb) = log_cb {
        cb(msg.to_string());
    }
}

/// Default bounded timeout for pre-pipe initial socket writes/flushes before entering
/// an idle-timeout-managed bidirectional pipe.
pub const PRE_PIPE_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Write `data` and flush `w` with a bounded timeout, preventing indefinite hangs when a peer
/// advertises a zero TCP receive window before the idle-bounded pipe starts.
pub async fn write_all_flush_timeout<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    tokio::time::timeout(timeout, async {
        if !data.is_empty() {
            w.write_all(data).await?;
        }
        w.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "pre-pipe write timed out"))?
}

/// Write multiple slices sequentially and flush `w` within a single shared bounded timeout.
pub async fn write_slices_flush_timeout<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    slices: &[&[u8]],
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    tokio::time::timeout(timeout, async {
        for slice in slices {
            if !slice.is_empty() {
                w.write_all(slice).await?;
            }
        }
        w.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "pre-pipe write timed out"))?
}

/// Action to take when `TcpListener::accept()` returns an `io::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptErrorAction {
    /// Per-connection client reset/abort or spurious interrupt: continue accepting immediately.
    ContinueImmediate,
    /// Resource exhaustion (`EMFILE`/`ENFILE`/`ENOBUFS`/`WSAEMFILE`) or other transient error:
    /// sleep briefly before retrying to avoid a 100% CPU busy-loop without killing the listener.
    Backoff,
    /// Closed or invalid listener descriptor (`EBADF`/`ENOTSOCK`/`EINVAL` or `WSA*` equivalents):
    /// terminate the accept loop cleanly.
    Fatal,
}

/// Classify a `TcpListener::accept()` error so transient per-connection or resource-limit errors
/// never permanently kill a proxy listener.
pub fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    ) {
        return AcceptErrorAction::ContinueImmediate;
    }
    if let Some(code) = err.raw_os_error() {
        #[cfg(unix)]
        if matches!(code, libc::EBADF | libc::ENOTSOCK | libc::EINVAL) {
            return AcceptErrorAction::Fatal;
        }
        #[cfg(windows)]
        if matches!(code, 10009 | 10038 | 10022) {
            // WSAEBADF (10009), WSAENOTSOCK (10038), WSAEINVAL (10022)
            return AcceptErrorAction::Fatal;
        }
        #[cfg(not(any(unix, windows)))]
        if matches!(code, 9 | 22 | 88) {
            return AcceptErrorAction::Fatal;
        }
    }
    AcceptErrorAction::Backoff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anycast_rehome_and_geo_sticky_exemptions() {
        assert_eq!(
            lookup_anycast_rehome("claude.ai"),
            Some(&["104.18.32.47", "172.66.0.243"][..])
        );
        assert!(lookup_anycast_rehome("api.openai.com").is_some());
        assert!(lookup_anycast_rehome("auth.openai.com").is_some());
        assert!(lookup_anycast_rehome("platform.openai.com").is_some());
        assert!(lookup_anycast_rehome("chatgpt.com").is_none());

        assert!(is_cf_geo_sticky_exempt("claude.ai", true));
        assert!(is_cf_geo_sticky_exempt("api.openai.com", true));
        assert!(is_cf_geo_sticky_exempt("auth.openai.com", true));
        assert!(is_cf_geo_sticky_exempt("platform.openai.com", true));
        assert!(!is_cf_geo_sticky_exempt("chatgpt.com", true));
        assert!(!is_cf_geo_sticky_exempt("api.anthropic.com", true));
        assert!(!is_cf_geo_sticky_exempt("claude.ai", false));
    }

    #[test]
    fn test_loopback_allocator_cert_family_isolation() {
        let alloc = LoopbackIpAllocator::new(64, "127.0.0.4", 2);
        let ip_gh = alloc.allocate::<fn(&str) -> bool>("github.com", None);
        let ip_other = alloc.allocate::<fn(&str) -> bool>("example.org", None);
        let ip_coll = alloc.allocate::<fn(&str) -> bool>("collector.github.com", None);
        assert_ne!(ip_gh, ip_coll);
        assert_eq!(ip_coll, ip_other);
        assert_eq!(alloc.resolve_ip(&ip_coll).as_deref(), Some("collector.github.com"));
    }

    #[test]
    fn test_stun_exclusions_and_public_ip_check() {
        assert!(is_stun_excluded_host("stun.l.google.com"));
        assert!(is_stun_excluded_host("stun.example.org"));
        assert!(is_stun_excluded_host("turn.whatsapp.com"));
        assert!(is_stun_excluded_host("g.whatsapp.net"));
        assert!(is_stun_excluded_host("relay.web.whatsapp.com"));
        assert!(!is_stun_excluded_host("discord.com"));

        assert!(is_public_unicast_ipv4(Ipv4Addr::new(95, 182, 96, 140)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(100, 64, 1, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn test_redact_secrets() {
        let s = "AUTH secret_token_123 QUIC_MUX dpapi:QUJDRA== ?token=my_secret_99";
        let clean = redact_secrets(s, &["secret_token_123"]);
        assert!(!clean.contains("secret_token_123"));
        assert!(!clean.contains("QUJDRA=="));
        assert!(!clean.contains("my_secret_99"));
        assert!(clean.contains("[СКРЫТО]"));

        let multi = "first dpapi:AAAA1111 second dpapi:BBBB2222 third ksgcm:CCCC3333 fourth ksgcm:DDDD4444";
        let clean_multi = redact_secrets(multi, &[]);
        assert!(!clean_multi.contains("AAAA1111"));
        assert!(!clean_multi.contains("BBBB2222"));
        assert!(!clean_multi.contains("CCCC3333"));
        assert!(!clean_multi.contains("DDDD4444"));
        assert_eq!(clean_multi.matches("[СКРЫТО]").count(), 4);
    }

    #[test]
    fn test_local_infra_exclusions_and_evo_family_strict_matching() {
        for host in [
            "router.local",
            "printer.lan",
            "nas.home",
            "msftconnecttest.com",
            "time.windows.com",
            "windowsupdate.com",
            "connectivitycheck.gstatic.com",
        ] {
            assert!(is_local_infra_or_direct(host), "{} must be direct", host);
            assert!(!is_local_tcp_bypass(host), "{} must skip local TCP bypass", host);
            assert_eq!(evo_family_for_host(host), None, "{} must not map to an Evo family", host);
        }

        // Dev-only domains and processes must NOT be hardcoded in production skip/exclusion lists
        for dev_host in [
            "nova-app.eu",
            "ag-proxy.nova-app.eu",
            "dns-ai.ru",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "aicode.googleapis.com",
            "aisandbox-pa.googleapis.com",
            "jetski-webchannel.googleapis.com",
            "jetski-webchannel-pa.googleapis.com",
            "antigravity-unleash.goog",
        ] {
            assert!(
                !LOCAL_INFRA_SKIP_SUFFIXES.contains(&dev_host),
                "dev-only domain {} must not appear in LOCAL_INFRA_SKIP_SUFFIXES",
                dev_host
            );
        }
        for dev_exe in ["ag_dns.exe", "ag_unlocker.exe", "ag_launch.exe"] {
            assert!(
                !is_bypass_excluded_exe(dev_exe),
                "dev-only exe {} must not appear in BYPASS_EXCLUDED_EXES",
                dev_exe
            );
        }

        assert_eq!(evo_family_for_host("www.youtube.com"), Some("youtube"));
        assert_eq!(evo_family_for_host("rr4---sn-abc.googlevideo.com"), Some("youtube"));
        assert_eq!(evo_family_for_host("www.instagram.com"), Some("meta"));
        assert_eq!(evo_family_for_host("discord.com"), Some("discord"));
        assert_eq!(evo_family_for_host("rutracker.org"), Some("ech"));
        assert_eq!(evo_family_for_host("example.com"), None);
        assert_eq!(evo_family_for_host("github.com"), None);
        assert_eq!(evo_family_for_host("8.8.4.4"), None);

        assert!(is_bypass_excluded_exe("xray.exe"));
        assert!(is_bypass_excluded_exe("SING-BOX.EXE"));
        assert!(is_bypass_excluded_exe("happd.exe"));
        assert!(is_bypass_excluded_exe("tailscaled.exe"));
        assert!(!is_bypass_excluded_exe("chrome.exe"));
        assert!(!is_bypass_excluded_exe("code.exe"));

        // Twitch HLS and game-store/launcher domains are no longer hard-blocked by is_local_infra_or_direct
        for host in [
            "video-weaver.arn03.hls.ttvnw.net",
            "video-edge-c2c4c4.arn03.abs.hls.ttvnw.net",
            "cloudfront.hls.ttvnw.net",
            "www.twitch.tv",
            "battle.net",
            "playstation.net",
            "riotgames.com",
            "xboxlive.com",
        ] {
            assert!(!is_local_infra_or_direct(host), "{} must not be forced direct", host);
            assert!(is_local_tcp_bypass(host), "{} must allow local TCP bypass", host);
        }
        // Heavy Steam download CDNs still skip default local TCP bypass
        assert!(!is_local_tcp_bypass("cache1-sto1.steamcontent.com"));
        // Shared free public EU helper must NOT include heavy Twitch video domains
        let pub_ai = default_public_ai_domains();
        assert!(!pub_ai.iter().any(|d| d == "ttvnw.net" || d == "twitch.tv"));

        // domain_matches normalizes whitespace/trailing dots and ignores empty/"." suffixes
        assert!(domain_matches("sub.example.com.", &[" Example.COM. "]));
        assert!(domain_matches("site.ru", &[" .ru "]));
        assert!(!domain_matches("example.com", &[".", " ", ""]));
    }

    #[test]
    fn test_engine_config_dpi_net_v2_mode_default_and_normalize() {
        let cfg = EngineConfig::default();
        assert_eq!(cfg.dpi_net_v2_mode, "off");

        let mut val = serde_json::to_value(&cfg).unwrap();
        val.as_object_mut().unwrap().remove("dpi_net_v2_mode");
        let parsed: EngineConfig = serde_json::from_value(val).unwrap();
        assert_eq!(parsed.dpi_net_v2_mode, "off");

        assert_eq!(normalize_dpi_net_v2_mode("off", "on"), "off");
        assert_eq!(normalize_dpi_net_v2_mode(" SHADOW ", "off"), "shadow");
        assert_eq!(normalize_dpi_net_v2_mode("On", "off"), "on");
        assert_eq!(normalize_dpi_net_v2_mode("unknown", "off"), "off");
        assert_eq!(normalize_dpi_net_v2_mode("unknown", "on"), "on");
        assert_eq!(normalize_dpi_net_v2_mode("", "invalid"), "off");
    }

    #[test]
    fn test_r6_medium4_canonical_is_public_unicast_ip_all_iana_ranges() {
        let forbidden = [
            // IPv4 special-purpose ranges
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.32.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6 special-purpose ranges
            "::",
            "::1",
            "::127.0.0.1",
            "::8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:198.18.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:8.8.8.8",
            "64:ff9b::127.0.0.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:10::1",
            "2001:1f:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
            "2001:db8::1",
            "2002:c000:0201::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for raw in forbidden {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !is_public_unicast_ip(ip),
                "non-global IANA address {} must be rejected",
                raw
            );
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "95.182.96.140",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "223.255.255.254",
            "::ffff:95.182.96.140",
            "64:ff9b::1.1.1.1",
            "2001:4860:4860::8888",
            "2001:30::1",
            "2606:4700:4700::1111",
            "2a00:1450:4001:82f::200e",
            "3fff:1000::1",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_public_unicast_ip(ip),
                "globally routable address {} must be allowed",
                raw
            );
        }
    }

}
