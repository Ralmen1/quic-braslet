use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use url::Url;
use uuid::Uuid;

use quic_braslet::net::{
    default_public_ai_domains, parse_endpoint, EngineConfig, PUBLIC_EU_ENDPOINT,
    PUBLIC_EU_SPKI_PINS, PUBLIC_QUIC_TOKEN, SERVICE_DOMAIN_GROUPS,
};

use super::dpapi::{decrypt_token, encrypt_token};

pub const CONFIG_VERSION: u32 = 2;
pub const BUILTIN_EU_PROFILE_ID: &str = "builtin_eu";
pub const BUILTIN_EU_PROFILE_NAME: &str = "Встроенный EU";
pub const PROFILE_URI_SCHEME: &str = "quicbraslet";

/// (key, Russian label, Dark theme hex, Light theme hex)
pub const RING_PALETTES: &[(&str, &str, &str, &str)] = &[
    ("emerald", "Изумруд", "#00DF9A", "#00845E"),
    ("azure", "Лазурь", "#38BDF8", "#0284C7"),
    ("lilac", "Сирень", "#A78BFA", "#7C3AED"),
    ("rose", "Роза", "#FB7185", "#E11D48"),
    ("amber", "Янтарь", "#FBBF24", "#D97706"),
];

#[allow(dead_code)]
pub fn lookup_ring_palette(key: &str) -> (&'static str, &'static str, &'static str, &'static str) {
    RING_PALETTES
        .iter()
        .find(|(k, _, _, _)| *k == key)
        .copied()
        .unwrap_or(RING_PALETTES[0])
}

pub fn is_valid_spki_pin(raw: &str) -> bool {
    let s: String = raw.trim().to_ascii_lowercase().replace(':', "");
    if s.is_empty() {
        return true;
    }
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn normalize_spki_pin(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace(':', "")
}

pub fn is_public_endpoint_and_token(eu_endpoint: &str, token: &str) -> bool {
    let ep = parse_endpoint(eu_endpoint, 8443);
    let pub_ep = parse_endpoint(PUBLIC_EU_ENDPOINT, 8443);
    ep.is_some() && ep == pub_ep && token.trim() == PUBLIC_QUIC_TOKEN
}

fn default_true() -> bool {
    true
}
fn default_false() -> bool {
    false
}
fn default_config_version() -> u32 {
    CONFIG_VERSION
}
fn default_mode() -> String {
    "local".to_string()
}
fn default_eu_endpoint() -> String {
    PUBLIC_EU_ENDPOINT.to_string()
}
fn default_token() -> String {
    PUBLIC_QUIC_TOKEN.to_string()
}
fn default_theme_dark() -> String {
    "dark".to_string()
}
fn default_active_profile_id() -> String {
    BUILTIN_EU_PROFILE_ID.to_string()
}
fn default_ring_color() -> String {
    "emerald".to_string()
}
fn default_ring_width() -> u8 {
    3
}
fn default_ring_period_s() -> u16 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub eu_endpoint: String,
    #[serde(default)]
    pub msk_endpoint: String,
    #[serde(default)]
    pub token: String,
    #[serde(default = "default_true")]
    pub use_tls: bool,
    #[serde(default)]
    pub server_spki_pin: String,
    #[serde(default = "default_false")]
    pub builtin: bool,
    #[serde(default = "default_false")]
    pub route_all_apps: bool,
    #[serde(default = "default_true")]
    pub enable_chatgpt: bool,
    #[serde(default = "default_true")]
    pub enable_claude: bool,
    #[serde(default = "default_true")]
    pub enable_instagram: bool,
    #[serde(default = "default_true")]
    pub enable_telegram: bool,
    #[serde(default = "default_true")]
    pub enable_discord_tcp: bool,
    #[serde(default = "default_true")]
    pub enable_books_forums: bool,
    #[serde(default = "default_true")]
    pub enable_supercell: bool,
    #[serde(default)]
    pub extra_tcp_domains: Vec<String>,
    #[serde(default)]
    pub extra_apps: Vec<String>,
}

impl Default for ServerProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            eu_endpoint: String::new(),
            msk_endpoint: String::new(),
            token: String::new(),
            use_tls: true,
            server_spki_pin: String::new(),
            builtin: false,
            route_all_apps: false,
            enable_chatgpt: true,
            enable_claude: true,
            enable_instagram: true,
            enable_telegram: true,
            enable_discord_tcp: true,
            enable_books_forums: true,
            enable_supercell: true,
            extra_tcp_domains: Vec::new(),
            extra_apps: Vec::new(),
        }
    }
}

impl ServerProfile {
    pub fn is_valid(&self) -> bool {
        let tok = self.token.trim();
        let Some(eu) = parse_endpoint(&self.eu_endpoint, 8443) else {
            return false;
        };
        if !self.msk_endpoint.trim().is_empty() {
            let Some(mep) = parse_endpoint(&self.msk_endpoint, 8443) else {
                return false;
            };
            if mep == eu {
                return false;
            }
        }
        if !is_valid_spki_pin(&self.server_spki_pin) {
            return false;
        }
        if self.name.chars().any(|c| c.is_control())
            || self.eu_endpoint.chars().any(|c| c.is_control())
            || self.msk_endpoint.chars().any(|c| c.is_control())
        {
            return false;
        }
        tok.chars().count() >= 8 && !tok.chars().any(|c| c.is_whitespace() || c.is_control())
    }

    pub fn effective_spki_pins(&self) -> Vec<String> {
        if self.builtin || is_public_endpoint_and_token(&self.eu_endpoint, &self.token) {
            return PUBLIC_EU_SPKI_PINS.iter().map(|s| s.to_string()).collect();
        }
        let raw = normalize_spki_pin(&self.server_spki_pin);
        if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
            vec![raw]
        } else {
            Vec::new()
        }
    }

    pub fn effective_use_tls(&self) -> bool {
        if self.builtin || !self.effective_spki_pins().is_empty() {
            true
        } else {
            self.use_tls
        }
    }

    #[allow(dead_code)]
    #[allow(dead_code)]
    pub fn enabled_service_count(&self) -> usize {
        if self.builtin {
            return 6;
        }
        [
            self.enable_chatgpt,
            self.enable_claude,
            self.enable_instagram,
            self.enable_telegram,
            self.enable_discord_tcp,
            self.enable_books_forums,
            self.enable_supercell,
        ]
        .into_iter()
        .filter(|&f| f)
        .count()
    }
}

pub fn make_builtin_eu_profile() -> ServerProfile {
    ServerProfile {
        id: BUILTIN_EU_PROFILE_ID.to_string(),
        name: BUILTIN_EU_PROFILE_NAME.to_string(),
        eu_endpoint: PUBLIC_EU_ENDPOINT.to_string(),
        msk_endpoint: String::new(),
        token: PUBLIC_QUIC_TOKEN.to_string(),
        use_tls: true,
        server_spki_pin: String::new(),
        builtin: true,
        route_all_apps: false,
        enable_chatgpt: true,
        enable_claude: true,
        enable_instagram: true,
        enable_telegram: true,
        enable_discord_tcp: true,
        enable_books_forums: true,
        enable_supercell: false,
        extra_tcp_domains: Vec::new(),
        extra_apps: Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_eu_endpoint")]
    pub eu_endpoint: String,
    #[serde(default)]
    pub msk_endpoint: String,
    #[serde(default = "default_token")]
    pub token: String,
    #[serde(default = "default_true")]
    pub use_tls: bool,
    #[serde(default)]
    pub server_spki_pin: String,
    #[serde(default = "default_true")]
    pub enable_chatgpt: bool,
    #[serde(default = "default_true")]
    pub enable_claude: bool,
    #[serde(default = "default_true")]
    pub enable_instagram: bool,
    #[serde(default = "default_true")]
    pub enable_telegram: bool,
    #[serde(default = "default_true")]
    pub enable_discord_tcp: bool,
    #[serde(default = "default_true")]
    pub enable_books_forums: bool,
    #[serde(default = "default_false")]
    pub enable_supercell: bool,
    #[serde(default)]
    pub extra_tcp_domains: Vec<String>,
    #[serde(default)]
    pub extra_apps: Vec<String>,
    #[serde(default = "default_false")]
    pub route_all_apps: bool,
    #[serde(default = "default_theme_dark")]
    pub theme: String,
    #[serde(default = "default_config_version")]
    pub config_version: u32,
    #[serde(default)]
    pub profiles: Vec<ServerProfile>,
    #[serde(default = "default_active_profile_id")]
    pub active_profile_id: String,
    #[serde(default = "default_ring_color")]
    pub ring_color: String,
    #[serde(default = "default_ring_width")]
    pub ring_width: u8,
    #[serde(default = "default_ring_period_s")]
    pub ring_period_s: u16,
    #[serde(default = "default_true")]
    pub ring_animate: bool,
    #[serde(default = "default_true")]
    pub ring_glow: bool,
    #[serde(default = "default_true")]
    pub show_timer: bool,
    #[serde(default = "default_true")]
    pub show_metrics: bool,
    #[serde(default = "default_true")]
    pub notify_connect: bool,
    #[serde(default = "default_true")]
    pub notify_disconnect: bool,
    #[serde(default = "default_true")]
    pub notify_mode_change: bool,
    #[serde(default = "default_false")]
    pub autostart: bool,
    #[serde(default = "default_false")]
    pub debug_mode: bool,
    #[serde(default = "default_false")]
    pub beta_updates: bool,
    #[serde(default)]
    pub evo_recipes: HashMap<String, String>,
    #[serde(default = "default_true")]
    pub dns_ignition_enabled: bool,
    #[serde(default = "default_true")]
    pub cf_geo_sticky_enabled: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut cfg = Self {
            mode: "local".to_string(),
            eu_endpoint: PUBLIC_EU_ENDPOINT.to_string(),
            msk_endpoint: String::new(),
            token: PUBLIC_QUIC_TOKEN.to_string(),
            use_tls: true,
            server_spki_pin: String::new(),
            enable_chatgpt: true,
            enable_claude: true,
            enable_instagram: true,
            enable_telegram: true,
            enable_discord_tcp: true,
            enable_books_forums: true,
            enable_supercell: false,
            extra_tcp_domains: Vec::new(),
            extra_apps: Vec::new(),
            route_all_apps: false,
            theme: "dark".to_string(),
            config_version: CONFIG_VERSION,
            profiles: vec![make_builtin_eu_profile()],
            active_profile_id: BUILTIN_EU_PROFILE_ID.to_string(),
            ring_color: "emerald".to_string(),
            ring_width: 3,
            ring_period_s: 50,
            ring_animate: true,
            ring_glow: true,
            show_timer: true,
            show_metrics: true,
            notify_connect: true,
            notify_disconnect: true,
            notify_mode_change: true,
            autostart: false,
            debug_mode: false,
            beta_updates: false,
            evo_recipes: HashMap::new(),
            dns_ignition_enabled: true,
            cf_geo_sticky_enabled: true,
        };
        cfg.normalize();
        cfg
    }
}

fn short_uuid() -> String {
    let u = Uuid::new_v4().simple().to_string();
    u[..8].to_string()
}

impl AppConfig {
    pub fn normalize(&mut self) {
        self.mode = if self.mode == "online" {
            "online".to_string()
        } else {
            "local".to_string()
        };
        self.theme = if self.theme.eq_ignore_ascii_case("light") {
            "light".to_string()
        } else {
            "dark".to_string()
        };
        if !RING_PALETTES.iter().any(|(k, _, _, _)| *k == self.ring_color) {
            self.ring_color = "emerald".to_string();
        }
        self.ring_width = self.ring_width.clamp(1, 6);
        self.ring_period_s = self.ring_period_s.clamp(10, 100);
        self.config_version = CONFIG_VERSION;
        self.ensure_profiles_initialized();
    }

    pub fn ensure_profiles_initialized(&mut self) {
        let mut normalized = vec![make_builtin_eu_profile()];
        let mut seen_ids = HashSet::new();
        seen_ids.insert(BUILTIN_EU_PROFILE_ID.to_string());

        for p in &self.profiles {
            if p.id == BUILTIN_EU_PROFILE_ID || p.builtin {
                continue;
            }
            let mut pid = p.id.trim().to_string();
            if pid.is_empty() || seen_ids.contains(&pid) {
                pid = format!("srv_{}", short_uuid());
            }
            seen_ids.insert(pid.clone());
            let name = if p.name.trim().is_empty() {
                "Сервер".to_string()
            } else {
                p.name.trim().to_string()
            };
            normalized.push(ServerProfile {
                id: pid,
                name,
                eu_endpoint: p.eu_endpoint.trim().to_string(),
                msk_endpoint: p.msk_endpoint.trim().to_string(),
                token: p.token.trim().to_string(),
                use_tls: p.use_tls,
                server_spki_pin: p.server_spki_pin.trim().to_string(),
                builtin: false,
                route_all_apps: p.route_all_apps,
                enable_chatgpt: p.enable_chatgpt,
                enable_claude: p.enable_claude,
                enable_instagram: p.enable_instagram,
                enable_telegram: p.enable_telegram,
                enable_discord_tcp: p.enable_discord_tcp,
                enable_books_forums: p.enable_books_forums,
                enable_supercell: p.enable_supercell,
                extra_tcp_domains: p
                    .extra_tcp_domains
                    .iter()
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect(),
                extra_apps: normalize_custom_apps(&p.extra_apps),
            });
        }

        if normalized.len() == 1 {
            let is_pub = is_public_endpoint_and_token(&self.eu_endpoint, &self.token);
            if !is_pub
                && (!self.eu_endpoint.trim().is_empty()
                    || !self.token.trim().is_empty()
                    || !self.msk_endpoint.trim().is_empty())
            {
                let custom_id = "custom_migrated".to_string();
                let has_extra = !self.extra_tcp_domains.is_empty();
                normalized.push(ServerProfile {
                    id: custom_id.clone(),
                    name: "Мой сервер".to_string(),
                    eu_endpoint: self.eu_endpoint.trim().to_string(),
                    msk_endpoint: self.msk_endpoint.trim().to_string(),
                    token: self.token.trim().to_string(),
                    use_tls: self.use_tls,
                    server_spki_pin: self.server_spki_pin.trim().to_string(),
                    builtin: false,
                    route_all_apps: self.route_all_apps,
                    enable_chatgpt: self.enable_chatgpt,
                    enable_claude: self.enable_claude,
                    enable_instagram: self.enable_instagram,
                    enable_telegram: self.enable_telegram,
                    enable_discord_tcp: self.enable_discord_tcp,
                    enable_books_forums: self.enable_books_forums,
                    enable_supercell: if has_extra { self.enable_supercell } else { true },
                    extra_tcp_domains: self
                        .extra_tcp_domains
                        .iter()
                        .map(|d| d.trim().to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .collect(),
                    extra_apps: normalize_custom_apps(&self.extra_apps),
                });
                if self.active_profile_id == BUILTIN_EU_PROFILE_ID {
                    self.active_profile_id = custom_id;
                }
            }
        }

        self.profiles = normalized;
        if !self.profiles.iter().any(|p| p.id == self.active_profile_id) {
            self.active_profile_id = BUILTIN_EU_PROFILE_ID.to_string();
        }
        self.sync_active_fields();
    }

    pub fn active_profile(&self) -> &ServerProfile {
        self.profiles
            .iter()
            .find(|p| p.id == self.active_profile_id)
            .unwrap_or(&self.profiles[0])
    }

    pub fn active_profile_mut(&mut self) -> &mut ServerProfile {
        let active_id = self.active_profile_id.clone();
        if let Some(idx) = self.profiles.iter().position(|p| p.id == active_id) {
            &mut self.profiles[idx]
        } else {
            &mut self.profiles[0]
        }
    }

    pub fn get_profile(&self, profile_id: &str) -> Option<&ServerProfile> {
        self.profiles.iter().find(|p| p.id == profile_id)
    }

    pub fn sync_active_fields(&mut self) {
        let p = self.active_profile().clone();
        self.eu_endpoint = p.eu_endpoint.clone();
        self.msk_endpoint = p.msk_endpoint.clone();
        self.token = p.token.clone();
        self.use_tls = p.effective_use_tls();
        self.server_spki_pin = p.server_spki_pin.clone();
        if p.builtin {
            self.route_all_apps = false;
            self.enable_chatgpt = true;
            self.enable_claude = true;
            self.enable_instagram = true;
            self.enable_telegram = true;
            self.enable_discord_tcp = true;
            self.enable_books_forums = true;
            self.enable_supercell = false;
            self.extra_tcp_domains.clear();
            self.extra_apps.clear();
        } else {
            self.route_all_apps = p.route_all_apps;
            self.enable_chatgpt = p.enable_chatgpt;
            self.enable_claude = p.enable_claude;
            self.enable_instagram = p.enable_instagram;
            self.enable_telegram = p.enable_telegram;
            self.enable_discord_tcp = p.enable_discord_tcp;
            self.enable_books_forums = p.enable_books_forums;
            self.enable_supercell = p.enable_supercell;
            self.extra_tcp_domains = p.extra_tcp_domains;
            self.extra_apps = p.extra_apps;
        }
    }

    pub fn select_profile(&mut self, profile_id: &str) -> bool {
        if self.get_profile(profile_id).is_none() {
            return false;
        }
        self.active_profile_id = profile_id.to_string();
        self.sync_active_fields();
        true
    }

    pub fn upsert_profile(&mut self, profile: ServerProfile) -> Result<ServerProfile, String> {
        if profile.id == BUILTIN_EU_PROFILE_ID || profile.builtin {
            return Err("Встроенный EU-профиль защищен от перезаписи.".to_string());
        }
        let pid = if profile.id.trim().is_empty() {
            format!("srv_{}", short_uuid())
        } else {
            profile.id.trim().to_string()
        };
        let clean = ServerProfile {
            id: pid.clone(),
            name: profile.name.trim().to_string(),
            eu_endpoint: profile.eu_endpoint.trim().to_string(),
            msk_endpoint: profile.msk_endpoint.trim().to_string(),
            token: profile.token.trim().to_string(),
            use_tls: profile.use_tls,
            server_spki_pin: profile.server_spki_pin.trim().to_string(),
            builtin: false,
            route_all_apps: profile.route_all_apps,
            enable_chatgpt: profile.enable_chatgpt,
            enable_claude: profile.enable_claude,
            enable_instagram: profile.enable_instagram,
            enable_telegram: profile.enable_telegram,
            enable_discord_tcp: profile.enable_discord_tcp,
            enable_books_forums: profile.enable_books_forums,
            enable_supercell: profile.enable_supercell,
            extra_tcp_domains: profile
                .extra_tcp_domains
                .iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            extra_apps: normalize_custom_apps(&profile.extra_apps),
        };
        if let Some(pos) = self.profiles.iter().position(|p| p.id == pid) {
            self.profiles[pos] = clean.clone();
        } else {
            self.profiles.push(clean.clone());
        }
        self.sync_active_fields();
        Ok(clean)
    }

    pub fn update_active_profile_services(&mut self, patch: &ServicesPatch) -> bool {
        if self.active_profile().builtin || self.is_using_public_helper() {
            return false;
        }
        {
            let p = self.active_profile_mut();
            if let Some(v) = patch.route_all_apps {
                p.route_all_apps = v;
            }
            if let Some(v) = patch.enable_chatgpt {
                p.enable_chatgpt = v;
            }
            if let Some(v) = patch.enable_claude {
                p.enable_claude = v;
            }
            if let Some(v) = patch.enable_instagram {
                p.enable_instagram = v;
            }
            if let Some(v) = patch.enable_telegram {
                p.enable_telegram = v;
            }
            if let Some(v) = patch.enable_discord_tcp {
                p.enable_discord_tcp = v;
            }
            if let Some(v) = patch.enable_books_forums {
                p.enable_books_forums = v;
            }
            if let Some(v) = patch.enable_supercell {
                p.enable_supercell = v;
            }
            if let Some(ref extra) = patch.extra_tcp_domains {
                p.extra_tcp_domains = extra
                    .iter()
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect();
            }
            if let Some(ref apps) = patch.extra_apps {
                p.extra_apps = normalize_custom_apps(apps);
            }
        }
        self.sync_active_fields();
        true
    }

    pub fn delete_profile(&mut self, profile_id: &str, fallback_profile_id: &str) -> bool {
        if profile_id == BUILTIN_EU_PROFILE_ID {
            return false;
        }
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != profile_id);
        if self.profiles.len() == before {
            return false;
        }
        if self.active_profile_id == profile_id {
            if self.get_profile(fallback_profile_id).is_some() {
                self.active_profile_id = fallback_profile_id.to_string();
            } else {
                self.active_profile_id = BUILTIN_EU_PROFILE_ID.to_string();
            }
        }
        self.sync_active_fields();
        true
    }

    pub fn all_custom_secrets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.profiles {
            let tok = p.token.trim();
            if !tok.is_empty() && tok != PUBLIC_QUIC_TOKEN && !out.iter().any(|x| x == tok) {
                out.push(tok.to_string());
            }
        }
        let tok = self.token.trim();
        if !tok.is_empty() && tok != PUBLIC_QUIC_TOKEN && !out.iter().any(|x| x == tok) {
            out.push(tok.to_string());
        }
        out
    }

    pub fn has_online_server(&self) -> bool {
        let tok = self.token.trim();
        parse_endpoint(&self.eu_endpoint, 8443).is_some()
            && tok.chars().count() >= 8
            && !tok.chars().any(|c| c.is_whitespace())
    }

    pub fn is_using_public_helper(&self) -> bool {
        is_public_endpoint_and_token(&self.eu_endpoint, &self.token)
    }

    pub fn effective_spki_pins(&self) -> Vec<String> {
        if self.is_using_public_helper() {
            return PUBLIC_EU_SPKI_PINS.iter().map(|s| s.to_string()).collect();
        }
        let raw = normalize_spki_pin(&self.server_spki_pin);
        if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
            vec![raw]
        } else {
            Vec::new()
        }
    }

    #[allow(dead_code)]
    #[allow(dead_code)]
    pub fn enabled_service_count(&self) -> usize {
        [
            self.enable_chatgpt,
            self.enable_claude,
            self.enable_instagram,
            self.enable_telegram,
            self.enable_discord_tcp,
            self.enable_books_forums,
            self.enable_supercell,
        ]
        .into_iter()
        .filter(|&f| f)
        .count()
    }

    fn extend_group(out: &mut Vec<String>, group: &str) {
        if let Some((_, list)) = SERVICE_DOMAIN_GROUPS.iter().find(|(k, _)| *k == group) {
            for &d in *list {
                if !out.iter().any(|x| x == d) {
                    out.push(d.to_string());
                }
            }
        }
    }

    pub fn active_tcp_bridge_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.enable_chatgpt {
            Self::extend_group(&mut out, "chatgpt");
        }
        if self.enable_claude {
            Self::extend_group(&mut out, "claude");
        }
        if self.enable_chatgpt || self.enable_claude {
            Self::extend_group(&mut out, "ai_extra");
        }
        if self.enable_instagram {
            Self::extend_group(&mut out, "instagram");
        }
        if self.enable_telegram {
            Self::extend_group(&mut out, "telegram");
        }
        if self.enable_discord_tcp {
            Self::extend_group(&mut out, "discord_tcp");
        }
        if self.enable_books_forums {
            Self::extend_group(&mut out, "books_forums");
            if !out.iter().any(|x| x == "challenges.cloudflare.com") {
                out.push("challenges.cloudflare.com".to_string());
            }
        }
        if self.enable_supercell {
            Self::extend_group(&mut out, "supercell");
        }
        Self::extend_group(&mut out, "geo_unblock");
        for d in &self.extra_tcp_domains {
            let clean = d.trim().to_ascii_lowercase().trim_matches('.').to_string();
            if !clean.is_empty() && !out.iter().any(|x| x == &clean) {
                out.push(clean);
            }
        }
        out
    }

    pub fn active_public_ai_domains(&self) -> Vec<String> {
        default_public_ai_domains()
    }

    #[allow(dead_code)]
    pub fn services_summary_text(&self) -> String {
        let p = self.active_profile();
        if p.builtin || self.is_using_public_helper() {
            return format!("{} | фиксированный список", p.name);
        }
        if p.route_all_apps {
            return format!("{} | Все сайты и приложения", p.name);
        }
        format!(
            "{} | Группы {} из 7 | Домены {}",
            p.name,
            p.enabled_service_count(),
            p.extra_tcp_domains.len()
        )
    }

    pub fn to_engine_config(&self) -> EngineConfig {
        let prof = self.active_profile();
        EngineConfig {
            mode: self.mode.clone(),
            eu_endpoint: self.eu_endpoint.clone(),
            msk_endpoint: self.msk_endpoint.clone(),
            token: self.token.clone(),
            use_tls: prof.effective_use_tls(),
            spki_pins: self.effective_spki_pins(),
            route_all_apps: self.route_all_apps,
            is_public_helper: self.is_using_public_helper(),
            active_tcp_domains: self.active_tcp_bridge_domains(),
            extra_apps: self.extra_apps.clone(),
            public_ai_domains: self.active_public_ai_domains(),
            enable_telegram: self.enable_telegram,
            enable_supercell: self.enable_supercell,
            dns_ignition_enabled: self.dns_ignition_enabled,
            cf_geo_sticky_enabled: self.cf_geo_sticky_enabled,
            evo_recipes: self.evo_recipes.clone(),
            debug_mode: self.debug_mode,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServicesPatch {
    pub route_all_apps: Option<bool>,
    pub enable_chatgpt: Option<bool>,
    pub enable_claude: Option<bool>,
    pub enable_instagram: Option<bool>,
    pub enable_telegram: Option<bool>,
    pub enable_discord_tcp: Option<bool>,
    pub enable_books_forums: Option<bool>,
    pub enable_supercell: Option<bool>,
    pub extra_tcp_domains: Option<Vec<String>>,
    pub extra_apps: Option<Vec<String>>,
}

pub fn is_valid_domain_label(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for lbl in labels {
        if lbl.is_empty() || lbl.len() > 63 {
            return false;
        }
        let bytes = lbl.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

pub fn normalize_custom_apps(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let trimmed = item.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            continue;
        }
        let base = trimmed
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_ascii_lowercase();
        if base.is_empty() || base.len() > 128 {
            continue;
        }
        if base.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')) {
            continue;
        }
        if seen.insert(base.clone()) {
            out.push(base);
        }
    }
    out
}

pub fn normalize_custom_domains(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut valid = Vec::new();
    let mut invalid = Vec::new();
    let mut seen = HashSet::new();

    for chunk in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let mut item = chunk.trim().to_ascii_lowercase();
        if item.is_empty() {
            continue;
        }
        if let Some((_, rest)) = item.split_once("://") {
            item = rest.to_string();
        }
        if let Some((head, _)) = item.split_once('/') {
            item = head.to_string();
        }
        if let Some((head, port)) = item.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                item = head.to_string();
            }
        }
        item = item.trim().trim_matches('.').to_string();
        if let Some(stripped) = item.strip_prefix("*.") {
            item = stripped.to_string();
        }
        if !is_valid_domain_label(&item) {
            invalid.push(chunk.trim().to_string());
            continue;
        }
        if seen.insert(item.clone()) {
            valid.push(item);
        }
    }
    (valid, invalid)
}

pub fn build_profile_uri(profile: &ServerProfile) -> Result<String, String> {
    if profile.builtin {
        return Err("Встроенный EU-профиль нельзя экспортировать ссылкой.".to_string());
    }
    let eu = profile.eu_endpoint.trim();
    let tok = profile.token.trim();
    if parse_endpoint(eu, 8443).is_none()
        || eu.chars().any(|c| c.is_control())
        || tok.chars().count() < 8
        || tok.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Профиль заполнен некорректно: укажи адрес и токен.".to_string());
    }

    let mut url = Url::parse(&format!("{}://v1", PROFILE_URI_SCHEME))
        .map_err(|e| format!("Ошибка сборки URI: {}", e))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("eu", eu);
        qp.append_pair("token", tok);
        let clean_name: String = profile.name.trim().chars().take(40).collect();
        if !clean_name.is_empty() {
            qp.append_pair("name", &clean_name);
        }
        qp.append_pair("tls", if profile.effective_use_tls() { "1" } else { "0" });
        let pin = normalize_spki_pin(&profile.server_spki_pin);
        if !pin.is_empty() {
            if !is_valid_spki_pin(&pin) {
                return Err("Некорректный SPKI-пин (нужно 64 hex-символа).".to_string());
            }
            qp.append_pair("pin", &pin);
        }
        let msk = profile.msk_endpoint.trim();
        if !msk.is_empty() {
            if let (Some(mep), Some(eep)) = (parse_endpoint(msk, 8443), parse_endpoint(eu, 8443)) {
                if mep != eep {
                    qp.append_pair("msk", msk);
                }
            }
        }
        if profile.route_all_apps {
            qp.append_pair("all", "1");
        }
    }
    Ok(url.to_string())
}

pub fn parse_profile_uri(raw: &str) -> Result<ServerProfile, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("Вставь ссылку вида quicbraslet://v1?eu=...&token=...".to_string());
    }
    if text.len() > 2048 {
        return Err("Ссылка слишком длинная.".to_string());
    }
    if text.chars().any(|c| c.is_control()) {
        return Err("Ссылка содержит недопустимые управляющие символы.".to_string());
    }
    let parsed = Url::parse(text).map_err(|_| {
        "Неверный формат ссылки (должна начинаться с quicbraslet://).".to_string()
    })?;
    if !parsed.scheme().eq_ignore_ascii_case(PROFILE_URI_SCHEME) {
        return Err("Неверный формат ссылки (должна начинаться с quicbraslet://).".to_string());
    }
    let host_ver = parsed.host_str().unwrap_or("").trim().to_ascii_lowercase();
    if !matches!(host_ver.as_str(), "v1" | "import" | "profile" | "") {
        return Err(format!("Неподдерживаемая версия ссылки: {}", host_ver));
    }

    let mut eu = String::new();
    let mut tok = String::new();
    let mut name = String::new();
    let mut tls_raw = "1".to_string();
    let mut pin = String::new();
    let mut msk = String::new();
    let mut all_raw = "0".to_string();

    for (k, v) in parsed.query_pairs() {
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match k.as_ref() {
            "eu" => eu = val.to_string(),
            "token" => tok = val.to_string(),
            "name" => name = val.chars().take(40).collect(),
            "tls" => tls_raw = val.to_ascii_lowercase(),
            "pin" => pin = normalize_spki_pin(val),
            "msk" => msk = val.to_string(),
            "all" => all_raw = val.to_ascii_lowercase(),
            _ => {}
        }
    }

    let ep = parse_endpoint(&eu, 8443)
        .filter(|_| !eu.chars().any(|c| c.is_control()))
        .ok_or_else(|| "В ссылке некорректный адрес сервера (eu).".to_string())?;
    if tok.chars().count() < 8 || tok.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "В ссылке некорректный токен (минимум 8 символов без пробелов и управляющих символов)."
                .to_string(),
        );
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("В ссылке некорректное название профиля (управляющие символы).".to_string());
    }
    if !pin.is_empty() && !is_valid_spki_pin(&pin) {
        return Err("В ссылке некорректный SPKI-пин (должно быть 64 hex-символа).".to_string());
    }
    let msk_endpoint = if !msk.is_empty() {
        if msk.chars().any(|c| c.is_control()) {
            return Err("В ссылке некорректный резервный адрес (msk).".to_string());
        }
        let mep = parse_endpoint(&msk, 8443)
            .ok_or_else(|| "В ссылке некорректный резервный адрес (msk).".to_string())?;
        if mep == ep {
            return Err("В ссылке некорректный резервный адрес (msk).".to_string());
        }
        format!("{}:{}", mep.0, mep.1)
    } else {
        String::new()
    };
    if is_public_endpoint_and_token(&eu, &tok) {
        return Err("Это встроенный публичный EU-сервер, он уже есть в списке.".to_string());
    }

    let use_tls = if !pin.is_empty() {
        true
    } else {
        !matches!(tls_raw.as_str(), "0" | "false" | "no" | "off")
    };
    let route_all = matches!(all_raw.as_str(), "1" | "true" | "yes" | "on");
    Ok(ServerProfile {
        id: format!("srv_{}", short_uuid()),
        name: if name.is_empty() { ep.0.clone() } else { name },
        eu_endpoint: format!("{}:{}", ep.0, ep.1),
        msk_endpoint,
        token: tok,
        use_tls,
        server_spki_pin: pin,
        builtin: false,
        route_all_apps: route_all,
        enable_chatgpt: true,
        enable_claude: true,
        enable_instagram: true,
        enable_telegram: true,
        enable_discord_tcp: true,
        enable_books_forums: true,
        enable_supercell: true,
        extra_tcp_domains: Vec::new(),
        extra_apps: Vec::new(),
    })
}

pub fn settings_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("QuicBraslet").join("settings.json")
}

fn json_str(v: Option<&Value>, default: &str) -> String {
    v.and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| default.to_string())
}

fn json_bool(v: Option<&Value>, default: bool) -> bool {
    v.and_then(|x| x.as_bool()).unwrap_or(default)
}

fn json_u64(v: Option<&Value>, default: u64) -> u64 {
    v.and_then(|x| x.as_u64())
        .or_else(|| v.and_then(|x| x.as_i64()).map(|n| n.max(0) as u64))
        .unwrap_or(default)
}

pub fn parse_config_value(val: &Value) -> Result<(AppConfig, bool), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "Корневой объект настроек должен быть JSON-словарем.".to_string())?;

    let ver = json_u64(obj.get("config_version"), 1) as u32;
    let did_migrate = ver < CONFIG_VERSION;

    let raw_mode = json_str(obj.get("mode"), "local");
    let mode = if raw_mode == "online" {
        "online".to_string()
    } else {
        "local".to_string()
    };

    let extra: Vec<String> = obj
        .get("extra_tcp_domains")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    // Preserve legacy v1 default theme ("light"), while v2 defaults to "dark"
    let default_theme = if ver < 2 { "light" } else { "dark" };
    let theme = if json_str(obj.get("theme"), default_theme).eq_ignore_ascii_case("light") {
        "light".to_string()
    } else {
        "dark".to_string()
    };

    let legacy_chatgpt = json_bool(obj.get("enable_chatgpt"), true);
    let legacy_claude = json_bool(obj.get("enable_claude"), true);
    let legacy_ig = json_bool(obj.get("enable_instagram"), true);
    let legacy_tg = json_bool(obj.get("enable_telegram"), true);
    let legacy_disc = json_bool(obj.get("enable_discord_tcp"), true);
    let legacy_books = json_bool(obj.get("enable_books_forums"), true);
    let legacy_supercell = json_bool(obj.get("enable_supercell"), true);

    let mut profiles = vec![make_builtin_eu_profile()];
    let active_id: String;

    if let (Some(raw_profiles), true) = (obj.get("profiles").and_then(|v| v.as_array()), ver >= 2) {
        let mut seen_ids = HashSet::new();
        seen_ids.insert(BUILTIN_EU_PROFILE_ID.to_string());
        for item in raw_profiles {
            let Some(pobj) = item.as_object() else {
                continue;
            };
            let mut pid = json_str(pobj.get("id"), "").trim().to_string();
            let is_builtin = json_bool(pobj.get("builtin"), false);
            if pid == BUILTIN_EU_PROFILE_ID || is_builtin {
                continue;
            }
            if pid.is_empty() || seen_ids.contains(&pid) {
                pid = format!("srv_{}", short_uuid());
            }
            seen_ids.insert(pid.clone());
            let p_extra: Vec<String> = pobj
                .get("extra_tcp_domains")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| extra.clone());

            let raw_tok = json_str(pobj.get("token"), "");
            let dec_tok = decrypt_token(&raw_tok)?;
            let name = json_str(pobj.get("name"), "Сервер");
            profiles.push(ServerProfile {
                id: pid,
                name: if name.trim().is_empty() {
                    "Сервер".to_string()
                } else {
                    name.trim().to_string()
                },
                eu_endpoint: json_str(pobj.get("eu_endpoint"), "").trim().to_string(),
                msk_endpoint: json_str(pobj.get("msk_endpoint"), "").trim().to_string(),
                token: dec_tok,
                use_tls: json_bool(pobj.get("use_tls"), true),
                server_spki_pin: json_str(pobj.get("server_spki_pin"), "").trim().to_string(),
                builtin: false,
                route_all_apps: json_bool(pobj.get("route_all_apps"), false),
                enable_chatgpt: json_bool(pobj.get("enable_chatgpt"), legacy_chatgpt),
                enable_claude: json_bool(pobj.get("enable_claude"), legacy_claude),
                enable_instagram: json_bool(pobj.get("enable_instagram"), legacy_ig),
                enable_telegram: json_bool(pobj.get("enable_telegram"), legacy_tg),
                enable_discord_tcp: json_bool(pobj.get("enable_discord_tcp"), legacy_disc),
                enable_books_forums: json_bool(pobj.get("enable_books_forums"), legacy_books),
                enable_supercell: json_bool(pobj.get("enable_supercell"), true),
                extra_tcp_domains: p_extra,
                extra_apps: pobj
                    .get("extra_apps")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        let raw: Vec<String> = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect();
                        normalize_custom_apps(&raw)
                    })
                    .unwrap_or_default(),
            });
        }
        let cand_id = json_str(obj.get("active_profile_id"), BUILTIN_EU_PROFILE_ID)
            .trim()
            .to_string();
        if profiles.iter().any(|p| p.id == cand_id) {
            active_id = cand_id;
        } else {
            active_id = BUILTIN_EU_PROFILE_ID.to_string();
        }
    } else {
        let saved_eu = json_str(obj.get("eu_endpoint"), "").trim().to_string();
        let saved_msk = json_str(obj.get("msk_endpoint"), "").trim().to_string();
        let saved_tok = decrypt_token(&json_str(obj.get("token"), ""))?;
        let saved_tls = json_bool(obj.get("use_tls"), true);
        let saved_pin = json_str(obj.get("server_spki_pin"), "").trim().to_string();

        if (!saved_eu.is_empty() || !saved_tok.is_empty() || !saved_msk.is_empty())
            && !is_public_endpoint_and_token(&saved_eu, &saved_tok)
        {
            let migrated = ServerProfile {
                id: "migrated_v1".to_string(),
                name: "Мой сервер".to_string(),
                eu_endpoint: saved_eu,
                msk_endpoint: saved_msk,
                token: saved_tok,
                use_tls: saved_tls,
                server_spki_pin: saved_pin,
                builtin: false,
                route_all_apps: json_bool(obj.get("route_all_apps"), false),
                enable_chatgpt: legacy_chatgpt,
                enable_claude: legacy_claude,
                enable_instagram: legacy_ig,
                enable_telegram: legacy_tg,
                enable_discord_tcp: legacy_disc,
                enable_books_forums: legacy_books,
                enable_supercell: legacy_supercell,
                extra_tcp_domains: extra.clone(),
                extra_apps: Vec::new(),
            };
            active_id = migrated.id.clone();
            profiles.push(migrated);
        } else {
            active_id = BUILTIN_EU_PROFILE_ID.to_string();
        }
    }

    let evo_recipes: HashMap<String, String> = obj
        .get("evo_recipes")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let mut cfg = AppConfig {
        mode,
        eu_endpoint: PUBLIC_EU_ENDPOINT.to_string(),
        msk_endpoint: String::new(),
        token: PUBLIC_QUIC_TOKEN.to_string(),
        use_tls: true,
        server_spki_pin: String::new(),
        enable_chatgpt: legacy_chatgpt,
        enable_claude: legacy_claude,
        enable_instagram: legacy_ig,
        enable_telegram: legacy_tg,
        enable_discord_tcp: legacy_disc,
        enable_books_forums: legacy_books,
        enable_supercell: legacy_supercell,
        extra_tcp_domains: extra,
        extra_apps: Vec::new(),
        route_all_apps: false,
        theme,
        config_version: CONFIG_VERSION,
        profiles,
        active_profile_id: active_id,
        ring_color: json_str(obj.get("ring_color"), "emerald"),
        ring_width: json_u64(obj.get("ring_width"), 3).clamp(1, 6) as u8,
        ring_period_s: json_u64(obj.get("ring_period_s"), 50).clamp(10, 100) as u16,
        ring_animate: json_bool(obj.get("ring_animate"), true),
        ring_glow: json_bool(obj.get("ring_glow"), true),
        show_timer: json_bool(obj.get("show_timer"), true),
        show_metrics: json_bool(obj.get("show_metrics"), true),
        notify_connect: json_bool(obj.get("notify_connect"), true),
        notify_disconnect: json_bool(obj.get("notify_disconnect"), true),
        notify_mode_change: json_bool(obj.get("notify_mode_change"), true),
        autostart: json_bool(obj.get("autostart"), false),
        debug_mode: json_bool(obj.get("debug_mode"), false),
        beta_updates: json_bool(obj.get("beta_updates"), false),
        evo_recipes,
        dns_ignition_enabled: json_bool(obj.get("dns_ignition_enabled"), true),
        cf_geo_sticky_enabled: json_bool(obj.get("cf_geo_sticky_enabled"), true),
    };
    cfg.normalize();
    Ok((cfg, did_migrate))
}

pub fn load_config_detailed(path: Option<&Path>) -> (AppConfig, String) {
    let owned_p;
    let p = match path {
        Some(p) => p,
        None => {
            owned_p = settings_path();
            &owned_p
        }
    };
    if !p.exists() {
        return (AppConfig::default(), String::new());
    }
    let raw_bytes = match std::fs::read(p) {
        Ok(b) => b,
        Err(e) => {
            return (
                AppConfig::default(),
                format!("Ошибка чтения настроек ({}). Файл сохранен без перезаписи.", e),
            );
        }
    };
    let res: Result<(AppConfig, bool), String> = (|| {
        let raw_text = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "Файл настроек не является UTF-8.".to_string())?;
        let val: Value = serde_json::from_str(raw_text)
            .map_err(|e| format!("JSON поврежден: {}", e))?;
        parse_config_value(&val)
    })();

    match res {
        Ok((cfg, did_migrate)) => {
            if did_migrate {
                let _ = save_config(&cfg, Some(p));
            }
            (cfg, String::new())
        }
        Err(err) => {
            // Preserve corrupt file untouched (and keep a .json.corrupt backup); NEVER overwrite!
            let bak = p.with_extension("json.corrupt");
            if !bak.exists() {
                let _ = std::fs::write(&bak, &raw_bytes);
            }
            (
                AppConfig::default(),
                format!("Ошибка чтения настроек ({}). Файл сохранен без перезаписи.", err),
            )
        }
    }
}

pub fn save_config(cfg: &AppConfig, path: Option<&Path>) -> Result<(), String> {
    let owned_p;
    let p = match path {
        Some(p) => p,
        None => {
            owned_p = settings_path();
            &owned_p
        }
    };
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let mut out_cfg = cfg.clone();
    out_cfg.normalize();
    out_cfg.token = encrypt_token(&out_cfg.token)?;
    for prof in &mut out_cfg.profiles {
        prof.token = encrypt_token(&prof.token)?;
    }

    let json_text = serde_json::to_string_pretty(&out_cfg).map_err(|e| e.to_string())?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, json_text.as_bytes()).map_err(|e| e.to_string())?;
    if p.exists() {
        let _ = std::fs::remove_file(p);
    }
    std::fs::rename(&tmp, p).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("qb_cfg_{}_{}", tag, ns));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_v1_to_v2_migration_and_theme_preservation() {
        let dir = temp_dir("v1mig");
        let p = dir.join("settings.json");
        let v1_json = serde_json::json!({
            "mode": "online",
            "eu_endpoint": "my-vps.example.org:8443",
            "msk_endpoint": "msk.example.org:8443",
            "token": "my_v1_secret_token_99",
            "use_tls": true,
            "route_all_apps": true,
            "enable_supercell": true
        });
        std::fs::write(&p, serde_json::to_string(&v1_json).unwrap()).unwrap();

        let (cfg, err) = load_config_detailed(Some(&p));
        assert!(err.is_empty(), "unexpected err: {}", err);
        assert_eq!(cfg.config_version, 2);
        // Legacy v1 missing theme defaults to "light"
        assert_eq!(cfg.theme, "light");
        assert_eq!(cfg.active_profile_id, "migrated_v1");
        assert_eq!(cfg.profiles.len(), 2);
        assert_eq!(cfg.profiles[0].id, "builtin_eu");
        assert_eq!(cfg.profiles[1].id, "migrated_v1");
        assert_eq!(cfg.profiles[1].name, "Мой сервер");
        assert_eq!(cfg.token, "my_v1_secret_token_99");
        assert!(cfg.dns_ignition_enabled);
        assert!(cfg.cf_geo_sticky_enabled);

        // Saved file must now be v2 with dpapi: on Windows
        let saved_raw = std::fs::read_to_string(&p).unwrap();
        assert!(saved_raw.contains("\"config_version\": 2"));
        #[cfg(windows)]
        {
            assert!(saved_raw.contains("dpapi:"));
            assert!(!saved_raw.contains("my_v1_secret_token_99"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupt_settings_preserved_and_not_overwritten() {
        let dir = temp_dir("corrupt");
        let p = dir.join("settings.json");
        let corrupt_payload = "{ not valid json !!!";
        std::fs::write(&p, corrupt_payload).unwrap();

        let (cfg, err) = load_config_detailed(Some(&p));
        assert!(!err.is_empty());
        assert_eq!(cfg.theme, "dark");
        // Original corrupt file untouched
        assert_eq!(std::fs::read_to_string(&p).unwrap(), corrupt_payload);
        // Backup created
        let bak = p.with_extension("json.corrupt");
        assert!(bak.exists());
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), corrupt_payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_v2_missing_optional_fields_serde_compat() {
        let dir = temp_dir("v161compat");
        let p = dir.join("settings.json");
        // Minimal v1.6.1 settings.json without evo_recipes / dns_ignition_enabled / cf_geo_sticky_enabled
        let v161 = serde_json::json!({
            "config_version": 2,
            "mode": "local",
            "theme": "dark",
            "profiles": [
                {
                    "id": "srv_1",
                    "name": "EU VPS",
                    "eu_endpoint": "1.2.3.4:8443",
                    "token": "tok_v161_abcdef"
                }
            ],
            "active_profile_id": "srv_1"
        });
        std::fs::write(&p, serde_json::to_string(&v161).unwrap()).unwrap();
        let (cfg, err) = load_config_detailed(Some(&p));
        assert!(err.is_empty(), "err: {}", err);
        assert_eq!(cfg.active_profile_id, "srv_1");
        assert_eq!(cfg.token, "tok_v161_abcdef");
        assert!(cfg.dns_ignition_enabled);
        assert!(cfg.cf_geo_sticky_enabled);
        assert!(cfg.evo_recipes.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_profile_uri_parse_export_and_public_rejection() {
        let pin = "a".repeat(64);
        let prof = ServerProfile {
            id: "srv_test".to_string(),
            name: "My Server".to_string(),
            eu_endpoint: "198.51.100.10:8443".to_string(),
            msk_endpoint: "198.51.100.20:8443".to_string(),
            token: "secret_tok_987654".to_string(),
            use_tls: false,
            server_spki_pin: pin.clone(),
            builtin: false,
            route_all_apps: false,
            ..Default::default()
        };
        let uri = build_profile_uri(&prof).unwrap();
        assert!(uri.starts_with("quicbraslet://v1?"));
        let parsed = parse_profile_uri(&uri).unwrap();
        assert_eq!(parsed.eu_endpoint, "198.51.100.10:8443");
        assert_eq!(parsed.msk_endpoint, "198.51.100.20:8443");
        assert_eq!(parsed.token, "secret_tok_987654");
        assert!(parsed.use_tls); // pin forces TLS
        assert_eq!(parsed.server_spki_pin, pin);
        assert!(!parsed.route_all_apps);

        // Builtin public endpoint+token must be rejected on import
        let pub_uri = format!(
            "quicbraslet://v1?eu={}&token={}",
            PUBLIC_EU_ENDPOINT, PUBLIC_QUIC_TOKEN
        );
        assert!(parse_profile_uri(&pub_uri).is_err());

        // Builtin profile cannot be exported
        assert!(build_profile_uri(&make_builtin_eu_profile()).is_err());

        // Control characters (literal and percent-encoded) must be rejected in token, name, eu, msk
        for bad_uri in [
            "quicbraslet://v1?eu=198.51.100.10:8443&token=secret%00tok_99",
            "quicbraslet://v1?eu=198.51.100.10:8443&token=secret%1btok_99",
            "quicbraslet://v1?eu=198.51.100.10:8443&token=secret_tok_99&name=My%0aSrv",
            "quicbraslet://v1?eu=198.51.100.10%00:8443&token=secret_tok_99",
            "quicbraslet://v1?eu=198.51.100.10:8443&msk=198.51.100.20%1b:8443&token=secret_tok_99",
            "quicbraslet://v1?eu=198.51.100.10:8443&token=secret\x07tok_99",
        ] {
            assert!(
                parse_profile_uri(bad_uri).is_err(),
                "must reject control chars in {}",
                bad_uri
            );
        }

        // Palette & summary helpers
        let (_, lbl, _, _) = lookup_ring_palette("emerald");
        assert_eq!(lbl, "Изумруд");
        let cfg = AppConfig::default();
        assert!(cfg.services_summary_text().contains("фиксированный список"));
        assert_eq!(cfg.enabled_service_count(), 6);
    }

    #[test]
    fn test_normalize_custom_domains_and_apps() {
        let (valid, invalid) = normalize_custom_domains(
            "example.org, https://News.Example.ORG:443/path  *.sub.site.io\nfoo.bar;bad_domain",
        );
        assert_eq!(valid, vec!["example.org", "news.example.org", "sub.site.io", "foo.bar"]);
        assert_eq!(invalid, vec!["bad_domain"]);

        let apps = normalize_custom_apps(&[
            "C:\\Program Files\\Discord\\Discord.exe".to_string(),
            "discord.exe".to_string(),
            "  /opt/Spotify.exe  ".to_string(),
            "bad:name.exe".to_string(),
        ]);
        assert_eq!(apps, vec!["discord.exe", "spotify.exe"]);
    }
}
