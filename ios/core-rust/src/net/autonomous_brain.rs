//! QuicBraslet AutonomousFlowBrain v3: 100% neural critic + symmetric Bayesian counterfactual RL.
//!
//! Architecture:
//! - FlowCriticNet (`FLC1`, version 3): K=8 BatchEnsemble MLP with piecewise-linear numeric
//!   embeddings (PLE), HardSwish activations, temperature-calibrated 4-class flow classification,
//!   normalized 4-class and binary good-vs-bad epistemic mutual information (`epistemic_u`,
//!   `binary_epistemic_u`), and continuous flow utility head (`utility_mean in [0, 1]`,
//!   `utility_std`) plus calibrated `tau_conf` and `tau_u`.
//!   Zero heap allocations on the inference hot path; SHA-256 verified payload integrity.
//! - FlowTelemetryRing: bounded-memory streaming 16-feature extractor (using active duration and
//!   idle tail ratio) plus 3-second parallel-burst deduplication, indexed exclusively by salted
//!   SipHash-2-4 keys (zero plaintext hostnames in RAM or disk).
//! - AutonomousFlowBrain: Discounted Continuous-Reward Tempered Thompson Sampling over `Local` vs
//!   `Bridge` arms with explicit `BRIDGE_COST`, symmetric continuous exponential temporal decay,
//!   utility-precision + binary good-vs-bad epistemic weighting (`utility_std`,
//!   `binary_epistemic_u`, `tau_u`, `tau_conf`), burst damping, and bounded privacy-preserving
//!   real-network telemetry snapshots. Zero hardcoded domains, brands, TLDs, or manual threshold
//!   ladders.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::f64::consts::LN_2;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

// ------------------------------------------------------------------ Neural model constants

pub const N_FEATURES: usize = 16;
pub const N_BINS: usize = 8;
pub const N_PLE_IN: usize = N_FEATURES * N_BINS;
pub const K_ENS: usize = 8;
pub const D1: usize = 48;
pub const D2: usize = 32;
pub const N_CLASSES: usize = 4;

const FLC_MAGIC: &[u8; 4] = b"FLC1";
const FLC_MIN_VERSION: u32 = 3;
const FLC_MAX_VERSION: u32 = 4;
const FLC_HEADER_LEN: usize = 80;

const SZ_PLE_EDGES: usize = N_FEATURES * (N_BINS + 1); // 144
const SZ_W1: usize = D1 * N_PLE_IN; // 6144
const SZ_R1: usize = K_ENS * N_PLE_IN; // 1024
const SZ_S1: usize = K_ENS * D1; // 384
const SZ_B1: usize = K_ENS * D1; // 384
const SZ_W2: usize = D2 * D1; // 1536
const SZ_R2: usize = K_ENS * D1; // 384
const SZ_S2: usize = K_ENS * D2; // 256
const SZ_B2: usize = K_ENS * D2; // 256
const SZ_WC: usize = K_ENS * N_CLASSES * D2; // 1024
const SZ_BC: usize = K_ENS * N_CLASSES; // 32
const SZ_WU: usize = K_ENS * D2; // 256
const SZ_BU: usize = K_ENS; // 8

pub const FLC_PAYLOAD_FLOATS: usize = SZ_PLE_EDGES
    + SZ_W1
    + SZ_R1
    + SZ_S1
    + SZ_B1
    + SZ_W2
    + SZ_R2
    + SZ_S2
    + SZ_B2
    + SZ_WC
    + SZ_BC
    + SZ_WU
    + SZ_BU;
pub const FLC_TOTAL_BYTES: usize = FLC_HEADER_LEN + FLC_PAYLOAD_FLOATS * 4;

/// Compile-time pinned SHA-256 of the embedded `models/flow_critic_v3.bin` tensor payload
/// (`bytes[FLC_HEADER_LEN..]`), preventing self-consistent header+payload tampering.
pub const EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256: &str =
    "f10f163bba83fd12099f3f588a75ef3590789b93c2633183e340ca14ef69f61a";

static EMBEDDED_MODEL_BYTES: &[u8] = include_bytes!("models/flow_critic_v3.bin");

// ------------------------------------------------------------------ Telemetry ring constants

pub const MAX_HOST_ENTRIES: usize = 1024;
pub const MAX_CLIENT_ENTRIES: usize = 512;
pub const MAX_TELEMETRY_SNAPSHOTS: usize = 256;
const MAX_PAIR_ENTRIES: usize = 2048;
const WINDOW_15S_MS: f64 = 15_000.0;
const DT_CLAMP_MS: f64 = 60_000.0;
const HOST_CV_WINDOW: usize = 16;
const CLIENT_HOST_MEDIAN_WINDOW: usize = 5;
const PAIR_TS_CAP: usize = 128;
const CLIENT_ROUTE_CAP: usize = 128;
const RING_IDLE_EVICT_MS: f64 = 600_000.0;

// ------------------------------------------------------------------ Bayesian RL constants

/// Optimistic prior for direct/local path: mean = 1.5 / (1.5 + 0.18) = 0.893.
/// With TS_POSTERIOR_TEMP = 0.20, cold-start unseen host first-flow Bridge rate is < 0.2%.
pub const LOCAL_ALPHA0: f64 = 1.5;
pub const LOCAL_BETA0: f64 = 0.18;

/// Skeptical prior for bridge path: mean = 0.60 / (0.60 + 0.90) = 0.40.
/// Net prior expectation = 0.40 - BRIDGE_COST (0.15) = 0.25 << 0.893 so unseen hosts start Local.
pub const BRIDGE_ALPHA0: f64 = 0.60;
pub const BRIDGE_BETA0: f64 = 0.90;

/// Explicit utility penalty for routing via bridge (latency, hop overhead, relay capacity).
pub const BRIDGE_COST: f64 = 0.15;

/// Minimum absolute posterior Bridge utility required before locking a host onto EU-bridge.
/// Prevents degraded origins (e.g. `bridge_mean = 0.30, local_mean = 0.06`) from being promoted.
pub const MIN_PROMOTION_BRIDGE_MEAN: f64 = 0.45;

/// Posterior tempering temperature for Thompson Sampling (Chapelle & Li, 2011):
/// preserves exact posterior means alpha/(alpha+beta) while calibrating exploration variance
/// so unseen hosts stay Local on cold start, degraded paths probe Bridge rapidly, and broken
/// origins converge cleanly back to Local.
pub const TS_POSTERIOR_TEMP: f64 = 0.20;

/// Base per-observation Bayesian precision multiplier.
pub const OBS_SCALE: f64 = 1.8;

/// Symmetric continuous exponential decay half-life (seconds) for both Local and Bridge arms.
pub const HALF_LIFE_S: f64 = 16.0 * 3600.0;
pub const HALF_LIFE_LOCAL_S: f64 = HALF_LIFE_S;
pub const HALF_LIFE_BRIDGE_S: f64 = HALF_LIFE_S;

/// Sliding window (seconds) for parallel-connection burst damping per (host, arm).
pub const BURST_WINDOW_S: f64 = 3.0;
const BURST_WINDOW_MS: f64 = BURST_WINDOW_S * 1000.0;
pub const BURST_TS_CAP: usize = 128;

/// Maximum tracked host posteriors in RAM and persistence constraints.
pub const MAX_BRAIN_HOSTS: usize = 2048;
pub const PERSIST_TTL_S: f64 = 14.0 * 86_400.0;
pub const PERSIST_MAX_BYTES: usize = 64 * 1024;

/// Change-point / regime-shift shock detector constants for sudden Local blocking.
/// After `SHOCK_STREAK_THRESHOLD` consecutive clear Local failures on a previously healthy host
/// (`local_mean > SHOCK_PRE_MEAN_MIN`), stale pre-change-point Local mass is forgotten down to
/// the prior (`LOCAL_ALPHA0 + LOCAL_BETA0 = 1.68`) while preserving the fresh failure streak
/// (exact BOCPD run-length reset to the 3-flow failure window) so Bridge exploration triggers
/// within 3-5 failed flows.
pub const SHOCK_STREAK_THRESHOLD: u16 = 3;
pub const SHOCK_PRE_MEAN_MIN: f64 = 0.60;
pub const SHOCK_FAIL_UTILITY_MAX: f32 = 0.20;
pub const SHOCK_HEALTHY_RESET_UTILITY_MIN: f32 = 0.65;
pub const SHOCK_STALE_TARGET_MASS: f64 = 0.25;
pub const SHOCK_STREAK_WINDOW_S: f64 = 300.0;

// ------------------------------------------------------------------ Public domain-agnostic types

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[repr(u8)]
pub enum FlowClass {
    HealthyStream = 0,
    HealthyShortBeacon = 1,
    GeoOrAppBlock = 2,
    DegradedOrThrottled = 3,
}

impl FlowClass {
    pub const ALL: [FlowClass; N_CLASSES] = [
        FlowClass::HealthyStream,
        FlowClass::HealthyShortBeacon,
        FlowClass::GeoOrAppBlock,
        FlowClass::DegradedOrThrottled,
    ];

    pub fn from_index(i: usize) -> Self {
        Self::ALL[i.min(N_CLASSES - 1)]
    }

    pub fn code(self) -> &'static str {
        match self {
            FlowClass::HealthyStream => "HEALTHY_STREAM",
            FlowClass::HealthyShortBeacon => "HEALTHY_SHORT_BEACON",
            FlowClass::GeoOrAppBlock => "GEO_OR_APP_BLOCK",
            FlowClass::DegradedOrThrottled => "DEGRADED_OR_THROTTLED",
        }
    }

    pub fn is_anomalous(self) -> bool {
        matches!(self, FlowClass::GeoOrAppBlock | FlowClass::DegradedOrThrottled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum RouteChoice {
    Local,
    Bridge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
pub enum FlowTermination {
    #[default]
    Normal,
    ClientCancelledPreResponse,
    UpstreamTimeout,
    UpstreamResetOrEof,
}

#[derive(Debug, Clone, Copy)]
pub struct CompletedFlowSample {
    pub client_ip_v4: u32,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub active_duration_ms: f32,
    pub tail_idle_ms: f32,
    pub ttfb_ms: f32,
    pub tls_ok: bool,
    pub peer_closed_first: bool,
    pub rst_seen: bool,
    pub route_is_bridge: bool,
    pub now_s: f64,
    pub wan_paused: bool,
    /// Optional external weight scale (default 1.0; e.g. 0.5 for opt-in off-policy rescue).
    pub sample_weight_scale: f32,
    /// Typed socket termination event derived directly from wire I/O (zero duration thresholds).
    pub termination: FlowTermination,
    /// Deterministic RFC protocol-level block confirmation (RFC 7725 HTTP 451 or redirect to
    /// non-public IP literal) carrying honest wire telemetry instead of fabricated RSTs.
    pub protocol_block_confirmed: bool,
}

impl Default for CompletedFlowSample {
    fn default() -> Self {
        Self {
            client_ip_v4: 0,
            bytes_down: 0,
            bytes_up: 0,
            active_duration_ms: 0.0,
            tail_idle_ms: 0.0,
            ttfb_ms: 0.0,
            tls_ok: false,
            peer_closed_first: false,
            rst_seen: false,
            route_is_bridge: false,
            now_s: 0.0,
            wan_paused: false,
            sample_weight_scale: 1.0,
            termination: FlowTermination::Normal,
            protocol_block_confirmed: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FlowCriticPrediction {
    pub probs: [f32; N_CLASSES],
    pub pred_class: FlowClass,
    pub epistemic_u: f32,
    pub binary_epistemic_u: f32,
    pub utility_mean: f32,
    pub utility_std: f32,
    pub infer_us: f32,
}

impl FlowCriticPrediction {
    pub fn confidence(&self) -> f32 {
        self.probs[self.pred_class as usize]
    }

    pub fn fallback_uncertain() -> Self {
        Self {
            probs: [0.25; N_CLASSES],
            pred_class: FlowClass::HealthyStream,
            epistemic_u: 1.0,
            binary_epistemic_u: 1.0,
            utility_mean: 0.5,
            utility_std: 0.5,
            infer_us: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RouteDecision {
    pub choice: RouteChoice,
    pub host_hash: u64,
    pub theta_local: f64,
    pub theta_bridge: f64,
    pub local_mean: f64,
    pub bridge_mean: f64,
    pub uplift_prob: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct FlowObservationReport {
    pub host_hash: u64,
    pub prediction: FlowCriticPrediction,
    pub features: [f32; N_FEATURES],
    pub updated_posterior: bool,
    pub evidence_weight: f64,
    pub local_mean: f64,
    pub bridge_mean: f64,
    pub uplift_prob: f64,
    pub local_obs: u32,
    pub bridge_obs: u32,
}

impl FlowObservationReport {
    /// Unified promotion eligibility check enforcing `bridge_obs >= 1`.
    pub fn allows_promotion(&self) -> bool {
        AutonomousFlowBrain::promotion_rule_allows(
            self.uplift_prob,
            self.local_mean,
            self.bridge_mean,
            self.bridge_obs,
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct HostPosteriorSummary {
    pub host_hash: u64,
    pub local_alpha: f64,
    pub local_beta: f64,
    pub bridge_alpha: f64,
    pub bridge_beta: f64,
    pub local_mean: f64,
    pub bridge_mean: f64,
    pub uplift_prob: f64,
    pub local_obs: u32,
    pub bridge_obs: u32,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct TelemetrySnapshot {
    pub host_hash: u64,
    pub now_s: f64,
    pub route_is_bridge: bool,
    pub features: [f32; N_FEATURES],
    pub pred_class: FlowClass,
    pub utility_mean: f32,
    pub utility_std: f32,
    pub epistemic_u: f32,
    pub binary_epistemic_u: f32,
    pub evidence_weight: f64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct BrainStatsSnapshot {
    pub flows_evaluated: u64,
    pub neural_anomalies: u64,
    pub ab_probes_started: u64,
    pub uplift_confirmed: u64,
    pub rollbacks_to_local: u64,
    pub decay_reprobes: u64,
    pub avg_infer_us: f64,
    pub tracked_hosts: usize,
    pub active_bridged_hosts: usize,
    pub telemetry_buffer_len: usize,
    pub model_loaded: bool,
}

/// Canonical privacy-preserving key for `AutonomousFlowBrain` routing and flow telemetry.
/// Distinguishes verified DNS hostnames from SNI-less / ECH-covered raw IPv4 flows (`/24` bucket)
/// so raw IP strings never confound domain-level posteriors.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TelemetryKey {
    Domain(String),
    RawIpv4Subnet([u8; 3]),
}

impl TelemetryKey {
    pub fn domain_normalized(host: &str) -> Option<Self> {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        let unbracketed = h.trim_matches(|c| c == '[' || c == ']');
        if h.is_empty() || unbracketed.parse::<IpAddr>().is_ok() {
            None
        } else {
            Some(Self::Domain(h.to_string()))
        }
    }

    pub fn from_raw_ipv4(ip: Ipv4Addr) -> Self {
        let o = ip.octets();
        Self::RawIpv4Subnet([o[0], o[1], o[2]])
    }

    pub fn brain_key(&self) -> Cow<'_, str> {
        match self {
            Self::Domain(d) => Cow::Borrowed(d.as_str()),
            Self::RawIpv4Subnet([a, b, c]) => Cow::Owned(format!("ip24:{}.{}.{}.0/24", a, b, c)),
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Domain(d) => Some(d.as_str()),
            Self::RawIpv4Subnet(_) => None,
        }
    }

    pub fn bridge_dial_target(&self, dst_ip: Ipv4Addr) -> String {
        match self {
            Self::Domain(d) => d.clone(),
            Self::RawIpv4Subnet(_) => dst_ip.to_string(),
        }
    }
}

/// Structural detector for shared TLS ECH outer public cover names (draft-ietf-tls-esni /
/// RFC 9460). Used strictly to prevent shared outer cover SNIs (e.g. `cloudflare-ech.com`)
/// from overwriting known DNS domains or confounding unrelated ECH origins into a single bucket.
///
/// Tightened so legitimate apex/host domains like `ech.org`, `www.ech.org`, `tech-ech.com`,
/// or `esni.org` are never falsely treated as ECH cover names.
pub fn is_shared_ech_outer_name(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h.is_empty() {
        return false;
    }
    if h == "cloudflare-ech.com"
        || h.ends_with(".cloudflare-ech.com")
        || h == "crypto.cloudflare.com"
        || h.ends_with(".crypto.cloudflare.com")
    {
        return true;
    }
    let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return false;
    }
    // `ech.cloudflare.*` and `*.ech.cloudflare.*`
    if labels.len() >= 3
        && labels
            .windows(2)
            .any(|w| w[0] == "ech" && w[1] == "cloudflare")
    {
        return true;
    }
    // Explicit shared ECH outer cover prefix labels (`public-ech.*`, `ech-outer.*`, etc.)
    // on non-TLD labels; does not falsely match bare `ech.org` or `tech-ech.com`.
    labels[..labels.len() - 1].iter().any(|&lbl| {
        matches!(
            lbl,
            "public-ech" | "ech-outer" | "ech-cover" | "outer-ech" | "public-esni" | "esni-outer"
        )
    })
}

// ------------------------------------------------------------------ SipHash-2-4 & hashing helpers

fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

/// Pure-Rust SipHash-2-4 matching `strategy_brain::siphash24`.
pub fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let n = data.len();
    let end = n - (n % 8);
    let mut i = 0;
    while i < end {
        let m = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
        i += 8;
    }
    let mut b: u64 = ((n as u64) & 0xff) << 56;
    for (j, byte) in data[end..].iter().enumerate() {
        b |= (*byte as u64) << (8 * j);
    }
    v[3] ^= b;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= b;
    v[2] ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

fn hash_normalized_host(k0: u64, k1: u64, host: &str) -> u64 {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.len() <= 256 {
        let mut buf = [0u8; 256];
        for (i, b) in trimmed.bytes().enumerate() {
            buf[i] = b.to_ascii_lowercase();
        }
        siphash24(k0, k1, &buf[..trimmed.len()])
    } else {
        let lower = trimmed.to_ascii_lowercase();
        siphash24(k0, k1, lower.as_bytes())
    }
}

fn hash_client_v4(k0: u64, k1: u64, ip_v4: u32) -> u64 {
    let mut tag = [0u8; 6];
    tag[0] = b'c';
    tag[1] = b':';
    tag[2..6].copy_from_slice(&ip_v4.to_le_bytes());
    siphash24(k0, k1, &tag)
}

fn hex_encode(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn hex_decode_16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let decoded = data_encoding::HEXLOWER_PERMISSIVE.decode(s.as_bytes()).ok()?;
    decoded.try_into().ok()
}

// ------------------------------------------------------------------ Deterministic f64 RNG

/// Self-contained xorshift128+ RNG seeded by splitmix64 with Marsaglia polar normal,
/// Marsaglia-Tsang Gamma, and Beta sampling in f64.
#[derive(Clone)]
pub struct Rng {
    s0: u64,
    s1: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        let mut st = seed;
        let mut next_sm = || {
            st = st.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let s0 = next_sm();
        let mut s1 = next_sm();
        if s0 == 0 && s1 == 0 {
            s1 = 1;
        }
        Self { s0, s1 }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut s1 = self.s0;
        let s0 = self.s1;
        let r = s0.wrapping_add(s1);
        self.s0 = s0;
        s1 ^= s1 << 23;
        self.s1 = s1 ^ s0 ^ (s1 >> 17) ^ (s0 >> 26);
        r
    }

    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }

    pub fn next_f64_open(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) * (1.0 / 9_007_199_254_740_992.0)
    }

    pub fn normal(&mut self) -> f64 {
        loop {
            let u1 = 2.0 * self.next_f64() - 1.0;
            let u2 = 2.0 * self.next_f64() - 1.0;
            let s = u1 * u1 + u2 * u2;
            if s > 0.0 && s < 1.0 {
                return u1 * (-2.0 * s.ln() / s).sqrt();
            }
        }
    }

    pub fn gamma(&mut self, shape: f64) -> f64 {
        let a = if shape.is_finite() { shape.max(1e-3) } else { 1.0 };
        if a < 1.0 {
            let u = self.next_f64_open();
            return self.gamma(a + 1.0) * (u.ln() / a).exp();
        }
        let d = a - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let mut x;
            let mut v;
            loop {
                x = self.normal();
                v = 1.0 + c * x;
                if v > 0.0 {
                    break;
                }
            }
            v = v * v * v;
            let u = self.next_f64_open();
            if u < 1.0 - 0.0331 * x * x * x * x {
                return d * v;
            }
            if u.ln() < 0.5 * x * x + d * (1.0 - v + v.ln()) {
                return d * v;
            }
        }
    }

    pub fn beta(&mut self, alpha: f64, beta: f64) -> f64 {
        let x = self.gamma(alpha);
        let y = self.gamma(beta);
        let s = x + y;
        if s > 0.0 && s.is_finite() {
            (x / s).clamp(0.0, 1.0)
        } else {
            0.5
        }
    }
}

// ------------------------------------------------------------------ FlowCriticNet (FLC1)

pub struct FlowCriticNet {
    pub version: u32,
    pub temp: f32,
    pub u_temp: f32,
    pub tau_conf: f32,
    pub tau_u: f32,
    pub payload_sha256: [u8; 32],
    ple_edges: Vec<f32>, // [16, 9]
    w1: Vec<f32>,        // [48, 128]
    r1: Vec<f32>,        // [8, 128]
    s1: Vec<f32>,        // [8, 48]
    b1: Vec<f32>,        // [8, 48]
    w2: Vec<f32>,        // [32, 48]
    r2: Vec<f32>,        // [8, 48]
    s2: Vec<f32>,        // [8, 32]
    b2: Vec<f32>,        // [8, 32]
    wc: Vec<f32>,        // [8, 4, 32]
    bc: Vec<f32>,        // [8, 4]
    wu: Vec<f32>,        // [8, 32]
    bu: Vec<f32>,        // [8]
}

#[inline(always)]
fn hardswish(z: f32) -> f32 {
    z * (z + 3.0).clamp(0.0, 6.0) / 6.0
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

impl FlowCriticNet {
    /// Verified FLC1 binary format version from the header.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Calibrated classification confidence scale from the verified FLC1 header.
    pub fn tau_conf(&self) -> f32 {
        self.tau_conf
    }

    /// Calibrated epistemic uncertainty scale from the verified FLC1 header.
    pub fn tau_u(&self) -> f32 {
        self.tau_u
    }

    /// Load and verify the compile-time embedded `FLC1` v3 model against
    /// `EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256`.
    pub fn from_embedded() -> Result<Self, String> {
        let model = Self::from_bytes(EMBEDDED_MODEL_BYTES)?;
        let actual_hex = hex_encode(&model.payload_sha256);
        if !actual_hex.eq_ignore_ascii_case(EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256) {
            return Err(format!(
                "embedded FLC1 payload sha256 mismatch: got {}, expected {}",
                actual_hex, EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256
            ));
        }
        Ok(model)
    }

    /// Parse and SHA-256 verify an `FLC1` v3 binary model blob.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < FLC_HEADER_LEN {
            return Err(format!(
                "truncated FLC1 header: {} < {}",
                bytes.len(),
                FLC_HEADER_LEN
            ));
        }
        if &bytes[0..4] != FLC_MAGIC {
            return Err("bad FLC1 magic".into());
        }
        let u32_at = |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let f32_at = |o: usize| f32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);

        let version = u32_at(4);
        let n_features = u32_at(8);
        let n_bins = u32_at(12);
        let k_ens = u32_at(16);
        let d1 = u32_at(20);
        let d2 = u32_at(24);
        let n_classes = u32_at(28);
        if !(FLC_MIN_VERSION..=FLC_MAX_VERSION).contains(&version)
            || (n_features, n_bins, k_ens, d1, d2, n_classes)
                != (
                    N_FEATURES as u32,
                    N_BINS as u32,
                    K_ENS as u32,
                    D1 as u32,
                    D2 as u32,
                    N_CLASSES as u32,
                )
        {
            return Err(format!(
                "FLC1 header dims mismatch: ({}, {}, {}, {}, {}, {}, {})",
                version, n_features, n_bins, k_ens, d1, d2, n_classes
            ));
        }

        let temp = f32_at(32);
        let u_temp = f32_at(36);
        let tau_conf = f32_at(40);
        let tau_u = f32_at(44);
        if !(temp.is_finite() && temp > 0.0) {
            return Err("invalid FLC1 temp".into());
        }
        if !(u_temp.is_finite() && u_temp > 0.0) {
            return Err("invalid FLC1 u_temp".into());
        }
        if !(tau_conf.is_finite() && tau_u.is_finite()) {
            return Err("invalid FLC1 calibration thresholds".into());
        }

        let mut expected_sha = [0u8; 32];
        expected_sha.copy_from_slice(&bytes[48..80]);

        if bytes.len() != FLC_TOTAL_BYTES {
            return Err(format!(
                "FLC1 payload size mismatch: got {}, expected {}",
                bytes.len(),
                FLC_TOTAL_BYTES
            ));
        }

        let payload = &bytes[FLC_HEADER_LEN..];
        let actual_sha = sha256_bytes(payload);
        if actual_sha != expected_sha {
            return Err("FLC1 payload sha256 mismatch".into());
        }

        let sizes = [
            SZ_PLE_EDGES,
            SZ_W1,
            SZ_R1,
            SZ_S1,
            SZ_B1,
            SZ_W2,
            SZ_R2,
            SZ_S2,
            SZ_B2,
            SZ_WC,
            SZ_BC,
            SZ_WU,
            SZ_BU,
        ];
        let mut tensors: Vec<Vec<f32>> = Vec::with_capacity(sizes.len());
        let mut off = FLC_HEADER_LEN;
        for n in sizes {
            let mut v = Vec::with_capacity(n);
            for i in 0..n {
                let f = f32_at(off + 4 * i);
                if !f.is_finite() {
                    return Err("non-finite weight in FLC1 payload".into());
                }
                v.push(f);
            }
            off += 4 * n;
            tensors.push(v);
        }
        debug_assert_eq!(off, FLC_TOTAL_BYTES);

        let mut it = tensors.into_iter();
        Ok(Self {
            version,
            temp,
            u_temp,
            tau_conf,
            tau_u,
            payload_sha256: expected_sha,
            ple_edges: it.next().unwrap(),
            w1: it.next().unwrap(),
            r1: it.next().unwrap(),
            s1: it.next().unwrap(),
            b1: it.next().unwrap(),
            w2: it.next().unwrap(),
            r2: it.next().unwrap(),
            s2: it.next().unwrap(),
            b2: it.next().unwrap(),
            wc: it.next().unwrap(),
            bc: it.next().unwrap(),
            wu: it.next().unwrap(),
            bu: it.next().unwrap(),
        })
    }

    /// Zero-heap-allocation forward pass over all K=8 BatchEnsemble members.
    pub fn predict(&self, features: &[f32; N_FEATURES]) -> FlowCriticPrediction {
        let t0 = Instant::now();

        // 1. Piecewise-Linear Encoding (PLE) into stack array [128].
        //    NaN maps to 0.0; -Inf maps to 0.0 (<= lo) and +Inf maps to 1.0 (>= hi),
        //    matching research/flow_critic/common.py::ple_encode_batch_f32 bit-for-bit.
        let mut x_ple = [0.0f32; N_PLE_IN];
        for (f, &feat) in features.iter().enumerate() {
            let x = if feat.is_nan() { 0.0 } else { feat };
            let edges = &self.ple_edges[f * (N_BINS + 1)..(f + 1) * (N_BINS + 1)];
            let base = f * N_BINS;
            for b in 0..N_BINS {
                let lo = edges[b];
                let hi = edges[b + 1];
                let val = if x <= lo {
                    0.0
                } else if x >= hi {
                    1.0
                } else {
                    (x - lo) / (hi - lo).max(1e-6)
                };
                x_ple[base + b] = val;
            }
        }

        let inv_temp = 1.0f32 / self.temp.max(1e-6);
        let inv_u_temp = 1.0f32 / self.u_temp.max(1e-6);

        let mut probs_sum = [0.0f64; N_CLASSES];
        let mut ent_members = 0.0f64;
        let mut sum_p_bad = 0.0f64;
        let mut sum_h_bad = 0.0f64;
        let mut u_vals = [0.0f32; K_ENS];

        // Stack scratchpads reused across all K ensemble members.
        let mut xr1 = [0.0f32; N_PLE_IN];
        let mut h1 = [0.0f32; D1];
        let mut hr2 = [0.0f32; D1];
        let mut h2 = [0.0f32; D2];
        let mut logits = [0.0f32; N_CLASSES];
        let mut p_k = [0.0f32; N_CLASSES];

        for (k, u_slot) in u_vals.iter_mut().enumerate() {
            // Layer 1: h1[k, o] = hardswish(s1[k, o] * sum_i(w1[o, i] * (r1[k, i] * x_ple[i])) + b1[k, o])
            let r1_k = &self.r1[k * N_PLE_IN..(k + 1) * N_PLE_IN];
            let s1_k = &self.s1[k * D1..(k + 1) * D1];
            let b1_k = &self.b1[k * D1..(k + 1) * D1];
            for i in 0..N_PLE_IN {
                xr1[i] = r1_k[i] * x_ple[i];
            }
            for o in 0..D1 {
                let w1_row = &self.w1[o * N_PLE_IN..(o + 1) * N_PLE_IN];
                let mut acc = 0.0f32;
                for i in 0..N_PLE_IN {
                    acc += w1_row[i] * xr1[i];
                }
                h1[o] = hardswish(s1_k[o] * acc + b1_k[o]);
            }

            // Layer 2: h2[k, o] = hardswish(s2[k, o] * sum_i(w2[o, i] * (r2[k, i] * h1[k, i])) + b2[k, o])
            let r2_k = &self.r2[k * D1..(k + 1) * D1];
            let s2_k = &self.s2[k * D2..(k + 1) * D2];
            let b2_k = &self.b2[k * D2..(k + 1) * D2];
            for i in 0..D1 {
                hr2[i] = r2_k[i] * h1[i];
            }
            for o in 0..D2 {
                let w2_row = &self.w2[o * D1..(o + 1) * D1];
                let mut acc = 0.0f32;
                for i in 0..D1 {
                    acc += w2_row[i] * hr2[i];
                }
                h2[o] = hardswish(s2_k[o] * acc + b2_k[o]);
            }

            // Classification head: logits_k[c] = dot(wc[k, c], h2) + bc[k, c]
            let bc_k = &self.bc[k * N_CLASSES..(k + 1) * N_CLASSES];
            let mut max_scaled = f32::NEG_INFINITY;
            for c in 0..N_CLASSES {
                let wc_row = &self.wc[(k * N_CLASSES + c) * D2..(k * N_CLASSES + c + 1) * D2];
                let mut acc = bc_k[c];
                for j in 0..D2 {
                    acc += wc_row[j] * h2[j];
                }
                let sc = acc * inv_temp;
                logits[c] = sc;
                if sc > max_scaled {
                    max_scaled = sc;
                }
            }

            let mut exp_sum = 0.0f32;
            if max_scaled.is_finite() {
                for c in 0..N_CLASSES {
                    let e = (logits[c] - max_scaled).exp();
                    p_k[c] = e;
                    exp_sum += e;
                }
            }
            if exp_sum > 0.0 && exp_sum.is_finite() {
                let mut h_k = 0.0f64;
                for c in 0..N_CLASSES {
                    let p = p_k[c] / exp_sum;
                    p_k[c] = p;
                    probs_sum[c] += p as f64;
                    if p > 0.0 {
                        let p64 = (p as f64).clamp(1e-12, 1.0);
                        h_k -= (p as f64) * p64.ln();
                    }
                }
                ent_members += h_k;
            } else {
                p_k = [1.0 / (N_CLASSES as f32); N_CLASSES];
                for ps in &mut probs_sum {
                    *ps += 1.0 / (N_CLASSES as f64);
                }
                ent_members += (N_CLASSES as f64).ln();
            }

            let p_bad_k = ((p_k[2] as f64) + (p_k[3] as f64)).clamp(1e-7_f64, 1.0 - 1e-7_f64);
            sum_p_bad += p_bad_k;
            sum_h_bad += -(p_bad_k * p_bad_k.ln() + (1.0 - p_bad_k) * (1.0 - p_bad_k).ln());

            // Utility head: u_k = sigmoid((dot(wu[k], h2) + bu[k]) / u_temp)
            let wu_k = &self.wu[k * D2..(k + 1) * D2];
            let mut u_logit = self.bu[k];
            for j in 0..D2 {
                u_logit += wu_k[j] * h2[j];
            }
            let u_scaled = (u_logit * inv_u_temp).clamp(-60.0, 60.0);
            *u_slot = 1.0 / (1.0 + (-u_scaled).exp());
        }

        let inv_k = 1.0 / (K_ENS as f64);
        let mut probs = [0.0f32; N_CLASSES];
        let mut h_bar = 0.0f64;
        let mut best_c = 0usize;
        for c in 0..N_CLASSES {
            let p = probs_sum[c] * inv_k;
            probs[c] = p as f32;
            if p > 0.0 {
                h_bar -= p * p.clamp(1e-12, 1.0).ln();
            }
            if probs[c] > probs[best_c] {
                best_c = c;
            }
        }
        let h_mem = ent_members * inv_k;
        let epistemic_u = (((h_bar - h_mem) / (N_CLASSES as f64).ln()).clamp(0.0, 1.0)) as f32;

        let p_bad_mean = (sum_p_bad / (K_ENS as f64)).clamp(1e-7, 1.0 - 1e-7);
        let h_bad_mean =
            -(p_bad_mean * p_bad_mean.ln() + (1.0 - p_bad_mean) * (1.0 - p_bad_mean).ln());
        let h_bad_avg = sum_h_bad / (K_ENS as f64);
        let binary_epistemic_u = (((h_bad_mean - h_bad_avg) / LN_2).clamp(0.0, 1.0)) as f32;

        let mut u_sum = 0.0f32;
        for &uv in &u_vals {
            u_sum += uv;
        }
        let u_mean = u_sum / (K_ENS as f32);
        let mut u_var = 0.0f32;
        for &uv in &u_vals {
            let d = uv - u_mean;
            u_var += d * d;
        }
        let u_std = (u_var / (K_ENS as f32)).max(0.0).sqrt();

        let infer_us = t0.elapsed().as_nanos() as f32 / 1000.0;
        FlowCriticPrediction {
            probs,
            pred_class: FlowClass::from_index(best_c),
            epistemic_u,
            binary_epistemic_u,
            utility_mean: u_mean.clamp(0.0, 1.0),
            utility_std: u_std,
            infer_us,
        }
    }
}

struct EmbeddedModelSlot {
    model: Option<FlowCriticNet>,
    error: Option<String>,
}

static EMBEDDED_MODEL: OnceLock<EmbeddedModelSlot> = OnceLock::new();

fn embedded_slot() -> &'static EmbeddedModelSlot {
    EMBEDDED_MODEL.get_or_init(|| match FlowCriticNet::from_embedded() {
        Ok(m) => EmbeddedModelSlot {
            model: Some(m),
            error: None,
        },
        Err(e) => EmbeddedModelSlot {
            model: None,
            error: Some(e),
        },
    })
}

/// Embedded FlowCritic v3 neural network, or None if verification failed.
pub fn embedded_model() -> Option<&'static FlowCriticNet> {
    embedded_slot().model.as_ref()
}

/// Error string if embedded FlowCritic v3 failed to verify/load.
pub fn embedded_model_error() -> Option<&'static str> {
    embedded_slot().error.as_deref()
}

// ------------------------------------------------------------------ Bounded FlowTelemetryRing

struct HostRingEntry {
    recent_log_down: [f64; HOST_CV_WINDOW],
    ring_len: u8,
    ring_pos: u8,
    last_t_ms: f64,
    recent_local_times: VecDeque<f64>,
    recent_bridge_times: VecDeque<f64>,
}

impl HostRingEntry {
    fn new(log1p_bd: f64, t_ms: f64) -> Self {
        let mut arr = [0.0; HOST_CV_WINDOW];
        arr[0] = log1p_bd;
        Self {
            recent_log_down: arr,
            ring_len: 1,
            ring_pos: 1 % (HOST_CV_WINDOW as u8),
            last_t_ms: t_ms,
            recent_local_times: VecDeque::with_capacity(8),
            recent_bridge_times: VecDeque::with_capacity(8),
        }
    }

    fn count_and_record_arm_burst(&mut self, t_ms: f64, is_bridge: bool) -> usize {
        let burst_cutoff = t_ms - BURST_WINDOW_MS;
        let q = if is_bridge {
            &mut self.recent_bridge_times
        } else {
            &mut self.recent_local_times
        };
        while let Some(&front) = q.front() {
            if front <= burst_cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        let prior = q
            .iter()
            .filter(|&&ts| ts > burst_cutoff && ts <= t_ms)
            .count();
        if q.len() >= BURST_TS_CAP {
            q.pop_front();
        }
        q.push_back(t_ms);
        prior
    }

    fn push_and_compute_cv(&mut self, log1p_bd: f64, t_ms: f64) -> f64 {
        self.recent_log_down[self.ring_pos as usize] = log1p_bd;
        self.ring_pos = ((self.ring_pos as usize + 1) % HOST_CV_WINDOW) as u8;
        if (self.ring_len as usize) < HOST_CV_WINDOW {
            self.ring_len += 1;
        }
        self.last_t_ms = t_ms;
        self.compute_cv()
    }

    fn compute_cv(&self) -> f64 {
        let n = self.ring_len as usize;
        if n < 2 {
            return 0.0;
        }
        let mut sum = 0.0;
        for &v in self.recent_log_down.iter().take(n) {
            sum += v;
        }
        let mean = sum / (n as f64);
        let mut var_sum = 0.0;
        for &v in self.recent_log_down.iter().take(n) {
            let d = v - mean;
            var_sum += d * d;
        }
        let std = (var_sum / (n as f64)).max(0.0).sqrt();
        std / mean.max(1e-6)
    }
}

struct ClientRingEntry {
    recent_routes: VecDeque<(f64, bool)>,
    last_t_ms: f64,
}

struct PairRingEntry {
    recent_times: VecDeque<f64>,
    log_downs: [f64; CLIENT_HOST_MEDIAN_WINDOW],
    down_len: u8,
    down_pos: u8,
    last_t_ms: Option<f64>,
}

impl PairRingEntry {
    fn new() -> Self {
        Self {
            recent_times: VecDeque::with_capacity(8),
            log_downs: [0.0; CLIENT_HOST_MEDIAN_WINDOW],
            down_len: 0,
            down_pos: 0,
            last_t_ms: None,
        }
    }

    fn push_down_and_median(&mut self, log1p_bd: f64) -> f64 {
        self.log_downs[self.down_pos as usize] = log1p_bd;
        self.down_pos = ((self.down_pos as usize + 1) % CLIENT_HOST_MEDIAN_WINDOW) as u8;
        if (self.down_len as usize) < CLIENT_HOST_MEDIAN_WINDOW {
            self.down_len += 1;
        }
        let n = self.down_len as usize;
        let mut tmp = [0.0f64; CLIENT_HOST_MEDIAN_WINDOW];
        tmp[..n].copy_from_slice(&self.log_downs[..n]);
        // Insertion sort on <= 5 stack elements (zero heap allocations).
        for i in 1..n {
            let key = tmp[i];
            let mut j = i;
            while j > 0 && tmp[j - 1] > key {
                tmp[j] = tmp[j - 1];
                j -= 1;
            }
            tmp[j] = key;
        }
        if n % 2 == 1 {
            tmp[n / 2]
        } else {
            0.5 * (tmp[n / 2 - 1] + tmp[n / 2])
        }
    }
}

/// Bounded-memory streaming 16-feature extractor matching `research/flow_critic/common.py`.
/// Stores only salted SipHash-2-4 u64 keys (never plaintext hostnames or IP strings).
pub struct FlowTelemetryRing {
    hosts: HashMap<u64, HostRingEntry>,
    clients: HashMap<u64, ClientRingEntry>,
    pairs: HashMap<(u64, u64), PairRingEntry>,
}

impl Default for FlowTelemetryRing {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTelemetryRing {
    pub fn new() -> Self {
        Self {
            hosts: HashMap::new(),
            clients: HashMap::new(),
            pairs: HashMap::new(),
        }
    }

    pub fn host_len(&self) -> usize {
        self.hosts.len()
    }

    pub fn client_len(&self) -> usize {
        self.clients.len()
    }

    pub fn pair_len(&self) -> usize {
        self.pairs.len()
    }

    fn evict_hosts_if_needed(&mut self, host_hash: u64, t_ms: f64) {
        if self.hosts.len() < MAX_HOST_ENTRIES || self.hosts.contains_key(&host_hash) {
            return;
        }
        let stale_before = t_ms - RING_IDLE_EVICT_MS;
        self.hosts.retain(|_, e| e.last_t_ms >= stale_before);
        if self.hosts.len() >= MAX_HOST_ENTRIES {
            if let Some(oldest) = self
                .hosts
                .iter()
                .min_by(|a, b| {
                    a.1.last_t_ms
                        .partial_cmp(&b.1.last_t_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(k, _)| *k)
            {
                self.hosts.remove(&oldest);
            }
        }
    }

    fn evict_clients_if_needed(&mut self, client_hash: u64, t_ms: f64) {
        if self.clients.len() < MAX_CLIENT_ENTRIES || self.clients.contains_key(&client_hash) {
            return;
        }
        let stale_before = t_ms - RING_IDLE_EVICT_MS;
        self.clients.retain(|_, e| e.last_t_ms >= stale_before);
        if self.clients.len() >= MAX_CLIENT_ENTRIES {
            if let Some(oldest) = self
                .clients
                .iter()
                .min_by(|a, b| {
                    a.1.last_t_ms
                        .partial_cmp(&b.1.last_t_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(k, _)| *k)
            {
                self.clients.remove(&oldest);
            }
        }
    }

    fn evict_pairs_if_needed(&mut self, pair_key: (u64, u64), t_ms: f64) {
        if self.pairs.len() < MAX_PAIR_ENTRIES || self.pairs.contains_key(&pair_key) {
            return;
        }
        let stale_before = t_ms - RING_IDLE_EVICT_MS;
        self.pairs
            .retain(|_, e| e.last_t_ms.unwrap_or(f64::NEG_INFINITY) >= stale_before);
        if self.pairs.len() >= MAX_PAIR_ENTRIES {
            if let Some(oldest) = self
                .pairs
                .iter()
                .min_by(|a, b| {
                    a.1.last_t_ms
                        .unwrap_or(f64::NEG_INFINITY)
                        .partial_cmp(&b.1.last_t_ms.unwrap_or(f64::NEG_INFINITY))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(k, _)| *k)
            {
                self.pairs.remove(&oldest);
            }
        }
    }

    /// Extract exact v3 16 f32 features and `prior_same_arm_3s` burst count for a completed flow,
    /// updating bounded ring history.
    pub fn extract(
        &mut self,
        client_hash: u64,
        host_hash: u64,
        sample: &CompletedFlowSample,
    ) -> ([f32; N_FEATURES], usize) {
        let bd = sample.bytes_down as f64;
        let bu = sample.bytes_up as f64;
        let active_dur = if sample.active_duration_ms.is_finite() {
            (sample.active_duration_ms as f64).max(0.0)
        } else {
            0.0
        };
        let tail_idle = if sample.tail_idle_ms.is_finite() {
            (sample.tail_idle_ms as f64).max(0.0)
        } else {
            0.0
        };
        let ttfb = if sample.ttfb_ms.is_finite() {
            (sample.ttfb_ms as f64).max(0.0)
        } else {
            0.0
        };
        let t_ms = if sample.now_s.is_finite() {
            sample.now_s * 1000.0
        } else {
            0.0
        };

        let tls_f = if sample.tls_ok { 1.0 } else { 0.0 };
        let pcf_f = if sample.peer_closed_first { 1.0 } else { 0.0 };
        let rst_f = if sample.rst_seen { 1.0 } else { 0.0 };
        let br_f = if sample.route_is_bridge { 1.0 } else { 0.0 };

        let log1p_bd = bd.ln_1p();
        let log1p_bu = bu.ln_1p();
        let log_ratio = ((bd + 16.0) / (bu + 16.0)).ln();
        let log1p_active_dur = active_dur.ln_1p();
        let log1p_ttfb = ttfb.ln_1p();
        let log1p_tput = (bd / active_dur.max(1.0)).ln_1p();
        let idle_tail_ratio = (tail_idle / (active_dur + tail_idle).max(1.0)).clamp(0.0, 1.0);

        let cutoff = t_ms - WINDOW_15S_MS;
        let pair_key = (client_hash, host_hash);
        self.evict_pairs_if_needed(pair_key, t_ms);
        let pair = self.pairs.entry(pair_key).or_insert_with(PairRingEntry::new);

        // Feature 9: ln(1 + prior_flows_same_client_host_15s) in (t_ms - 15000, t_ms]
        while let Some(&front) = pair.recent_times.front() {
            if front <= cutoff {
                pair.recent_times.pop_front();
            } else {
                break;
            }
        }
        let log1p_retry = (pair.recent_times.len() as f64).ln_1p();

        // Feature 13: ln(1 + dt_since_prev_flow_ms.clamp(0, 60000)) or ln(60001) on first flow
        let dt_clamped = match pair.last_t_ms {
            Some(prev_t) => (t_ms - prev_t).clamp(0.0, DT_CLAMP_MS),
            None => DT_CLAMP_MS,
        };
        let log1p_dt = dt_clamped.ln_1p();

        // Feature 10: rolling median of ln(1 + bytes_down) over last up to 5 flows incl current
        let rolling_med = pair.push_down_and_median(log1p_bd);

        // Commit pair timestamp
        if pair.recent_times.len() >= PAIR_TS_CAP {
            pair.recent_times.pop_front();
        }
        pair.recent_times.push_back(t_ms);
        pair.last_t_ms = Some(t_ms);

        // Feature 12: bytes_down_cv over recent <= 16 flows of host_hash,
        // plus per-host per-arm 3.0s burst count (matching rl_sim.py (<=) boundary).
        self.evict_hosts_if_needed(host_hash, t_ms);
        let (bd_cv, prior_same_arm_3s) = match self.hosts.get_mut(&host_hash) {
            Some(entry) => {
                let cv = entry.push_and_compute_cv(log1p_bd, t_ms);
                let prior = entry.count_and_record_arm_burst(t_ms, sample.route_is_bridge);
                (cv, prior)
            }
            None => {
                let mut entry = HostRingEntry::new(log1p_bd, t_ms);
                let prior = entry.count_and_record_arm_burst(t_ms, sample.route_is_bridge);
                self.hosts.insert(host_hash, entry);
                (0.0, prior)
            }
        };

        // Feature 14: recent_client_bridge_ratio over prior completed flows from client_hash in last 15s
        self.evict_clients_if_needed(client_hash, t_ms);
        let client = self
            .clients
            .entry(client_hash)
            .or_insert_with(|| ClientRingEntry {
                recent_routes: VecDeque::with_capacity(8),
                last_t_ms: t_ms,
            });
        while let Some(&(ts, _)) = client.recent_routes.front() {
            if ts <= cutoff {
                client.recent_routes.pop_front();
            } else {
                break;
            }
        }
        let recent_client_bridge_ratio = if client.recent_routes.is_empty() {
            0.0
        } else {
            let br_cnt = client.recent_routes.iter().filter(|&&(_, is_br)| is_br).count();
            (br_cnt as f64) / (client.recent_routes.len() as f64)
        };
        if client.recent_routes.len() >= CLIENT_ROUTE_CAP {
            client.recent_routes.pop_front();
        }
        client.recent_routes.push_back((t_ms, sample.route_is_bridge));
        client.last_t_ms = t_ms;

        let features = [
            log1p_bd as f32,
            log1p_bu as f32,
            log_ratio as f32,
            log1p_active_dur as f32,
            log1p_ttfb as f32,
            log1p_tput as f32,
            tls_f as f32,
            pcf_f as f32,
            rst_f as f32,
            log1p_retry as f32,
            rolling_med as f32,
            idle_tail_ratio as f32,
            bd_cv as f32,
            log1p_dt as f32,
            recent_client_bridge_ratio as f32,
            br_f as f32,
        ];
        (features, prior_same_arm_3s)
    }
}

// ------------------------------------------------------------------ Discounted Beta posterior

#[derive(Debug, Clone, Copy)]
pub struct DiscountedBeta {
    pub s: f64,
    pub f: f64,
    pub last_ts: f64,
}

impl DiscountedBeta {
    pub fn new(now_s: f64) -> Self {
        Self {
            s: 0.0,
            f: 0.0,
            last_ts: now_s,
        }
    }

    pub fn decayed_counts(&self, now_s: f64, half_life_s: f64) -> (f64, f64) {
        let dt = if now_s.is_finite() && self.last_ts.is_finite() {
            (now_s - self.last_ts).max(0.0)
        } else {
            0.0
        };
        let fac = (-(dt * LN_2) / half_life_s).exp();
        (self.s * fac, self.f * fac)
    }

    pub fn alpha_beta(&self, now_s: f64, alpha0: f64, beta0: f64, half_life_s: f64) -> (f64, f64) {
        let (sd, fd) = self.decayed_counts(now_s, half_life_s);
        ((alpha0 + sd).max(1e-3), (beta0 + fd).max(1e-3))
    }

    pub fn update(&mut self, now_s: f64, half_life_s: f64, utility: f64, weight: f64) {
        if now_s.is_finite() && now_s > self.last_ts {
            let fac = (-((now_s - self.last_ts) * LN_2) / half_life_s).exp();
            self.s *= fac;
            self.f *= fac;
            self.last_ts = now_s;
        }
        let u = if utility.is_finite() {
            utility.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let w = if weight.is_finite() {
            weight.max(0.0)
        } else {
            0.0
        };
        self.s += w * u;
        self.f += w * (1.0 - u);
    }
}

#[derive(Debug, Clone)]
struct HostBanditState {
    local: DiscountedBeta,
    bridge: DiscountedBeta,
    recent_local_times: VecDeque<f64>,
    recent_bridge_times: VecDeque<f64>,
    local_obs: u32,
    bridge_obs: u32,
    last_access_s: f64,
    last_preferred: RouteChoice,
    last_route_taken: RouteChoice,
    bridge_uplift_confirmed: bool,
    local_fail_streak: u16,
    local_fail_streak_s: f64,
    local_fail_streak_f: f64,
    local_fail_last_ts: f64,
    bridge_fail_streak: u16,
    bridge_fail_streak_s: f64,
    bridge_fail_streak_f: f64,
    bridge_fail_last_ts: f64,
}

impl HostBanditState {
    fn new(now_s: f64) -> Self {
        Self {
            local: DiscountedBeta::new(now_s),
            bridge: DiscountedBeta::new(now_s),
            recent_local_times: VecDeque::with_capacity(8),
            recent_bridge_times: VecDeque::with_capacity(8),
            local_obs: 0,
            bridge_obs: 0,
            last_access_s: now_s,
            last_preferred: RouteChoice::Local,
            last_route_taken: RouteChoice::Local,
            bridge_uplift_confirmed: false,
            local_fail_streak: 0,
            local_fail_streak_s: 0.0,
            local_fail_streak_f: 0.0,
            local_fail_last_ts: 0.0,
            bridge_fail_streak: 0,
            bridge_fail_streak_s: 0.0,
            bridge_fail_streak_f: 0.0,
            bridge_fail_last_ts: 0.0,
        }
    }

    fn is_actively_bridged(&self) -> bool {
        self.bridge_obs > 0
            && (self.bridge_uplift_confirmed || self.last_preferred == RouteChoice::Bridge)
    }

    fn reset_local_fail_streak(&mut self) {
        self.local_fail_streak = 0;
        self.local_fail_streak_s = 0.0;
        self.local_fail_streak_f = 0.0;
        self.local_fail_last_ts = 0.0;
    }

    fn reset_bridge_fail_streak(&mut self) {
        self.bridge_fail_streak = 0;
        self.bridge_fail_streak_s = 0.0;
        self.bridge_fail_streak_f = 0.0;
        self.bridge_fail_last_ts = 0.0;
    }

    fn count_and_record_burst(&mut self, now_s: f64, is_bridge: bool) -> usize {
        let cutoff = now_s - BURST_WINDOW_S;
        let q = if is_bridge {
            &mut self.recent_bridge_times
        } else {
            &mut self.recent_local_times
        };
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        let prior = q.iter().filter(|&&ts| ts > cutoff && ts <= now_s).count();
        if q.len() >= BURST_TS_CAP {
            q.pop_front();
        }
        q.push_back(now_s);
        prior
    }

    fn effective_params(&self, now_s: f64) -> ((f64, f64), (f64, f64)) {
        let loc = self
            .local
            .alpha_beta(now_s, LOCAL_ALPHA0, LOCAL_BETA0, HALF_LIFE_LOCAL_S);
        let br = self
            .bridge
            .alpha_beta(now_s, BRIDGE_ALPHA0, BRIDGE_BETA0, HALF_LIFE_BRIDGE_S);
        (loc, br)
    }

    fn newest_ts(&self) -> f64 {
        self.local
            .last_ts
            .max(self.bridge.last_ts)
            .max(self.last_access_s)
    }
}

const GL16_NODES: [f64; 16] = [
    -0.989_400_934_991_649_9,
    -0.944_575_023_073_232_6,
    -0.865_631_202_387_831_8,
    -0.755_404_408_355_003,
    -0.617_876_244_402_643_8,
    -0.458_016_777_657_227_4,
    -0.281_603_550_779_258_9,
    -0.095_012_509_837_637_4,
    0.095_012_509_837_637_4,
    0.281_603_550_779_258_9,
    0.458_016_777_657_227_4,
    0.617_876_244_402_643_8,
    0.755_404_408_355_003,
    0.865_631_202_387_831_8,
    0.944_575_023_073_232_6,
    0.989_400_934_991_649_9,
];

const GL16_WEIGHTS: [f64; 16] = [
    0.027_152_459_411_754_2,
    0.062_253_523_938_647_5,
    0.095_158_511_682_492_6,
    0.124_628_971_255_534_1,
    0.149_595_988_816_576_7,
    0.169_156_519_395_002_6,
    0.182_603_415_044_923_6,
    0.189_450_610_455_068_6,
    0.189_450_610_455_068_6,
    0.182_603_415_044_923_6,
    0.169_156_519_395_002_6,
    0.149_595_988_816_576_7,
    0.124_628_971_255_534_1,
    0.095_158_511_682_492_6,
    0.062_253_523_938_647_5,
    0.027_152_459_411_754_2,
];

fn ln_gamma(z: f64) -> f64 {
    const P: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        let sin_pi_z = (std::f64::consts::PI * z).sin().abs().max(1e-300);
        return (std::f64::consts::PI / sin_pi_z).ln() - ln_gamma(1.0 - z);
    }
    let zm1 = z - 1.0;
    let mut x = P[0];
    for (idx, &coeff) in P.iter().enumerate().skip(1) {
        x += coeff / (zm1 + idx as f64);
    }
    let t = zm1 + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

fn betacf(a: f64, b: f64, x: f64) -> f64 {
    const FPMIN: f64 = 1e-30;
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=200 {
        let mf = m as f64;
        let m2 = 2.0 * mf;
        let aa = mf * (b - mf) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-10 {
            break;
        }
    }
    h
}

fn regularized_incomplete_beta_with_ln_b(x: f64, a: f64, b: f64, ln_b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = -ln_b + a * x.ln() + b * (1.0 - x).ln();
    let bt = if ln_bt > -700.0 { ln_bt.exp() } else { 0.0 };
    if x < (a + 1.0) / (a + b + 2.0) {
        (bt * betacf(a, b, x) / a).clamp(0.0, 1.0)
    } else {
        (1.0 - bt * betacf(b, a, 1.0 - x) / b).clamp(0.0, 1.0)
    }
}

fn gl16_panel<F: Fn(f64) -> f64>(a: f64, b: f64, f: F) -> f64 {
    if b <= a {
        return 0.0;
    }
    let half = 0.5 * (b - a);
    let mid = 0.5 * (a + b);
    let mut sum = 0.0;
    for (&node, &w) in GL16_NODES.iter().zip(GL16_WEIGHTS.iter()) {
        sum += w * f(mid + half * node);
    }
    half * sum
}

fn gl16_two_panels<F: Fn(f64) -> f64>(lo: f64, hi: f64, split: f64, f: F) -> f64 {
    if hi <= lo {
        return 0.0;
    }
    let span = hi - lo;
    let s = if split > lo + 0.01 * span && split < hi - 0.01 * span {
        split
    } else {
        0.5 * (lo + hi)
    };
    gl16_panel(lo, s, &f) + gl16_panel(s, hi, &f)
}

/// Fast O(1) exact predicate for Pr[theta_bridge - BRIDGE_COST > theta_local] > 0.5
/// used by `active_bridged_host_hashes` / `stats_snapshot`.
///
/// Uses Cantelli's unconditional one-sided Chebyshev inequality: for any random variable D with
/// finite mean and variance and z = E[D] / SD[D], |z| > 1.05 guarantees
/// Pr[sign(D) != sign(z)] <= 1 / (1 + z^2) <= 0.4756 < 0.50 with zero distributional assumptions
/// (exact even for extreme skewed Beta shapes such as b_br = 0.01). Falls back to exact symmetric
/// quadrature inside |z| <= 1.05.
fn is_bridge_preferred(
    seed_hash: u64,
    a_loc: f64,
    b_loc: f64,
    a_br: f64,
    b_br: f64,
) -> bool {
    let inv_t = 1.0 / TS_POSTERIOR_TEMP;
    let al = (a_loc * inv_t).max(1e-3);
    let bl = (b_loc * inv_t).max(1e-3);
    let ab = (a_br * inv_t).max(1e-3);
    let bb = (b_br * inv_t).max(1e-3);

    let s_loc = al + bl;
    let mu_loc = al / s_loc;
    let var_loc = (al * bl) / (s_loc * s_loc * (s_loc + 1.0));
    let s_br = ab + bb;
    let mu_br = ab / s_br;
    let var_br = (ab * bb) / (s_br * s_br * (s_br + 1.0));

    let diff = (mu_br - BRIDGE_COST) - mu_loc;
    let sd = (var_br + var_loc).sqrt().max(1e-12);
    let z = diff / sd;

    if z < -1.05 {
        return false;
    }
    if z > 1.05 {
        return true;
    }
    mc_bridge_preference(seed_hash, a_loc, b_loc, a_br, b_br) > 0.5
}

/// Exact symmetric adaptive evaluation of Pr[theta_bridge - BRIDGE_COST > theta_local]
/// under the tempered Beta posteriors used by Thompson Sampling.
///
/// - Integrates over whichever arm has the narrower standard deviation (`sd_br <= sd_loc` integrates
///   Bridge PDF * Local CDF on [c, 1]; `sd_loc < sd_br` integrates Local PDF * Bridge SF on [0, 1-c]),
///   eliminating step-function quadrature error when `sd_loc << sd_br`.
/// - Removes integrable boundary singularities (`bb < 1` at x=1 or `al < 1` at y=0) via exact
///   power substitution `u = span * w^(1/p)` so the Jacobian cancels the boundary power identically
///   for arbitrarily small shapes down to `1e-3`, with 2-panel 16-point Gauss-Legendre quadrature.
fn mc_bridge_preference(
    _seed_hash: u64,
    a_loc: f64,
    b_loc: f64,
    a_br: f64,
    b_br: f64,
) -> f64 {
    let inv_t = 1.0 / TS_POSTERIOR_TEMP;
    let al = (a_loc * inv_t).max(1e-3);
    let bl = (b_loc * inv_t).max(1e-3);
    let ab = (a_br * inv_t).max(1e-3);
    let bb = (b_br * inv_t).max(1e-3);

    let s_loc = al + bl;
    let mu_loc = al / s_loc;
    let var_loc = (al * bl) / (s_loc * s_loc * (s_loc + 1.0));
    let sd_loc = var_loc.sqrt();
    let s_br = ab + bb;
    let mu_br = ab / s_br;
    let var_br = (ab * bb) / (s_br * s_br * (s_br + 1.0));
    let sd_br = var_br.sqrt();

    let diff = (mu_br - BRIDGE_COST) - mu_loc;
    let sd = (var_br + var_loc).sqrt().max(1e-12);
    let z = diff / sd;

    // Conservative analytic fast-path only when all shapes are >= 1.0 (log-concave unimodal Betas)
    // so extreme skewed/U-shaped Betas always evaluate full exact quadrature.
    if al >= 1.0 && bl >= 1.0 && ab >= 1.0 && bb >= 1.0 {
        if mu_loc - 7.5 * sd_loc >= 1.0 - BRIDGE_COST {
            return 0.0;
        }
        if z < -7.5 {
            return 0.0;
        }
        if z > 7.5 {
            return 1.0;
        }
    }

    let ln_beta_br = ln_gamma(ab) + ln_gamma(bb) - ln_gamma(ab + bb);
    let ln_beta_loc = ln_gamma(al) + ln_gamma(bl) - ln_gamma(al + bl);

    let total = if sd_br <= sd_loc {
        // Case 1: integrate over Bridge density on [BRIDGE_COST, 1.0]
        let (lo, hi) = if ab >= 1.0 && bb >= 1.0 {
            (
                BRIDGE_COST.max(mu_br - 8.5 * sd_br),
                1.0_f64.min(mu_br + 8.5 * sd_br),
            )
        } else {
            (BRIDGE_COST, 1.0)
        };
        if hi <= lo {
            return 0.0;
        }

        let loc_cdf_lo = if al >= 1.0 && bl >= 1.0 {
            (mu_loc - 9.0 * sd_loc).max(0.0)
        } else {
            0.0
        };
        let loc_cdf_hi = if al >= 1.0 && bl >= 1.0 {
            (mu_loc + 9.0 * sd_loc).min(1.0)
        } else {
            1.0
        };
        let eval_loc_cdf = |y: f64| -> f64 {
            if y <= loc_cdf_lo {
                0.0
            } else if y >= loc_cdf_hi {
                1.0
            } else {
                regularized_incomplete_beta_with_ln_b(y, al, bl, ln_beta_loc)
            }
        };

        if bb < 1.0 && (hi - 1.0).abs() < 1e-12 {
            // Exact substitution u = 1 - x = span * w^(1/bb), w in [0, 1]:
            // u^(bb - 1) * |du/dw| = span^bb / bb (boundary singularity cancels identically).
            let span = 1.0 - lo;
            let ln_span = span.ln();
            let ln_const = bb * ln_span - bb.ln() - ln_beta_br;
            let w_split = 0.01_f64.powf(bb).clamp(0.01, 0.9999);
            gl16_two_panels(0.0, 1.0, w_split, |w| {
                if w <= 0.0 || w >= 1.0 {
                    return 0.0;
                }
                let ln_u = ln_span + w.ln() / bb;
                let u = if ln_u > -700.0 { ln_u.exp() } else { 0.0 };
                let y = (1.0 - BRIDGE_COST) - u;
                if y <= 0.0 {
                    return 0.0;
                }
                let cdf = eval_loc_cdf(y);
                if cdf == 0.0 {
                    return 0.0;
                }
                let ln_val = ln_const + (ab - 1.0) * (-u).ln_1p();
                if ln_val > -700.0 {
                    ln_val.exp() * cdf
                } else {
                    0.0
                }
            })
        } else {
            let split = mu_loc + BRIDGE_COST;
            gl16_two_panels(lo, hi, split, |x| {
                if x <= BRIDGE_COST || x >= 1.0 {
                    return 0.0;
                }
                let cdf = eval_loc_cdf(x - BRIDGE_COST);
                if cdf == 0.0 {
                    return 0.0;
                }
                let ln_pdf = (ab - 1.0) * x.ln() + (bb - 1.0) * (1.0 - x).ln() - ln_beta_br;
                if ln_pdf > -700.0 {
                    ln_pdf.exp() * cdf
                } else {
                    0.0
                }
            })
        }
    } else {
        // Case 2 (sd_loc < sd_br): exact symmetric integral over the narrower Local density
        // P(B_br - c > B_loc) = integral_{0}^{1 - c} f_loc(y) * (1 - F_br(y + c)) dy
        let max_y = 1.0 - BRIDGE_COST;
        let (lo, hi) = if al >= 1.0 && bl >= 1.0 {
            (
                0.0_f64.max(mu_loc - 8.5 * sd_loc),
                max_y.min(mu_loc + 8.5 * sd_loc),
            )
        } else {
            (0.0, max_y)
        };
        if hi <= lo {
            return 0.0;
        }

        let br_cdf_lo = if ab >= 1.0 && bb >= 1.0 {
            (mu_br - 9.0 * sd_br).max(0.0)
        } else {
            0.0
        };
        let br_cdf_hi = if ab >= 1.0 && bb >= 1.0 {
            (mu_br + 9.0 * sd_br).min(1.0)
        } else {
            1.0
        };
        let eval_br_sf = |x: f64| -> f64 {
            if x <= br_cdf_lo {
                1.0
            } else if x >= br_cdf_hi {
                0.0
            } else {
                // Exact survival function 1 - I_x(ab, bb) = I_{1-x}(bb, ab) avoids cancellation near 1.
                regularized_incomplete_beta_with_ln_b(1.0 - x, bb, ab, ln_beta_br)
            }
        };

        if al < 1.0 && lo == 0.0 {
            // Exact substitution y = span * w^(1/al), w in [0, 1]:
            // y^(al - 1) * |dy/dw| = span^al / al (boundary singularity at y=0 cancels identically).
            let span = hi;
            let ln_span = span.ln();
            let ln_const = al * ln_span - al.ln() - ln_beta_loc;
            let w_split = 0.01_f64.powf(al).clamp(0.01, 0.9999);
            gl16_two_panels(0.0, 1.0, w_split, |w| {
                if w <= 0.0 || w >= 1.0 {
                    return 0.0;
                }
                let ln_y = ln_span + w.ln() / al;
                let y = if ln_y > -700.0 { ln_y.exp() } else { 0.0 };
                let x = y + BRIDGE_COST;
                if x >= 1.0 {
                    return 0.0;
                }
                let sf = eval_br_sf(x);
                if sf == 0.0 {
                    return 0.0;
                }
                let ln_val = ln_const + (bl - 1.0) * (-y).ln_1p();
                if ln_val > -700.0 {
                    ln_val.exp() * sf
                } else {
                    0.0
                }
            })
        } else {
            let split = mu_br - BRIDGE_COST;
            gl16_two_panels(lo, hi, split, |y| {
                if y <= 0.0 || y >= max_y {
                    return 0.0;
                }
                let sf = eval_br_sf(y + BRIDGE_COST);
                if sf == 0.0 {
                    return 0.0;
                }
                let ln_pdf = (al - 1.0) * y.ln() + (bl - 1.0) * (1.0 - y).ln() - ln_beta_loc;
                if ln_pdf > -700.0 {
                    ln_pdf.exp() * sf
                } else {
                    0.0
                }
            })
        }
    };

    total.clamp(0.0, 1.0)
}

// ------------------------------------------------------------------ AutonomousFlowBrain

enum ModelHandle {
    Static(&'static FlowCriticNet),
    Owned(Arc<FlowCriticNet>),
    Unavailable,
}

impl ModelHandle {
    fn as_ref(&self) -> Option<&FlowCriticNet> {
        match self {
            ModelHandle::Static(m) => Some(*m),
            ModelHandle::Owned(m) => Some(m.as_ref()),
            ModelHandle::Unavailable => None,
        }
    }
}

/// Compute symmetric utility-precision + binary good-vs-bad epistemic and burst-damped
/// Bayesian precision weight.
///
/// Actively uses `utility_std`, `binary_epistemic_u`, binary good-vs-bad confidence
/// (`p_bad = probs[2] + probs[3]`), header scales `tau_u` and `tau_conf`, 3-second same-arm
/// parallel burst count, and optional `sample_weight_scale`. Zero class asymmetry.
pub fn compute_evidence_weight(
    pred: &FlowCriticPrediction,
    tau_conf: f32,
    tau_u: f32,
    prior_same_arm_3s: usize,
    sample_weight_scale: f32,
) -> f64 {
    let u_std = if pred.utility_std.is_finite() {
        (pred.utility_std as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let bin_epi = if pred.binary_epistemic_u.is_finite() {
        (pred.binary_epistemic_u as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let p_bad_raw = (pred.probs[2] + pred.probs[3]) as f64;
    let p_bad = if p_bad_raw.is_finite() {
        p_bad_raw.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let bin_conf = p_bad.max(1.0 - p_bad);
    let tu = if tau_u.is_finite() {
        (tau_u as f64).max(0.10)
    } else {
        0.10
    };
    let tc = if tau_conf.is_finite() {
        (tau_conf as f64).clamp(0.50, 0.95)
    } else {
        0.80
    };
    let var_factor = 1.0 / (1.0 + (u_std / 0.12).powi(2));
    let bin_epi_factor = 1.0 / (1.0 + (bin_epi / tu).powi(2));
    let conf_factor = (bin_conf / tc).clamp(0.35, 1.0);
    let base = (var_factor * bin_epi_factor * conf_factor).clamp(0.10, 1.0);
    let burst_factor = 1.0 / (1.0 + prior_same_arm_3s as f64).sqrt();
    let ext_scale = if sample_weight_scale.is_finite() {
        (sample_weight_scale as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };
    OBS_SCALE * base * burst_factor * ext_scale
}

pub struct AutonomousFlowBrain {
    model: ModelHandle,
    salt: [u8; 16],
    k0: u64,
    k1: u64,
    rng: Rng,
    ring: FlowTelemetryRing,
    hosts: HashMap<u64, HostBanditState>,
    telemetry_ring: VecDeque<TelemetrySnapshot>,
    flows_evaluated: u64,
    neural_anomalies: u64,
    ab_probes_started: u64,
    uplift_confirmed: u64,
    rollbacks_to_local: u64,
    decay_reprobes: u64,
    infer_ns_total: u64,
}

impl AutonomousFlowBrain {
    /// Construct a new autonomous brain using the embedded verified FlowCritic v3 model
    /// and a fresh cryptographically random local 16-byte SipHash salt.
    pub fn new(seed: u64) -> Self {
        Self::with_embedded_and_salt(rand::random::<[u8; 16]>(), seed)
    }

    /// Construct a new autonomous brain with the embedded FlowCritic v3 model and random seed/salt.
    pub fn new_embedded() -> Self {
        Self::new(rand::random::<u64>())
    }

    pub fn with_embedded_and_salt(salt: [u8; 16], seed: u64) -> Self {
        let model = match embedded_model() {
            Some(m) => ModelHandle::Static(m),
            None => ModelHandle::Unavailable,
        };
        Self::from_parts(model, salt, seed)
    }

    pub fn with_model_and_salt(
        model: Option<Arc<FlowCriticNet>>,
        salt: [u8; 16],
        seed: u64,
    ) -> Self {
        let handle = match model {
            Some(m) => ModelHandle::Owned(m),
            None => ModelHandle::Unavailable,
        };
        Self::from_parts(handle, salt, seed)
    }

    fn from_parts(model: ModelHandle, salt: [u8; 16], seed: u64) -> Self {
        let k0 = u64::from_le_bytes(salt[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(salt[8..16].try_into().unwrap());
        Self {
            model,
            salt,
            k0,
            k1,
            rng: Rng::new(seed),
            ring: FlowTelemetryRing::new(),
            hosts: HashMap::new(),
            telemetry_ring: VecDeque::with_capacity(MAX_TELEMETRY_SNAPSHOTS),
            flows_evaluated: 0,
            neural_anomalies: 0,
            ab_probes_started: 0,
            uplift_confirmed: 0,
            rollbacks_to_local: 0,
            decay_reprobes: 0,
            infer_ns_total: 0,
        }
    }

    pub fn model_loaded(&self) -> bool {
        self.model.as_ref().is_some()
    }

    /// Verified FLC1 version of the active model, or 0 if unavailable.
    pub fn model_version(&self) -> u32 {
        self.model.as_ref().map(|m| m.version()).unwrap_or(0)
    }

    /// First 12 hex characters of the verified FLC1 payload SHA-256, or empty if unavailable.
    pub fn model_sha256_short(&self) -> String {
        match self.model.as_ref() {
            Some(m) => hex_encode(&m.payload_sha256[..6]),
            None => String::new(),
        }
    }

    pub fn hash_host(&self, host: &str) -> u64 {
        hash_normalized_host(self.k0, self.k1, host)
    }

    pub fn host_hash(&self, host: &str) -> u64 {
        self.hash_host(host)
    }

    pub fn hash_client(&self, client_ip_v4: u32) -> u64 {
        hash_client_v4(self.k0, self.k1, client_ip_v4)
    }

    fn evict_hosts_if_needed(&mut self, host_hash: u64, now_s: f64) {
        if self.hosts.len() < MAX_BRAIN_HOSTS || self.hosts.contains_key(&host_hash) {
            return;
        }
        self.hosts.retain(|_, st| now_s - st.newest_ts() <= PERSIST_TTL_S);
        if self.hosts.len() >= MAX_BRAIN_HOSTS {
            // Prioritize evicting non-bridged hosts before actively bridged hosts to avoid
            // orphaning auto_bridge_domains under high host churn.
            let victim = self
                .hosts
                .iter()
                .filter(|(_, st)| !st.is_actively_bridged())
                .min_by(|a, b| {
                    a.1.newest_ts()
                        .partial_cmp(&b.1.newest_ts())
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(k, _)| *k)
                .or_else(|| {
                    self.hosts
                        .iter()
                        .min_by(|a, b| {
                            a.1.newest_ts()
                                .partial_cmp(&b.1.newest_ts())
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .map(|(k, _)| *k)
                });
            if let Some(oldest) = victim {
                self.hosts.remove(&oldest);
            }
        }
    }

    fn push_telemetry(&mut self, snapshot: TelemetrySnapshot) {
        if self.telemetry_ring.len() >= MAX_TELEMETRY_SNAPSHOTS {
            self.telemetry_ring.pop_front();
        }
        self.telemetry_ring.push_back(snapshot);
    }

    /// Observe a completed flow, score it with FlowCriticNet v3, record a privacy-preserving
    /// telemetry snapshot, and update the taken arm's discounted Beta posterior with symmetric
    /// utility-precision + binary epistemic and burst-damped Bayesian precision.
    pub fn observe_flow(
        &mut self,
        host: &str,
        sample: CompletedFlowSample,
    ) -> FlowObservationReport {
        self.observe_flow_with_mode(host, sample, false)
    }

    /// Observe a completed flow with explicit user-pinned bridge flag so diagnostic
    /// `rollbacks_to_local` counts only autonomous bridge rollbacks.
    pub fn observe_flow_with_mode(
        &mut self,
        host: &str,
        sample: CompletedFlowSample,
        is_explicit_bridge: bool,
    ) -> FlowObservationReport {
        let host_hash = self.hash_host(host);
        let client_hash = self.hash_client(sample.client_ip_v4);
        let (features, _ring_prior_same_arm_3s) = self.ring.extract(client_hash, host_hash, &sample);

        let (pred, model_scales) = if sample.protocol_block_confirmed {
            // Deterministic RFC protocol-level block (e.g., RFC 7725 HTTP 451 or redirect to
            // non-public IP literal): score directly as GeoOrAppBlock with calibrated low utility
            // while keeping wire telemetry 100% honest instead of feeding fabricated RST bytes
            // into FlowCriticNet.
            let p = FlowCriticPrediction {
                probs: [0.0, 0.0, 1.0, 0.0],
                pred_class: FlowClass::GeoOrAppBlock,
                epistemic_u: 0.0,
                binary_epistemic_u: 0.0,
                utility_mean: 0.05,
                utility_std: 0.05,
                infer_us: 0.0,
            };
            let scales = self
                .model
                .as_ref()
                .map(|m| (m.tau_conf(), m.tau_u()))
                .or(Some((0.80, 0.15)));
            (p, scales)
        } else {
            match self.model.as_ref() {
                Some(m) => {
                    let p = m.predict(&features);
                    let scales = (m.tau_conf(), m.tau_u());
                    self.infer_ns_total = self
                        .infer_ns_total
                        .saturating_add((p.infer_us.max(0.0) * 1000.0) as u64);
                    (p, Some(scales))
                }
                None => (FlowCriticPrediction::fallback_uncertain(), None),
            }
        };

        self.flows_evaluated = self.flows_evaluated.saturating_add(1);
        if pred.pred_class.is_anomalous() {
            self.neural_anomalies = self.neural_anomalies.saturating_add(1);
        }

        let now_s = if sample.now_s.is_finite() {
            sample.now_s
        } else {
            0.0
        };

        let Some((tau_conf, tau_u)) = model_scales else {
            let (((a_loc, b_loc), (a_br, b_br)), local_obs, bridge_obs) = self
                .hosts
                .get(&host_hash)
                .map(|st| (st.effective_params(now_s), st.local_obs, st.bridge_obs))
                .unwrap_or((((LOCAL_ALPHA0, LOCAL_BETA0), (BRIDGE_ALPHA0, BRIDGE_BETA0)), 0, 0));
            let uplift = mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br);
            self.push_telemetry(TelemetrySnapshot {
                host_hash,
                now_s,
                route_is_bridge: sample.route_is_bridge,
                features,
                pred_class: pred.pred_class,
                utility_mean: pred.utility_mean,
                utility_std: pred.utility_std,
                epistemic_u: pred.epistemic_u,
                binary_epistemic_u: pred.binary_epistemic_u,
                evidence_weight: 0.0,
            });
            return FlowObservationReport {
                host_hash,
                prediction: pred,
                features,
                updated_posterior: false,
                evidence_weight: 0.0,
                local_mean: a_loc / (a_loc + b_loc),
                bridge_mean: a_br / (a_br + b_br),
                uplift_prob: uplift,
                local_obs,
                bridge_obs,
            };
        };

        if sample.wan_paused || sample.termination == FlowTermination::ClientCancelledPreResponse {
            let (((a_loc, b_loc), (a_br, b_br)), local_obs, bridge_obs) = self
                .hosts
                .get(&host_hash)
                .map(|st| (st.effective_params(now_s), st.local_obs, st.bridge_obs))
                .unwrap_or((((LOCAL_ALPHA0, LOCAL_BETA0), (BRIDGE_ALPHA0, BRIDGE_BETA0)), 0, 0));
            let uplift = mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br);
            self.push_telemetry(TelemetrySnapshot {
                host_hash,
                now_s,
                route_is_bridge: sample.route_is_bridge,
                features,
                pred_class: pred.pred_class,
                utility_mean: pred.utility_mean,
                utility_std: pred.utility_std,
                epistemic_u: pred.epistemic_u,
                binary_epistemic_u: pred.binary_epistemic_u,
                evidence_weight: 0.0,
            });
            return FlowObservationReport {
                host_hash,
                prediction: pred,
                features,
                updated_posterior: false,
                evidence_weight: 0.0,
                local_mean: a_loc / (a_loc + b_loc),
                bridge_mean: a_br / (a_br + b_br),
                uplift_prob: uplift,
                local_obs,
                bridge_obs,
            };
        }

        self.evict_hosts_if_needed(host_hash, now_s);
        let st = self
            .hosts
            .entry(host_hash)
            .or_insert_with(|| HostBanditState::new(now_s));

        // Per-host per-arm 3.0s parallel-burst damping (matching rl_sim.py (<=) boundary 1-to-1).
        let prior_same_arm_3s = st.count_and_record_burst(now_s, sample.route_is_bridge);

        // Pure symmetric utility-precision + binary epistemic and burst-damped Bayesian precision
        // weight (or full OBS_SCALE burst-damped weight for confirmed RFC protocol blocks).
        let evidence_weight = if sample.protocol_block_confirmed {
            let burst_factor = 1.0 / (1.0 + prior_same_arm_3s as f64).sqrt();
            let ext_scale = if sample.sample_weight_scale.is_finite() {
                (sample.sample_weight_scale as f64).clamp(0.0, 1.0)
            } else {
                1.0
            };
            OBS_SCALE * burst_factor * ext_scale
        } else {
            compute_evidence_weight(
                &pred,
                tau_conf,
                tau_u,
                prior_same_arm_3s,
                sample.sample_weight_scale,
            )
        };

        let prev_pref = st.last_preferred;
        let was_confirmed = st.bridge_uplift_confirmed;

        if sample.route_is_bridge {
            let (a_br_pre, b_br_pre) =
                st.bridge
                    .alpha_beta(now_s, BRIDGE_ALPHA0, BRIDGE_BETA0, HALF_LIFE_BRIDGE_S);
            let bridge_mean_pre = a_br_pre / (a_br_pre + b_br_pre);
            let u_clamped = if (pred.utility_mean as f64).is_finite() {
                (pred.utility_mean as f64).clamp(0.0, 1.0)
            } else {
                0.5
            };
            let w_clamped = if evidence_weight.is_finite() {
                evidence_weight.max(0.0)
            } else {
                0.0
            };
            let is_clear_bridge_failure = sample.protocol_block_confirmed
                || (pred.utility_mean <= SHOCK_FAIL_UTILITY_MAX
                    && pred.binary_epistemic_u <= (tau_u * 2.0).max(0.25)
                    && pred.utility_std <= 0.25
                    && w_clamped >= 0.35);

            if pred.utility_mean >= SHOCK_HEALTHY_RESET_UTILITY_MIN {
                st.reset_bridge_fail_streak();
            } else if is_clear_bridge_failure {
                if st.bridge_fail_streak > 0
                    && now_s > st.bridge_fail_last_ts
                    && (now_s - st.bridge_fail_last_ts) > SHOCK_STREAK_WINDOW_S
                {
                    st.reset_bridge_fail_streak();
                } else if st.bridge_fail_streak > 0 && now_s > st.bridge.last_ts {
                    let fac = (-((now_s - st.bridge.last_ts) * LN_2) / HALF_LIFE_BRIDGE_S).exp();
                    st.bridge_fail_streak_s *= fac;
                    st.bridge_fail_streak_f *= fac;
                }
            }

            st.bridge
                .update(now_s, HALF_LIFE_BRIDGE_S, u_clamped, w_clamped);
            st.bridge_obs = st.bridge_obs.saturating_add(1);
            st.last_route_taken = RouteChoice::Bridge;

            if is_clear_bridge_failure {
                st.bridge_fail_streak = st.bridge_fail_streak.saturating_add(1);
                st.bridge_fail_streak_s += w_clamped * u_clamped;
                st.bridge_fail_streak_f += w_clamped * (1.0 - u_clamped);
                st.bridge_fail_last_ts = now_s;

                if st.bridge_fail_streak >= SHOCK_STREAK_THRESHOLD
                    && bridge_mean_pre > SHOCK_PRE_MEAN_MIN
                {
                    let stale_s = (st.bridge.s - st.bridge_fail_streak_s).max(0.0);
                    let stale_f = (st.bridge.f - st.bridge_fail_streak_f).max(0.0);
                    let stale_mass = stale_s + stale_f;
                    if stale_mass > SHOCK_STALE_TARGET_MASS {
                        let factor = SHOCK_STALE_TARGET_MASS / stale_mass;
                        st.bridge.s = stale_s * factor + st.bridge_fail_streak_s;
                        st.bridge.f = stale_f * factor + st.bridge_fail_streak_f;
                    }
                }
            }
        } else {
            let (a_loc_pre, b_loc_pre) =
                st.local
                    .alpha_beta(now_s, LOCAL_ALPHA0, LOCAL_BETA0, HALF_LIFE_LOCAL_S);
            let local_mean_pre = a_loc_pre / (a_loc_pre + b_loc_pre);
            let u_clamped = if (pred.utility_mean as f64).is_finite() {
                (pred.utility_mean as f64).clamp(0.0, 1.0)
            } else {
                0.5
            };
            let w_clamped = if evidence_weight.is_finite() {
                evidence_weight.max(0.0)
            } else {
                0.0
            };

            let is_client_cancel =
                sample.termination == FlowTermination::ClientCancelledPreResponse;
            let is_post_hello_stall_shock = sample.termination == FlowTermination::UpstreamTimeout
                && sample.rst_seen
                && sample.bytes_down < 24_576;
            let is_clear_local_failure = !is_client_cancel
                && (sample.protocol_block_confirmed
                    || is_post_hello_stall_shock
                    || (pred.utility_mean <= SHOCK_FAIL_UTILITY_MAX
                        && pred.binary_epistemic_u <= (tau_u * 2.0).max(0.25)
                        && pred.utility_std <= 0.25
                        && w_clamped >= 0.35));

            if !is_client_cancel
                && !sample.protocol_block_confirmed
                && !is_post_hello_stall_shock
                && pred.utility_mean >= SHOCK_HEALTHY_RESET_UTILITY_MIN
            {
                st.reset_local_fail_streak();
            } else if is_clear_local_failure {
                if st.local_fail_streak > 0
                    && now_s > st.local_fail_last_ts
                    && (now_s - st.local_fail_last_ts) > SHOCK_STREAK_WINDOW_S
                {
                    st.reset_local_fail_streak();
                } else if st.local_fail_streak > 0 && now_s > st.local.last_ts {
                    let fac = (-((now_s - st.local.last_ts) * LN_2) / HALF_LIFE_LOCAL_S).exp();
                    st.local_fail_streak_s *= fac;
                    st.local_fail_streak_f *= fac;
                }
            }

            st.local
                .update(now_s, HALF_LIFE_LOCAL_S, u_clamped, w_clamped);
            st.local_obs = st.local_obs.saturating_add(1);
            st.last_route_taken = RouteChoice::Local;

            if is_clear_local_failure {
                st.local_fail_streak = st.local_fail_streak.saturating_add(1);
                st.local_fail_streak_s += w_clamped * u_clamped;
                st.local_fail_streak_f += w_clamped * (1.0 - u_clamped);
                st.local_fail_last_ts = now_s;

                if st.local_fail_streak >= SHOCK_STREAK_THRESHOLD
                    && local_mean_pre > SHOCK_PRE_MEAN_MIN
                {
                    let stale_s = (st.local.s - st.local_fail_streak_s).max(0.0);
                    let stale_f = (st.local.f - st.local_fail_streak_f).max(0.0);
                    let stale_mass = stale_s + stale_f;
                    if stale_mass > SHOCK_STALE_TARGET_MASS {
                        let factor = SHOCK_STALE_TARGET_MASS / stale_mass;
                        st.local.s = stale_s * factor + st.local_fail_streak_s;
                        st.local.f = stale_f * factor + st.local_fail_streak_f;
                    }
                }
            }
        }
        st.last_access_s = now_s;

        let ((a_loc, b_loc), (a_br, b_br)) = st.effective_params(now_s);
        let local_mean = a_loc / (a_loc + b_loc);
        let bridge_mean = a_br / (a_br + b_br);
        let uplift_prob = mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br);

        let now_pref = if uplift_prob > 0.5 {
            RouteChoice::Bridge
        } else {
            RouteChoice::Local
        };
        let loc_obs = st.local_obs;
        let br_obs = st.bridge_obs;
        st.last_preferred = now_pref;

        // Observational telemetry transition accounting (does not affect routing decisions).
        let was_preferred_bridge = prev_pref == RouteChoice::Bridge;
        if !is_explicit_bridge && now_pref == RouteChoice::Bridge && br_obs > 0 && !was_confirmed {
            st.bridge_uplift_confirmed = true;
            self.uplift_confirmed = self.uplift_confirmed.saturating_add(1);
        } else if !is_explicit_bridge && now_pref == RouteChoice::Local {
            if was_confirmed || was_preferred_bridge {
                st.bridge_uplift_confirmed = false;
                self.rollbacks_to_local = self.rollbacks_to_local.saturating_add(1);
            } else if uplift_prob <= 0.45 {
                st.bridge_uplift_confirmed = false;
            }
        }
        if st.last_preferred == RouteChoice::Local && uplift_prob <= 0.45 {
            st.bridge_uplift_confirmed = false;
        }

        self.push_telemetry(TelemetrySnapshot {
            host_hash,
            now_s,
            route_is_bridge: sample.route_is_bridge,
            features,
            pred_class: pred.pred_class,
            utility_mean: pred.utility_mean,
            utility_std: pred.utility_std,
            epistemic_u: pred.epistemic_u,
            binary_epistemic_u: pred.binary_epistemic_u,
            evidence_weight,
        });

        FlowObservationReport {
            host_hash,
            prediction: pred,
            features,
            updated_posterior: true,
            evidence_weight,
            local_mean,
            bridge_mean,
            uplift_prob,
            local_obs: loc_obs,
            bridge_obs: br_obs,
        }
    }

    /// Select `Local` or `Bridge` via Discounted Tempered Thompson Sampling.
    /// Zero hardcoded domain checks or manual threshold ladders.
    pub fn select_route(
        &mut self,
        host: &str,
        now_s: f64,
        bridge_available: bool,
        wan_paused: bool,
    ) -> RouteDecision {
        let host_hash = self.hash_host(host);
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };

        let ((a_loc, b_loc), (a_br, b_br), br_obs, last_pref, last_route, was_confirmed) =
            match self.hosts.get(&host_hash) {
                Some(st) => {
                    let (loc, br) = st.effective_params(now_s);
                    (
                        loc,
                        br,
                        st.bridge_obs,
                        st.last_preferred,
                        st.last_route_taken,
                        st.bridge_uplift_confirmed,
                    )
                }
                None => (
                    (LOCAL_ALPHA0, LOCAL_BETA0),
                    (BRIDGE_ALPHA0, BRIDGE_BETA0),
                    0,
                    RouteChoice::Local,
                    RouteChoice::Local,
                    false,
                ),
            };

        let local_mean = a_loc / (a_loc + b_loc);
        let bridge_mean = a_br / (a_br + b_br);
        let uplift_prob = mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br);

        if !bridge_available || wan_paused || self.model.as_ref().is_none() {
            return RouteDecision {
                choice: RouteChoice::Local,
                host_hash,
                theta_local: local_mean,
                theta_bridge: bridge_mean,
                local_mean,
                bridge_mean,
                uplift_prob,
            };
        }

        let inv_t = 1.0 / TS_POSTERIOR_TEMP;
        let theta_local = self.rng.beta((a_loc * inv_t).max(1e-3), (b_loc * inv_t).max(1e-3));
        let theta_bridge = self.rng.beta((a_br * inv_t).max(1e-3), (b_br * inv_t).max(1e-3));
        let choice = if theta_bridge - BRIDGE_COST > theta_local {
            RouteChoice::Bridge
        } else {
            RouteChoice::Local
        };

        // Purely observational telemetry counters.
        if choice == RouteChoice::Bridge && (br_obs == 0 || last_pref == RouteChoice::Local) {
            self.ab_probes_started = self.ab_probes_started.saturating_add(1);
        } else if choice == RouteChoice::Local
            && last_route == RouteChoice::Bridge
            && (last_pref == RouteChoice::Bridge || was_confirmed)
        {
            self.decay_reprobes = self.decay_reprobes.saturating_add(1);
        }

        RouteDecision {
            choice,
            host_hash,
            theta_local,
            theta_bridge,
            local_mean,
            bridge_mean,
            uplift_prob,
        }
    }

    /// Posterior preference Pr[theta_bridge - BRIDGE_COST > theta_local] at `now_s`.
    pub fn posterior_bridge_preference(&self, host: &str, now_s: f64) -> f64 {
        let host_hash = self.hash_host(host);
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        let ((a_loc, b_loc), (a_br, b_br)) = self
            .hosts
            .get(&host_hash)
            .map(|st| st.effective_params(now_s))
            .unwrap_or(((LOCAL_ALPHA0, LOCAL_BETA0), (BRIDGE_ALPHA0, BRIDGE_BETA0)));
        mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br)
    }

    /// Detailed posterior summary for a single host (returns None if unseen).
    pub fn host_summary(&self, host: &str, now_s: f64) -> Option<HostPosteriorSummary> {
        let host_hash = self.hash_host(host);
        let st = self.hosts.get(&host_hash)?;
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        let ((a_loc, b_loc), (a_br, b_br)) = st.effective_params(now_s);
        let uplift_prob = mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br);
        Some(HostPosteriorSummary {
            host_hash,
            local_alpha: a_loc,
            local_beta: b_loc,
            bridge_alpha: a_br,
            bridge_beta: b_br,
            local_mean: a_loc / (a_loc + b_loc),
            bridge_mean: a_br / (a_br + b_br),
            uplift_prob,
            local_obs: st.local_obs,
            bridge_obs: st.bridge_obs,
        })
    }

    /// Return SipHash-2-4 hashes of all hosts currently preferring Bridge (uplift_prob > 0.5)
    /// with at least one verified Bridge observation (`bridge_obs >= 1`).
    pub fn active_bridged_host_hashes(&self, now_s: f64) -> Vec<u64> {
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        let mut out = Vec::new();
        for (&hash, st) in &self.hosts {
            if st.bridge_obs == 0 || now_s - st.newest_ts() > PERSIST_TTL_S {
                continue;
            }
            let ((a_loc, b_loc), (a_br, b_br)) = st.effective_params(now_s);
            if is_bridge_preferred(hash, a_loc, b_loc, a_br, b_br) {
                out.push(hash);
            }
        }
        out.sort_unstable();
        out
    }

    /// Unified promotion predicate enforcing `bridge_obs >= 1` and a minimum Bridge utility floor
    /// (`bridge_mean >= MIN_PROMOTION_BRIDGE_MEAN`) so no caller (Router or Windows) can ever
    /// promote an unverified, dead, or degraded Bridge host onto EU-bridge.
    pub fn promotion_rule_allows(
        uplift_prob: f64,
        local_mean: f64,
        bridge_mean: f64,
        bridge_obs: u32,
    ) -> bool {
        bridge_obs >= 1
            && bridge_mean >= MIN_PROMOTION_BRIDGE_MEAN
            && uplift_prob >= 0.80
            && (bridge_mean - BRIDGE_COST) > local_mean
    }

    /// Clear any Bridge preference / confirmation lock for `host` (e.g. when a restricted helper
    /// explicitly rejects the domain or port with `DOMAIN_FORBIDDEN` / `PORT_FORBIDDEN`).
    pub fn clear_bridge_lock(&mut self, host: &str, now_s: f64) {
        let host_hash = self.hash_host(host);
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        if let Some(st) = self.hosts.get_mut(&host_hash) {
            st.bridge = DiscountedBeta::new(now_s);
            st.bridge_obs = 0;
            st.recent_bridge_times.clear();
            st.bridge_uplift_confirmed = false;
            st.last_preferred = RouteChoice::Local;
            st.last_route_taken = RouteChoice::Local;
            st.reset_bridge_fail_streak();
        }
    }

    /// Unified demotion predicate shared by both live flow observation (`observe_autonomous_flow`)
    /// and periodic reconciliation (`reconcile_auto_bridge_domains_at`).
    ///
    /// With optimistic Local prior `LOCAL_ALPHA0 / (LOCAL_ALPHA0 + LOCAL_BETA0) = 0.893`, even a
    /// single confirmed Local failure drops `local_mean` to ~0.51 (< 0.70), while healthy Local
    /// stays >= 0.85. A host with degraded Local evidence (`local_obs > 0 && local_mean < 0.70`)
    /// and zero Bridge observations (`bridge_obs == 0`) has no negative Bridge evidence yet and
    /// must not be demoted back to a failing Local path before Bridge is tested.
    pub fn demotion_rule_allows(
        uplift_prob: f64,
        local_mean: f64,
        local_obs: u32,
        bridge_obs: u32,
    ) -> bool {
        uplift_prob <= 0.45 && (bridge_obs > 0 || local_obs == 0 || local_mean >= 0.70)
    }

    /// Check whether a host currently marked bridged should be demoted at `now_s`.
    /// Applies temporal decay up to `now_s` and returns `Some((uplift_prob, bridge_mean, local_mean))`
    /// when the host is missing/evicted from `self.hosts`, expired past `PERSIST_TTL_S`, or its
    /// decayed state satisfies `Self::demotion_rule_allows(...)`.
    pub fn should_demote_bridged_host(
        &mut self,
        host_hash: u64,
        now_s: f64,
    ) -> Option<(f64, f64, f64)> {
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        let Some(st) = self.hosts.get_mut(&host_hash) else {
            let loc_mean = LOCAL_ALPHA0 / (LOCAL_ALPHA0 + LOCAL_BETA0);
            let br_mean = BRIDGE_ALPHA0 / (BRIDGE_ALPHA0 + BRIDGE_BETA0);
            let uplift = mc_bridge_preference(
                host_hash,
                LOCAL_ALPHA0,
                LOCAL_BETA0,
                BRIDGE_ALPHA0,
                BRIDGE_BETA0,
            );
            return Some((uplift, br_mean, loc_mean));
        };
        if now_s - st.newest_ts() > PERSIST_TTL_S {
            self.hosts.remove(&host_hash);
            let loc_mean = LOCAL_ALPHA0 / (LOCAL_ALPHA0 + LOCAL_BETA0);
            let br_mean = BRIDGE_ALPHA0 / (BRIDGE_ALPHA0 + BRIDGE_BETA0);
            let uplift = mc_bridge_preference(
                host_hash,
                LOCAL_ALPHA0,
                LOCAL_BETA0,
                BRIDGE_ALPHA0,
                BRIDGE_BETA0,
            );
            return Some((uplift, br_mean, loc_mean));
        }
        let ((a_loc, b_loc), (a_br, b_br)) = st.effective_params(now_s);
        let local_mean = a_loc / (a_loc + b_loc);
        let bridge_mean = a_br / (a_br + b_br);
        let uplift = mc_bridge_preference(host_hash, a_loc, b_loc, a_br, b_br);
        if Self::demotion_rule_allows(uplift, local_mean, st.local_obs, st.bridge_obs) {
            st.last_preferred = RouteChoice::Local;
            st.bridge_uplift_confirmed = false;
            Some((uplift, bridge_mean, local_mean))
        } else {
            None
        }
    }

    /// Reconcile a list of bridged host hashes at `now_s`, returning every hash that is evicted,
    /// expired, or decayed to `uplift_prob <= 0.45`.
    pub fn reconcile_bridged_host_hashes(&mut self, host_hashes: &[u64], now_s: f64) -> Vec<u64> {
        let mut to_demote = Vec::new();
        for &h in host_hashes {
            if self.should_demote_bridged_host(h, now_s).is_some() {
                to_demote.push(h);
            }
        }
        to_demote
    }

    /// Return up to `limit` most recent privacy-preserving telemetry snapshots
    /// (oldest-to-newest within the returned slice; contains only `host_hash`, never domains/IPs).
    pub fn recent_telemetry(&self, limit: usize) -> Vec<TelemetrySnapshot> {
        if limit == 0 {
            return Vec::new();
        }
        let skip = self.telemetry_ring.len().saturating_sub(limit);
        self.telemetry_ring.iter().skip(skip).copied().collect()
    }

    /// Current number of buffered privacy-preserving telemetry snapshots (max 256).
    pub fn telemetry_buffer_len(&self) -> usize {
        self.telemetry_ring.len()
    }

    /// Aggregate telemetry snapshot for UI / diagnostics.
    pub fn stats_snapshot(&self, now_s: f64) -> BrainStatsSnapshot {
        let avg_infer_us = if self.flows_evaluated > 0 {
            (self.infer_ns_total as f64) / (self.flows_evaluated as f64 * 1000.0)
        } else {
            0.0
        };
        BrainStatsSnapshot {
            flows_evaluated: self.flows_evaluated,
            neural_anomalies: self.neural_anomalies,
            ab_probes_started: self.ab_probes_started,
            uplift_confirmed: self.uplift_confirmed,
            rollbacks_to_local: self.rollbacks_to_local,
            decay_reprobes: self.decay_reprobes,
            avg_infer_us,
            tracked_hosts: self.hosts.len(),
            active_bridged_hosts: self.active_bridged_host_hashes(now_s).len(),
            telemetry_buffer_len: self.telemetry_ring.len(),
            model_loaded: self.model_loaded(),
        }
    }

    pub fn prune_expired(&mut self, now_s: f64) {
        if now_s.is_finite() {
            self.hosts
                .retain(|_, st| now_s - st.newest_ts() <= PERSIST_TTL_S);
        }
    }

    // -------------------------------------------------------------- Atomic JSON persistence

    /// Serialize brain memory to compact JSON (ONLY salted SipHash keys, TTL 14 days, max 64 KB).
    /// Actively bridged hosts are sorted strictly first (matching `evict_hosts_if_needed`) so
    /// active bridge posteriors are never truncated under heavy Local host churn.
    pub fn to_json(&self, now_s: f64) -> String {
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        let mut items: Vec<(bool, f64, String)> = Vec::with_capacity(self.hosts.len());
        for (&hash, st) in &self.hosts {
            let newest = st.newest_ts();
            if now_s - newest > PERSIST_TTL_S {
                continue;
            }
            let (ls, lf) = st.local.decayed_counts(now_s, HALF_LIFE_LOCAL_S);
            let (bs, bf) = st.bridge.decayed_counts(now_s, HALF_LIFE_BRIDGE_S);
            if ls + lf + bs + bf <= 1e-4 {
                continue;
            }
            let rec = format!(
                "[\"{:016x}\",{:.4},{:.4},{:.0},{:.4},{:.4},{:.0},{},{}]",
                hash,
                st.local.s,
                st.local.f,
                st.local.last_ts,
                st.bridge.s,
                st.bridge.f,
                st.bridge.last_ts,
                st.local_obs,
                st.bridge_obs
            );
            items.push((st.is_actively_bridged(), newest, rec));
        }
        items.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut out = format!(
            "{{\"v\":1,\"salt\":\"{}\",\"saved\":{:.0},\"h\":[",
            hex_encode(&self.salt),
            now_s
        );
        let mut first = true;
        for (_, _, rec) in items {
            let extra = if first { rec.len() } else { rec.len() + 1 };
            if out.len() + extra + 2 > PERSIST_MAX_BYTES {
                break;
            }
            if !first {
                out.push(',');
            }
            out.push_str(&rec);
            first = false;
        }
        out.push_str("]}");
        out
    }

    pub fn from_json(txt: &str, seed: u64, now_s: f64) -> Result<Self, String> {
        let handle = match embedded_model() {
            Some(m) => ModelHandle::Static(m),
            None => ModelHandle::Unavailable,
        };
        Self::from_json_inner(txt, handle, seed, now_s)
    }

    pub fn from_json_with_model(
        txt: &str,
        model: Option<Arc<FlowCriticNet>>,
        seed: u64,
        now_s: f64,
    ) -> Result<Self, String> {
        let handle = match model {
            Some(m) => ModelHandle::Owned(m),
            None => ModelHandle::Unavailable,
        };
        Self::from_json_inner(txt, handle, seed, now_s)
    }

    fn from_json_inner(
        txt: &str,
        model: ModelHandle,
        seed: u64,
        now_s: f64,
    ) -> Result<Self, String> {
        let v: Value = serde_json::from_str(txt).map_err(|e| e.to_string())?;
        if v.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported autonomous brain json version".into());
        }
        let salt_str = v
            .get("salt")
            .and_then(|x| x.as_str())
            .ok_or("missing salt")?;
        let salt = hex_decode_16(salt_str).ok_or("invalid salt hex")?;

        let mut brain = Self::from_parts(model, salt, seed);
        let now_s = if now_s.is_finite() { now_s } else { 0.0 };
        let arr = v
            .get("h")
            .and_then(|x| x.as_array())
            .ok_or("missing host array")?;
        for row in arr {
            if brain.hosts.len() >= MAX_BRAIN_HOSTS {
                break;
            }
            let Some(fields) = row.as_array() else {
                continue;
            };
            if fields.len() < 9 {
                continue;
            }
            let Some(hash) = fields[0]
                .as_str()
                .and_then(|s| u64::from_str_radix(s, 16).ok())
            else {
                continue;
            };
            let (ls, lf, lt) = (
                fields[1].as_f64().unwrap_or(f64::NAN),
                fields[2].as_f64().unwrap_or(f64::NAN),
                fields[3].as_f64().unwrap_or(f64::NAN),
            );
            let (bs, bf, bt) = (
                fields[4].as_f64().unwrap_or(f64::NAN),
                fields[5].as_f64().unwrap_or(f64::NAN),
                fields[6].as_f64().unwrap_or(f64::NAN),
            );
            if !(ls.is_finite()
                && lf.is_finite()
                && lt.is_finite()
                && bs.is_finite()
                && bf.is_finite()
                && bt.is_finite())
                || ls < 0.0
                || lf < 0.0
                || bs < 0.0
                || bf < 0.0
            {
                continue;
            }
            let newest = lt.max(bt);
            if now_s - newest > PERSIST_TTL_S {
                continue;
            }
            let loc_obs = fields[7].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
            let br_obs = fields[8].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
            let local = DiscountedBeta {
                s: ls,
                f: lf,
                last_ts: lt,
            };
            let bridge = DiscountedBeta {
                s: bs,
                f: bf,
                last_ts: bt,
            };
            let mut st = HostBanditState {
                local,
                bridge,
                recent_local_times: VecDeque::with_capacity(8),
                recent_bridge_times: VecDeque::with_capacity(8),
                local_obs: loc_obs,
                bridge_obs: br_obs,
                last_access_s: newest,
                last_preferred: RouteChoice::Local,
                last_route_taken: if bt >= lt && br_obs > 0 {
                    RouteChoice::Bridge
                } else {
                    RouteChoice::Local
                },
                bridge_uplift_confirmed: false,
                local_fail_streak: 0,
                local_fail_streak_s: 0.0,
                local_fail_streak_f: 0.0,
                local_fail_last_ts: 0.0,
                bridge_fail_streak: 0,
                bridge_fail_streak_s: 0.0,
                bridge_fail_streak_f: 0.0,
                bridge_fail_last_ts: 0.0,
            };
            let ((a_loc, b_loc), (a_br, b_br)) = st.effective_params(now_s);
            let up = mc_bridge_preference(hash, a_loc, b_loc, a_br, b_br);
            if up > 0.5 {
                st.last_preferred = RouteChoice::Bridge;
                if br_obs > 0 {
                    st.bridge_uplift_confirmed = true;
                }
            }
            brain.hosts.insert(hash, st);
        }
        Ok(brain)
    }

    /// Atomically write serialized brain JSON via `tempfile::NamedTempFile::new_in` + `persist`.
    /// Callers can drop the `AutonomousFlowBrain` mutex before invoking this to avoid blocking
    /// hot-path packet threads during disk I/O.
    pub fn write_json_atomic(path: &Path, json: &str, durable_sync: bool) -> std::io::Result<()> {
        use std::io::Write as _;

        super::types::ensure_no_symlink_or_reparse_in_path(path)?;
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => {
                std::fs::create_dir_all(d)?;
                d
            }
            _ => Path::new("."),
        };
        super::types::ensure_no_symlink_or_reparse_in_path(path)?;

        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;

        tmp.write_all(json.as_bytes())?;
        if durable_sync {
            tmp.as_file().sync_all()?;
        } else {
            tmp.flush()?;
        }
        super::types::ensure_no_symlink_or_reparse_in_path(path)?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Atomic save via `tempfile::NamedTempFile::new_in` + `persist` (safe overwrite on Windows & Linux).
    pub fn save_to_path(&self, path: &Path, now_s: f64) -> std::io::Result<()> {
        let json = self.to_json(now_s);
        Self::write_json_atomic(path, &json, false)
    }

    /// Durable atomic save (`NamedTempFile` + `sync_all` + `persist`) for persistent disk targets.
    pub fn save_to_path_durable(&self, path: &Path, now_s: f64) -> std::io::Result<()> {
        let json = self.to_json(now_s);
        Self::write_json_atomic(path, &json, true)
    }

    const MAX_STATE_JSON_BYTES: u64 = 512 * 1024;

    pub fn load_from_path(path: &Path, seed: u64, now_s: f64) -> Result<Self, String> {
        let raw = super::types::read_bounded_regular_file_no_follow(
            path,
            Self::MAX_STATE_JSON_BYTES,
        )
        .map_err(|e| e.to_string())?;
        let txt = String::from_utf8(raw).map_err(|e| e.to_string())?;
        Self::from_json(&txt, seed, now_s)
    }

    pub fn load_or_new(path: &Path, seed: u64, now_s: f64) -> Self {
        Self::load_from_path(path, seed, now_s).unwrap_or_else(|_| Self::new(seed))
    }
}

// ------------------------------------------------------------------ Comprehensive unit tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_salt() -> [u8; 16] {
        [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed,
            0xfe, 0x0f,
        ]
    }

    fn vectors_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("net")
            .join("models")
            .join("flow_critic_vectors.json")
    }

    fn json_num(v: &Value) -> f64 {
        match v {
            Value::Number(n) => n.as_f64().unwrap(),
            Value::Null => f64::NAN,
            Value::String(s) if s.eq_ignore_ascii_case("nan") => f64::NAN,
            Value::String(s) if s.eq_ignore_ascii_case("inf") => f64::INFINITY,
            Value::String(s) if s.eq_ignore_ascii_case("-inf") => f64::NEG_INFINITY,
            other => panic!("unexpected json numeric value: {:?}", other),
        }
    }

    fn make_geo_block_sample(now_s: f64, route_is_bridge: bool) -> CompletedFlowSample {
        // Realistic EU relay hop overhead (+45ms RTT) when probing through Bridge, matching rl_sim.py.
        let hop_ms = if route_is_bridge { 45.0 } else { 0.0 };
        CompletedFlowSample {
            client_ip_v4: 0xC0A8_010A,
            bytes_down: 412,
            bytes_up: 940,
            active_duration_ms: 42.0 + hop_ms,
            tail_idle_ms: 0.0,
            ttfb_ms: 36.0 + hop_ms,
            tls_ok: true,
            peer_closed_first: true,
            rst_seen: false,
            route_is_bridge,
            now_s,
            wan_paused: false,
            sample_weight_scale: 1.0,
            ..Default::default()
        }
    }

    fn make_hard_rst_block_sample(now_s: f64, route_is_bridge: bool) -> CompletedFlowSample {
        let hop_ms = if route_is_bridge { 45.0 } else { 0.0 };
        CompletedFlowSample {
            client_ip_v4: 0xC0A8_010B,
            bytes_down: 0,
            bytes_up: 517,
            active_duration_ms: 48.0 + hop_ms,
            tail_idle_ms: 0.0,
            ttfb_ms: 48.0 + hop_ms,
            tls_ok: false,
            peer_closed_first: true,
            rst_seen: true,
            route_is_bridge,
            now_s,
            wan_paused: false,
            sample_weight_scale: 1.0,
            ..Default::default()
        }
    }

    fn make_healthy_stream_sample(now_s: f64, route_is_bridge: bool, idx: u64) -> CompletedFlowSample {
        CompletedFlowSample {
            client_ip_v4: 0xC0A8_010A,
            bytes_down: 185_000 + (idx % 7) * 24_000,
            bytes_up: 1_800 + (idx % 5) * 320,
            active_duration_ms: 680.0 + ((idx % 4) as f32) * 90.0,
            tail_idle_ms: 0.0,
            ttfb_ms: 58.0 + ((idx % 3) as f32) * 12.0,
            tls_ok: true,
            peer_closed_first: false,
            rst_seen: false,
            route_is_bridge,
            now_s,
            wan_paused: false,
            sample_weight_scale: 1.0,
            ..Default::default()
        }
    }

    #[test]
    fn golden_vectors_match_reference_parity() {
        let model = embedded_model()
            .unwrap_or_else(|| panic!("embedded flow_critic_v3 failed: {:?}", embedded_model_error()));
        assert_eq!(EMBEDDED_MODEL_BYTES.len(), FLC_TOTAL_BYTES);
        assert!(model.tau_conf() > 0.0 && model.tau_conf().is_finite());
        assert!(model.tau_u() > 0.0 && model.tau_u().is_finite());

        let path = vectors_path();
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
        let doc: Value = serde_json::from_str(&raw).expect("valid vectors json");
        let vectors = doc
            .get("vectors")
            .or_else(|| doc.get("nn"))
            .and_then(|v| v.as_array())
            .or_else(|| doc.as_array())
            .expect("vectors array in flow_critic_vectors.json");
        assert!(
            vectors.len() >= 64,
            "expected at least 64 golden vectors, got {}",
            vectors.len()
        );

        let mut max_abs_err = 0.0f64;
        for (idx, item) in vectors.iter().enumerate() {
            let x_arr = item
                .get("x")
                .or_else(|| item.get("features"))
                .and_then(|v| v.as_array())
                .unwrap_or_else(|| panic!("vector {} missing x/features", idx));
            assert_eq!(x_arr.len(), N_FEATURES);
            let mut x = [0.0f32; N_FEATURES];
            for j in 0..N_FEATURES {
                x[j] = json_num(&x_arr[j]) as f32;
            }
            let pred = model.predict(&x);

            let exp = item
                .get("expect")
                .or_else(|| item.get("expected"))
                .unwrap_or(item);
            let exp_class = exp
                .get("pred_class")
                .or_else(|| exp.get("class"))
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| panic!("vector {} missing pred_class", idx));
            assert_eq!(
                pred.pred_class as u64, exp_class,
                "vector {} class mismatch: got {:?}, expected {}",
                idx, pred.pred_class, exp_class
            );

            let exp_probs = exp["probs"].as_array().expect("probs array");
            for (c, exp_p) in exp_probs.iter().enumerate().take(N_CLASSES) {
                let want = json_num(exp_p);
                let err = (pred.probs[c] as f64 - want).abs();
                if err > max_abs_err {
                    max_abs_err = err;
                }
                assert!(
                    err <= 1e-4,
                    "vector {} prob[{}] err {}: got {} vs {}",
                    idx,
                    c,
                    err,
                    pred.probs[c],
                    want
                );
            }

            for (label, got, key) in [
                ("epistemic_u", pred.epistemic_u as f64, "epistemic_u"),
                ("binary_epistemic_u", pred.binary_epistemic_u as f64, "binary_epistemic_u"),
                ("utility_mean", pred.utility_mean as f64, "utility_mean"),
                ("utility_std", pred.utility_std as f64, "utility_std"),
            ] {
                let want = json_num(&exp[key]);
                let err = (got - want).abs();
                if err > max_abs_err {
                    max_abs_err = err;
                }
                assert!(
                    err <= 1e-4,
                    "vector {} {} err {}: got {} vs {}",
                    idx,
                    label,
                    err,
                    got,
                    want
                );
            }
        }
        assert!(max_abs_err <= 1e-4, "max_abs_err = {}", max_abs_err);
    }

    #[test]
    fn cold_start_unseen_host_bridge_rate_below_one_percent() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202600);
        assert!(brain.model_loaded());
        let t = 1_700_000_000.0;
        let draws = 10_000usize;
        let mut bridge_draws = 0usize;
        for i in 0..draws {
            let host = format!("unseen-cold-host-{}", i);
            let dec = brain.select_route(&host, t, true, false);
            if dec.choice == RouteChoice::Bridge {
                bridge_draws += 1;
            }
        }
        let rate = (bridge_draws as f64) / (draws as f64);
        assert!(
            rate < 0.005,
            "cold-start unseen host first-flow Bridge rate must be < 0.5%, got {:.3}% ({}/{})",
            rate * 100.0,
            bridge_draws,
            draws
        );
    }

    #[test]
    fn rl_100_seeds_unseen_geo_blocked_host_locks_bridge() {
        let n_seeds = 100usize;
        let total_steps = 30usize;
        let mut total_flows_to_bridge = 0.0f64;
        let mut total_post_lock_bridge = 0.0f64;
        let mut confirmed_seeds = 0usize;

        for seed in 0..n_seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 100_000 + seed as u64);
            assert!(brain.model_loaded());
            let host = "svc-geo-alpha";
            let mut t = 1_700_000_000.0;

            let mut routes = Vec::with_capacity(total_steps);
            for step in 0..total_steps {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                routes.push(is_br);
                let sample = if is_br {
                    make_healthy_stream_sample(t, true, step as u64)
                } else {
                    make_geo_block_sample(t, false)
                };
                let rep = brain.observe_flow(host, sample);
                assert!(rep.updated_posterior);
                t += if is_br { 2.5 } else { 1.1 };
            }

            let first_bridge = routes
                .iter()
                .position(|&is_br| is_br)
                .map(|i| i + 1)
                .unwrap_or(total_steps + 1);
            total_flows_to_bridge += first_bridge as f64;

            let post_start = first_bridge.min(total_steps - 1);
            let post_slice = &routes[post_start..];
            let post_ratio = if post_slice.is_empty() {
                0.0
            } else {
                (post_slice.iter().filter(|&&b| b).count() as f64) / (post_slice.len() as f64)
            };
            total_post_lock_bridge += post_ratio;

            if brain.stats_snapshot(t).uplift_confirmed >= 1
                && brain.active_bridged_host_hashes(t).contains(&brain.hash_host(host))
            {
                confirmed_seeds += 1;
            }
        }

        let mean_flows_to_bridge = total_flows_to_bridge / (n_seeds as f64);
        let mean_post_lock_bridge = total_post_lock_bridge / (n_seeds as f64);
        assert!(
            mean_flows_to_bridge <= 6.5,
            "100-seed mean flows to Bridge must be <= 6.5, got {:.2}",
            mean_flows_to_bridge
        );
        assert!(
            mean_post_lock_bridge >= 0.94,
            "100-seed mean post-lock Bridge rate must be >= 94%, got {:.2}%",
            mean_post_lock_bridge * 100.0
        );
        assert!(
            confirmed_seeds >= 95,
            "expected >= 95/100 seeds with confirmed Bridge uplift, got {}",
            confirmed_seeds
        );
    }

    #[test]
    fn rl_100_seeds_both_broken_origin_rolls_back_to_local() {
        let n_seeds = 100usize;
        let total_steps = 40usize;
        let mut sum_bridge_11_40 = 0.0f64;
        let mut sum_bridge_21_40 = 0.0f64;
        let mut total_uplift_confirmed = 0u64;
        let mut total_probes = 0u64;

        for seed in 0..n_seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 200_000 + seed as u64);
            let host = "svc-broken-origin";
            let mut t = 1_700_010_000.0;

            let mut br_11_40 = 0usize;
            let mut br_21_40 = 0usize;
            for step in 0..total_steps {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if is_br {
                    if step >= 10 {
                        br_11_40 += 1;
                    }
                    if step >= 20 {
                        br_21_40 += 1;
                    }
                }
                // Both Local and Bridge fail identically (zero counterfactual uplift).
                brain.observe_flow(host, make_geo_block_sample(t, is_br));
                t += 1.0;
            }

            sum_bridge_11_40 += (br_11_40 as f64) / 30.0;
            sum_bridge_21_40 += (br_21_40 as f64) / 20.0;
            let stats = brain.stats_snapshot(t);
            total_probes += stats.ab_probes_started;
            total_uplift_confirmed += stats.uplift_confirmed;
        }

        let mean_br_11_40 = sum_bridge_11_40 / (n_seeds as f64);
        let mean_br_21_40 = sum_bridge_21_40 / (n_seeds as f64);
        assert!(
            mean_br_11_40 <= 0.11,
            "100-seed broken origin flows 11..40 Bridge rate must be <= 11%, got {:.2}%",
            mean_br_11_40 * 100.0
        );
        assert!(
            mean_br_21_40 <= 0.09,
            "100-seed broken origin flows 21..40 Bridge rate must be <= 9%, got {:.2}%",
            mean_br_21_40 * 100.0
        );
        assert!(total_probes > 0, "expected counterfactual Bridge probes");
        assert_eq!(
            total_uplift_confirmed, 0,
            "broken origin must never confirm Bridge uplift"
        );
    }

    #[test]
    fn rl_real_world_keepalive_preconnect_api_thumbnails_stay_local() {
        type FlowScenario = (&'static str, f64, fn(f64, bool, u64) -> CompletedFlowSample);
        let scenarios: [FlowScenario; 5] = [
            ("web_50kb_keepalive_120s_client_close", 15.0, |now_s, br, idx| {
                CompletedFlowSample {
                    client_ip_v4: 0xC0A8_0120,
                    bytes_down: 50_000 + (idx % 5) * 1_800,
                    bytes_up: 1_400 + (idx % 4) * 180,
                    active_duration_ms: 260.0 + ((idx % 4) as f32) * 35.0,
                    tail_idle_ms: 120_000.0,
                    ttfb_ms: 52.0 + ((idx % 3) as f32) * 8.0,
                    tls_ok: true,
                    peer_closed_first: false,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
            ("web_50kb_keepalive_120s_server_close", 15.0, |now_s, br, idx| {
                CompletedFlowSample {
                    client_ip_v4: 0xC0A8_0121,
                    bytes_down: 50_000 + (idx % 5) * 1_800,
                    bytes_up: 1_400 + (idx % 4) * 180,
                    active_duration_ms: 260.0 + ((idx % 4) as f32) * 35.0,
                    tail_idle_ms: 120_000.0,
                    ttfb_ms: 52.0 + ((idx % 3) as f32) * 8.0,
                    tls_ok: true,
                    peer_closed_first: true,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
            ("unused_preconnect_90s_idle", 20.0, |now_s, br, idx| {
                CompletedFlowSample {
                    client_ip_v4: 0xC0A8_0122,
                    bytes_down: 4_500 + (idx % 3) * 180,
                    bytes_up: 880 + (idx % 3) * 60,
                    active_duration_ms: 85.0 + ((idx % 3) as f32) * 12.0,
                    tail_idle_ms: 90_000.0,
                    ttfb_ms: 42.0 + ((idx % 3) as f32) * 6.0,
                    tls_ok: true,
                    peer_closed_first: true,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
            ("rapid_json_api_1_2kb_bursts", 0.35, |now_s, br, idx| {
                CompletedFlowSample {
                    client_ip_v4: 0xC0A8_0123,
                    bytes_down: 1_220 + (idx % 3) * 24,
                    bytes_up: 680 + (idx % 3) * 20,
                    active_duration_ms: 75.0 + ((idx % 4) as f32) * 10.0,
                    tail_idle_ms: 0.0,
                    ttfb_ms: 38.0 + ((idx % 3) as f32) * 5.0,
                    tls_ok: true,
                    peer_closed_first: false,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
            ("thumbnails_3kb_connection_close", 0.45, |now_s, br, idx| {
                CompletedFlowSample {
                    client_ip_v4: 0xC0A8_0124,
                    bytes_down: 3_100 + (idx % 5) * 140,
                    bytes_up: 540 + (idx % 4) * 35,
                    active_duration_ms: 95.0 + ((idx % 4) as f32) * 14.0,
                    tail_idle_ms: 0.0,
                    ttfb_ms: 45.0 + ((idx % 3) as f32) * 6.0,
                    tls_ok: true,
                    peer_closed_first: true,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
        ];

        let seeds_per_scenario = 20usize;
        let flows_per_seed = 30usize;

        for (sc_idx, (name, dt_s, builder)) in scenarios.iter().enumerate() {
            let mut local_total = 0usize;
            let total_flows = seeds_per_scenario * flows_per_seed;

            for seed in 0..seeds_per_scenario {
                let mut brain = AutonomousFlowBrain::with_embedded_and_salt(
                    test_salt(),
                    300_000 + (sc_idx * 1000 + seed) as u64,
                );
                let host = format!("svc-realworld-{}", sc_idx);
                let mut t = 1_700_020_000.0;

                for step in 0..flows_per_seed {
                    let dec = brain.select_route(&host, t, true, false);
                    let is_br = dec.choice == RouteChoice::Bridge;
                    if !is_br {
                        local_total += 1;
                    }
                    brain.observe_flow(&host, builder(t, is_br, step as u64));
                    t += *dt_s;
                }
            }

            let local_rate = (local_total as f64) / (total_flows as f64);
            assert!(
                local_rate >= 0.98,
                "real-world scenario '{}' must stay >= 98% Local, got {:.2}% ({}/{})",
                name,
                local_rate * 100.0,
                local_total,
                total_flows
            );
        }
    }

    #[test]
    fn rl_100_seeds_idle_gap_decay_recovery() {
        // Honest S6a idle-gap temporal decay test (zero forced observe_flow updates without select_route).
        let n_seeds = 100usize;
        let mut sum_mid_bridge = 0.0f64;
        let mut sum_late_local = 0.0f64;
        let mut total_decay_reprobes = 0u64;

        for seed in 0..n_seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 400_000 + seed as u64);
            let host = "svc-recover-local";
            let mut t = 1_700_030_000.0;

            // Phase 1: natural TS lock onto Bridge while blocked locally.
            for step in 0..25u64 {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if is_br {
                    brain.observe_flow(host, make_healthy_stream_sample(t, true, step));
                } else {
                    brain.observe_flow(host, make_geo_block_sample(t, false));
                }
                t += 3.5;
            }

            // Phase 2 (+2h): still blocked locally, Bridge lock must remain rock-solid (>= 98%).
            t += 2.0 * 3600.0;
            let mut mid_bridge = 0usize;
            for step in 0..10u64 {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if is_br {
                    mid_bridge += 1;
                    brain.observe_flow(host, make_healthy_stream_sample(t, true, step));
                } else {
                    brain.observe_flow(host, make_geo_block_sample(t, false));
                }
                t += 4.0;
            }
            sum_mid_bridge += (mid_bridge as f64) / 10.0;

            // Phase 3 (+60h idle gap, zero forced updates): symmetric 16h decay naturally widens variance.
            t += 60.0 * 3600.0;

            // Phase 4: direct Local path has recovered to healthy streams.
            let mut late_local = 0usize;
            for step in 0..30usize {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if !is_br && step >= 10 {
                    late_local += 1;
                }
                brain.observe_flow(host, make_healthy_stream_sample(t, is_br, step as u64));
                t += 3.5;
            }
            sum_late_local += (late_local as f64) / 20.0;
            total_decay_reprobes += brain.stats_snapshot(t).decay_reprobes;
        }

        let mean_mid_bridge = sum_mid_bridge / (n_seeds as f64);
        let mean_late_local = sum_late_local / (n_seeds as f64);
        assert!(
            mean_mid_bridge >= 0.98,
            "100-seed +2h Bridge lock must stay >= 98%, got {:.2}%",
            mean_mid_bridge * 100.0
        );
        assert!(
            mean_late_local >= 0.95,
            "100-seed +60h idle-gap recovery must heal to >= 95% Local, got {:.2}%",
            mean_late_local * 100.0
        );
        assert!(
            total_decay_reprobes > 0,
            "expected symmetric exponential decay to trigger decay_reprobes > 0"
        );
    }

    #[test]
    fn explicit_bridge_flows_do_not_inflate_rollbacks_to_local() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 777);
        let host = "explicit-pinned-host";
        let mut t = 1_700_050_000.0;
        for step in 0..20u64 {
            brain.observe_flow_with_mode(host, make_healthy_stream_sample(t, true, step), true);
            t += 5.0;
        }
        let st = brain.stats_snapshot(t);
        assert_eq!(st.rollbacks_to_local, 0);
        assert_eq!(st.uplift_confirmed, 0);
        assert!(brain.model_version() >= 3);
    }

    #[test]
    fn uncertainty_and_burst_damping_strictly_reduce_evidence_weight() {
        let base_pred = FlowCriticPrediction {
            probs: [0.92, 0.04, 0.02, 0.02],
            pred_class: FlowClass::HealthyStream,
            epistemic_u: 0.01,
            binary_epistemic_u: 0.01,
            utility_mean: 0.92,
            utility_std: 0.02,
            infer_us: 10.0,
        };
        let tau_conf = 0.80f32;
        let tau_u = 0.12f32;

        let w_base = compute_evidence_weight(&base_pred, tau_conf, tau_u, 0, 1.0);

        // 1. Higher binary_epistemic_u strictly reduces evidence_weight.
        let mut hi_bin_epi = base_pred;
        hi_bin_epi.binary_epistemic_u = 0.25;
        let w_hi_bin_epi = compute_evidence_weight(&hi_bin_epi, tau_conf, tau_u, 0, 1.0);
        assert!(
            w_hi_bin_epi < w_base,
            "higher binary_epistemic_u must reduce weight: {} vs {}",
            w_hi_bin_epi,
            w_base
        );

        // 2. Higher utility_std strictly reduces evidence_weight.
        let mut hi_std = base_pred;
        hi_std.utility_std = 0.25;
        let w_hi_std = compute_evidence_weight(&hi_std, tau_conf, tau_u, 0, 1.0);
        assert!(
            w_hi_std < w_base,
            "higher utility_std must reduce weight: {} vs {}",
            w_hi_std,
            w_base
        );

        // 3. Lower good-vs-bad binary confidence (< tau_conf) strictly reduces evidence_weight.
        let mut lo_conf = base_pred;
        lo_conf.probs = [0.25, 0.25, 0.25, 0.25];
        let w_lo_conf = compute_evidence_weight(&lo_conf, tau_conf, tau_u, 0, 1.0);
        assert!(
            w_lo_conf < w_base,
            "lower binary confidence must reduce weight: {} vs {}",
            w_lo_conf,
            w_base
        );

        // 4. Splitting probability between GEO and DEGRADED with p_bad=0.99 and binary_epistemic_u=0.0
        //    must NOT crush evidence_weight (even with high 4-class epistemic_u).
        let split_bad_pred = FlowCriticPrediction {
            probs: [0.005, 0.005, 0.495, 0.495],
            pred_class: FlowClass::DegradedOrThrottled,
            epistemic_u: 0.45,
            binary_epistemic_u: 0.0,
            utility_mean: 0.03,
            utility_std: 0.015,
            infer_us: 10.0,
        };
        let w_split_bad = compute_evidence_weight(&split_bad_pred, tau_conf, tau_u, 0, 1.0);
        assert!(
            w_split_bad >= 1.5,
            "unambiguous bad flow split between GEO and DEGRADED must keep high weight >= 1.5, got {}",
            w_split_bad
        );

        // 5. Zero class asymmetry: identical uncertainty stats give identical weight across classes.
        let geo_pred = FlowCriticPrediction {
            probs: [0.02, 0.02, 0.92, 0.04],
            pred_class: FlowClass::GeoOrAppBlock,
            epistemic_u: 0.01,
            binary_epistemic_u: 0.01,
            utility_mean: 0.10,
            utility_std: 0.02,
            infer_us: 10.0,
        };
        let w_geo = compute_evidence_weight(&geo_pred, tau_conf, tau_u, 0, 1.0);
        assert!(
            (w_geo - w_base).abs() < 1e-12,
            "evidence weight must be symmetric across classes: {} vs {}",
            w_geo,
            w_base
        );

        // 6. Burst count strictly reduces evidence_weight by 1 / sqrt(1 + n).
        let w_burst_1 = compute_evidence_weight(&base_pred, tau_conf, tau_u, 1, 1.0);
        let w_burst_3 = compute_evidence_weight(&base_pred, tau_conf, tau_u, 3, 1.0);
        let w_burst_7 = compute_evidence_weight(&base_pred, tau_conf, tau_u, 7, 1.0);
        assert!(w_burst_1 < w_base && w_burst_3 < w_burst_1 && w_burst_7 < w_burst_3);
        assert!((w_burst_3 - w_base * 0.5).abs() < 1e-12);

        // 7. External sample_weight_scale scales weight cleanly (e.g. 0.5 for off-policy rescue).
        let w_half = compute_evidence_weight(&base_pred, tau_conf, tau_u, 0, 0.5);
        assert!((w_half - 0.5 * w_base).abs() < 1e-12);

        // 8. End-to-end observe_flow burst damping within 3s window vs opposite arm vs after window.
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 500_001);
        let host = "svc-burst-test";
        let t0 = 1_700_060_000.0;
        let mut burst_weights = Vec::new();
        for i in 0..4usize {
            let s = make_healthy_stream_sample(t0 + (i as f64) * 0.15, false, 0);
            let rep = brain.observe_flow(host, s);
            burst_weights.push(rep.evidence_weight);
        }
        assert!(
            burst_weights[0] > burst_weights[1]
                && burst_weights[1] > burst_weights[2]
                && burst_weights[2] > burst_weights[3],
            "parallel 3s burst weights must strictly decrease: {:?}",
            burst_weights
        );

        // Opposite arm (Bridge) right after Local burst has prior_same_arm_3s == 0 (no cross-arm damping).
        let br_rep = brain.observe_flow(host, make_healthy_stream_sample(t0 + 0.50, true, 0));
        assert!(
            br_rep.evidence_weight > burst_weights[3],
            "opposite arm must not inherit Local burst damping: {} vs {}",
            br_rep.evidence_weight,
            burst_weights[3]
        );

        // Half-scale sample after burst window expires.
        let mut full_after = make_healthy_stream_sample(t0 + 10.0, false, 0);
        full_after.sample_weight_scale = 1.0;
        let rep_full = brain.observe_flow(host, full_after);
        let mut half_after = make_healthy_stream_sample(t0 + 20.0, false, 0);
        half_after.sample_weight_scale = 0.5;
        let rep_half = brain.observe_flow(host, half_after);
        assert!(
            rep_half.evidence_weight < rep_full.evidence_weight * 0.65,
            "sample_weight_scale=0.5 must halve weight: {} vs {}",
            rep_half.evidence_weight,
            rep_full.evidence_weight
        );
    }

    #[test]
    fn wan_outage_pause_freezes_posteriors_and_forces_local() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202605);
        let host = "svc-wan-guard";
        let t = 1_700_040_000.0;

        let before = brain.posterior_bridge_preference(host, t);
        for i in 0..6 {
            let mut s = make_geo_block_sample(t + i as f64 * 0.3, false);
            s.wan_paused = true;
            let rep = brain.observe_flow(host, s);
            assert!(!rep.updated_posterior);
            assert_eq!(rep.evidence_weight, 0.0);
        }
        let after = brain.posterior_bridge_preference(host, t + 2.0);
        assert!((after - before).abs() < 1e-9);
        assert!(brain.host_summary(host, t + 2.0).is_none());

        let dec = brain.select_route(host, t + 2.0, true, true);
        assert_eq!(dec.choice, RouteChoice::Local);
        let dec_no_br = brain.select_route(host, t + 2.0, false, false);
        assert_eq!(dec_no_br.choice, RouteChoice::Local);
    }

    #[test]
    fn nan_inf_garbage_inputs_are_numerically_safe() {
        let model = embedded_model().expect("embedded model");
        let bad_vals = [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            1e30,
            -1e30,
            -10.0,
            0.0,
            1.0,
            5.5,
        ];
        let mut rng = Rng::new(99991);
        for _ in 0..2000 {
            let mut x = [0.0f32; N_FEATURES];
            for v in x.iter_mut() {
                let idx = (rng.next_u64() as usize) % bad_vals.len();
                *v = bad_vals[idx];
            }
            let p = model.predict(&x);
            assert!(p.probs.iter().all(|v| v.is_finite() && *v >= 0.0 && *v <= 1.0));
            let sum: f32 = p.probs.iter().sum();
            assert!((sum - 1.0).abs() < 1e-3, "prob sum = {}", sum);
            assert!(p.epistemic_u.is_finite() && p.epistemic_u >= 0.0 && p.epistemic_u <= 1.0);
            assert!(
                p.binary_epistemic_u.is_finite()
                    && p.binary_epistemic_u >= 0.0
                    && p.binary_epistemic_u <= 1.0
            );
            assert!(p.utility_mean.is_finite() && p.utility_mean >= 0.0 && p.utility_mean <= 1.0);
            assert!(p.utility_std.is_finite() && p.utility_std >= 0.0);
        }
    }

    #[test]
    fn sha256_tamper_and_format_corruption_rejected() {
        assert!(FlowCriticNet::from_bytes(EMBEDDED_MODEL_BYTES).is_ok());

        // Flip 1 bit in payload
        let mut tampered_payload = EMBEDDED_MODEL_BYTES.to_vec();
        tampered_payload[FLC_HEADER_LEN + 123] ^= 0x01;
        assert!(FlowCriticNet::from_bytes(&tampered_payload).is_err());

        // Flip 1 bit in header SHA-256
        let mut tampered_sha = EMBEDDED_MODEL_BYTES.to_vec();
        tampered_sha[50] ^= 0x80;
        assert!(FlowCriticNet::from_bytes(&tampered_sha).is_err());

        // Truncated
        assert!(FlowCriticNet::from_bytes(&EMBEDDED_MODEL_BYTES[..FLC_TOTAL_BYTES - 4]).is_err());

        // Bad magic
        let mut bad_magic = EMBEDDED_MODEL_BYTES.to_vec();
        bad_magic[3] = b'2';
        assert!(FlowCriticNet::from_bytes(&bad_magic).is_err());

        // Wrong version (v1 and v2 rejected by v3 parser)
        for old_ver in [1u32, 2u32] {
            let mut bad_ver = EMBEDDED_MODEL_BYTES.to_vec();
            bad_ver[4..8].copy_from_slice(&old_ver.to_le_bytes());
            assert!(FlowCriticNet::from_bytes(&bad_ver).is_err());
        }

        // Non-finite weight with recomputed valid SHA-256 must STILL be rejected!
        let mut nan_weight = EMBEDDED_MODEL_BYTES.to_vec();
        nan_weight[FLC_HEADER_LEN..FLC_HEADER_LEN + 4].copy_from_slice(&f32::NAN.to_le_bytes());
        let new_sha = sha256_bytes(&nan_weight[FLC_HEADER_LEN..]);
        nan_weight[48..80].copy_from_slice(&new_sha);
        assert!(FlowCriticNet::from_bytes(&nan_weight).is_err());
    }

    #[test]
    fn json_persistence_roundtrip_privacy_ttl_and_size_cap() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202606);
        let t0 = 1_700_050_000.0;
        let secret_host = "private-unique-host-token-98765";

        for i in 0..4 {
            brain.observe_flow(secret_host, make_geo_block_sample(t0 + (i as f64) * 1.2, false));
        }
        for i in 0..4u64 {
            brain.observe_flow(
                secret_host,
                make_healthy_stream_sample(t0 + 6.0 + (i as f64) * 2.0, true, i),
            );
        }

        // Verify JSON contains zero plaintext hostnames
        let json = brain.to_json(t0 + 20.0);
        assert!(!json.contains(secret_host));
        assert!(json.len() <= PERSIST_MAX_BYTES);

        // Atomic save and reload round-trip
        let tmp_dir = std::env::temp_dir().join("qb_autonomous_brain_test");
        let path = tmp_dir.join("autonomous_brain.json");
        let _ = std::fs::remove_file(&path);
        brain.save_to_path(&path, t0 + 20.0).expect("first save");
        // Overwrite existing file atomically
        brain.save_to_path(&path, t0 + 21.0).expect("second save overwrite");

        let restored = AutonomousFlowBrain::load_from_path(&path, 202606, t0 + 22.0)
            .expect("load_from_path");
        assert_eq!(restored.hash_host(secret_host), brain.hash_host(secret_host));
        let s1 = brain.host_summary(secret_host, t0 + 22.0).unwrap();
        let s2 = restored.host_summary(secret_host, t0 + 22.0).unwrap();
        assert!((s1.local_mean - s2.local_mean).abs() < 1e-3);
        assert!((s1.bridge_mean - s2.bridge_mean).abs() < 1e-3);
        assert!((s1.uplift_prob - s2.uplift_prob).abs() < 1e-6);

        // Verify 14-day TTL expiry on reload
        let expired = AutonomousFlowBrain::from_json(&json, 202606, t0 + PERSIST_TTL_S + 3600.0)
            .expect("from_json expired");
        assert!(expired
            .host_summary(secret_host, t0 + PERSIST_TTL_S + 3600.0)
            .is_none());

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn telemetry_ring_enforces_strict_memory_bounds() {
        let mut ring = FlowTelemetryRing::new();
        let mut t = 1000.0;
        for i in 0..1600u64 {
            let client_h = siphash24(1, 2, &(i % 900).to_le_bytes());
            let host_h = siphash24(3, 4, &i.to_le_bytes());
            let s = make_healthy_stream_sample(t, false, i);
            let _ = ring.extract(client_h, host_h, &s);
            t += 0.1;
        }
        assert!(ring.host_len() <= MAX_HOST_ENTRIES);
        assert!(ring.client_len() <= MAX_CLIENT_ENTRIES);
        assert!(ring.pair_len() <= MAX_PAIR_ENTRIES);
    }

    #[test]
    fn telemetry_ring_extracts_exact_16_features() {
        let mut ring = FlowTelemetryRing::new();
        let ch = siphash24(11, 22, b"client-1");
        let hh = siphash24(11, 22, b"host-1");
        let s1 = CompletedFlowSample {
            client_ip_v4: 0x0A00_0001,
            bytes_down: 1000,
            bytes_up: 500,
            active_duration_ms: 200.0,
            tail_idle_ms: 800.0,
            ttfb_ms: 50.0,
            tls_ok: true,
            peer_closed_first: false,
            rst_seen: false,
            route_is_bridge: false,
            now_s: 100.0,
            wan_paused: false,
            sample_weight_scale: 1.0,
            ..Default::default()
        };
        let (f1, b1) = ring.extract(ch, hh, &s1);
        assert_eq!(b1, 0); // first flow -> 0 prior same-arm flows in 3s
        assert!((f1[0] - (1000.0f64).ln_1p() as f32).abs() < 1e-5);
        assert!((f1[1] - (500.0f64).ln_1p() as f32).abs() < 1e-5);
        assert!((f1[2] - ((1016.0f64 / 516.0).ln()) as f32).abs() < 1e-5);
        assert!((f1[3] - (200.0f64).ln_1p() as f32).abs() < 1e-5);
        assert!((f1[4] - (50.0f64).ln_1p() as f32).abs() < 1e-5);
        assert!((f1[5] - (1000.0f64 / 200.0).ln_1p() as f32).abs() < 1e-5);
        assert_eq!(f1[6], 1.0);
        assert_eq!(f1[7], 0.0);
        assert_eq!(f1[8], 0.0);
        assert_eq!(f1[9], 0.0); // first flow -> 0 prior flows
        assert!((f1[10] - f1[0]).abs() < 1e-5); // rolling median of 1
        assert!((f1[11] - 0.8f32).abs() < 1e-5); // idle_tail_ratio = 800 / (200 + 800) = 0.8
        assert_eq!(f1[12], 0.0); // cv = 0 when < 2
        assert!((f1[13] - 60001.0f32.ln()).abs() < 1e-5); // first flow dt sentinel
        assert_eq!(f1[14], 0.0); // no prior client flows
        assert_eq!(f1[15], 0.0);

        let s2 = CompletedFlowSample {
            bytes_down: 4000,
            bytes_up: 500,
            active_duration_ms: 400.0,
            tail_idle_ms: 0.0,
            ttfb_ms: 60.0,
            route_is_bridge: true,
            now_s: 102.0,
            ..s1
        };
        let (f2, b2) = ring.extract(ch, hh, &s2);
        let l1 = (1000.0f64).ln_1p();
        let l2 = (4000.0f64).ln_1p();
        assert_eq!(b2, 0); // opposite arm (Bridge) -> 0 prior Bridge flows in 3s
        assert!((f2[9] - (1.0f64).ln_1p() as f32).abs() < 1e-5); // 1 prior flow in 15s
        assert!((f2[10] - (0.5 * (l1 + l2)) as f32).abs() < 1e-5); // median of 2
        assert_eq!(f2[11], 0.0); // idle_tail_ratio = 0 / 400 = 0.0
        assert!(f2[12] > 0.0); // non-zero CV over 2 distinct sizes
        assert!((f2[13] - (2000.0f64).ln_1p() as f32).abs() < 1e-5); // dt = 2000 ms
        assert_eq!(f2[14], 0.0); // prior flow was local (0/1)
        assert_eq!(f2[15], 1.0); // current flow is bridge

        let s3 = CompletedFlowSample {
            bytes_down: 2000,
            active_duration_ms: 100.0,
            tail_idle_ms: 900.0,
            route_is_bridge: false,
            now_s: 102.5,
            ..s1
        };
        let (f3, b3) = ring.extract(ch, hh, &s3);
        assert_eq!(b3, 1); // s1 (Local at 100.0s) is within 3s of 102.5s
        assert!((f3[9] - (2.0f64).ln_1p() as f32).abs() < 1e-5); // 2 prior flows in 15s
        assert!((f3[11] - 0.9f32).abs() < 1e-5); // 900 / (100 + 900)
        assert!((f3[14] - 0.5).abs() < 1e-5); // 1 bridge of 2 prior flows

        let s4_in = CompletedFlowSample {
            bytes_down: 2000,
            route_is_bridge: false,
            now_s: 105.499,
            ..s1
        };
        let (_f4_in, b4_in) = ring.extract(ch, hh, &s4_in);
        assert_eq!(b4_in, 1); // 2.999s past s3 (102.5s) -> still inside burst window

        let s4 = CompletedFlowSample {
            bytes_down: 2000,
            route_is_bridge: false,
            now_s: 108.499,
            ..s1
        };
        let (_f4, b4) = ring.extract(ch, hh, &s4);
        assert_eq!(b4, 0); // exact 3.0s edge past s4_in (105.499s) -> expired matching rl_sim.py (<=)

        let s5 = CompletedFlowSample {
            bytes_down: 2000,
            route_is_bridge: false,
            now_s: 111.500,
            ..s1
        };
        let (_f5, b5) = ring.extract(ch, hh, &s5);
        assert_eq!(b5, 0); // > 3.0s past s4 (108.499s) -> burst window expired
    }

    #[test]
    fn telemetry_snapshot_ring_preserves_privacy_and_cap() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202607);
        let secret_host = "super-secret-host-name-xyz";
        let t0 = 1_700_070_000.0;

        for i in 0..320u64 {
            let s = make_healthy_stream_sample(t0 + (i as f64) * 0.5, i % 5 == 0, i);
            brain.observe_flow(secret_host, s);
        }

        assert_eq!(brain.telemetry_buffer_len(), MAX_TELEMETRY_SNAPSHOTS);
        let stats = brain.stats_snapshot(t0 + 200.0);
        assert_eq!(stats.telemetry_buffer_len, MAX_TELEMETRY_SNAPSHOTS);

        assert!(brain.recent_telemetry(0).is_empty());
        let last_10 = brain.recent_telemetry(10);
        assert_eq!(last_10.len(), 10);
        let all = brain.recent_telemetry(1000);
        assert_eq!(all.len(), MAX_TELEMETRY_SNAPSHOTS);

        // Newest snapshot corresponds to iteration 319 (t0 + 159.5).
        let expected_hash = brain.hash_host(secret_host);
        assert_eq!(last_10.last().unwrap().host_hash, expected_hash);
        assert!((last_10.last().unwrap().now_s - (t0 + 319.0 * 0.5)).abs() < 1e-6);
        assert!((all.first().unwrap().now_s - (t0 + 64.0 * 0.5)).abs() < 1e-6);

        // Verify JSON serialization of telemetry snapshots leaks zero plaintext domains or IP strings.
        let serialized = serde_json::to_string(&last_10).expect("serialize telemetry");
        assert!(!serialized.contains(secret_host));
        assert!(!serialized.contains("192.168.1.10"));
    }

    #[test]
    fn rl_100_seeds_hard_rst_block_fast_transition() {
        let n_seeds = 100usize;
        let total_steps = 30usize;
        let mut total_flows_to_bridge = 0.0f64;
        let mut total_post_lock_bridge = 0.0f64;
        let mut min_first_rst_weight = f64::INFINITY;

        for seed in 0..n_seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 500_000 + seed as u64);
            assert!(brain.model_loaded());
            let host = "svc-hard-rst-block";
            let mut t = 1_700_080_000.0;

            let mut routes = Vec::with_capacity(total_steps);
            let mut saw_first_rst = false;
            for step in 0..total_steps {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                routes.push(is_br);
                let sample = if is_br {
                    make_healthy_stream_sample(t, true, step as u64)
                } else {
                    make_hard_rst_block_sample(t, false)
                };
                let rep = brain.observe_flow(host, sample);
                assert!(rep.updated_posterior);
                if !is_br && !saw_first_rst {
                    saw_first_rst = true;
                    if rep.evidence_weight < min_first_rst_weight {
                        min_first_rst_weight = rep.evidence_weight;
                    }
                    assert!(
                        rep.evidence_weight >= 1.4,
                        "seed {} first 0B RST block evidence_weight must be >= 1.4, got {:.3} (u={:.3}, u_std={:.4}, bin_epi={:.4}, probs={:?})",
                        seed,
                        rep.evidence_weight,
                        rep.prediction.utility_mean,
                        rep.prediction.utility_std,
                        rep.prediction.binary_epistemic_u,
                        rep.prediction.probs
                    );
                }
                t += if is_br { 3.5 } else { 1.5 };
            }

            let first_bridge = routes
                .iter()
                .position(|&is_br| is_br)
                .map(|i| i + 1)
                .unwrap_or(total_steps + 1);
            total_flows_to_bridge += first_bridge as f64;

            let post_start = first_bridge.min(total_steps - 1);
            let post_slice = &routes[post_start..];
            let post_ratio = if post_slice.is_empty() {
                0.0
            } else {
                (post_slice.iter().filter(|&&b| b).count() as f64) / (post_slice.len() as f64)
            };
            total_post_lock_bridge += post_ratio;
        }

        let mean_flows_to_bridge = total_flows_to_bridge / (n_seeds as f64);
        let mean_post_lock_bridge = total_post_lock_bridge / (n_seeds as f64);
        assert!(
            min_first_rst_weight >= 1.4,
            "min first RST evidence_weight must be >= 1.4, got {:.3}",
            min_first_rst_weight
        );
        assert!(
            mean_flows_to_bridge <= 5.0,
            "100-seed hard RST mean flows to first Bridge must be <= 5.0, got {:.2}",
            mean_flows_to_bridge
        );
        assert!(
            mean_post_lock_bridge >= 0.98,
            "100-seed hard RST post-lock Bridge rate must be >= 98%, got {:.2}%",
            mean_post_lock_bridge * 100.0
        );
    }

    #[test]
    fn rl_mixed_client_healthy_api_204_and_slow_api_stay_local() {
        type MixedScenario = (&'static str, f64, fn(u32, f64, bool, u64) -> CompletedFlowSample);
        let scenarios: [MixedScenario; 3] = [
            ("healthy_1_5kb_api", 1.2, |client_ip, now_s, br, idx| {
                let hop_ms = if br { 45.0 } else { 0.0 };
                CompletedFlowSample {
                    client_ip_v4: client_ip,
                    bytes_down: 1_500 + (idx % 5) * 80,
                    bytes_up: 520 + (idx % 4) * 35,
                    active_duration_ms: 85.0 + ((idx % 4) as f32) * 12.0 + hop_ms,
                    tail_idle_ms: 0.0,
                    ttfb_ms: 42.0 + ((idx % 3) as f32) * 8.0 + hop_ms,
                    tls_ok: true,
                    peer_closed_first: false,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
            ("beacon_300b_204", 1.5, |client_ip, now_s, br, idx| {
                let hop_ms = if br { 45.0 } else { 0.0 };
                CompletedFlowSample {
                    client_ip_v4: client_ip,
                    bytes_down: 300 + (idx % 4) * 20,
                    bytes_up: 380 + (idx % 4) * 25,
                    active_duration_ms: 48.0 + ((idx % 4) as f32) * 8.0 + hop_ms,
                    tail_idle_ms: 0.0,
                    ttfb_ms: 36.0 + ((idx % 3) as f32) * 6.0 + hop_ms,
                    tls_ok: true,
                    peer_closed_first: false,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
            ("slow_600ms_ttfb_2kb_api", 1.8, |client_ip, now_s, br, idx| {
                let hop_ms = if br { 45.0 } else { 0.0 };
                CompletedFlowSample {
                    client_ip_v4: client_ip,
                    bytes_down: 2_048 + (idx % 5) * 120,
                    bytes_up: 640 + (idx % 4) * 40,
                    active_duration_ms: 660.0 + ((idx % 4) as f32) * 35.0 + hop_ms,
                    tail_idle_ms: 0.0,
                    ttfb_ms: 600.0 + ((idx % 3) as f32) * 25.0 + hop_ms,
                    tls_ok: true,
                    peer_closed_first: false,
                    rst_seen: false,
                    route_is_bridge: br,
                    now_s,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    ..Default::default()
                }
            }),
        ];

        let seeds_per_scenario = 30usize;
        let flows_per_seed = 25usize;
        let shared_client_ip = 0xC0A8_0130;
        let host_a = "svc-mixed-active-bridge-a";

        for (sc_idx, (name, dt_s, builder)) in scenarios.iter().enumerate() {
            let mut local_total = 0usize;
            let total_flows = seeds_per_scenario * flows_per_seed;
            let mut min_client_br_ratio = f32::INFINITY;

            for seed in 0..seeds_per_scenario {
                let mut brain = AutonomousFlowBrain::with_embedded_and_salt(
                    test_salt(),
                    550_000 + (sc_idx * 1000 + seed) as u64,
                );
                assert!(brain.model_loaded());
                let host_b = format!("svc-mixed-host-b-{}", sc_idx);
                let mut t = 1_700_085_000.0;

                // Active Bridge session on Host A from the same client IP.
                for k in 0..5u64 {
                    let mut bg = make_healthy_stream_sample(t, true, k);
                    bg.client_ip_v4 = shared_client_ip;
                    brain.observe_flow(host_a, bg);
                    t += 0.35;
                }

                for step in 0..flows_per_seed {
                    // Interleave ongoing Host A Bridge activity so recent_client_bridge_ratio stays > 0.
                    if step % 2 == 1 {
                        let mut bg = make_healthy_stream_sample(t, true, 100 + step as u64);
                        bg.client_ip_v4 = shared_client_ip;
                        brain.observe_flow(host_a, bg);
                        t += 0.25;
                    }
                    let dec = brain.select_route(&host_b, t, true, false);
                    let is_br = dec.choice == RouteChoice::Bridge;
                    if !is_br {
                        local_total += 1;
                    }
                    let rep = brain.observe_flow(&host_b, builder(shared_client_ip, t, is_br, step as u64));
                    if rep.features[14] < min_client_br_ratio {
                        min_client_br_ratio = rep.features[14];
                    }
                    t += *dt_s;
                }
            }

            assert!(
                min_client_br_ratio > 0.0,
                "mixed-client scenario '{}' must have recent_client_bridge_ratio > 0 on Host B",
                name
            );
            let local_rate = (local_total as f64) / (total_flows as f64);
            assert!(
                local_rate >= 0.96,
                "mixed-client scenario '{}' must stay >= 96% Local, got {:.2}% ({}/{})",
                name,
                local_rate * 100.0,
                local_total,
                total_flows
            );
        }
    }

    #[test]
    fn rl_100_seeds_natural_periodic_decay_recovery() {
        let n_seeds = 100usize;
        let mut sum_blocked_bridge = 0.0f64;
        let mut sum_post_recovery_local = 0.0f64;
        let mut total_decay_reprobes = 0u64;

        for seed in 0..n_seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 600_000 + seed as u64);
            assert!(brain.model_loaded());
            let host = "svc-natural-periodic-decay";
            let mut t = 1_700_090_000.0;

            // Phase 1: Natural closed-loop lock onto Bridge while Local is blocked (zero forced updates).
            for step in 0..18u64 {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                let sample = if is_br {
                    make_healthy_stream_sample(t, true, step)
                } else {
                    make_geo_block_sample(t, false)
                };
                brain.observe_flow(host, sample);
                t += 3.5;
            }

            // Phase 2: Periodic visits every 6h up to +60h while STILL blocked.
            // TS chooses every route itself (zero forced Bridge updates).
            let mut blocked_bridge_hits = 0usize;
            for visit in 0..10u64 {
                t += 6.0 * 3600.0;
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if is_br {
                    blocked_bridge_hits += 1;
                    brain.observe_flow(host, make_healthy_stream_sample(t, true, 100 + visit));
                } else {
                    brain.observe_flow(host, make_geo_block_sample(t, false));
                }
            }
            sum_blocked_bridge += (blocked_bridge_hits as f64) / 10.0;

            // Phase 3: Block lifts at +60h. Continue honest periodic visits (every 6h) over the
            // next 35 flows with zero forced updates and measure natural Local recovery.
            let mut post_recovery_local_hits = 0usize;
            for step in 0..35u64 {
                t += 6.0 * 3600.0;
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if !is_br {
                    post_recovery_local_hits += 1;
                }
                brain.observe_flow(host, make_healthy_stream_sample(t, is_br, 200 + step));
            }
            sum_post_recovery_local += (post_recovery_local_hits as f64) / 35.0;
            total_decay_reprobes += brain.stats_snapshot(t).decay_reprobes;
        }

        let mean_blocked_bridge = sum_blocked_bridge / (n_seeds as f64);
        let mean_post_recovery_local = sum_post_recovery_local / (n_seeds as f64);
        assert!(
            mean_blocked_bridge >= 0.80,
            "100-seed periodic blocked visits must stay >= 80% Bridge, got {:.2}%",
            mean_blocked_bridge * 100.0
        );
        assert!(
            mean_post_recovery_local >= 0.80,
            "100-seed natural periodic decay recovery must reach >= 80% Local over next 35 flows, got {:.2}%",
            mean_post_recovery_local * 100.0
        );
        assert!(
            total_decay_reprobes > 0,
            "expected natural periodic exponential decay to trigger decay_reprobes > 0"
        );
    }

    #[test]
    fn mc_bridge_preference_accuracy_and_snapshot_speed() {
        // 1. Accuracy vs 4096-draw MC reference across a broad grid of tempered Beta shapes.
        let grid: [(f64, f64, f64, f64); 14] = [
            (LOCAL_ALPHA0, LOCAL_BETA0, BRIDGE_ALPHA0, BRIDGE_BETA0),
            (1.5, 2.0, 0.6, 0.9),
            (1.5, 5.0, 4.0, 1.0),
            (4.0, 4.0, 5.0, 3.0),
            (10.0, 10.0, 13.0, 7.0),
            (10.0, 10.0, 11.0, 9.0),
            (2.0, 6.0, 3.0, 5.0),
            (0.4, 0.2, 0.4, 0.2),
            (0.16, 0.16, 0.16, 0.16),
            (0.6, 0.1, 0.8, 0.1),
            (20.0, 2.0, 20.0, 2.0),
            (100.0, 10.0, 100.0, 10.0),
            (40.0, 6.0, 50.0, 3.0),
            (0.2, 8.0, 0.2, 2.0),
        ];

        let mut rng = Rng::new(0xDEAD_BEEF_1234_5678);
        let inv_t = 1.0 / TS_POSTERIOR_TEMP;
        let mut max_err = 0.0f64;
        for (idx, &(a_loc, b_loc, a_br, b_br)) in grid.iter().enumerate() {
            let got = mc_bridge_preference(idx as u64, a_loc, b_loc, a_br, b_br);
            let al = (a_loc * inv_t).max(1e-3);
            let bl = (b_loc * inv_t).max(1e-3);
            let ab = (a_br * inv_t).max(1e-3);
            let bb = (b_br * inv_t).max(1e-3);
            let mut wins = 0usize;
            const REF_DRAWS: usize = 4096;
            for _ in 0..REF_DRAWS {
                let tl = rng.beta(al, bl);
                let tb = rng.beta(ab, bb);
                if tb - BRIDGE_COST > tl {
                    wins += 1;
                }
            }
            let ref_p = (wins as f64) / (REF_DRAWS as f64);
            let err = (got - ref_p).abs();
            if err > max_err {
                max_err = err;
            }
            assert!(
                err <= 0.025,
                "shape #{} ({}, {}) vs ({}, {}): quad={:.4} vs ref4096={:.4} (err={:.4})",
                idx,
                a_loc,
                b_loc,
                a_br,
                b_br,
                got,
                ref_p,
                err
            );
        }
        assert!(max_err <= 0.025, "max_err = {:.4}", max_err);

        // 2. Latency: stats_snapshot() over 1024 mixed hosts completes well under 5 ms.
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_001);
        let t0 = 1_700_100_000.0;
        for i in 0..MAX_BRAIN_HOSTS {
            let host_hash = brain.hash_host(&format!("perf-host-{}", i));
            let mut st = HostBanditState::new(t0);
            if i % 32 == 0 {
                // Ambiguous overlap band
                st.local.s = 2.0;
                st.local.f = 4.0;
                st.bridge.s = 2.5;
                st.bridge.f = 2.5;
                st.local_obs = 4;
                st.bridge_obs = 3;
            } else if i % 10 == 0 {
                // Confirmed Bridge
                st.local.f = 12.0;
                st.bridge.s = 20.0;
                st.local_obs = 6;
                st.bridge_obs = 10;
                st.last_preferred = RouteChoice::Bridge;
                st.bridge_uplift_confirmed = true;
            } else {
                // Confirmed healthy Local
                st.local.s = 18.0;
                st.local_obs = 10;
            }
            brain.hosts.insert(host_hash, st);
        }
        assert_eq!(brain.hosts.len(), MAX_BRAIN_HOSTS);
        let t_snap = Instant::now();
        let snap = brain.stats_snapshot(t0 + 10.0);
        let elapsed_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(snap.tracked_hosts, MAX_BRAIN_HOSTS);
        assert!(snap.active_bridged_hosts > 0);
        assert!(
            elapsed_ms < 5.0,
            "stats_snapshot() over 1024 mixed hosts took {:.2} ms (limit < 5.0 ms)",
            elapsed_ms
        );
    }

    #[test]
    fn mc_bridge_preference_symmetric_quadrature_exact_cases_grid_and_2048_speed() {
        // High-precision reference integral via exact quantile-space midpoint quadrature:
        // P(B_br - c > B_loc) = E_{U~Uniform(0,1)}[F_loc(F_br^{-1}(U) - c)] or exact
        // 512-point composite midpoint in transformed singularity-free space.
        fn reference_bridge_pref(a_loc: f64, b_loc: f64, a_br: f64, b_br: f64) -> f64 {
            let inv_t = 1.0 / TS_POSTERIOR_TEMP;
            let al = (a_loc * inv_t).max(1e-3);
            let bl = (b_loc * inv_t).max(1e-3);
            let ab = (a_br * inv_t).max(1e-3);
            let bb = (b_br * inv_t).max(1e-3);
            let ln_b_loc = ln_gamma(al) + ln_gamma(bl) - ln_gamma(al + bl);
            let ln_b_br = ln_gamma(ab) + ln_gamma(bb) - ln_gamma(ab + bb);
            let mu_loc = al / (al + bl);
            let sd_loc = ((al * bl) / ((al + bl).powi(2) * (al + bl + 1.0))).sqrt();
            let mu_br = ab / (ab + bb);
            let sd_br = ((ab * bb) / ((ab + bb).powi(2) * (ab + bb + 1.0))).sqrt();
            const N: usize = 1024;
            let mut sum = 0.0;
            if sd_br <= sd_loc {
                if bb < 1.0 {
                    let span = 1.0 - BRIDGE_COST;
                    let ln_span = span.ln();
                    let ln_c = bb * ln_span - bb.ln() - ln_b_br;
                    let step = 1.0 / (N as f64);
                    for i in 0..N {
                        let w = (i as f64 + 0.5) * step;
                        let ln_u = ln_span + w.ln() / bb;
                        let u = if ln_u > -700.0 { ln_u.exp() } else { 0.0 };
                        let y = (1.0 - BRIDGE_COST) - u;
                        if y <= 0.0 {
                            continue;
                        }
                        let cdf = regularized_incomplete_beta_with_ln_b(y, al, bl, ln_b_loc);
                        let ln_v = ln_c + (ab - 1.0) * (-u).ln_1p();
                        if ln_v > -700.0 {
                            sum += step * ln_v.exp() * cdf;
                        }
                    }
                } else {
                    let lo = if ab >= 1.0 {
                        BRIDGE_COST.max(mu_br - 10.0 * sd_br)
                    } else {
                        BRIDGE_COST
                    };
                    let hi = 1.0_f64.min(mu_br + 10.0 * sd_br);
                    if hi <= lo {
                        return 0.0;
                    }
                    let step = (hi - lo) / (N as f64);
                    for i in 0..N {
                        let x = lo + (i as f64 + 0.5) * step;
                        if x <= BRIDGE_COST || x >= 1.0 {
                            continue;
                        }
                        let cdf = regularized_incomplete_beta_with_ln_b(
                            x - BRIDGE_COST,
                            al,
                            bl,
                            ln_b_loc,
                        );
                        let ln_pdf = (ab - 1.0) * x.ln() + (bb - 1.0) * (1.0 - x).ln() - ln_b_br;
                        if ln_pdf > -700.0 {
                            sum += step * ln_pdf.exp() * cdf;
                        }
                    }
                }
            } else if al < 1.0 {
                let span = 1.0 - BRIDGE_COST;
                let ln_span = span.ln();
                let ln_c = al * ln_span - al.ln() - ln_b_loc;
                let step = 1.0 / (N as f64);
                for i in 0..N {
                    let w = (i as f64 + 0.5) * step;
                    let ln_y = ln_span + w.ln() / al;
                    let y = if ln_y > -700.0 { ln_y.exp() } else { 0.0 };
                    let x = y + BRIDGE_COST;
                    if x >= 1.0 {
                        continue;
                    }
                    let sf = regularized_incomplete_beta_with_ln_b(1.0 - x, bb, ab, ln_b_br);
                    let ln_v = ln_c + (bl - 1.0) * (-y).ln_1p();
                    if ln_v > -700.0 {
                        sum += step * ln_v.exp() * sf;
                    }
                }
            } else {
                let max_y = 1.0 - BRIDGE_COST;
                let lo = 0.0_f64.max(mu_loc - 10.0 * sd_loc);
                let hi = if bl >= 1.0 {
                    max_y.min(mu_loc + 10.0 * sd_loc)
                } else {
                    max_y
                };
                if hi <= lo {
                    return 0.0;
                }
                let step = (hi - lo) / (N as f64);
                for i in 0..N {
                    let y = lo + (i as f64 + 0.5) * step;
                    if y <= 0.0 || y >= max_y {
                        continue;
                    }
                    let sf =
                        regularized_incomplete_beta_with_ln_b(1.0 - (y + BRIDGE_COST), bb, ab, ln_b_br);
                    let ln_pdf = (al - 1.0) * y.ln() + (bl - 1.0) * (1.0 - y).ln() - ln_b_loc;
                    if ln_pdf > -700.0 {
                        sum += step * ln_pdf.exp() * sf;
                    }
                }
            }
            sum.clamp(0.0, 1.0)
        }

        // 1. Exact failing cases from Round 2 adversarial audit (ALL must be within < 1e-3!)
        let r2_cases: [(f64, f64, f64, f64, f64); 3] = [
            (235.98, 135.84, 2.92, 1.13, 0.27691),
            (250.0, 250.0, 3.6, 1.5, 0.74203),
            (1.5, 1.5, 0.6, 0.01, 0.98580),
        ];
        for &(al, bl, ab, bb, expected_ref) in &r2_cases {
            let got = mc_bridge_preference(0, al, bl, ab, bb);
            let ref_hi = reference_bridge_pref(al, bl, ab, bb);
            assert!(
                got.is_finite() && (0.0..=1.0).contains(&got),
                "non-finite output {} for ({}, {}) vs ({}, {})",
                got,
                al,
                bl,
                ab,
                bb
            );
            assert!(
                (got - expected_ref).abs() < 1e-3,
                "Round 2 case ({}, {}) vs ({}, {}): got={:.6}, expected={:.5}, ref512={:.6}",
                al,
                bl,
                ab,
                bb,
                got,
                expected_ref,
                ref_hi
            );
            assert!(
                (got - ref_hi).abs() < 1e-3,
                "Round 2 case ({}, {}) vs ({}, {}): got={:.6} vs ref512={:.6}",
                al,
                bl,
                ab,
                bb,
                got,
                ref_hi
            );
            assert_eq!(
                is_bridge_preferred(0, al, bl, ab, bb),
                got > 0.5,
                "is_bridge_preferred disagreed with mc_bridge_preference on ({}, {}) vs ({}, {})",
                al,
                bl,
                ab,
                bb
            );
        }

        // 2. Full grid of extreme (a, b) in [0.05..100.0] + boundary cases:
        //    max_abs_err < 5e-3, zero NaN/Inf, zero sign/threshold flips.
        let vals = [0.05, 0.2, 0.6, 1.5, 12.0, 100.0];
        let mut max_err = 0.0f64;
        for &al in &vals {
            for &bl in &vals {
                for &ab in &vals {
                    for &bb in &vals {
                        let got = mc_bridge_preference(0, al, bl, ab, bb);
                        assert!(
                            got.is_finite() && (0.0..=1.0).contains(&got),
                            "NaN/Inf/OOB for ({}, {}) vs ({}, {}): {}",
                            al,
                            bl,
                            ab,
                            bb,
                            got
                        );
                        let pref = is_bridge_preferred(0, al, bl, ab, bb);
                        assert_eq!(
                            pref,
                            got > 0.5,
                            "threshold flip for ({}, {}) vs ({}, {}): got={:.6}, pref={}",
                            al,
                            bl,
                            ab,
                            bb,
                            got,
                            pref
                        );
                        let ref_p = reference_bridge_pref(al, bl, ab, bb);
                        let err = (got - ref_p).abs();
                        if err > max_err {
                            max_err = err;
                        }
                        assert!(
                            err < 5e-3,
                            "grid error {:.5} >= 5e-3 for ({}, {}) vs ({}, {}): got={:.6} ref={:.6}",
                            err,
                            al,
                            bl,
                            ab,
                            bb,
                            got,
                            ref_p
                        );
                    }
                }
            }
        }
        assert!(max_err < 5e-3, "max grid abs err = {:.6}", max_err);

        // 3. stats_snapshot() over 2,048 mixed hosts must complete in < 5 ms.
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_099);
        let t0 = 1_700_105_000.0;
        const N_PERF_HOSTS: usize = 2048;
        for i in 0..N_PERF_HOSTS {
            let host_hash = brain.hash_host(&format!("perf2048-host-{}", i));
            let mut st = HostBanditState::new(t0);
            if i % 64 == 0 {
                // Ambiguous overlap band (~32 hosts)
                st.local.s = 2.0;
                st.local.f = 4.0;
                st.bridge.s = 2.5;
                st.bridge.f = 2.5;
                st.local_obs = 4;
                st.bridge_obs = 3;
            } else if i % 10 == 0 {
                // Confirmed Bridge
                st.local.f = 12.0;
                st.bridge.s = 20.0;
                st.local_obs = 6;
                st.bridge_obs = 10;
                st.last_preferred = RouteChoice::Bridge;
                st.bridge_uplift_confirmed = true;
            } else {
                // Confirmed healthy Local
                st.local.s = 18.0;
                st.local_obs = 10;
            }
            brain.hosts.insert(host_hash, st);
        }
        assert_eq!(brain.hosts.len(), N_PERF_HOSTS);
        let t_snap = Instant::now();
        let snap = brain.stats_snapshot(t0 + 10.0);
        let elapsed_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(snap.tracked_hosts, N_PERF_HOSTS);
        assert!(snap.active_bridged_hosts > 0);
        assert!(
            elapsed_ms < 5.0,
            "stats_snapshot() over 2048 mixed hosts took {:.2} ms (limit < 5.0 ms)",
            elapsed_ms
        );
    }

    #[test]
    fn burst_boundary_exact_3s_and_multi_client_lan_damping() {
        // 1. Exact dt == 3.0s boundary must NOT damp (matching rl_sim.py (<=)).
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_002);
        let host = "svc-burst-boundary";
        let t0 = 1_700_110_000.0;
        let r1 = brain.observe_flow(host, make_healthy_stream_sample(t0, false, 0));
        let r2 = brain.observe_flow(host, make_healthy_stream_sample(t0 + 3.0, false, 0));
        let ratio_3s = r2.evidence_weight / r1.evidence_weight;
        assert!(
            (ratio_3s - 1.0).abs() < 0.08,
            "dt == 3.0s must not burst-damp (w2/w1 ~= 1.0), got {:.4} (w1={:.4}, w2={:.4})",
            ratio_3s,
            r1.evidence_weight,
            r2.evidence_weight
        );

        // Inside 3.0s window (dt == 2.5s) MUST damp by 1/sqrt(2).
        let r3 = brain.observe_flow(host, make_healthy_stream_sample(t0 + 5.5, false, 0));
        assert!(
            r3.evidence_weight < r2.evidence_weight * 0.80,
            "dt == 2.5s must damp by ~1/sqrt(2): w3={:.4} vs w2={:.4}",
            r3.evidence_weight,
            r2.evidence_weight
        );

        // 2. 5 simultaneous LAN clients hitting the same host must damp identically to 1 client.
        let mut brain_single = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_003);
        let mut brain_multi = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_003);
        let h_lan = "svc-lan-burst-parity";
        let mut single_sum_f = 0.0f64;
        let mut multi_sum_f = 0.0f64;
        for i in 0..5u32 {
            let mut s_one = make_hard_rst_block_sample(t0 + (i as f64) * 0.1, false);
            s_one.client_ip_v4 = 0xC0A8_010A;
            let rep_one = brain_single.observe_flow(h_lan, s_one);
            single_sum_f += rep_one.evidence_weight;

            let mut s_many = make_hard_rst_block_sample(t0 + (i as f64) * 0.1, false);
            s_many.client_ip_v4 = 0xC0A8_010A + i;
            let rep_many = brain_multi.observe_flow(h_lan, s_many);
            multi_sum_f += rep_many.evidence_weight;
        }
        // Per-host burst damping ensures 5 clients do not bypass the 1/sqrt(1+n) weight decay.
        assert!(
            (multi_sum_f - single_sum_f).abs() / single_sum_f.max(1e-6) < 0.15,
            "5-client LAN burst total weight ({:.3}) must match single-client per-host burst weight ({:.3})",
            multi_sum_f,
            single_sum_f
        );
        // Verify strict monotonic damping across the 5 distinct client IPs.
        let mut brain_mono = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_004);
        let mut ws = Vec::new();
        for i in 0..5u32 {
            let mut s = make_hard_rst_block_sample(t0 + (i as f64) * 0.05, false);
            s.client_ip_v4 = 0xC0A8_0110 + i;
            ws.push(brain_mono.observe_flow(h_lan, s).evidence_weight);
        }
        for k in 1..ws.len() {
            assert!(
                ws[k] < ws[k - 1],
                "multi-client LAN burst weights must strictly decrease: {:?}",
                ws
            );
        }
    }

    #[test]
    fn rollbacks_to_local_and_bridge_uplift_confirmed_invariants() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_005);
        let host = "svc-rollback-accounting";
        let mut t = 1_700_120_000.0;

        // Healthy Local host gets 1 failed exploratory Bridge probe (br_obs == 1) while never
        // preferring or confirming Bridge: rollbacks_to_local must stay 0!
        for i in 0..3u64 {
            brain.observe_flow(host, make_healthy_stream_sample(t, false, i));
            t += 4.0;
        }
        brain.observe_flow(host, make_geo_block_sample(t, true));
        t += 4.0;
        let st1 = brain.stats_snapshot(t);
        assert_eq!(st1.uplift_confirmed, 0);
        assert_eq!(
            st1.rollbacks_to_local, 0,
            "unconfirmed exploratory Bridge probe (br_obs == 1) must NOT increment rollbacks_to_local"
        );

        // Now confirm Bridge uplift on a second host, then make Bridge fail -> must roll back cleanly.
        let host2 = "svc-confirmed-then-rollback";
        for _ in 0..4 {
            brain.observe_flow(host2, make_geo_block_sample(t, false));
            t += 4.0;
        }
        for i in 0..6u64 {
            brain.observe_flow(host2, make_healthy_stream_sample(t, true, i));
            t += 4.0;
        }
        let h2 = brain.hash_host(host2);
        assert_eq!(brain.stats_snapshot(t).uplift_confirmed, 1);
        assert!(brain.hosts.get(&h2).unwrap().bridge_uplift_confirmed);

        // Bridge degrades severely while Local is now healthy -> transitions back to Local.
        for i in 0..10u64 {
            brain.observe_flow(host2, make_hard_rst_block_sample(t, true));
            t += 4.0;
            brain.observe_flow(host2, make_healthy_stream_sample(t, false, i));
            t += 4.0;
        }
        let st2 = brain.stats_snapshot(t);
        assert!(st2.rollbacks_to_local >= 1);
        let entry = brain.hosts.get(&h2).unwrap();
        assert_eq!(entry.last_preferred, RouteChoice::Local);
        assert!(!entry.bridge_uplift_confirmed);
    }

    #[test]
    fn eviction_prioritizes_non_bridged_and_reconciles_after_60h_decay() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 700_006);
        let t0 = 1_700_130_000.0;
        let bridged_host = "svc-protected-bridged";
        let bridged_hash = brain.hash_host(bridged_host);

        // Confirm Bridge on `bridged_host` at t0.
        let mut t = t0;
        for _ in 0..5 {
            brain.observe_flow(bridged_host, make_geo_block_sample(t, false));
            t += 4.0;
        }
        for i in 0..8u64 {
            brain.observe_flow(bridged_host, make_healthy_stream_sample(t, true, i));
            t += 4.0;
        }
        assert!(brain.active_bridged_host_hashes(t).contains(&bridged_hash));

        // Flood with MAX_BRAIN_HOSTS + 200 distinct Local-only hosts with newer timestamps.
        for i in 0..(MAX_BRAIN_HOSTS + 200) {
            t += 1.0;
            let h = format!("svc-local-churn-{}", i);
            brain.observe_flow(&h, make_healthy_stream_sample(t, false, i as u64));
        }

        assert!(brain.hosts.len() <= MAX_BRAIN_HOSTS);
        assert!(
            brain.hosts.contains_key(&bridged_hash),
            "eviction must prioritize non-bridged hosts so active bridged hosts survive churn"
        );
        assert!(
            brain.reconcile_bridged_host_hashes(&[bridged_hash], t).is_empty(),
            "freshly bridged host must not be flagged for demotion before decay"
        );

        // Advance clock by +60h idle decay -> reconcile must flag host for demotion.
        let t_later = t + 60.0 * 3600.0;
        let demoted = brain.reconcile_bridged_host_hashes(&[bridged_hash], t_later);
        assert_eq!(
            demoted,
            vec![bridged_hash],
            "reconcile must flag decayed host after +60h idle"
        );
        assert!(
            !brain.hosts.get(&bridged_hash).unwrap().bridge_uplift_confirmed,
            "reconcile must clear bridge_uplift_confirmed on demotion"
        );

        // Missing/evicted host hash must also be flagged for demotion.
        let missing_hash = brain.hash_host("never-seen-orphan");
        assert_eq!(
            brain.reconcile_bridged_host_hashes(&[missing_hash], t_later),
            vec![missing_hash]
        );
    }

    #[test]
    fn dead_origin_bridge_timeout_rolls_back_to_local() {
        // Dead origin: Local hits 5s connect timeout, EU Bridge hits 8s TCP_BRIDGE timeout.
        // Recording target-side Bridge timeout on Bridge arm must roll back to <= 10% Bridge on flows 11..30.
        let n_seeds = 40usize;
        let mut sum_br_11_30 = 0.0f64;

        for seed in 0..n_seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 710_000 + seed as u64);
            let host = "dead-origin-timeout.test";
            let mut t = 1_700_140_000.0;
            let mut br_11_30 = 0usize;

            for step in 0..30usize {
                let dec = brain.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if is_br && step >= 10 {
                    br_11_30 += 1;
                }
                let sample = CompletedFlowSample {
                    client_ip_v4: 0xC0A8_010A,
                    bytes_down: 0,
                    bytes_up: 517,
                    active_duration_ms: if is_br { 8_000.0 } else { 5_000.0 },
                    tail_idle_ms: 0.0,
                    ttfb_ms: if is_br { 8_000.0 } else { 5_000.0 },
                    tls_ok: false,
                    peer_closed_first: false,
                    rst_seen: false,
                    route_is_bridge: is_br,
                    now_s: t,
                    wan_paused: false,
                    sample_weight_scale: 1.0,
                    termination: FlowTermination::UpstreamTimeout,
                    protocol_block_confirmed: false,
                };
                brain.observe_flow(host, sample);
                t += if is_br { 9.0 } else { 6.0 };
            }
            sum_br_11_30 += (br_11_30 as f64) / 20.0;
        }

        let mean_br_11_30 = sum_br_11_30 / (n_seeds as f64);
        assert!(
            mean_br_11_30 <= 0.10,
            "dead origin Bridge rate on flows 11..30 must be <= 10%, got {:.2}%",
            mean_br_11_30 * 100.0
        );
    }

    #[test]
    fn persistence_preserves_all_active_bridged_hosts_under_heavy_local_churn() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202699);
        let mut t = 1_700_200_000.0;

        // 1. Create 20 older active Bridged hosts
        let bridged_hosts: Vec<String> = (0..20)
            .map(|i| format!("older-active-bridged-{}.example", i))
            .collect();
        for host in &bridged_hosts {
            for _ in 0..4 {
                brain.observe_flow(host, make_geo_block_sample(t, false));
                t += 4.0;
            }
            for step in 0..8u64 {
                brain.observe_flow(host, make_healthy_stream_sample(t, true, step));
                t += 4.0;
            }
            let sum = brain.host_summary(host, t).unwrap();
            assert!(
                sum.uplift_prob >= 0.80,
                "expected host {} to be actively bridged, uplift={:.3}",
                host,
                sum.uplift_prob
            );
        }

        // 2. Populate 1200 much newer Local-only hosts so raw recency sorting would truncate
        //    all 20 older bridged hosts past the 64 KB PERSIST_MAX_BYTES cap.
        for i in 0..1200u64 {
            t += 1.0;
            let host = format!("recent-local-host-{}.example", i);
            brain.observe_flow(&host, make_healthy_stream_sample(t, false, i));
        }

        let json_txt = brain.to_json(t);
        assert!(
            json_txt.len() <= PERSIST_MAX_BYTES,
            "serialized json must stay <= {} B, got {}",
            PERSIST_MAX_BYTES,
            json_txt.len()
        );
        let restored = AutonomousFlowBrain::from_json(&json_txt, 202699, t).unwrap();

        for host in &bridged_hosts {
            let sum = restored.host_summary(host, t).unwrap_or_else(|| {
                panic!("active bridged host '{}' was truncated during to_json!", host)
            });
            assert!(
                sum.uplift_prob >= 0.80,
                "restored host '{}' lost bridged posterior: uplift={:.3}",
                host,
                sum.uplift_prob
            );
        }
        assert_eq!(restored.active_bridged_host_hashes(t).len(), 20);
    }

    #[test]
    fn protocol_block_confirmed_scores_honest_telemetry_and_separates_local_vs_global_451() {
        // Direct scoring check with honest wire telemetry (bytes_down > 0, rst_seen = false)
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202701);
        let t0 = 1_700_300_000.0;
        let rep = brain.observe_flow(
            "isp-http-block.example",
            CompletedFlowSample {
                client_ip_v4: 0xC0A8_010A,
                bytes_down: 280,
                bytes_up: 140,
                active_duration_ms: 32.0,
                tail_idle_ms: 0.0,
                ttfb_ms: 28.0,
                tls_ok: false,
                peer_closed_first: true,
                rst_seen: false,
                route_is_bridge: false,
                now_s: t0,
                wan_paused: false,
                sample_weight_scale: 1.0,
                termination: FlowTermination::Normal,
                protocol_block_confirmed: true,
            },
        );
        assert_eq!(rep.prediction.pred_class, FlowClass::GeoOrAppBlock);
        assert!((rep.prediction.utility_mean - 0.05).abs() < 1e-6);
        assert!((rep.prediction.utility_std - 0.05).abs() < 1e-6);
        assert_eq!(rep.prediction.binary_epistemic_u, 0.0);
        assert!((rep.evidence_weight - OBS_SCALE).abs() < 1e-6);

        // Local ISP HTTP block (Local=protocol_block_confirmed, Bridge=200 OK) -> >= 99% unlock
        let mut local_block_unlocked = 0usize;
        let seeds = 40usize;
        for seed in 0..seeds {
            let mut b = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 810_000 + seed as u64);
            let mut t = 1_700_310_000.0;
            let host = "local-isp-redirect.example";
            let mut late_br = 0usize;
            for step in 0..30usize {
                let dec = b.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                if is_br && step >= 15 {
                    late_br += 1;
                }
                let sample = if is_br {
                    make_healthy_stream_sample(t, true, step as u64)
                } else {
                    CompletedFlowSample {
                        client_ip_v4: 0xC0A8_010A,
                        bytes_down: 196,
                        bytes_up: 112,
                        active_duration_ms: 25.0,
                        tail_idle_ms: 0.0,
                        ttfb_ms: 24.0,
                        tls_ok: false,
                        peer_closed_first: true,
                        rst_seen: false,
                        route_is_bridge: false,
                        now_s: t,
                        wan_paused: false,
                        sample_weight_scale: 1.0,
                        termination: FlowTermination::Normal,
                        protocol_block_confirmed: true,
                    }
                };
                b.observe_flow(host, sample);
                t += 4.0;
            }
            if late_br >= 12 {
                local_block_unlocked += 1;
            }
        }
        assert!(
            local_block_unlocked == seeds,
            "Local ISP block must unlock >= 99% of seeds, got {}/{}",
            local_block_unlocked,
            seeds
        );

        // Global HTTP 451 (both Local AND Bridge return protocol_block_confirmed=true) -> 0% false lock!
        let mut global_451_false_locks = 0usize;
        for seed in 0..seeds {
            let mut b = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 820_000 + seed as u64);
            let mut t = 1_700_320_000.0;
            let host = "global-451-origin.example";
            for _ in 0..30usize {
                let dec = b.select_route(host, t, true, false);
                let is_br = dec.choice == RouteChoice::Bridge;
                b.observe_flow(
                    host,
                    CompletedFlowSample {
                        client_ip_v4: 0xC0A8_010A,
                        bytes_down: 120,
                        bytes_up: 112,
                        active_duration_ms: if is_br { 75.0 } else { 30.0 },
                        tail_idle_ms: 0.0,
                        ttfb_ms: if is_br { 70.0 } else { 28.0 },
                        tls_ok: false,
                        peer_closed_first: true,
                        rst_seen: false,
                        route_is_bridge: is_br,
                        now_s: t,
                        wan_paused: false,
                        sample_weight_scale: 1.0,
                        termination: FlowTermination::Normal,
                        protocol_block_confirmed: true,
                    },
                );
                t += 4.0;
            }
            if b.posterior_bridge_preference(host, t) >= 0.80 {
                global_451_false_locks += 1;
            }
        }
        assert_eq!(
            global_451_false_locks, 0,
            "Global HTTP 451 must have 0% false bridge lock"
        );
    }

    #[test]
    fn unified_demotion_rule_matches_between_observe_and_reconcile() {
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 202702);
        let host = "still-blocked-reconcile.example";
        let h = brain.host_hash(host);
        let mut t = 1_700_400_000.0;

        // Only failing Local flows (local_obs > 0, local_mean < 0.70, bridge_obs == 0):
        // must NOT demote via should_demote_bridged_host OR demotion_rule_allows, even on flow #1!
        for _ in 0..3 {
            let rep = brain.observe_flow(host, make_geo_block_sample(t, false));
            assert_eq!(rep.bridge_obs, 0);
            assert!(
                rep.local_mean < 0.70,
                "single failed Local flow must drop local_mean below 0.70, got {:.3}",
                rep.local_mean
            );
            assert!(!AutonomousFlowBrain::demotion_rule_allows(
                rep.uplift_prob,
                rep.local_mean,
                rep.local_obs,
                rep.bridge_obs
            ));
            assert!(
                brain.should_demote_bridged_host(h, t).is_none(),
                "reconcile must NOT demote a host with failing Local and bridge_obs == 0"
            );
            t += 4.0;
        }

        // Once Bridge also fails (bridge_obs > 0), BOTH demotion_rule_allows and reconcile agree to demote!
        for _ in 0..6 {
            brain.observe_flow(host, make_geo_block_sample(t, true));
            t += 4.0;
        }
        let sum = brain.host_summary(host, t).unwrap();
        assert!(sum.bridge_obs > 0);
        assert!(AutonomousFlowBrain::demotion_rule_allows(
            sum.uplift_prob,
            sum.local_mean,
            sum.local_obs,
            sum.bridge_obs
        ));
        assert!(brain.should_demote_bridged_host(h, t).is_some());
    }

    #[test]
    fn shock_detector_recovers_from_30_healthy_flows_within_5_tspu_drops() {
        let host = "sudden-block.example";
        let seeds = 100usize;
        let mut total_drops_to_bridge = 0usize;
        let mut probed_within_5 = 0usize;
        for seed in 0..seeds {
            let mut brain =
                AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 900_000 + seed as u64);
            let mut t = 1_750_000_000.0;
            // Establish deep healthy Local history (30 consecutive healthy flows).
            for i in 0..30u64 {
                t += 5.0;
                brain.observe_flow(host, make_healthy_stream_sample(t, false, i));
            }
            let pre = brain.host_summary(host, t).unwrap();
            assert!(
                pre.local_mean > 0.80,
                "pre-block local_mean must be high, got {:.3}",
                pre.local_mean
            );

            // Sudden 100% TSPU drop regime starts!
            let mut drops_before_probe = 0usize;
            for step in 1..=12usize {
                t += 4.0;
                let dec = brain.select_route(host, t, true, false);
                if dec.choice == RouteChoice::Bridge {
                    break;
                }
                drops_before_probe += 1;
                let rep = brain.observe_flow(host, make_hard_rst_block_sample(t, false));
                if step == 3 {
                    assert!(
                        rep.local_mean < 0.35,
                        "shock discount at 3rd clear Local failure must drop local_mean < 0.35, got {:.3}",
                        rep.local_mean
                    );
                }
                if step == 4 {
                    assert!(
                        rep.uplift_prob >= 0.45,
                        "after 4 consecutive drops post-shock uplift_prob must be >= 0.45, got {:.3}",
                        rep.uplift_prob
                    );
                }
            }
            total_drops_to_bridge += drops_before_probe;
            if drops_before_probe <= 5 {
                probed_within_5 += 1;
            }
        }
        let mean_drops = (total_drops_to_bridge as f64) / (seeds as f64);
        assert!(
            mean_drops <= 4.5,
            "mean TSPU drops before first Bridge probe after 30 healthy flows must be <= 4.5, got {:.2}",
            mean_drops
        );
        assert!(
            probed_within_5 >= 80,
            "sudden TSPU block after 30 healthy flows must trigger Bridge probe within <=5 drops in >=80% of seeds, got {}/{}",
            probed_within_5,
            seeds
        );
    }

    #[test]
    fn shock_detector_ignores_isolated_hiccups_and_client_cancels() {
        let host = "transient-hiccup.example";
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 910_001);
        let mut t = 1_750_010_000.0;
        for i in 0..30u64 {
            t += 5.0;
            brain.observe_flow(host, make_healthy_stream_sample(t, false, i));
        }

        // 2 isolated transient hiccups must NOT trigger shock discount or promote.
        for _ in 0..2 {
            t += 4.0;
            let rep = brain.observe_flow(host, make_hard_rst_block_sample(t, false));
            assert!(
                rep.local_mean > 0.70,
                "1-2 isolated hiccups must not collapse healthy local_mean, got {:.3}",
                rep.local_mean
            );
            assert!(!rep.allows_promotion());
        }

        // Client-cancelled flow during hiccup must NOT increment streak to 3.
        t += 4.0;
        let mut cancelled = make_hard_rst_block_sample(t, false);
        cancelled.termination = FlowTermination::ClientCancelledPreResponse;
        let rep_cancel = brain.observe_flow(host, cancelled);
        assert!(
            rep_cancel.local_mean > 0.70,
            "client-cancelled flow must not trigger shock discount, got {:.3}",
            rep_cancel.local_mean
        );

        // A healthy Local flow resets the streak cleanly; 2 more hiccups still do not trigger shock.
        t += 4.0;
        brain.observe_flow(host, make_healthy_stream_sample(t, false, 99));
        for _ in 0..2 {
            t += 4.0;
            let rep = brain.observe_flow(host, make_hard_rst_block_sample(t, false));
            assert!(
                rep.local_mean > 0.70,
                "streak reset on healthy flow must prevent shock after 2 new hiccups, got {:.3}",
                rep.local_mean
            );
            assert!(!rep.allows_promotion());
        }
        assert!(brain.active_bridged_host_hashes(t).is_empty());
    }

    #[test]
    fn promotion_never_triggers_with_zero_bridge_observations() {
        let host = "dead-origin-zero-br.example";
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 920_002);
        let mut t = 1_750_020_000.0;
        for _ in 0..10 {
            t += 4.0;
            let rep = brain.observe_flow(host, make_hard_rst_block_sample(t, false));
            assert_eq!(rep.bridge_obs, 0);
            assert!(
                !rep.allows_promotion(),
                "host with bridge_obs == 0 must NEVER be eligible for promotion"
            );
            assert!(!AutonomousFlowBrain::promotion_rule_allows(
                0.99,
                0.05,
                0.95,
                0
            ));
        }
        assert!(
            brain.active_bridged_host_hashes(t).is_empty(),
            "active_bridged_host_hashes must require bridge_obs >= 1"
        );
        assert_eq!(brain.stats_snapshot(t).uplift_confirmed, 0);

        // Once Bridge succeeds (bridge_obs >= 1), promotion becomes eligible cleanly.
        t += 4.0;
        let rep_br = brain.observe_flow(host, make_healthy_stream_sample(t, true, 1));
        assert_eq!(rep_br.bridge_obs, 1);
        assert!(rep_br.allows_promotion());
        assert!(brain
            .active_bridged_host_hashes(t)
            .contains(&brain.hash_host(host)));
    }

    #[test]
    fn shock_detector_counts_post_hello_stall_under_24kb_and_ignores_large_download() {
        let host = "pq-stall-shock.example";
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 920_003);
        let mut t = 1_750_030_000.0;
        for i in 0..30u64 {
            t += 4.0;
            brain.observe_flow(host, make_healthy_stream_sample(t, false, i));
        }
        let pre_mean = brain.host_summary(host, t).unwrap().local_mean;
        assert!(pre_mean > 0.85, "expected healthy pre_mean, got {:.3}", pre_mean);

        // Truly large download (512 KB at ~122 KB/s) with late timeout+rst must NOT trigger post-hello stall shock
        let large_stall = CompletedFlowSample {
            client_ip_v4: 0x0a00_0001,
            bytes_down: 512_000,
            bytes_up: 1_800,
            active_duration_ms: 4_200.0,
            tail_idle_ms: 0.0,
            ttfb_ms: 40.0,
            tls_ok: true,
            peer_closed_first: true,
            rst_seen: true,
            route_is_bridge: false,
            now_s: t + 4.0,
            wan_paused: false,
            sample_weight_scale: 1.0,
            termination: FlowTermination::UpstreamTimeout,
            protocol_block_confirmed: false,
        };
        t += 4.0;
        brain.observe_flow(host, large_stall);
        let h_hash = brain.hash_host(host);
        assert_eq!(
            brain.hosts.get(&h_hash).unwrap().local_fail_streak,
            0,
            "large 512KB download must not increment post-hello stall shock streak"
        );

        // 3 consecutive explicit PQ-TLS PostHelloStall flows (bu=3558, bd=5748, act=6700ms, rst=1)
        // MUST increment local_fail_streak to SHOCK_STREAK_THRESHOLD and trigger stale-mass shock discount.
        for _ in 0..SHOCK_STREAK_THRESHOLD {
            t += 4.0;
            let stall_16k = CompletedFlowSample {
                client_ip_v4: 0x0a00_0001,
                bytes_down: 5_748,
                bytes_up: 3_558,
                active_duration_ms: 6_700.0,
                tail_idle_ms: 0.0,
                ttfb_ms: 180.0,
                tls_ok: true,
                peer_closed_first: true,
                rst_seen: true,
                route_is_bridge: false,
                now_s: t,
                wan_paused: false,
                sample_weight_scale: 1.0,
                termination: FlowTermination::UpstreamTimeout,
                protocol_block_confirmed: false,
            };
            brain.observe_flow(host, stall_16k);
        }
        let st = brain.hosts.get(&h_hash).unwrap();
        assert_eq!(
            st.local_fail_streak, SHOCK_STREAK_THRESHOLD,
            "3 consecutive PostHelloStall flows (<24KB) must reach shock threshold"
        );
        let post_mean = brain.host_summary(host, t).unwrap().local_mean;
        assert!(
            post_mean < pre_mean - 0.15,
            "shock discount on 16KB PostHelloStall must reduce stale local_mean: pre={:.3}, post={:.3}",
            pre_mean,
            post_mean
        );
    }

    #[test]
    fn promotion_rule_enforces_min_bridge_utility_floor() {
        // Degraded bridge (br=0.30, loc=0.06) must NEVER be promoted onto EU-bridge even with high uplift_prob
        assert!(
            !AutonomousFlowBrain::promotion_rule_allows(0.95, 0.06, 0.30, 5),
            "degraded bridge (0.30 < MIN_PROMOTION_BRIDGE_MEAN) must never promote"
        );
        assert!(
            !AutonomousFlowBrain::promotion_rule_allows(
                0.95,
                0.05,
                MIN_PROMOTION_BRIDGE_MEAN - 0.001,
                3
            ),
            "bridge_mean strictly below floor must not promote"
        );
        assert!(
            AutonomousFlowBrain::promotion_rule_allows(
                0.85,
                0.10,
                MIN_PROMOTION_BRIDGE_MEAN,
                1
            ),
            "bridge_mean at floor with strong margin and bridge_obs >= 1 must allow promotion"
        );
    }

    #[cfg(windows)]
    #[test]
    fn write_json_atomic_rejects_ntfs_junction_ancestor() {
        use std::os::windows::process::CommandExt;

        let tmp = tempfile::tempdir().unwrap();
        let target_dir = tmp.path().join("target_dir");
        let junc_dir = tmp.path().join("junc_dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        let out = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .creation_flags(0x0800_0000)
            .output()
            .expect("mklink /J must run");
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let target_via_junc = junc_dir.join("nested").join("autonomous_brain.json");
        let err = AutonomousFlowBrain::write_json_atomic(&target_via_junc, "{}", false)
            .expect_err("write_json_atomic must reject NTFS junction ancestor");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            !target_dir.join("nested").join("autonomous_brain.json").exists(),
            "junction target must never be written"
        );
        let _ = std::fs::remove_dir(&junc_dir);
    }

    #[test]
    fn load_from_path_enforces_512kib_cap_and_rejects_reparse_paths() {
        let now_s = 1_750_000_000.0;
        let tmp = tempfile::tempdir().unwrap();
        let mut brain = AutonomousFlowBrain::with_embedded_and_salt(test_salt(), 7);
        brain.observe_flow("cap-host.example", make_geo_block_sample(now_s, false));
        let good_path = tmp.path().join("autonomous_brain.json");
        brain.save_to_path(&good_path, now_s).unwrap();
        let loaded = AutonomousFlowBrain::load_from_path(&good_path, 7, now_s)
            .expect("normal autonomous_brain state file must load");
        assert!(loaded.stats_snapshot(now_s).tracked_hosts >= 1);

        // Oversized (> 512 KiB) JSON state must fail closed before parsing
        let oversized_path = tmp.path().join("oversized.json");
        let valid_json = brain.to_json(now_s);
        let pad = " ".repeat((AutonomousFlowBrain::MAX_STATE_JSON_BYTES as usize) + 1024);
        std::fs::write(&oversized_path, format!("{}{}", valid_json, pad)).unwrap();
        assert!(
            AutonomousFlowBrain::load_from_path(&oversized_path, 7, now_s).is_err(),
            "oversized autonomous_brain JSON (>512 KiB) must be rejected"
        );
        let fallback = AutonomousFlowBrain::load_or_new(&oversized_path, 7, now_s);
        assert_eq!(fallback.stats_snapshot(now_s).tracked_hosts, 0);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let real_dir = tmp.path().join("real_ab_dir");
            let junc_dir = tmp.path().join("junc_ab_dir");
            std::fs::create_dir_all(&real_dir).unwrap();
            brain
                .save_to_path(&real_dir.join("autonomous_brain.json"), now_s)
                .unwrap();
            let out = std::process::Command::new("cmd.exe")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc_dir.to_string_lossy(),
                    &real_dir.to_string_lossy(),
                ])
                .creation_flags(0x0800_0000)
                .output()
                .expect("mklink /J must run");
            assert!(out.status.success());
            assert!(
                AutonomousFlowBrain::load_from_path(&junc_dir.join("autonomous_brain.json"), 7, now_s)
                    .is_err(),
                "AutonomousFlowBrain::load_from_path must reject NTFS junction ancestor"
            );
            let _ = std::fs::remove_dir(&junc_dir);
        }
    }

    #[test]
    fn test_r6_medium2_tightened_is_shared_ech_outer_name() {
        for cover in [
            "cloudflare-ech.com",
            "CLOUDFLARE-ECH.COM.",
            "sub.cloudflare-ech.com",
            "crypto.cloudflare.com",
            "edge.crypto.cloudflare.com",
            "ech.cloudflare.com",
            "a.ech.cloudflare.net",
            "public-ech.example.net",
            "ech-outer.example.org",
            "ech-cover.example.org",
            "outer-ech.example.org",
            "public-esni.example.org",
            "esni-outer.example.org",
        ] {
            assert!(
                is_shared_ech_outer_name(cover),
                "{} must be classified as shared ECH outer cover name",
                cover
            );
        }
        for legitimate in [
            "",
            ".",
            "ech.org",
            "www.ech.org",
            "tech-ech.com",
            "esni.org",
            "www.esni.org",
            "echo.example.com",
            "example.public-ech",
            "www.youtube.com",
            "cloudflare.com",
        ] {
            assert!(
                !is_shared_ech_outer_name(legitimate),
                "{} must NOT be falsely classified as shared ECH outer cover name",
                legitimate
            );
        }
    }

    #[test]
    fn test_r6_low9_flow_critic_v3_from_embedded_matches_compile_time_sha256() {
        let model = FlowCriticNet::from_embedded()
            .expect("FlowCriticNet::from_embedded() must verify against pinned SHA-256");
        assert_eq!(
            hex_encode(&model.payload_sha256),
            EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256
        );
    }
}
