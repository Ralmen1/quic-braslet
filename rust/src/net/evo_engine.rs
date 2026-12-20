use rand::seq::SliceRandom;
use rand::Rng;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

use super::dns_ignition::{build_dns_query, parse_dns_a_response, DNS_QTYPE_A};
use super::quic_core::{
    compute_sni_cut_offsets, parse_sni_with_offset, transform_client_hello_split,
};
use super::types::{is_public_unicast_ipv4, PortExclusions};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StrategyGenome {
    pub ver1: u16,
    pub ver2: u16,
    pub split_mode: String,
    pub cut_mode: String,
    pub delay_ms: u16,
    pub extra: String,
}

impl StrategyGenome {
    pub fn plain() -> Self {
        Self {
            ver1: 0x0301,
            ver2: 0x0301,
            split_mode: "plain".to_string(),
            cut_mode: "none".to_string(),
            delay_ms: 0,
            extra: "none".to_string(),
        }
    }

    pub fn code(&self) -> String {
        format_evo_code(self)
    }

    pub fn cleanliness_bonus(&self) -> f64 {
        if self.split_mode == "plain" {
            return 20.0;
        }
        let mut score = 15.0;
        if self.extra.starts_with("ttl") {
            score -= 8.0;
        } else if self.extra == "oob" {
            score -= 3.0;
        }
        if self.split_mode == "tls_1w" {
            score += 2.0;
        }
        if self.delay_ms > 0 {
            score -= ((self.delay_ms as f64) * 0.25).min(4.0);
        }
        score
    }
}

pub fn format_evo_code(g: &StrategyGenome) -> String {
    if g.split_mode == "plain" {
        return "evo1:PLAIN".to_string();
    }
    format!(
        "evo1:{:04x}/{:04x}:{}:{}:{}ms:{}",
        g.ver1, g.ver2, g.split_mode, g.cut_mode, g.delay_ms, g.extra
    )
}

pub fn parse_evo_code(raw: &str) -> Result<StrategyGenome, String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("evo1:PLAIN") {
        return Ok(StrategyGenome::plain());
    }
    if !s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("evo1:")) {
        return Err("recipe must start with evo1:".to_string());
    }
    let rest = &s[5..];
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 5 {
        return Err("expected evo1:ver1/ver2:split_mode:cut_mode:delayms:extra".to_string());
    }
    let (v1s, v2s) = parts[0]
        .split_once('/')
        .ok_or_else(|| "invalid version pair".to_string())?;
    if v1s.len() != 4
        || v2s.len() != 4
        || !v1s.bytes().all(|b| b.is_ascii_hexdigit())
        || !v2s.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("version must be exact 4 hex digits".to_string());
    }
    let ver1 = u16::from_str_radix(v1s, 16).map_err(|_| "invalid ver1 hex".to_string())?;
    let ver2 = u16::from_str_radix(v2s, 16).map_err(|_| "invalid ver2 hex".to_string())?;
    if !matches!(ver1, 0x0300 | 0x0301 | 0x0303 | 0x0304)
        || !matches!(ver2, 0x0300 | 0x0301 | 0x0303 | 0x0304)
    {
        return Err("unsupported TLS record version".to_string());
    }
    let split_mode = parts[1].to_ascii_lowercase();
    if !matches!(
        split_mode.as_str(),
        "plain" | "tls_1w" | "tls_mw" | "tcp_mw" | "tls_shred2" | "tls_3w"
    ) {
        return Err(format!("unsupported split_mode: {}", split_mode));
    }
    let cut_mode = parts[2].to_ascii_lowercase();
    if !matches!(
        cut_mode.as_str(),
        "none" | "sni_mid" | "pos1_sni" | "before_sni_mid" | "ext_mid"
    ) {
        return Err(format!("unsupported cut_mode: {}", cut_mode));
    }
    let delay_lower = parts[3].to_ascii_lowercase();
    let delay_str = delay_lower
        .strip_suffix("ms")
        .ok_or_else(|| "delay must end with ms".to_string())?;
    let delay_ms: u16 = delay_str
        .parse()
        .map_err(|_| "invalid delay_ms".to_string())?;
    if !matches!(delay_ms, 0 | 1 | 2 | 5 | 12) {
        return Err(format!("unsupported delay_ms: {}", delay_ms));
    }
    let extra = parts[4].to_ascii_lowercase();
    if !matches!(extra.as_str(), "none" | "oob" | "ttl3" | "ttl5") {
        return Err(format!("unsupported extra: {}", extra));
    }
    if split_mode == "plain" {
        return Ok(StrategyGenome::plain());
    }
    Ok(StrategyGenome {
        ver1,
        ver2,
        split_mode,
        cut_mode,
        delay_ms,
        extra,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub code: String,
    pub score: f64,
    pub stage: String,
    pub http_status: String,
    pub body_bytes: usize,
    pub ms: u64,
    pub err: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvoResult {
    pub family: String,
    pub status: String,
    pub best_code: String,
    pub score: f64,
    pub verified_2_of_2: bool,
    pub ms: u64,
    pub candidates: Vec<ProbeResult>,
    pub conflicts: Vec<String>,
}

impl EvoResult {
    pub fn can_auto_save(&self) -> bool {
        self.verified_2_of_2
            && family_target(&self.family).is_some_and(|(key, _, _)| key == self.family)
            && parse_evo_code(&self.best_code).is_ok_and(|g| match self.status.as_str() {
                "NOT_BLOCKED" => g.split_mode == "plain",
                "PASS" => g.split_mode != "plain",
                _ => false,
            })
    }

    fn failure(family: &str, status: &str, start: Instant) -> Self {
        Self {
            family: family.into(),
            status: status.into(),
            best_code: String::new(),
            score: 0.0,
            verified_2_of_2: false,
            ms: start.elapsed().as_millis() as u64,
            candidates: Vec::new(),
            conflicts: Vec::new(),
        }
    }

    fn finish(mut self, first: &ProbeResult, repeat: Option<&ProbeResult>) -> Self {
        self.verified_2_of_2 = first.stage == "PASS"
            && repeat.is_some_and(|r| r.stage == "PASS" && r.code == first.code);
        if self.verified_2_of_2 {
            self.status = if first.code == "evo1:PLAIN" {
                "NOT_BLOCKED"
            } else {
                "PASS"
            }
            .into();
            self.best_code = first.code.clone();
            self.score = first.score;
        } else if first.stage == "PASS" {
            self.status = "UNVERIFIED".into();
        }
        self
    }
}

pub fn seed_genomes() -> Vec<StrategyGenome> {
    vec![
        StrategyGenome::plain(),
        StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0304,
            split_mode: "tls_1w".into(),
            cut_mode: "sni_mid".into(),
            delay_ms: 0,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0300,
            split_mode: "tls_1w".into(),
            cut_mode: "pos1_sni".into(),
            delay_ms: 0,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0304,
            split_mode: "tls_shred2".into(),
            cut_mode: "sni_mid".into(),
            delay_ms: 0,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0304,
            split_mode: "tls_mw".into(),
            cut_mode: "sni_mid".into(),
            delay_ms: 0,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0301,
            ver2: 0x0301,
            split_mode: "tls_mw".into(),
            cut_mode: "pos1_sni".into(),
            delay_ms: 2,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0301,
            ver2: 0x0301,
            split_mode: "tcp_mw".into(),
            cut_mode: "pos1_sni".into(),
            delay_ms: 0,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0301,
            ver2: 0x0301,
            split_mode: "tcp_mw".into(),
            cut_mode: "before_sni_mid".into(),
            delay_ms: 2,
            extra: "oob".into(),
        },
        StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0304,
            split_mode: "tls_3w".into(),
            cut_mode: "ext_mid".into(),
            delay_ms: 5,
            extra: "none".into(),
        },
        StrategyGenome {
            ver1: 0x0303,
            ver2: 0x0300,
            split_mode: "tls_1w".into(),
            cut_mode: "before_sni_mid".into(),
            delay_ms: 0,
            extra: "none".into(),
        },
    ]
}

pub fn mutate_and_crossover(
    parents: &[StrategyGenome],
    seen: &mut HashSet<StrategyGenome>,
    count: usize,
) -> Vec<StrategyGenome> {
    if parents.is_empty() {
        return Vec::new();
    }
    let vers = [0x0300u16, 0x0301, 0x0303, 0x0304];
    let modes = ["tls_1w", "tls_mw", "tcp_mw", "tls_shred2", "tls_3w"];
    let cuts = ["sni_mid", "pos1_sni", "before_sni_mid", "ext_mid"];
    let delays = [0u16, 1, 2, 5, 12];
    let extras = ["none", "oob"];
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(count);
    let mut attempts = 0usize;

    while out.len() < count && attempts < 80 {
        attempts += 1;
        let p1 = parents.choose(&mut rng).unwrap();
        let p2 = parents.choose(&mut rng).unwrap();
        let ver1 = *[p1.ver1, p2.ver1, *vers.choose(&mut rng).unwrap()]
            .choose(&mut rng)
            .unwrap();
        let ver2 = *[p1.ver2, p2.ver2, *vers.choose(&mut rng).unwrap()]
            .choose(&mut rng)
            .unwrap();
        let m1 = if p1.split_mode == "plain" {
            "tls_1w"
        } else {
            p1.split_mode.as_str()
        };
        let split_mode = (*[m1, *modes.choose(&mut rng).unwrap()]
            .choose(&mut rng)
            .unwrap())
        .to_string();
        let c1 = if p1.cut_mode == "none" {
            "sni_mid"
        } else {
            p1.cut_mode.as_str()
        };
        let c2 = if p2.cut_mode == "none" {
            "pos1_sni"
        } else {
            p2.cut_mode.as_str()
        };
        let cut_mode = (*[c1, c2, *cuts.choose(&mut rng).unwrap()]
            .choose(&mut rng)
            .unwrap())
        .to_string();
        let delay_ms = *[p1.delay_ms, p2.delay_ms, *delays.choose(&mut rng).unwrap()]
            .choose(&mut rng)
            .unwrap();
        let extra = (*[p1.extra.as_str(), *extras.choose(&mut rng).unwrap()]
            .choose(&mut rng)
            .unwrap())
        .to_string();

        let g = StrategyGenome {
            ver1,
            ver2,
            split_mode,
            cut_mode,
            delay_ms,
            extra,
        };
        if seen.insert(g.clone()) {
            out.push(g);
        }
    }
    out
}

pub fn family_target(family: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match family.trim().to_ascii_lowercase().as_str() {
        "youtube" | "google" => ("youtube", "www.youtube.com", "/"),
        "meta" | "instagram" => ("meta", "www.instagram.com", "/"),
        "discord" | "cloudflare" => ("discord", "discord.com", "/"),
        "ech" | "rutracker" => ("ech", "rutracker.org", "/forum/index.php"),
        _ => return None,
    })
}

/// Transform a ClientHello TLS record according to StrategyGenome into wire chunks to send.
pub fn transform_client_hello_chunks(
    raw_ch: &[u8],
    host: &str,
    g: &StrategyGenome,
) -> Vec<Vec<u8>> {
    if g.split_mode == "plain" || raw_ch.len() < 40 || raw_ch[0] != 0x16 {
        return vec![raw_ch.to_vec()];
    }
    let rec_len = u16::from_be_bytes([raw_ch[3], raw_ch[4]]) as usize;
    if 5 + rec_len > raw_ch.len() || rec_len < 42 {
        return vec![raw_ch.to_vec()];
    }
    let payload = &raw_ch[5..5 + rec_len];
    let trailing = &raw_ch[5 + rec_len..];

    let (sni_start, sni_mid, ext_start, sni_len) =
        if let Some((sni, rel_off, slen)) = parse_sni_with_offset(payload) {
            let smart = compute_sni_cut_offsets(&sni, rel_off, payload.len());
            let mid = smart.last().copied().unwrap_or(rel_off + (slen / 2).max(1));
            let ext_s = rel_off
                .saturating_sub(9)
                .max(2)
                .min(payload.len().saturating_sub(2));
            (rel_off, mid, ext_s, slen)
        } else {
            let s0 = (payload.len() / 3).max(2);
            let s1 = (payload.len() / 2).max(3);
            let e0 = s0.saturating_sub(9).max(2);
            (s0, s1, e0, host.len().min(payload.len().saturating_sub(s0)))
        };

    let mut cuts = match g.cut_mode.as_str() {
        "sni_mid" => vec![sni_mid],
        "pos1_sni" => vec![1, sni_mid],
        "before_sni_mid" => vec![sni_start.max(2), sni_mid],
        "ext_mid" => vec![ext_start, sni_mid],
        _ => vec![sni_mid],
    };
    cuts.retain(|&c| c > 0 && c < payload.len());
    cuts.sort_unstable();
    cuts.dedup();

    if g.split_mode == "tcp_mw" {
        let mut pts = Vec::with_capacity(cuts.len() + 2);
        pts.push(0usize);
        for c in cuts {
            pts.push(c + 5);
        }
        pts.push(raw_ch.len());
        let mut parts = Vec::new();
        for w in pts.windows(2) {
            if w[0] < w[1] {
                parts.push(raw_ch[w[0]..w[1]].to_vec());
            }
        }
        return parts;
    }

    if g.split_mode == "tls_shred2" {
        let mut out = Vec::new();
        let p_pre = &payload[..sni_start];
        if !p_pre.is_empty() {
            out.push(0x16);
            out.extend_from_slice(&g.ver1.to_be_bytes());
            out.extend_from_slice(&(p_pre.len() as u16).to_be_bytes());
            out.extend_from_slice(p_pre);
        }
        let end_sni = (sni_start + sni_len).min(payload.len());
        let mut cur = sni_start;
        let mut toggle = 0usize;
        while cur < end_sni {
            let next = (cur + 2).min(end_sni);
            let seg = &payload[cur..next];
            let v = if toggle % 2 == 0 { g.ver2 } else { g.ver1 };
            out.push(0x16);
            out.extend_from_slice(&v.to_be_bytes());
            out.extend_from_slice(&(seg.len() as u16).to_be_bytes());
            out.extend_from_slice(seg);
            cur = next;
            toggle += 1;
        }
        let p_post = &payload[end_sni..];
        if !p_post.is_empty() {
            out.push(0x16);
            out.extend_from_slice(&g.ver2.to_be_bytes());
            out.extend_from_slice(&(p_post.len() as u16).to_be_bytes());
            out.extend_from_slice(p_post);
        }
        out.extend_from_slice(trailing);
        return vec![out];
    }

    let mut pts = Vec::with_capacity(cuts.len() + 2);
    pts.push(0usize);
    pts.extend_from_slice(&cuts);
    pts.push(payload.len());

    let mut recs = Vec::new();
    for (idx, w) in pts.windows(2).enumerate() {
        let seg = &payload[w[0]..w[1]];
        if seg.is_empty() {
            continue;
        }
        let v = if idx == 0 { g.ver1 } else { g.ver2 };
        let mut rec = Vec::with_capacity(5 + seg.len());
        rec.push(0x16);
        rec.extend_from_slice(&v.to_be_bytes());
        rec.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        rec.extend_from_slice(seg);
        recs.push(rec);
    }
    if !trailing.is_empty() {
        if let Some(last) = recs.last_mut() {
            last.extend_from_slice(trailing);
        }
    }

    if g.split_mode == "tls_1w" {
        let mut merged = Vec::new();
        for r in recs {
            merged.extend_from_slice(&r);
        }
        vec![merged]
    } else {
        recs
    }
}

/// Resolve real non-synthesized IPv4 via direct DNS A query (using excluded_udp_ports) or OS lookup rejecting 127.x.x.x.
pub fn resolve_real_ipv4(
    host: &str,
    exclusions: Option<&PortExclusions>,
) -> Result<Ipv4Addr, String> {
    resolve_ipv4_cancellable(host, exclusions, &AtomicBool::new(false))
}

fn resolve_ipv4_cancellable(
    host: &str,
    exclusions: Option<&PortExclusions>,
    cancel: &AtomicBool,
) -> Result<Ipv4Addr, String> {
    let txid: u16 = rand::thread_rng().gen();
    if let Ok(pkt) = build_dns_query(txid, host, DNS_QTYPE_A) {
        for resolver in ["8.8.8.8", "1.1.1.1", "77.88.8.8"] {
            if cancel.load(Ordering::Acquire) {
                return Err("cancelled".into());
            }
            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                let lport = sock.local_addr().map(|a| a.port()).unwrap_or(0);
                let _guard = exclusions.map(|ex| ex.guard_udp(lport));
                sock.set_read_timeout(Some(Duration::from_millis(1200)))
                    .ok();
                if let Ok(dst) = format!("{}:53", resolver).parse::<SocketAddr>() {
                    if sock.send_to(&pkt, dst).is_ok() {
                        let mut buf = [0u8; 2048];
                        if let Ok((n, _)) = sock.recv_from(&mut buf) {
                            if let Ok(ips) = parse_dns_a_response(&buf[..n]) {
                                if let Some(ip) = ips.into_iter().next() {
                                    return Ok(ip);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if cancel.load(Ordering::Acquire) {
        return Err("cancelled".into());
    }
    if let Ok(addrs) = (host, 443).to_socket_addrs() {
        for addr in addrs {
            if let SocketAddr::V4(v4) = addr {
                let ip = *v4.ip();
                if is_public_unicast_ipv4(ip) && !ip.is_loopback() {
                    return Ok(ip);
                }
            }
        }
    }
    Err(format!(
        "unable to resolve real non-loopback IPv4 for {}",
        host
    ))
}

#[cfg(windows)]
fn send_tcp_oob_byte(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{send, MSG_OOB, SOCKET};
    let s = stream.as_raw_socket() as SOCKET;
    let byte: [u8; 1] = [0x00];
    unsafe {
        let _ = send(s, byte.as_ptr(), 1, MSG_OOB as i32);
    }
}

#[cfg(not(windows))]
fn send_tcp_oob_byte(_stream: &TcpStream) {}

fn lower_ttl_for_client_hello(stream: &TcpStream, extra: &str) -> Option<u32> {
    if !extra.starts_with("ttl") {
        return None;
    }
    let ttl_val = extra[3..].parse::<u32>().ok()?;
    let orig_ttl = stream.ttl().ok()?;
    let _ = stream.set_ttl(ttl_val);
    Some(orig_ttl)
}

fn restore_ttl_after_client_hello(stream: &TcpStream, orig_ttl: Option<u32>) {
    if let Some(ttl) = orig_ttl {
        let _ = stream.set_ttl(ttl);
    }
}

/// Prefer the explicit family over legacy profile-prefixed keys.
pub(crate) fn recipe_for_host(
    recipes: &HashMap<String, String>,
    host: &str,
) -> Option<StrategyGenome> {
    let family = super::types::evo_family_for_host(host)?;
    let value = recipes.get(family).or_else(|| {
        recipes
            .iter()
            .filter(|(k, _)| k.rsplit_once(':').is_some_and(|(_, f)| f == family))
            .min_by_key(|(k, _)| *k)
            .map(|(_, v)| v)
    })?;
    parse_evo_code(value).ok()
}

pub(crate) struct HelloPlan {
    pub chunks: Vec<Vec<u8>>,
    pub label: &'static str,
    recipe: Option<StrategyGenome>,
}

impl HelloPlan {
    pub fn raw(chunks: Vec<Vec<u8>>, label: &'static str) -> Self {
        Self {
            chunks,
            label,
            recipe: None,
        }
    }

    fn from_recipe(raw: &[u8], host: &str, g: StrategyGenome) -> Self {
        let chunks = transform_client_hello_chunks(raw, host, &g);
        Self {
            chunks,
            label: if g.split_mode == "plain" {
                "PLAIN"
            } else {
                "EVO_RECIPE"
            },
            recipe: Some(g),
        }
    }

    pub fn select(
        raw: &[u8],
        host: &str,
        fails: usize,
        recipe: impl FnOnce() -> Option<StrategyGenome>,
    ) -> Self {
        if fails == 0 {
            if let Some(g) = recipe() {
                return Self::from_recipe(raw, host, g);
            }
        }
        if fails < 2 {
            let (ver, label) = if fails == 0 {
                (0x0304, "SPLIT_0300_0304")
            } else {
                (0x0300, "SPLIT_0300_0300")
            };
            return Self::raw(
                vec![transform_client_hello_split(raw, 0x0300, ver, true)],
                label,
            );
        }
        let shred = StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0304,
            split_mode: "tls_shred2".into(),
            cut_mode: "sni_mid".into(),
            delay_ms: 0,
            extra: "none".into(),
        };
        Self::raw(
            transform_client_hello_chunks(raw, host, &shred),
            "TLS_SHRED2",
        )
    }

    // One writer for probes and both runtime paths; preserve the selected
    // recipe even if settings change while the socket is being opened.
    pub async fn write_to<W>(&self, writer: &mut W) -> std::io::Result<usize>
    where
        W: tokio::io::AsyncWrite + Unpin + AsRef<TcpStream>,
    {
        let (extra, delay) = self
            .recipe
            .as_ref()
            .map(|g| (g.extra.as_str(), g.delay_ms))
            .unwrap_or(("none", 0));
        let original = lower_ttl_for_client_hello(writer.as_ref(), extra);
        let result = async {
            let mut sent = 0;
            for (i, chunk) in self.chunks.iter().enumerate() {
                if i > 0 && delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay.into())).await;
                }
                if i == 1 && extra == "oob" {
                    send_tcp_oob_byte(writer.as_ref());
                }
                writer.write_all(chunk).await?;
                writer.flush().await?;
                sent += chunk.len();
            }
            Ok(sent)
        }
        .await;
        restore_ttl_after_client_hello(writer.as_ref(), original);
        result
    }
}

pub fn classify_http_response_stage(
    total_rx: usize,
    body_len: usize,
    status_line: &str,
    min_body_bytes: usize,
    g: &StrategyGenome,
    ms: u64,
) -> (&'static str, f64) {
    if status_line.is_empty() {
        return ("TLS_OK", 45.0);
    }
    let mut fields = status_line.split_ascii_whitespace();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) || fields.next() != Some("200") {
        return ("HTTP_ERROR", 40.0);
    }
    if (10000..=22500).contains(&total_rx) && body_len < min_body_bytes {
        return ("THROTTLE_16KB", 65.0);
    }
    if body_len < min_body_bytes {
        return ("FAIL", 50.0);
    }
    let lat_bonus = (10.0 - (ms as f64) / 250.0).max(0.0);
    let score = ((75.0 + g.cleanliness_bonus() + lat_bonus) * 10.0).round() / 10.0;
    ("PASS", score.min(100.0))
}

fn make_rustls_client_config() -> Arc<rustls::ClientConfig> {
    crate::ensure_crypto_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(crate::ring_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(cfg)
}

pub async fn evaluate_genome_async(
    ip: Ipv4Addr,
    host: &str,
    path: &str,
    g: &StrategyGenome,
    timeout: Duration,
    min_body_bytes: usize,
    exclusions: Option<PortExclusions>,
) -> ProbeResult {
    let t0 = Instant::now();
    let target_addr = SocketAddr::V4(SocketAddrV4::new(ip, 443));

    // Bind 0.0.0.0:0 and register local_port in excluded_tcp_ports BEFORE connect()
    let sock = match TcpSocket::new_v4() {
        Ok(s) => s,
        Err(e) => {
            return ProbeResult {
                code: g.code(),
                score: 0.0,
                stage: "LOCAL_ERROR".to_string(),
                http_status: String::new(),
                body_bytes: 0,
                ms: t0.elapsed().as_millis() as u64,
                err: e.to_string(),
            }
        }
    };
    if let Err(e) = sock.bind("0.0.0.0:0".parse::<SocketAddr>().unwrap()) {
        return ProbeResult {
            code: g.code(),
            score: 0.0,
            stage: "LOCAL_ERROR".to_string(),
            http_status: String::new(),
            body_bytes: 0,
            ms: t0.elapsed().as_millis() as u64,
            err: e.to_string(),
        };
    }
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let _tcp_guard = exclusions.as_ref().map(|ex| ex.guard_tcp(local_port));

    let upstream =
        match tokio::time::timeout(Duration::from_millis(1600), sock.connect(target_addr)).await {
            Ok(Ok(s)) => {
                s.set_nodelay(true).ok();
                s
            }
            Ok(Err(e)) => {
                return ProbeResult {
                    code: g.code(),
                    score: 0.0,
                    stage: "CONNECT_ERROR".to_string(),
                    http_status: String::new(),
                    body_bytes: 0,
                    ms: t0.elapsed().as_millis() as u64,
                    err: e.to_string().chars().take(50).collect(),
                }
            }
            Err(_) => {
                return ProbeResult {
                    code: g.code(),
                    score: 0.0,
                    stage: "CONNECT_TIMEOUT".to_string(),
                    http_status: String::new(),
                    body_bytes: 0,
                    ms: t0.elapsed().as_millis() as u64,
                    err: "connect timeout".to_string(),
                }
            }
        };

    let (client_io, relay_io) = tokio::io::duplex(65536);
    let (mut up_r, mut up_w) = upstream.into_split();
    let (mut rel_r, mut rel_w) = tokio::io::split(relay_io);

    let host_owned = host.to_string();
    let genome_owned = g.clone();
    let c2s_task = tokio::spawn(async move {
        let mut first = true;
        let mut buf = [0u8; 16384];
        loop {
            match rel_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = &buf[..n];
                    if first && data[0] == 0x16 {
                        first = false;
                        let plan = HelloPlan::from_recipe(data, &host_owned, genome_owned.clone());
                        if plan.write_to(&mut up_w).await.is_err() {
                            return;
                        }
                    } else if up_w.write_all(data).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = up_w.shutdown().await;
    });

    let s2c_task = tokio::spawn(async move {
        let mut buf = [0u8; 16384];
        loop {
            match up_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if rel_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = rel_w.shutdown().await;
    });

    let connector = TlsConnector::from(make_rustls_client_config());
    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(sn) => sn,
        Err(_) => {
            c2s_task.abort();
            s2c_task.abort();
            return ProbeResult {
                code: g.code(),
                score: 0.0,
                stage: "DROP".to_string(),
                http_status: String::new(),
                body_bytes: 0,
                ms: t0.elapsed().as_millis() as u64,
                err: "invalid hostname".to_string(),
            };
        }
    };

    let hs_res = tokio::time::timeout(timeout, connector.connect(server_name, client_io)).await;
    let mut tls = match hs_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            c2s_task.abort();
            s2c_task.abort();
            let err_s = e.to_string();
            let is_rst = err_s.to_ascii_lowercase().contains("reset") || err_s.contains("10054");
            return ProbeResult {
                code: g.code(),
                score: if is_rst { 10.0 } else { 5.0 },
                stage: if is_rst { "RST" } else { "DROP" }.to_string(),
                http_status: String::new(),
                body_bytes: 0,
                ms: t0.elapsed().as_millis() as u64,
                err: err_s.chars().take(50).collect(),
            };
        }
        Err(_) => {
            c2s_task.abort();
            s2c_task.abort();
            return ProbeResult {
                code: g.code(),
                score: 5.0,
                stage: "DROP".to_string(),
                http_status: String::new(),
                body_bytes: 0,
                ms: t0.elapsed().as_millis() as u64,
                err: "tls handshake timeout".to_string(),
            };
        }
    };

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        path, host
    );
    if let Err(e) = tls.write_all(req.as_bytes()).await {
        c2s_task.abort();
        s2c_task.abort();
        return ProbeResult {
            code: g.code(),
            score: 45.0,
            stage: "TLS_OK".to_string(),
            http_status: String::new(),
            body_bytes: 0,
            ms: t0.elapsed().as_millis() as u64,
            err: e.to_string(),
        };
    }

    let max_rx = min_body_bytes.saturating_add(4096).max(48000);
    let mut raw = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut chunk = [0u8; 8192];
    while raw.len() < max_rx {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, tls.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => break,
        }
    }

    c2s_task.abort();
    s2c_task.abort();

    let ms = t0.elapsed().as_millis() as u64;
    let total_rx = raw.len();
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let Some(hend) = header_end else {
        return ProbeResult {
            code: g.code(),
            score: 45.0,
            stage: "TLS_OK".to_string(),
            http_status: String::new(),
            body_bytes: 0,
            ms,
            err: "no http head".to_string(),
        };
    };

    let head_str = String::from_utf8_lossy(&raw[..hend]);
    let http_status = head_str.lines().next().unwrap_or("").to_string();
    let body_len = total_rx.saturating_sub(hend + 4);

    let (stage, score) =
        classify_http_response_stage(total_rx, body_len, &http_status, min_body_bytes, g, ms);
    ProbeResult {
        code: g.code(),
        score,
        stage: stage.to_string(),
        http_status,
        body_bytes: body_len,
        ms,
        err: String::new(),
    }
}

/// Detect conflicting DPI bypass tools, foreign WinDivert drivers, or VPN TUN interfaces on Windows.
pub fn check_conflicts() -> Vec<String> {
    let mut warnings = Vec::new();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if let Ok(out) = std::process::Command::new("tasklist")
            .args(["/NH", "/FO", "CSV"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            for proc_name in ["winws.exe", "winws2.exe", "goodbyedpi.exe"] {
                if text.contains(proc_name) {
                    warnings.push(format!("Обнаружен конфликтующий процесс: {}", proc_name));
                }
            }
        }

        if let Ok(out) = std::process::Command::new("sc")
            .args(["query", "type=", "driver", "state=", "active"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if text.contains("windivert") {
                warnings.push("Активен сторонний драйвер WinDivert".to_string());
            }
        }

        if let Ok(out) = std::process::Command::new("netsh")
            .args(["interface", "show", "interface"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let low = line.to_ascii_lowercase();
                if low.contains("connected") || low.contains("подключен") {
                    for kw in ["wireguard", "wintun", "xray", "happ", "tailscale", "radmin"] {
                        if low.contains(kw) {
                            warnings.push(format!("Активен сторонний VPN/TUN интерфейс ({})", kw));
                            break;
                        }
                    }
                }
            }
        }
    }
    warnings
}

pub fn run_evo_discovery<F>(
    family: &str,
    exclusions: Option<PortExclusions>,
    cancel_flag: Arc<AtomicBool>,
    progress_cb: F,
) -> EvoResult
where
    F: Fn(String) + Send + Sync + 'static,
{
    let t0 = Instant::now();
    let Some((fam_key, host, path)) = family_target(family) else {
        return EvoResult::failure(family, "INVALID_FAMILY", t0);
    };
    let cancelled = || EvoResult::failure(fam_key, "CANCELLED", t0);
    if cancel_flag.load(Ordering::Acquire) {
        return cancelled();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return EvoResult::failure(fam_key, "LOCAL_ERROR", t0),
    };
    let stop = cancel_flag.clone();
    let discovery = async move {
        let Ok(conflicts) = tokio::task::spawn_blocking(check_conflicts).await else {
            return EvoResult::failure(fam_key, "LOCAL_ERROR", t0);
        };
        for c in &conflicts {
            progress_cb(format!("[EVO-КОНФЛИКТ] {}", c));
        }
        progress_cb(format!("[EVO] Поиск реального IPv4 для {}...", host));
        let ex = exclusions.clone();
        let dns_cancel = cancel_flag.clone();
        let Ok(Ok(real_ip)) = tokio::task::spawn_blocking(move || {
            resolve_ipv4_cancellable(host, ex.as_ref(), &dns_cancel)
        })
        .await
        else {
            return EvoResult {
                conflicts,
                ..EvoResult::failure(fam_key, "DNS_ERROR", t0)
            };
        };
        let seeds = seed_genomes();
        let plain_g = seeds[0].clone();
        progress_cb(format!("[EVO] Контрольная проверка PLAIN ({})...", real_ip));
        let plain_res = evaluate_genome_async(
            real_ip,
            host,
            path,
            &plain_g,
            Duration::from_millis(2200),
            24576,
            exclusions.clone(),
        )
        .await;

        if matches!(
            plain_res.stage.as_str(),
            "LOCAL_ERROR" | "CONNECT_ERROR" | "CONNECT_TIMEOUT"
        ) {
            return EvoResult {
                conflicts,
                candidates: vec![plain_res.clone()],
                ..EvoResult::failure(fam_key, &plain_res.stage, t0)
            };
        }

        // A successful baseline must pass the same threshold twice, too.
        if plain_res.stage == "PASS" {
            progress_cb("[EVO] Повторная проверка PLAIN (2/2)...".into());
            let repeat = evaluate_genome_async(
                real_ip,
                host,
                path,
                &plain_g,
                Duration::from_millis(2200),
                24576,
                exclusions,
            )
            .await;
            return EvoResult {
                conflicts,
                candidates: vec![plain_res.clone(), repeat.clone()],
                ..EvoResult::failure(fam_key, "UNVERIFIED", t0)
            }
            .finish(&plain_res, Some(&repeat));
        }

        progress_cb(format!(
            "[EVO] Gen-0: параллельный запуск 9 элитных стратегий для {}...",
            host
        ));
        let mut seen: HashSet<StrategyGenome> = seeds.iter().cloned().collect();
        let mut all_pairs: Vec<(StrategyGenome, ProbeResult)> = vec![(plain_g, plain_res)];

        let mut join_set = tokio::task::JoinSet::new();
        for g in seeds.into_iter().skip(1) {
            let ex = exclusions.clone();
            let h = host.to_string();
            let p = path.to_string();
            join_set.spawn(async move {
                let res = evaluate_genome_async(
                    real_ip,
                    &h,
                    &p,
                    &g,
                    Duration::from_millis(2600),
                    24576,
                    ex,
                )
                .await;
                (g, res)
            });
        }
        while let Some(res) = join_set.join_next().await {
            if let Ok(pair) = res {
                all_pairs.push(pair);
            }
        }
        all_pairs.sort_by(|a, b| {
            b.1.score
                .partial_cmp(&a.1.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        for gen_idx in 1..=2 {
            if cancel_flag.load(Ordering::Relaxed) {
                break;
            }
            if all_pairs[0].1.stage == "PASS" && all_pairs[0].1.score >= 80.0 {
                break;
            }
            progress_cb(format!(
                "[EVO] Gen-{}: мутация лучших кандидатов...",
                gen_idx
            ));
            let parents: Vec<StrategyGenome> =
                all_pairs.iter().take(3).map(|(g, _)| g.clone()).collect();
            let children = mutate_and_crossover(&parents, &mut seen, 8);
            if children.is_empty() {
                break;
            }
            let mut js = tokio::task::JoinSet::new();
            for g in children {
                let ex = exclusions.clone();
                let h = host.to_string();
                let p = path.to_string();
                js.spawn(async move {
                    let res = evaluate_genome_async(
                        real_ip,
                        &h,
                        &p,
                        &g,
                        Duration::from_millis(2600),
                        24576,
                        ex,
                    )
                    .await;
                    (g, res)
                });
            }
            while let Some(res) = js.join_next().await {
                if let Ok(pair) = res {
                    all_pairs.push(pair);
                }
            }
            all_pairs.sort_by(|a, b| {
                b.1.score
                    .partial_cmp(&a.1.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        }

        let best_g = all_pairs[0].0.clone();
        let best_r = all_pairs[0].1.clone();
        let mut repeat = None;
        if best_r.stage == "PASS" && !cancel_flag.load(Ordering::Relaxed) {
            progress_cb(format!(
                "[EVO] Повторная проверка 2/2 для {}...",
                best_r.code
            ));
            let v2 = evaluate_genome_async(
                real_ip,
                host,
                path,
                &best_g,
                Duration::from_millis(2600),
                24576,
                exclusions,
            )
            .await;
            repeat = Some(v2);
        }

        let mut candidates: Vec<_> = all_pairs.into_iter().map(|(_, r)| r).take(8).collect();
        if let Some(ref r) = repeat {
            candidates.insert(1, r.clone());
            candidates.truncate(8);
        }
        EvoResult {
            conflicts,
            candidates,
            ..EvoResult::failure(fam_key, &best_r.stage, t0)
        }
        .finish(&best_r, repeat.as_ref())
    };

    let result = rt.block_on(async {
        tokio::select! {
            biased;
            _ = wait_for_cancel(&stop) => cancelled(),
            result = discovery => result,
        }
    });
    // The OS resolver and process enumeration may outlive their cancelled waiter.
    rt.shutdown_background();
    if stop.load(Ordering::Acquire) {
        cancelled()
    } else {
        result
    }
}

async fn wait_for_cancel(flag: &AtomicBool) {
    while !flag.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::quic_core::{
        build_tls13_client_hello, has_ech_extension, parse_sni_from_client_hello,
    };

    #[test]
    fn invalid_input_never_falls_back_to_youtube() {
        for input in ["evo1я", "🤔я", "abc漢", "evo1:🚫", ""] {
            assert!(parse_evo_code(input).is_err());
        }
        let never = |_| panic!("unexpected probe");
        let bad = run_evo_discovery("unknown", None, Arc::new(AtomicBool::new(false)), never);
        assert_eq!(bad.status, "INVALID_FAMILY");
        assert!(!bad.can_auto_save());
        assert_eq!(family_target(" Instagram ").unwrap().0, "meta");
        let cancelled = run_evo_discovery("meta", None, Arc::new(AtomicBool::new(true)), never);
        assert_eq!(cancelled.status, "CANCELLED");
        assert!(!cancelled.can_auto_save());
    }

    #[test]
    fn large_http_errors_and_malformed_status_are_not_passes() {
        for status in [
            "HTTP/1.1 403 Forbidden",
            "HTTP/1.1 503 Service Unavailable",
            "HTTP/1.1 302 Found",
            "HTTP/1.1 2000",
            "invalid 200 OK",
            "",
        ] {
            let (stage, score) = classify_http_response_stage(
                25100,
                25000,
                status,
                24576,
                &StrategyGenome::plain(),
                100,
            );
            assert_ne!(stage, "PASS");
            assert!(score < 75.0);
        }
    }

    #[test]
    fn autosave_requires_two_passes_for_the_same_recipe() {
        for code in ["evo1:PLAIN", "evo1:0300/0304:tls_1w:sni_mid:0ms:none"] {
            let first = ProbeResult {
                code: code.into(),
                score: 95.0,
                stage: "PASS".into(),
                http_status: "HTTP/1.1 200 OK".into(),
                body_bytes: 25000,
                ms: 100,
                err: String::new(),
            };
            let finish = |repeat: Option<&ProbeResult>| {
                EvoResult::failure("meta", "UNVERIFIED", Instant::now()).finish(&first, repeat)
            };
            let fail = ProbeResult {
                stage: "DROP".into(),
                ..first.clone()
            };
            let other = ProbeResult {
                code: "other".into(),
                ..first.clone()
            };
            for repeat in [None, Some(&fail), Some(&other)] {
                let result = finish(repeat);
                assert_eq!(result.status, "UNVERIFIED");
                assert!(result.best_code.is_empty());
                assert!(!result.can_auto_save());
            }
            let mut ok = finish(Some(&first));
            assert_eq!(
                ok.status,
                if code == "evo1:PLAIN" {
                    "NOT_BLOCKED"
                } else {
                    "PASS"
                }
            );
            assert!(ok.can_auto_save());
            ok.verified_2_of_2 = false;
            assert!(!ok.can_auto_save());
        }
    }

    #[tokio::test]
    async fn cancellation_interrupts_wait() {
        let flag = AtomicBool::new(false);
        let cancel = async {
            tokio::task::yield_now().await;
            flag.store(true, Ordering::Release);
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(wait_for_cancel(&flag), cancel);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn runtime_and_probe_use_same_hello_plan() {
        let host = "www.youtube.com";
        let mut recipes = HashMap::from([
            ("profile:youtube".to_string(), "evo1:PLAIN".to_string()),
            (
                "youtube".to_string(),
                "evo1:0300/0304:tls_mw:pos1_sni:5ms:none".to_string(),
            ),
        ]);
        let (ch, _, _) = build_tls13_client_hello(host, false, b"", true);
        let mut raw = vec![0x16, 3, 1];
        raw.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        raw.extend_from_slice(&ch);
        let plan = HelloPlan::select(&raw, host, 0, || recipe_for_host(&recipes, host));
        let probe =
            HelloPlan::from_recipe(&raw, host, parse_evo_code(&recipes["youtube"]).unwrap());
        assert_eq!(probe.chunks, plan.chunks);
        assert!(plan.chunks.len() > 1);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let start = Instant::now();
        let sent = plan.write_to(&mut client.split().1).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(5));
        let mut bytes = vec![0; sent];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, probe.chunks.concat());
        recipes.remove("youtube");
        let plain = HelloPlan::select(&raw, host, 0, || recipe_for_host(&recipes, host));
        assert_eq!(plain.label, "PLAIN");
        assert_eq!(plain.chunks, vec![raw]);
    }

    #[test]
    fn test_evo_code_roundtrip_and_validation() {
        let plain = parse_evo_code("evo1:PLAIN").unwrap();
        assert_eq!(plain.split_mode, "plain");
        assert_eq!(format_evo_code(&plain), "evo1:PLAIN");

        let code = "evo1:0300/0304:tls_1w:sni_mid:0ms:none";
        let g = parse_evo_code(code).unwrap();
        assert_eq!(g.ver1, 0x0300);
        assert_eq!(g.ver2, 0x0304);
        assert_eq!(g.split_mode, "tls_1w");
        assert_eq!(g.cut_mode, "sni_mid");
        assert_eq!(g.delay_ms, 0);
        assert_eq!(g.extra, "none");
        assert_eq!(format_evo_code(&g), code);

        assert!(parse_evo_code("evo1:9999/0304:tls_1w:sni_mid:0ms:none").is_err());
        assert!(parse_evo_code("evo1:0300/0304:bad_mode:sni_mid:0ms:none").is_err());
        assert!(parse_evo_code("evo1:+300/0304:tls_1w:sni_mid:0ms:none").is_err());
        assert!(parse_evo_code("evo1:300/0304:tls_1w:sni_mid:0ms:none").is_err());
        assert!(parse_evo_code("evo1:00300/0304:tls_1w:sni_mid:0ms:none").is_err());
        assert!(parse_evo_code("invalid").is_err());

        // Plain normalization parity with Kotlin
        let p_norm = parse_evo_code("EVO1:0300/0304:plain:sni_mid:5ms:oob").unwrap();
        assert_eq!(p_norm, StrategyGenome::plain());
        assert_eq!(format_evo_code(&p_norm), "evo1:PLAIN");
    }

    #[test]
    fn test_strict_body_threshold_and_throttle_detection() {
        let g = parse_evo_code("evo1:0300/0304:tls_1w:sni_mid:0ms:none").unwrap();
        // 0B / tiny error response must NOT return PASS
        assert_eq!(
            classify_http_response_stage(120, 0, "HTTP/1.1 200 OK", 24576, &g, 100).0,
            "FAIL"
        );
        assert_eq!(
            classify_http_response_stage(800, 500, "HTTP/1.1 200 OK", 24576, &g, 100).0,
            "FAIL"
        );
        assert_eq!(
            classify_http_response_stage(24000, 23500, "HTTP/1.1 200 OK", 24576, &g, 100).0,
            "FAIL"
        );
        // 16KB throttle signature
        assert_eq!(
            classify_http_response_stage(16384, 15900, "HTTP/1.1 200 OK", 24576, &g, 100).0,
            "THROTTLE_16KB"
        );
        // >= 24576B body -> PASS
        let (st, sc) =
            classify_http_response_stage(25200, 24576, "HTTP/1.1 200 OK", 24576, &g, 120);
        assert_eq!(st, "PASS");
        assert!(sc >= 85.0);
    }

    #[test]
    fn test_transform_client_hello_all_modes_preserve_bytes() {
        let (ch, _, _) = build_tls13_client_hello("www.instagram.com", false, b"", true);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ch);

        for g in seed_genomes() {
            let chunks = transform_client_hello_chunks(&rec, "www.instagram.com", &g);
            assert!(!chunks.is_empty());
            let flat: Vec<u8> = chunks.into_iter().flatten().collect();
            if g.split_mode == "plain" || g.split_mode == "tcp_mw" {
                assert_eq!(flat, rec);
            } else {
                // Reassemble TLS records and assert exact handshake payload
                let mut reasm = Vec::new();
                let mut pos = 0;
                while pos + 5 <= flat.len() {
                    assert_eq!(flat[pos], 0x16);
                    let rl = u16::from_be_bytes([flat[pos + 3], flat[pos + 4]]) as usize;
                    reasm.extend_from_slice(&flat[pos + 5..pos + 5 + rl]);
                    pos += 5 + rl;
                }
                assert_eq!(pos, flat.len());
                assert_eq!(reasm, ch);
                assert!(has_ech_extension(&reasm));
                assert_eq!(
                    parse_sni_from_client_hello(&reasm).as_deref(),
                    Some("www.instagram.com")
                );
            }
        }
    }

    #[test]
    fn test_mutation_and_scoring() {
        let seeds = seed_genomes();
        let mut seen: HashSet<StrategyGenome> = seeds.iter().cloned().collect();
        let parents = seeds[1..4].to_vec();
        let children = mutate_and_crossover(&parents, &mut seen, 8);
        assert_eq!(children.len(), 8);
        for c in &children {
            assert_ne!(c.split_mode, "plain");
            assert!(parse_evo_code(&c.code()).is_ok());
        }
    }
}
