use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use ctr::Ctr128BE;
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha1::{Digest as Sha1Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

use super::quic_core::parse_sni_from_client_hello;
use super::relay_client::{open_helper_tcp_bridge_async, HelperStream};
use super::types::{safe_log, PortExclusions, PortGuard};

pub type Aes256Ctr = Ctr128BE<Aes256>;

pub const PROTO_ABRIDGED: u32 = 0xEFEF_EFEF;
pub const PROTO_INTERMEDIATE: u32 = 0xEEEE_EEEE;
pub const PROTO_PADDED_INTERMEDIATE: u32 = 0xDDDD_DDDD;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const TG_WEB_IPV6: &str = "2001:67c:4e8:f004::9";
pub const TG_WEB_IPV4_HOSTS: &[&str] = &["149.154.167.99"];
pub const TG_WEB_SNI_SUFFIXES: &[&str] = &[
    "telegram.org",
    "t.me",
    "telegram.me",
    "tdesktop.com",
    "telesco.pe",
];
pub const TG_EXCLUDE_IPV4_HOSTS: &[&str] = &["149.154.164.13", "149.154.167.99"];

const DEFAULT_ENCODED_CF_DOMAINS: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "vwbmtmoi.com",
];

pub const CF_ANYCAST_FALLBACK_IPS: &[&str] = &[
    "104.18.2.2",
    "162.159.135.42",
    "172.64.155.1",
    "104.18.0.1",
    "104.19.192.1",
    "104.18.32.7",
    "162.159.136.234",
];

pub fn dc_ipv6_addr(dc_id: u16) -> &'static str {
    match dc_id {
        1 => "2001:b28:f23d:f001::a",
        2 => "2001:67c:4e8:f002::a",
        3 => "2001:b28:f23d:f003::a",
        4 => "2001:67c:4e8:f004::a",
        5 => "2001:b28:f23f:f005::a",
        _ => "2001:67c:4e8:f002::a",
    }
}

pub fn decode_cf_domain(enc: &str) -> String {
    let Some(prefix) = enc.strip_suffix(".com") else {
        return enc.to_string();
    };
    let n = prefix.chars().filter(|c| c.is_ascii_alphabetic()).count() as i32;
    let mut out = String::with_capacity(prefix.len() + 6);
    for c in prefix.chars() {
        if c.is_ascii_lowercase() {
            let shifted = ((c as i32 - 97 - n).rem_euclid(26) + 97) as u8 as char;
            out.push(shifted);
        } else if c.is_ascii_uppercase() {
            let shifted = ((c as i32 - 65 - n).rem_euclid(26) + 65) as u8 as char;
            out.push(shifted);
        } else {
            out.push(c);
        }
    }
    out.push_str(".co.uk");
    out
}

pub fn default_cf_domains() -> Vec<String> {
    DEFAULT_ENCODED_CF_DOMAINS
        .iter()
        .map(|d| decode_cf_domain(d))
        .collect()
}

pub fn is_telegram_dc_ipv4(ip: &str) -> bool {
    if TG_EXCLUDE_IPV4_HOSTS.contains(&ip) {
        return false;
    }
    let Ok(v4) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, c, _] = v4.octets();
    (a == 149 && b == 154 && (160..=175).contains(&c))
        || (a == 91 && b == 108 && ((4..=23).contains(&c) || (56..=59).contains(&c)))
        || (a == 95 && b == 161 && (64..=79).contains(&c))
}

pub fn infer_dc_from_ipv4(ip: &str) -> u16 {
    let Ok(v4) = ip.parse::<Ipv4Addr>() else {
        return 2;
    };
    let [a, b, c, d] = v4.octets();
    if a == 149 && b == 154 {
        if c == 175 {
            return if d >= 100 { 3 } else { 1 };
        }
        if c == 167 {
            return if (90..=99).contains(&d) { 4 } else { 2 };
        }
        if (164..=166).contains(&c) {
            return 4;
        }
        if c == 171 {
            return 5;
        }
        return 2;
    }
    if a == 91 && b == 108 {
        return if (56..=59).contains(&c) { 5 } else { 4 };
    }
    if a == 95 && b == 161 {
        return 4;
    }
    2
}

pub fn parse_direct_obf2_init(init: &[u8], dst_ip: &str) -> Option<(u16, u32, Aes256Ctr)> {
    if init.len() < 64 {
        return None;
    }
    if init[0] == 0x16 && init[1] == 0x03 && init[2] <= 4 {
        return None;
    }
    if matches!(&init[..4], b"GET " | b"POST" | b"HEAD" | b"OPTI") {
        return None;
    }
    let key = &init[8..40];
    let iv = &init[40..56];
    let mut cipher = Aes256Ctr::new_from_slices(key, iv).ok()?;
    let mut dec = [0u8; 64];
    dec.copy_from_slice(&init[..64]);
    cipher.apply_keystream(&mut dec);

    let tag = u32::from_be_bytes(dec[56..60].try_into().ok()?);
    if tag != PROTO_ABRIDGED && tag != PROTO_INTERMEDIATE && tag != PROTO_PADDED_INTERMEDIATE {
        return None;
    }
    let dc_signed = i16::from_le_bytes(dec[60..62].try_into().ok()?);
    let mut dc_id = dc_signed.unsigned_abs();
    if !(1..=5).contains(&dc_id) {
        dc_id = infer_dc_from_ipv4(dst_ip);
    }
    Some((dc_id, tag, cipher))
}

pub struct MtprotoPacketSplitter {
    proto: u32,
    cipher: Aes256Ctr,
    cbuf: Vec<u8>,
    pbuf: Vec<u8>,
    disabled: bool,
}

impl MtprotoPacketSplitter {
    pub fn new(proto: u32, cipher: Aes256Ctr) -> Self {
        Self {
            proto,
            cipher,
            cbuf: Vec::new(),
            pbuf: Vec::new(),
            disabled: false,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.disabled {
            return vec![chunk.to_vec()];
        }
        let mut plain = chunk.to_vec();
        self.cipher.apply_keystream(&mut plain);
        self.cbuf.extend_from_slice(chunk);
        self.pbuf.extend_from_slice(&plain);

        let mut parts = Vec::new();
        let mut off = 0usize;
        let total = self.cbuf.len();
        while off < total {
            let Some(pkt_len) = self.next_len(off, total - off) else {
                break;
            };
            if pkt_len == 0 || pkt_len > 4 * 1024 * 1024 {
                parts.push(self.cbuf[off..].to_vec());
                off = total;
                self.disabled = true;
                break;
            }
            parts.push(self.cbuf[off..off + pkt_len].to_vec());
            off += pkt_len;
        }
        if off > 0 {
            self.cbuf.drain(..off);
            self.pbuf.drain(..off);
        }
        parts
    }

    fn next_len(&self, off: usize, avail: usize) -> Option<usize> {
        if avail == 0 {
            return None;
        }
        if self.proto == PROTO_ABRIDGED {
            let first = self.pbuf[off];
            let (payload_len, hdr_len) = if first == 0x7F || first == 0xFF {
                if avail < 4 {
                    return None;
                }
                let l = (self.pbuf[off + 1] as usize)
                    | ((self.pbuf[off + 2] as usize) << 8)
                    | ((self.pbuf[off + 3] as usize) << 16);
                (l * 4, 4usize)
            } else {
                (((first & 0x7F) as usize) * 4, 1usize)
            };
            if payload_len == 0 || hdr_len + payload_len > 4 * 1024 * 1024 {
                return Some(0);
            }
            let pkt_len = hdr_len + payload_len;
            return if avail >= pkt_len { Some(pkt_len) } else { None };
        }
        if self.proto == PROTO_INTERMEDIATE || self.proto == PROTO_PADDED_INTERMEDIATE {
            if avail < 4 {
                return None;
            }
            let raw = u32::from_le_bytes(self.pbuf[off..off + 4].try_into().unwrap());
            let payload_len = (raw & 0x7FFF_FFFF) as usize;
            if payload_len == 0 || 4 + payload_len > 4 * 1024 * 1024 {
                return Some(0);
            }
            let pkt_len = 4 + payload_len;
            return if avail >= pkt_len { Some(pkt_len) } else { None };
        }
        Some(0)
    }
}

async fn write_ws_frame<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    opcode: u8,
    data: &[u8],
) -> std::io::Result<()> {
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    let n = data.len();
    let mut frame = Vec::with_capacity(14 + n);
    frame.push(0x80 | (opcode & 0x0F));
    if n < 126 {
        frame.push(0x80 | (n as u8));
    } else if n < 65536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(n as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in data.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    w.write_all(&frame).await
}

async fn recv_exact_buffered<R: AsyncReadExt + Unpin>(
    r: &mut R,
    n: usize,
    prebuf: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    let mut tmp = [0u8; 8192];
    while prebuf.len() < n {
        match r.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(k) => prebuf.extend_from_slice(&tmp[..k]),
        }
    }
    let out = prebuf[..n].to_vec();
    prebuf.drain(..n);
    Some(out)
}

async fn read_ws_frame<R: AsyncReadExt + Unpin>(
    r: &mut R,
    prebuf: &mut Vec<u8>,
) -> Option<(u8, Vec<u8>)> {
    let h = recv_exact_buffered(r, 2, prebuf).await?;
    let opcode = h[0] & 0x0F;
    let masked = (h[1] & 0x80) != 0;
    let mut ln = (h[1] & 0x7F) as usize;
    if ln == 126 {
        let b = recv_exact_buffered(r, 2, prebuf).await?;
        ln = u16::from_be_bytes([b[0], b[1]]) as usize;
    } else if ln == 127 {
        let b = recv_exact_buffered(r, 8, prebuf).await?;
        ln = u64::from_be_bytes(b.try_into().ok()?) as usize;
    }
    if ln > 16 * 1024 * 1024 {
        return None;
    }
    let mask = if masked {
        Some(recv_exact_buffered(r, 4, prebuf).await?)
    } else {
        None
    };
    let mut payload = if ln > 0 {
        recv_exact_buffered(r, ln, prebuf).await?
    } else {
        Vec::new()
    };
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Some((opcode, payload))
}

async fn ws_handshake_on_stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    host: &str,
) -> Option<Vec<u8>> {
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let ws_key = B64_STD.encode(key_raw);
    let mut sha = Sha1::new();
    sha.update(ws_key.as_bytes());
    sha.update(WS_GUID.as_bytes());
    let expected_accept = B64_STD.encode(sha.finalize());

    let req = format!(
        "GET /apiws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n",
        host, ws_key
    );
    tokio::time::timeout(Duration::from_millis(3500), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
    while !resp.windows(4).any(|w| w == b"\r\n\r\n") && resp.len() < 4096 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return None;
        }
        match tokio::time::timeout(rem, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => resp.extend_from_slice(&buf[..n]),
        }
    }
    let hdr_end = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr_text = String::from_utf8_lossy(&resp[..hdr_end]);
    let prebuf = resp[hdr_end + 4..].to_vec();
    let mut lines = hdr_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut upgrade_ok = false;
    let mut accept_ok = false;
    for hl in lines {
        if let Some((k, v)) = hl.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "upgrade" && vt.eq_ignore_ascii_case("websocket") {
                upgrade_ok = true;
            } else if kl == "sec-websocket-accept" && vt == expected_accept {
                accept_ok = true;
            }
        }
    }
    if !status_line.contains(" 101 ") || !upgrade_ok || !accept_ok {
        return None;
    }
    Some(prebuf)
}

#[derive(Clone)]
pub struct PersonalBridgeConfig {
    pub helper_host: String,
    pub helper_port: u16,
    pub token: String,
    pub use_tls: bool,
    pub spki_pins: Vec<String>,
}

struct WsState {
    bridge_retry_after: Instant,
    ipv6_blocked_until: Instant,
    cf_v6_blocked_until: Instant,
    cf_cooldown: HashMap<(String, bool), Instant>,
    dead_cf_ips: HashMap<String, Instant>,
    preferred_cf_domain: Option<String>,
    preferred_cf_ip: Option<String>,
    prefer_ws80_until: Instant,
    seen_log: HashSet<String>,
}

impl WsState {
    fn new() -> Self {
        let past = Instant::now() - Duration::from_secs(1);
        Self {
            bridge_retry_after: past,
            ipv6_blocked_until: past,
            cf_v6_blocked_until: past,
            cf_cooldown: HashMap::new(),
            dead_cf_ips: HashMap::new(),
            preferred_cf_domain: None,
            preferred_cf_ip: None,
            prefer_ws80_until: past,
            seen_log: HashSet::new(),
        }
    }
}

pub struct TelegramWsServer {
    pub port: u16,
    personal_bridge: Option<PersonalBridgeConfig>,
    exclusions: Option<PortExclusions>,
    log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
    running: Arc<AtomicBool>,
    stop_tx: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>>,
    server_thread: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    state: Arc<Mutex<WsState>>,
    tls_cfg: Arc<rustls::ClientConfig>,

    pub total_conns: Arc<AtomicU64>,
    pub total_bytes: Arc<AtomicU64>,
    pub rx_bytes: Arc<AtomicU64>,
    pub tx_bytes: Arc<AtomicU64>,
}

impl TelegramWsServer {
    pub fn new(
        port: u16,
        personal_bridge: Option<PersonalBridgeConfig>,
        exclusions: Option<PortExclusions>,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
    ) -> Arc<Self> {
        crate::ensure_crypto_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        Arc::new(Self {
            port,
            personal_bridge,
            exclusions,
            log_cb,
            running: Arc::new(AtomicBool::new(false)),
            stop_tx: Arc::new(Mutex::new(None)),
            server_thread: Arc::new(Mutex::new(None)),
            state: Arc::new(Mutex::new(WsState::new())),
            tls_cfg,
            total_conns: Arc::new(AtomicU64::new(0)),
            total_bytes: Arc::new(AtomicU64::new(0)),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            tx_bytes: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        let addr: SocketAddr = format!("0.0.0.0:{}", self.port)
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        let std_l = StdTcpListener::bind(addr).map_err(|e| e.to_string())?;
        std_l.set_nonblocking(true).map_err(|e| e.to_string())?;

        let (stx, mut srx) = tokio::sync::broadcast::channel::<()>(1);
        *self.stop_tx.lock().unwrap() = Some(stx);
        self.running.store(true, Ordering::Relaxed);

        let me = self.clone();
        let jh = std::thread::Builder::new()
            .name("tg-ws-bridge".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tg ws runtime");
                rt.block_on(async move {
                    let Ok(listener) = TcpListener::from_std(std_l) else {
                        return;
                    };
                    loop {
                        tokio::select! {
                            res = listener.accept() => {
                                match res {
                                    Ok((cli, peer)) => {
                                        let me2 = me.clone();
                                        let orig_dst_ip = peer.ip().to_string();
                                        tokio::spawn(async move {
                                            me2.handle_client(cli, &orig_dst_ip).await;
                                        });
                                    }
                                    Err(_) => break,
                                }
                            }
                            _ = srx.recv() => break,
                        }
                    }
                    drop(listener);
                });
                rt.shutdown_timeout(Duration::from_millis(250));
            })
            .map_err(|e| format!("spawn tg bridge failed: {}", e))?;
        *self.server_thread.lock().unwrap() = Some(jh);
        Ok(())
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        let tx_opt = self.stop_tx.lock().unwrap().take();
        if let Some(tx) = tx_opt {
            let _ = tx.send(());
        }
        let jh_opt = self.server_thread.lock().unwrap().take();
        if let Some(jh) = jh_opt {
            if jh.thread().id() != std::thread::current().id() {
                let _ = jh.join();
            }
        }
    }

    fn count_tx(&self, n: usize) {
        self.total_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    async fn connect_tcp_excluded(
        &self,
        sa: SocketAddr,
        timeout: Duration,
    ) -> Option<(TcpStream, Option<PortGuard>)> {
        if let Some(ref ex) = self.exclusions {
            let sock = if sa.is_ipv4() {
                TcpSocket::new_v4().ok()?
            } else {
                TcpSocket::new_v6().ok()?
            };
            let bind_sa: SocketAddr = if sa.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            sock.bind(bind_sa).ok()?;
            let lport = sock.local_addr().ok()?.port();
            let guard = ex.guard_tcp(lport);
            let stream = tokio::time::timeout(timeout, sock.connect(sa))
                .await
                .ok()?
                .ok()?;
            stream.set_nodelay(true).ok();
            return Some((stream, Some(guard)));
        }
        let stream = tokio::time::timeout(timeout, TcpStream::connect(sa))
            .await
            .ok()?
            .ok()?;
        stream.set_nodelay(true).ok();
        Some((stream, None))
    }

    async fn connect_v6(&self, ip6: Ipv6Addr, timeout: Duration) -> Option<(TcpStream, Option<PortGuard>)> {
        let sa = SocketAddr::new(IpAddr::V6(ip6), 443);
        self.connect_tcp_excluded(sa, timeout).await
    }

    async fn open_ipv6_for_host_or_dc(
        &self,
        sni: &str,
        dc_id: u16,
        orig_dst_ip: &str,
    ) -> Option<(TcpStream, Option<PortGuard>)> {
        let sni_l = sni.trim().to_ascii_lowercase();
        let sni_l = sni_l.trim_end_matches('.');
        if TG_WEB_IPV4_HOSTS.contains(&orig_dst_ip)
            || TG_WEB_SNI_SUFFIXES
                .iter()
                .any(|&s| sni_l == s || sni_l.ends_with(&format!(".{}", s)))
        {
            if let Ok(ip6) = TG_WEB_IPV6.parse::<Ipv6Addr>() {
                if let Some(res) = self.connect_v6(ip6, Duration::from_secs(2)).await {
                    return Some(res);
                }
            }
        }
        if !sni_l.is_empty() {
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((sni_l, 443)),
            )
            .await
            {
                for sa in addrs.filter(|a| a.is_ipv6()).take(2) {
                    if let Some(res) = self.connect_tcp_excluded(sa, Duration::from_secs(2)).await {
                        return Some(res);
                    }
                }
            }
            return None;
        }
        let ip6: Ipv6Addr = dc_ipv6_addr(dc_id).parse().ok()?;
        self.connect_v6(ip6, Duration::from_millis(1200)).await
    }

    async fn try_connect_ws(
        &self,
        host: &str,
        use_tls: bool,
    ) -> Option<(HelperStream, Vec<u8>, String, Option<PortGuard>)> {
        let port = if use_tls { 443 } else { 80 };
        let infos: Vec<SocketAddr> = match tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((host, port)),
        )
        .await
        {
            Ok(Ok(it)) => it.collect(),
            _ => Vec::new(),
        };
        let now = Instant::now();
        let mut candidates: Vec<(SocketAddr, bool, String)> = Vec::new();
        {
            let st = self.state.lock().unwrap();
            if now >= st.cf_v6_blocked_until {
                if let Some(v6) = infos.iter().find(|a| a.is_ipv6()) {
                    candidates.push((*v6, true, v6.ip().to_string()));
                }
            }
            let mut seen_v4 = HashSet::new();
            let push_v4 = |ip_s: &str,
                           seen: &mut HashSet<String>,
                           cands: &mut Vec<(SocketAddr, bool, String)>| {
                if ip_s.is_empty() || seen.contains(ip_s) {
                    return;
                }
                if use_tls {
                    if let Some(&until) = st.dead_cf_ips.get(ip_s) {
                        if now < until {
                            return;
                        }
                    }
                }
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    seen.insert(ip_s.to_string());
                    cands.push((SocketAddr::new(IpAddr::V4(ip), port), false, ip_s.to_string()));
                }
            };
            if use_tls {
                if let Some(ref pref) = st.preferred_cf_ip {
                    push_v4(pref, &mut seen_v4, &mut candidates);
                }
            }
            for a in infos.iter().filter(|a| a.is_ipv4()).take(2) {
                push_v4(&a.ip().to_string(), &mut seen_v4, &mut candidates);
            }
            if use_tls {
                let mut added = 0;
                for &ip in CF_ANYCAST_FALLBACK_IPS {
                    if added >= 3 {
                        break;
                    }
                    if !seen_v4.contains(ip) {
                        push_v4(ip, &mut seen_v4, &mut candidates);
                        added += 1;
                    }
                }
            } else if seen_v4.is_empty() {
                push_v4(CF_ANYCAST_FALLBACK_IPS[0], &mut seen_v4, &mut candidates);
            }
        }

        for (sa, is_v6, ip_lbl) in candidates.into_iter().take(if use_tls { 2 } else { 3 }) {
            let tout = if is_v6 {
                Duration::from_millis(1400)
            } else {
                Duration::from_millis(1500)
            };
            let (tcp, tcp_guard) = match self.connect_tcp_excluded(sa, tout).await {
                Some(res) => res,
                None => {
                    let mut st = self.state.lock().unwrap();
                    if is_v6 {
                        st.cf_v6_blocked_until = Instant::now() + Duration::from_secs(300);
                    } else if use_tls {
                        st.dead_cf_ips
                            .insert(ip_lbl.clone(), Instant::now() + Duration::from_secs(300));
                        if st.preferred_cf_ip.as_deref() == Some(ip_lbl.as_str()) {
                            st.preferred_cf_ip = None;
                        }
                    }
                    continue;
                }
            };

            let mut stream = if use_tls {
                let Ok(sn) = ServerName::try_from(host.to_string()) else {
                    continue;
                };
                let conn = TlsConnector::from(self.tls_cfg.clone());
                match tokio::time::timeout(tout, conn.connect(sn, tcp)).await {
                    Ok(Ok(tls)) => HelperStream::Tls(tls),
                    _ => continue,
                }
            } else {
                HelperStream::Plain(tcp)
            };

            if let Some(prebuf) = ws_handshake_on_stream(&mut stream, host).await {
                if use_tls && !is_v6 {
                    let mut st = self.state.lock().unwrap();
                    st.preferred_cf_ip = Some(ip_lbl.clone());
                    st.dead_cf_ips.remove(&ip_lbl);
                }
                return Some((stream, prebuf, ip_lbl, tcp_guard));
            }
        }
        None
    }

    async fn open_cf_ws(
        &self,
        dc_id: u16,
    ) -> Option<(HelperStream, Vec<u8>, String, Option<PortGuard>)> {
        let now = Instant::now();
        let mut domains = default_cf_domains();
        let prefer_ws80 = {
            let st = self.state.lock().unwrap();
            if let Some(ref pref) = st.preferred_cf_domain {
                if let Some(pos) = domains.iter().position(|d| d == pref) {
                    let item = domains.remove(pos);
                    domains.insert(0, item);
                }
            }
            now < st.prefer_ws80_until
        };

        if prefer_ws80 {
            for dom in domains.iter().take(2) {
                let host = format!("kws{}.{}", dc_id, dom);
                if let Some((s, pre, ip_lbl, guard)) = self.try_connect_ws(&host, false).await {
                    self.state.lock().unwrap().preferred_cf_domain = Some(dom.clone());
                    return Some((s, pre, format!("{}:80@{}", host, ip_lbl), guard));
                }
            }
            self.state.lock().unwrap().prefer_ws80_until = Instant::now() - Duration::from_secs(1);
        }

        let mut attempts = 0;
        for dom in &domains {
            if attempts >= 2 {
                break;
            }
            let key = (dom.clone(), true);
            {
                let st = self.state.lock().unwrap();
                if let Some(&until) = st.cf_cooldown.get(&key) {
                    if now < until {
                        continue;
                    }
                }
            }
            attempts += 1;
            let host = format!("kws{}.{}", dc_id, dom);
            if let Some((s, pre, ip_lbl, guard)) = self.try_connect_ws(&host, true).await {
                let mut st = self.state.lock().unwrap();
                st.preferred_cf_domain = Some(dom.clone());
                st.cf_cooldown.remove(&key);
                st.prefer_ws80_until = Instant::now() - Duration::from_secs(1);
                return Some((s, pre, format!("{}:443@{}", host, ip_lbl), guard));
            }
            self.state
                .lock()
                .unwrap()
                .cf_cooldown
                .insert(key, Instant::now() + Duration::from_secs(30));
        }

        for dom in domains.iter().take(2) {
            let host = format!("kws{}.{}", dc_id, dom);
            if let Some((s, pre, ip_lbl, guard)) = self.try_connect_ws(&host, false).await {
                let mut st = self.state.lock().unwrap();
                st.preferred_cf_domain = Some(dom.clone());
                st.prefer_ws80_until = Instant::now() + Duration::from_secs(180);
                return Some((s, pre, format!("{}:80@{}", host, ip_lbl), guard));
            }
        }
        None
    }

    async fn handle_client(self: Arc<Self>, mut cli: TcpStream, orig_dst_ip: &str) {
        cli.set_nodelay(true).ok();
        let mut first = vec![0u8; 4096];
        let n = match tokio::time::timeout(Duration::from_secs(6), cli.read(&mut first)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return,
        };
        first.truncate(n);

        // 1) HTTPS web request to t.me / web.telegram.org
        if first.len() >= 48 && first[0] == 0x16 && first[1] == 0x03 && first[2] <= 4 && first[5] == 0x01 {
            let sni = parse_sni_from_client_hello(&first[5..]).unwrap_or_default();
            let Some((mut up, _guard)) = self
                .open_ipv6_for_host_or_dc(&sni, infer_dc_from_ipv4(orig_dst_ip), orig_dst_ip)
                .await
            else {
                return;
            };
            if up.write_all(&first).await.is_err() {
                return;
            }
            self.total_conns.fetch_add(1, Ordering::Relaxed);
            let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
            return;
        }

        // 2) MTProto Obfuscated2 (need >= 64 bytes)
        let mut buf = first;
        while buf.len() < 64 {
            let mut more = vec![0u8; 64 - buf.len()];
            match tokio::time::timeout(Duration::from_secs(4), cli.read(&mut more)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return,
                Ok(Ok(k)) => buf.extend_from_slice(&more[..k]),
            }
        }
        let init_bytes = &buf[..64];
        let extra_bytes = &buf[64..];
        let obf = parse_direct_obf2_init(init_bytes, orig_dst_ip);
        let dc_id = obf.as_ref().map(|x| x.0).unwrap_or_else(|| infer_dc_from_ipv4(orig_dst_ip));

        // Tier 0: Personal EU TCP_BRIDGE
        if let Some(ref pb) = self.personal_bridge {
            let retry_ok = Instant::now() >= self.state.lock().unwrap().bridge_retry_after;
            if retry_ok {
                if let Ok((mut up, _guard, resolved_ip)) = open_helper_tcp_bridge_async(
                    &pb.helper_host,
                    pb.helper_port,
                    &pb.token,
                    orig_dst_ip,
                    443,
                    pb.use_tls,
                    &pb.spki_pins,
                    Duration::from_secs(6),
                    self.exclusions.as_ref(),
                )
                .await
                {
                    self.total_conns.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut st = self.state.lock().unwrap();
                        if st.seen_log.insert("tg:bridge".to_string()) {
                            safe_log(
                                &format!(
                                    "[TELEGRAM] DC{} -> личный EU-мост ({}, без троттлинга ТСПУ)",
                                    dc_id, resolved_ip
                                ),
                                self.log_cb.as_ref(),
                            );
                        }
                    }
                    if up.write_all(init_bytes).await.is_err() {
                        return;
                    }
                    self.count_tx(init_bytes.len());
                    if !extra_bytes.is_empty() {
                        if up.write_all(extra_bytes).await.is_err() {
                            return;
                        }
                        self.count_tx(extra_bytes.len());
                    }
                    self.pipe_stream(cli, up).await;
                    return;
                } else {
                    self.state.lock().unwrap().bridge_retry_after =
                        Instant::now() + Duration::from_secs(30);
                }
            }
        }

        // Tier 1: Direct Telegram IPv6 DC
        let v6_ok = Instant::now() >= self.state.lock().unwrap().ipv6_blocked_until;
        if v6_ok {
            if let Ok(ip6) = dc_ipv6_addr(dc_id).parse::<Ipv6Addr>() {
                if let Some((mut up, _guard)) =
                    self.connect_v6(ip6, Duration::from_millis(1200)).await
                {
                    self.total_conns.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut st = self.state.lock().unwrap();
                        if st.seen_log.insert("tg:v6".to_string()) {
                            safe_log(
                                &format!("[TELEGRAM] DC{} -> прямой IPv6 (без серверов)", dc_id),
                                self.log_cb.as_ref(),
                            );
                        }
                    }
                    if up.write_all(init_bytes).await.is_err() {
                        return;
                    }
                    self.count_tx(init_bytes.len());
                    if !extra_bytes.is_empty() {
                        if up.write_all(extra_bytes).await.is_err() {
                            return;
                        }
                        self.count_tx(extra_bytes.len());
                    }
                    self.pipe_stream(cli, up).await;
                    return;
                }
            }
            self.state.lock().unwrap().ipv6_blocked_until =
                Instant::now() + Duration::from_secs(60);
        }

        // Tier 2: Cloudflare WebSocket /apiws
        let Some((_dc, proto_tag, shadow_cipher)) = obf else {
            return;
        };
        let Some((ws_stream, ws_prebuf, ws_label, _ws_guard)) = self.open_cf_ws(dc_id).await else {
            return;
        };
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            if st.seen_log.insert("tg:ws".to_string()) {
                safe_log(
                    &format!(
                        "[TELEGRAM-WS] DC{} -> Cloudflare WebSocket ({}, 0 байт на сервере)",
                        dc_id, ws_label
                    ),
                    self.log_cb.as_ref(),
                );
            }
        }
        self.bridge_ws(
            cli,
            ws_stream,
            ws_prebuf,
            init_bytes,
            extra_bytes,
            proto_tag,
            shadow_cipher,
        )
        .await;
    }

    async fn pipe_stream<U: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
        &self,
        cli: TcpStream,
        up: U,
    ) {
        let (mut cr, mut cw) = cli.into_split();
        let (mut ur, mut uw) = tokio::io::split(up);
        let tot1 = self.total_bytes.clone();
        let tx1 = self.tx_bytes.clone();
        let tot2 = self.total_bytes.clone();
        let rx2 = self.rx_bytes.clone();

        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 131072];
            while let Ok(n) = cr.read(&mut buf).await {
                if n == 0 || uw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                tot1.fetch_add(n as u64, Ordering::Relaxed);
                tx1.fetch_add(n as u64, Ordering::Relaxed);
            }
            let _ = uw.shutdown().await;
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 131072];
            while let Ok(n) = ur.read(&mut buf).await {
                if n == 0 || cw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                tot2.fetch_add(n as u64, Ordering::Relaxed);
                rx2.fetch_add(n as u64, Ordering::Relaxed);
            }
            let _ = cw.shutdown().await;
        });
        let _ = tokio::join!(t1, t2);
    }

    #[allow(clippy::too_many_arguments)]
    async fn bridge_ws(
        &self,
        cli: TcpStream,
        ws_stream: HelperStream,
        mut ws_prebuf: Vec<u8>,
        init_bytes: &[u8],
        extra_bytes: &[u8],
        proto_tag: u32,
        shadow_cipher: Aes256Ctr,
    ) {
        let (mut cr, mut cw) = cli.into_split();
        let (mut wr, ww) = tokio::io::split(ws_stream);
        let ww = Arc::new(tokio::sync::Mutex::new(ww));
        let mut splitter = MtprotoPacketSplitter::new(proto_tag, shadow_cipher);

        {
            let mut w = ww.lock().await;
            if write_ws_frame(&mut *w, 0x02, init_bytes).await.is_err() {
                return;
            }
            if !extra_bytes.is_empty() {
                for p in splitter.feed(extra_bytes) {
                    if write_ws_frame(&mut *w, 0x02, &p).await.is_err() {
                        return;
                    }
                }
            }
        }

        let ww_rx = ww.clone();
        let tot_rx = self.total_bytes.clone();
        let rx_c = self.rx_bytes.clone();
        let rx_task = tokio::spawn(async move {
            while let Some((op, payload)) = read_ws_frame(&mut wr, &mut ws_prebuf).await {
                match op {
                    0x00 | 0x01 | 0x02 => {
                        if !payload.is_empty() {
                            if cw.write_all(&payload).await.is_err() {
                                break;
                            }
                            tot_rx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                            rx_c.fetch_add(payload.len() as u64, Ordering::Relaxed);
                        }
                    }
                    0x09 => {
                        let mut w = ww_rx.lock().await;
                        let _ = write_ws_frame(&mut *w, 0x0A, &payload).await;
                    }
                    0x08 => break,
                    _ => {}
                }
            }
            let _ = cw.shutdown().await;
        });

        let mut buf = [0u8; 65536];
        while let Ok(n) = cr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let parts = splitter.feed(&buf[..n]);
            if !parts.is_empty() {
                let mut w = ww.lock().await;
                let mut failed = false;
                for p in parts {
                    if write_ws_frame(&mut *w, 0x02, &p).await.is_err() {
                        failed = true;
                        break;
                    }
                    self.count_tx(p.len());
                }
                if failed {
                    break;
                }
            }
        }

        {
            let mut w = ww.lock().await;
            let _ = write_ws_frame(&mut *w, 0x08, &[]).await;
            let _ = w.shutdown().await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_task).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telegram_dc_ip_and_cf_domain_decode() {
        assert!(is_telegram_dc_ipv4("149.154.167.51"));
        assert!(!is_telegram_dc_ipv4("149.154.167.99"));
        assert!(!is_telegram_dc_ipv4("149.154.164.13"));
        assert!(is_telegram_dc_ipv4("91.108.56.100"));
        assert_eq!(infer_dc_from_ipv4("149.154.167.51"), 2);
        assert_eq!(infer_dc_from_ipv4("91.108.56.100"), 5);

        let domains = default_cf_domains();
        assert_eq!(domains.len(), 10);
        assert!(domains.iter().all(|d| d.ends_with(".co.uk")));
    }

    #[test]
    fn test_obf2_init_and_mtproto_splitter() {
        let mut plain = [0u8; 64];
        plain[56..60].copy_from_slice(&PROTO_INTERMEDIATE.to_be_bytes());
        plain[60..62].copy_from_slice(&2i16.to_le_bytes());

        let mut init = [0u8; 64];
        init[8..40].copy_from_slice(&[0x11u8; 32]);
        init[40..56].copy_from_slice(&[0x22u8; 16]);
        let mut enc = Aes256Ctr::new_from_slices(&init[8..40], &init[40..56]).unwrap();
        let mut enc_block = plain;
        enc.apply_keystream(&mut enc_block);
        init[56..64].copy_from_slice(&enc_block[56..64]);

        let (dc, tag, shadow) = parse_direct_obf2_init(&init, "149.154.167.51").unwrap();
        assert_eq!(dc, 2);
        assert_eq!(tag, PROTO_INTERMEDIATE);

        // Encrypt two intermediate frames and verify MtprotoPacketSplitter splits them cleanly
        let mut p1 = vec![4, 0, 0, 0, 0xAA, 0xBB, 0xCC, 0xDD];
        let mut p2 = vec![8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut stream = Vec::new();
        stream.extend_from_slice(&p1);
        stream.extend_from_slice(&p2);
        let mut c_enc = Aes256Ctr::new_from_slices(&init[8..40], &init[40..56]).unwrap();
        let mut dummy = [0u8; 64];
        c_enc.apply_keystream(&mut dummy);
        c_enc.apply_keystream(&mut stream);

        let mut splitter = MtprotoPacketSplitter::new(tag, shadow);
        let out = splitter.feed(&stream);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), 8);
        assert_eq!(out[1].len(), 12);
        let _ = (&mut p1, &mut p2);
    }
}
