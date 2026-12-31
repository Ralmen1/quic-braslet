//! Lightweight Zero-VPS Telegram MTProto-over-WebSocket + IPv6 bridge for iOS.
//!
//! Used when:
//! - Running in Local mode (no EU VPS), or
//! - Using the Built-in Public EU server (which only allowlists AI domains), or
//! - Falling back if a personal EU server is temporarily unreachable.
//!
//! Preserves Telegram's native end-to-end MTProto + Obfuscated2 encryption verbatim:
//! reads the 64-byte Obfuscated2 header (extracting DC 1..5 + AES-256-CTR packet framing),
//! tries direct Telegram IPv6 DC first, then `wss://kws{dc}.web.telegram.org/apiws`
//! (with IEEE S&P 2025 SPLIT_0300_0304 over `IP_BOUND_IF`), and optionally Cloudflare
//! `/apiws` relay domains if enabled in settings.

use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use ctr::Ctr128BE;
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha1::{Digest as Sha1Digest, Sha1};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::ios_socket::connect_outbound_tcp;
use crate::net::protocol::transform_client_hello_split;
use crate::net::types::{is_public_unicast_ipv4, write_all_flush_timeout, PRE_PIPE_WRITE_TIMEOUT};

pub type Aes256Ctr = Ctr128BE<Aes256>;

const PROTO_ABRIDGED: u32 = 0xEFEF_EFEF;
const PROTO_INTERMEDIATE: u32 = 0xEEEE_EEEE;
const PROTO_PADDED_INTERMEDIATE: u32 = 0xDDDD_DDDD;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const TG_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

pub const CF_TG_RELAY_DOMAINS: &[&str] = &[
    "pclead.co.uk",
    "offshor.co.uk",
    "cakeisalie.co.uk",
    "noskomnadzor.co.uk",
    "lovetrue.co.uk",
];

pub const CF_ANYCAST_IPS: &[&str] = &[
    "104.18.2.2",
    "162.159.135.42",
    "172.64.155.1",
    "104.18.32.7",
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

pub fn infer_dc_from_ip(ip: IpAddr) -> u16 {
    match ip {
        IpAddr::V4(v4) => {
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
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0x2001 && s[1] == 0x0b28 && s[2] == 0xf23d {
                return if s[3] == 0xf003 { 3 } else { 1 };
            }
            if s[0] == 0x2001 && s[1] == 0x0b28 && s[2] == 0xf23f {
                return 5;
            }
            if s[0] == 0x2001 && s[1] == 0x067c && s[2] == 0x04e8 {
                return if s[3] == 0xf004 { 4 } else { 2 };
            }
            2
        }
    }
}

pub fn parse_direct_obf2_init(init: &[u8], fallback_dc: u16) -> Option<(u16, u32, Aes256Ctr)> {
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
        dc_id = fallback_dc;
    }
    Some((dc_id, tag, cipher))
}

struct MtprotoPacketSplitter {
    proto: u32,
    cipher: Aes256Ctr,
    cbuf: Vec<u8>,
    pbuf: Vec<u8>,
    disabled: bool,
}

impl MtprotoPacketSplitter {
    fn new(proto: u32, cipher: Aes256Ctr) -> Self {
        Self {
            proto,
            cipher,
            cbuf: Vec::new(),
            pbuf: Vec::new(),
            disabled: false,
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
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

/// Splits the first TLS ClientHello record (`0x0300`/`0x0304`) to bypass TSPU SNI filtering on WSS.
struct SplitTlsStream {
    inner: TcpStream,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    passthrough: bool,
}

impl SplitTlsStream {
    fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            in_buf: Vec::with_capacity(512),
            out_buf: Vec::new(),
            out_pos: 0,
            passthrough: false,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero draining split TLS",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SplitTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.passthrough {
            if !self.out_buf.is_empty() {
                match self.poll_drain(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        self.in_buf.extend_from_slice(buf);
        if self.in_buf.len() >= 5 {
            if self.in_buf[0] != 0x16 || self.in_buf[1] != 0x03 || self.in_buf[2] > 0x04 {
                self.out_buf = std::mem::take(&mut self.in_buf);
                self.passthrough = true;
            } else {
                let rec_len = u16::from_be_bytes([self.in_buf[3], self.in_buf[4]]) as usize;
                let total = 5 + rec_len;
                if self.in_buf.len() >= total {
                    let raw = std::mem::take(&mut self.in_buf);
                    let split = transform_client_hello_split(&raw[..total], 0x0300, 0x0304, true);
                    self.out_buf = split;
                    if raw.len() > total {
                        self.out_buf.extend_from_slice(&raw[total..]);
                    }
                    self.passthrough = true;
                }
            }
        }
        if !self.out_buf.is_empty() {
            let _ = self.poll_drain(cx);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.in_buf.is_empty() {
            let raw = std::mem::take(&mut self.in_buf);
            self.out_buf.extend_from_slice(&raw);
            self.passthrough = true;
        }
        if !self.out_buf.is_empty() {
            match self.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

fn build_tls_client_config() -> Arc<rustls::ClientConfig> {
    crate::ensure_crypto_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    )
}

async fn write_ws_frame<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    opcode: u8,
    data: &[u8],
) -> io::Result<()> {
    let mut mask = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut mask);
    let len = data.len();
    let mut hdr = Vec::with_capacity(14 + len);
    hdr.push(0x80 | (opcode & 0x0F));
    if len < 126 {
        hdr.push(0x80 | (len as u8));
    } else if len <= 65535 {
        hdr.push(0x80 | 126);
        hdr.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        hdr.push(0x80 | 127);
        hdr.extend_from_slice(&(len as u64).to_be_bytes());
    }
    hdr.extend_from_slice(&mask);
    let start = hdr.len();
    hdr.extend_from_slice(data);
    for (i, b) in hdr[start..].iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    w.write_all(&hdr).await?;
    w.flush().await
}

async fn read_exact_with_pre<R: AsyncReadExt + Unpin>(
    r: &mut R,
    pre: &mut Vec<u8>,
    out: &mut [u8],
    timeout: Duration,
) -> io::Result<()> {
    let mut got = 0usize;
    if !pre.is_empty() {
        let take = pre.len().min(out.len());
        out[..take].copy_from_slice(&pre[..take]);
        pre.drain(..take);
        got = take;
    }
    while got < out.len() {
        let n = tokio::time::timeout(timeout, r.read(&mut out[got..]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ws read timeout"))??;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "ws eof"));
        }
        got += n;
    }
    Ok(())
}

async fn read_ws_frame<R: AsyncReadExt + Unpin>(
    r: &mut R,
    pre: &mut Vec<u8>,
    timeout: Duration,
) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    read_exact_with_pre(r, pre, &mut hdr, timeout).await?;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len7 = (hdr[1] & 0x7F) as u64;
    let payload_len = if len7 == 126 {
        let mut b = [0u8; 2];
        read_exact_with_pre(r, pre, &mut b, timeout).await?;
        u16::from_be_bytes(b) as usize
    } else if len7 == 127 {
        let mut b = [0u8; 8];
        read_exact_with_pre(r, pre, &mut b, timeout).await?;
        let v = u64::from_be_bytes(b);
        if v > 4 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ws frame too big"));
        }
        v as usize
    } else {
        len7 as usize
    };
    let mut mask = [0u8; 4];
    if masked {
        read_exact_with_pre(r, pre, &mut mask, timeout).await?;
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        read_exact_with_pre(r, pre, &mut payload, timeout).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok((opcode, payload))
}

async fn connect_wss_endpoint(
    ip: IpAddr,
    host: &str,
    tls_cfg: &Arc<rustls::ClientConfig>,
    use_split: bool,
) -> Option<(tokio_rustls::client::TlsStream<SplitTlsStream>, Vec<u8>)> {
    let tcp = connect_outbound_tcp(SocketAddr::new(ip, 443), Duration::from_millis(2800))
        .await
        .ok()?;
    let mut split_stream = SplitTlsStream::new(tcp);
    if !use_split {
        split_stream.passthrough = true;
    }
    let sni = ServerName::try_from(host.to_string()).ok()?;
    let connector = TlsConnector::from(tls_cfg.clone());
    let mut tls = tokio::time::timeout(
        Duration::from_millis(3200),
        connector.connect(sni, split_stream),
    )
    .await
    .ok()?
    .ok()?;

    let mut key_raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut key_raw);
    let ws_key = B64_STD.encode(key_raw);
    let expected_accept = {
        let mut h = Sha1::new();
        h.update(ws_key.as_bytes());
        h.update(WS_GUID.as_bytes());
        B64_STD.encode(h.finalize())
    };

    let req = format!(
        "GET /apiws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: https://web.telegram.org\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)\r\n\r\n",
        host, ws_key
    );
    write_all_flush_timeout(&mut tls, req.as_bytes(), Duration::from_secs(3))
        .await
        .ok()?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if resp_buf.len() > 8192 {
            return None;
        }
    };
    let head = std::str::from_utf8(&resp_buf[..hdr_end]).ok()?;
    let mut lines = head.lines();
    let status = lines.next()?;
    if !status.contains(" 101 ") {
        return None;
    }
    let accept_ok = lines.any(|l| {
        if let Some((k, v)) = l.split_once(':') {
            k.trim().eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected_accept
        } else {
            false
        }
    });
    if !accept_ok {
        return None;
    }
    let pre = resp_buf[hdr_end..].to_vec();
    Some((tls, pre))
}

/// Serve a Telegram DC TCP stream without a personal EU server:
/// 1) Direct Telegram IPv6 DC (`2001:67c:4e8:f002::a:443`, etc.)
/// 2) MTProto-over-WebSocket `wss://kws{dc}.web.telegram.org/apiws` (via SecureDNS IPs)
/// 3) Optional Cloudflare-proxied `/apiws` relays (`kws{dc}.<relay_domain>`) when enabled.
#[allow(clippy::too_many_arguments)]
pub async fn serve_telegram_zero_vps(
    mut cli: TcpStream,
    orig_dst_ip: IpAddr,
    orig_port: u16,
    resolved_kws_ips: Vec<String>,
    enable_cf_relays: bool,
    tx_bytes: &AtomicU64,
    rx_bytes: &AtomicU64,
    log_fn: impl Fn(&str),
) -> bool {
    let mut buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(5), cli.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return false,
    };
    buf.truncate(n);

    // Non-MTProto (HTTPS / Fake-TLS): try direct IPv6 DC or IPv4 split
    if buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        let dc_id = infer_dc_from_ip(orig_dst_ip);
        if let Ok(ip6) = dc_ipv6_addr(dc_id).parse::<Ipv6Addr>() {
            if let Ok(mut up) =
                connect_outbound_tcp(SocketAddr::new(IpAddr::V6(ip6), orig_port), Duration::from_millis(1800))
                    .await
            {
                if write_all_flush_timeout(&mut up, &buf, PRE_PIPE_WRITE_TIMEOUT)
                    .await
                    .is_ok()
                {
                    tx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                    log_fn(&format!("[TG] DC{} HTTPS -> прямой IPv6", dc_id));
                    pipe_tcp_bidir(cli, up, tx_bytes, rx_bytes).await;
                    return true;
                }
            }
        }
        return false;
    }

    // Ensure full 64-byte MTProto Obfuscated2 header
    while buf.len() < 64 {
        let mut more = vec![0u8; 64 - buf.len()];
        match tokio::time::timeout(Duration::from_secs(3), cli.read(&mut more)).await {
            Ok(Ok(k)) if k > 0 => buf.extend_from_slice(&more[..k]),
            _ => return false,
        }
    }

    let fallback_dc = infer_dc_from_ip(orig_dst_ip);
    let obf = parse_direct_obf2_init(&buf[..64], fallback_dc);
    let dc_id = obf.as_ref().map(|x| x.0).unwrap_or(fallback_dc);

    // Tier 1: Direct Telegram IPv6 DC over physical interface
    if let Ok(ip6) = dc_ipv6_addr(dc_id).parse::<Ipv6Addr>() {
        if let Ok(mut up) =
            connect_outbound_tcp(SocketAddr::new(IpAddr::V6(ip6), 443), Duration::from_millis(1500))
                .await
        {
            if write_all_flush_timeout(&mut up, &buf, PRE_PIPE_WRITE_TIMEOUT)
                .await
                .is_ok()
            {
                tx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                log_fn(&format!("[TG] DC{} -> прямой IPv6", dc_id));
                pipe_tcp_bidir(cli, up, tx_bytes, rx_bytes).await;
                return true;
            }
        }
    }

    // Tier 2: MTProto-over-WebSocket (/apiws)
    let Some((_dc, proto_tag, shadow_cipher)) = obf else {
        return false;
    };
    let tls_cfg = build_tls_client_config();

    // Tier 2A: Official Telegram WebSocket endpoint wss://kws{dc}.web.telegram.org/apiws
    let official_host = format!("kws{}.web.telegram.org", dc_id);
    let mut candidate_ips: Vec<IpAddr> = resolved_kws_ips
        .into_iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .filter(|v4| is_public_unicast_ipv4(*v4))
        .map(IpAddr::V4)
        .collect();
    if candidate_ips.is_empty() {
        if let Ok(v4) = "149.154.167.99".parse::<Ipv4Addr>() {
            candidate_ips.push(IpAddr::V4(v4));
        }
    }

    let mut ws_conn: Option<(tokio_rustls::client::TlsStream<SplitTlsStream>, Vec<u8>, String)> =
        None;
    for ip in candidate_ips.into_iter().take(2) {
        if let Some((s, pre)) = connect_wss_endpoint(ip, &official_host, &tls_cfg, true).await {
            ws_conn = Some((s, pre, format!("{}@{}", official_host, ip)));
            break;
        }
    }

    // Tier 2B: Cloudflare-proxied /apiws relays (bypasses Russian mobile carrier AS62041 SYN drops)
    if ws_conn.is_none() && enable_cf_relays {
        'cf_outer: for &cf_dom in CF_TG_RELAY_DOMAINS.iter().take(3) {
            let host = format!("kws{}.{}", dc_id, cf_dom);
            for &cf_ip_str in CF_ANYCAST_IPS.iter().take(2) {
                let Ok(cf_ip) = cf_ip_str.parse::<Ipv4Addr>() else {
                    continue;
                };
                if let Some((s, pre)) =
                    connect_wss_endpoint(IpAddr::V4(cf_ip), &host, &tls_cfg, true).await
                {
                    ws_conn = Some((s, pre, format!("{}@{}", host, cf_ip)));
                    break 'cf_outer;
                }
            }
        }
    }

    let Some((mut ws_tls, ws_pre, label)) = ws_conn else {
        return false;
    };

    log_fn(&format!("[TG-WS] DC{} -> {}", dc_id, label));

    // Send 64-byte Obfuscated2 init as first binary WebSocket frame
    if write_ws_frame(&mut ws_tls, 0x02, &buf[..64]).await.is_err() {
        return false;
    }
    tx_bytes.fetch_add(64, Ordering::Relaxed);

    let mut splitter = MtprotoPacketSplitter::new(proto_tag, shadow_cipher);
    if buf.len() > 64 {
        for part in splitter.feed(&buf[64..]) {
            if write_ws_frame(&mut ws_tls, 0x02, &part).await.is_err() {
                return false;
            }
            tx_bytes.fetch_add(part.len() as u64, Ordering::Relaxed);
        }
    }

    // Full-duplex MTProto <-> WebSocket bridge
    let (mut cli_r, mut cli_w) = cli.into_split();
    let (mut ws_r, mut ws_w) = tokio::io::split(ws_tls);
    let mut pre = ws_pre;

    let c2w = async {
        let mut rbuf = vec![0u8; 8192];
        loop {
            let Ok(Ok(k)) = tokio::time::timeout(TG_IDLE_TIMEOUT, cli_r.read(&mut rbuf)).await
            else {
                break;
            };
            if k == 0 {
                let _ = write_ws_frame(&mut ws_w, 0x08, &[]).await;
                break;
            }
            for part in splitter.feed(&rbuf[..k]) {
                if write_ws_frame(&mut ws_w, 0x02, &part).await.is_err() {
                    return;
                }
                tx_bytes.fetch_add(part.len() as u64, Ordering::Relaxed);
            }
        }
    };

    let w2c = async {
        loop {
            let Ok((op, payload)) = read_ws_frame(&mut ws_r, &mut pre, TG_IDLE_TIMEOUT).await
            else {
                break;
            };
            match op {
                0x00..=0x02 => {
                    if !payload.is_empty() {
                        if tokio::time::timeout(TG_IDLE_TIMEOUT, cli_w.write_all(&payload))
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_none()
                        {
                            break;
                        }
                        rx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                }
                0x08 => break,
                _ => {}
            }
        }
        let _ = cli_w.shutdown().await;
    };

    tokio::join!(c2w, w2c);
    true
}

async fn pipe_tcp_bidir(
    cli: TcpStream,
    up: TcpStream,
    tx_bytes: &AtomicU64,
    rx_bytes: &AtomicU64,
) {
    let (mut cli_r, mut cli_w) = cli.into_split();
    let (mut up_r, mut up_w) = up.into_split();
    let c2u = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let Ok(Ok(n)) = tokio::time::timeout(TG_IDLE_TIMEOUT, cli_r.read(&mut buf)).await
            else {
                break;
            };
            if n == 0 {
                let _ = up_w.shutdown().await;
                break;
            }
            if tokio::time::timeout(TG_IDLE_TIMEOUT, up_w.write_all(&buf[..n]))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_none()
            {
                break;
            }
            tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    let u2c = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let Ok(Ok(n)) = tokio::time::timeout(TG_IDLE_TIMEOUT, up_r.read(&mut buf)).await
            else {
                break;
            };
            if n == 0 {
                let _ = cli_w.shutdown().await;
                break;
            }
            if tokio::time::timeout(TG_IDLE_TIMEOUT, cli_w.write_all(&buf[..n]))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_none()
            {
                break;
            }
            rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    tokio::join!(c2u, u2c);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_obf2_init_parse_and_dc_inference() {
        let mut init = [0u8; 64];
        for (i, b) in init[..56].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(13);
        }
        // Build plaintext tail [proto_tag = PROTO_INTERMEDIATE, dc_id = 4]
        let mut plain = [0u8; 64];
        plain[56..60].copy_from_slice(&PROTO_INTERMEDIATE.to_be_bytes());
        plain[60..62].copy_from_slice(&(4i16).to_le_bytes());

        let key = &init[8..40];
        let iv = &init[40..56];
        let mut enc = Aes256Ctr::new_from_slices(key, iv).unwrap();
        let mut keystream = [0u8; 64];
        enc.apply_keystream(&mut keystream);
        for i in 56..64 {
            init[i] = plain[i] ^ keystream[i];
        }

        let parsed = parse_direct_obf2_init(&init, 2).expect("valid obf2");
        assert_eq!(parsed.0, 4);
        assert_eq!(parsed.1, PROTO_INTERMEDIATE);
        assert_eq!(infer_dc_from_ip("149.154.167.50".parse().unwrap()), 2);
        assert_eq!(infer_dc_from_ip("2001:67c:4e8:f004::a".parse().unwrap()), 4);
    }
}
