use rustls::pki_types::ServerName;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpSocket;
use tokio_rustls::TlsConnector;

use super::quic_core::transform_client_hello_split;
use super::relay_client::TokenRelayClient;
use super::types::{is_public_unicast_ipv4, PortExclusions, PortGuard};
use super::windivert::parse_dns_response_info;

const SECURE_DNS_CACHE_TTL: Duration = Duration::from_secs(120);
const UDP_DNS_POISONED_TTL: Duration = Duration::from_secs(600);
const MAX_CACHE_ENTRIES: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsTransport {
    Dot,
    Doh,
    Tcp53,
}

#[derive(Clone, Copy)]
struct SecureDnsEndpoint {
    ip: &'static str,
    port: u16,
    sni_host: &'static str,
    transport: DnsTransport,
    label: &'static str,
}

const ENDPOINTS: &[SecureDnsEndpoint] = &[
    SecureDnsEndpoint {
        ip: "1.1.1.1",
        port: 853,
        sni_host: "cloudflare-dns.com",
        transport: DnsTransport::Dot,
        label: "DoT 1.1.1.1",
    },
    SecureDnsEndpoint {
        ip: "8.8.8.8",
        port: 853,
        sni_host: "dns.google",
        transport: DnsTransport::Dot,
        label: "DoT 8.8.8.8",
    },
    SecureDnsEndpoint {
        ip: "9.9.9.9",
        port: 853,
        sni_host: "dns.quad9.net",
        transport: DnsTransport::Dot,
        label: "DoT 9.9.9.9",
    },
    SecureDnsEndpoint {
        ip: "1.1.1.1",
        port: 443,
        sni_host: "cloudflare-dns.com",
        transport: DnsTransport::Doh,
        label: "DoH 1.1.1.1",
    },
    SecureDnsEndpoint {
        ip: "8.8.8.8",
        port: 443,
        sni_host: "dns.google",
        transport: DnsTransport::Doh,
        label: "DoH 8.8.8.8",
    },
    SecureDnsEndpoint {
        ip: "8.8.4.4",
        port: 443,
        sni_host: "dns.google",
        transport: DnsTransport::Doh,
        label: "DoH 8.8.4.4",
    },
    SecureDnsEndpoint {
        ip: "1.0.0.1",
        port: 443,
        sni_host: "cloudflare-dns.com",
        transport: DnsTransport::Doh,
        label: "DoH 1.0.0.1",
    },
    SecureDnsEndpoint {
        ip: "1.1.1.1",
        port: 53,
        sni_host: "",
        transport: DnsTransport::Tcp53,
        label: "TCP53 1.1.1.1",
    },
    SecureDnsEndpoint {
        ip: "8.8.8.8",
        port: 53,
        sni_host: "",
        transport: DnsTransport::Tcp53,
        label: "TCP53 8.8.8.8",
    },
    SecureDnsEndpoint {
        ip: "9.9.9.9",
        port: 53,
        sni_host: "",
        transport: DnsTransport::Tcp53,
        label: "TCP53 9.9.9.9",
    },
];

/// Wraps an async TCP stream so the very first TLS ClientHello record is split with
/// IEEE S&P 2025 SPLIT_0300_0304 (single write, 0 TTL=1, 0 OOB) to punch through TSPU SNI blocks
/// on DoT (853) and DoH (443) endpoints (dns.google, cloudflare-dns.com, dns.quad9.net).
struct SplitClientHelloStream<S> {
    inner: S,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    passthrough: bool,
}

impl<S> SplitClientHelloStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            in_buf: Vec::with_capacity(512),
            out_buf: Vec::new(),
            out_pos: 0,
            passthrough: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SplitClientHelloStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> SplitClientHelloStream<S> {
    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero draining split ClientHello",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.out_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SplitClientHelloStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.out_pos < this.out_buf.len() {
            match this.poll_drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if this.passthrough {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.in_buf.extend_from_slice(buf);
        if this.in_buf[0] != 0x16
            || (this.in_buf.len() >= 3 && (this.in_buf[1] != 0x03 || this.in_buf[2] > 4))
        {
            this.out_buf = std::mem::take(&mut this.in_buf);
            this.passthrough = true;
        } else if this.in_buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([this.in_buf[3], this.in_buf[4]]) as usize;
            let expected = 5 + rec_len;
            if !(12..=16384).contains(&expected) {
                this.out_buf = std::mem::take(&mut this.in_buf);
                this.passthrough = true;
            } else if this.in_buf.len() >= expected {
                this.out_buf = transform_client_hello_split(&this.in_buf, 0x0300, 0x0304, true);
                this.in_buf.clear();
                this.passthrough = true;
            }
        }
        if !this.out_buf.is_empty() {
            if let Poll::Ready(Err(e)) = this.poll_drain_out(cx) {
                return Poll::Ready(Err(e));
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.passthrough && !this.in_buf.is_empty() {
            this.out_buf = std::mem::take(&mut this.in_buf);
            this.passthrough = true;
        }
        if this.out_pos < this.out_buf.len() {
            match this.poll_drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.out_pos < this.out_buf.len() {
            match this.poll_drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnsAnswer {
    Addresses(Vec<String>),
    Negative(NegativeAnswer),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NegativeAnswer {
    NoData,
    NxDomain,
}

pub struct SecureDnsResolver {
    exclusions: PortExclusions,
    tls_connector: TlsConnector,
    cache: Mutex<HashMap<String, (Vec<String>, Instant)>>,
    neg_cache: Mutex<HashMap<String, (NegativeAnswer, Instant)>>,
    in_flight: Mutex<HashSet<String>>,
    preferred_idx: AtomicUsize,
    poisoned_until: Mutex<Option<Instant>>,
    logged_poisoned: AtomicBool,
}

impl SecureDnsResolver {
    pub fn new(exclusions: PortExclusions) -> Self {
        crate::ensure_crypto_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Self {
            exclusions,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            cache: Mutex::new(HashMap::new()),
            neg_cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashSet::new()),
            preferred_idx: AtomicUsize::new(0),
            poisoned_until: Mutex::new(None),
            logged_poisoned: AtomicBool::new(false),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        let mut guard = self.poisoned_until.lock().unwrap();
        match *guard {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    /// Marks the current network as blocking/poisoning plain UDP:53 DNS.
    /// Returns true on the first trigger so the caller can emit a single log line.
    pub fn mark_poisoned(&self) -> bool {
        *self.poisoned_until.lock().unwrap() = Some(Instant::now() + UDP_DNS_POISONED_TTL);
        !self.logged_poisoned.swap(true, Ordering::Relaxed)
    }

    pub fn cached_ips(&self, host: &str) -> Option<Vec<String>> {
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        let mut cache = self.cache.lock().unwrap();
        if let Some((ips, exp)) = cache.get(h) {
            if Instant::now() < *exp {
                return Some(ips.clone());
            }
            cache.remove(h);
        }
        None
    }

    pub fn put_cache(&self, host: &str, ips: &[String]) {
        if ips.is_empty() {
            return;
        }
        let h = host.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.').to_string();
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= MAX_CACHE_ENTRIES && !cache.contains_key(&h) {
            if let Some(key) = cache
                .iter()
                .min_by_key(|(_, v)| v.1)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&key);
            }
        }
        cache.insert(
            h,
            (
                ips.iter().take(4).cloned().collect(),
                Instant::now() + SECURE_DNS_CACHE_TTL,
            ),
        );
    }

    pub async fn resolve_ipv4(
        &self,
        host: &str,
        relay_eu: Option<Arc<TokenRelayClient>>,
    ) -> (Option<Vec<String>>, Option<&'static str>) {
        let (answer, via) = self.resolve_answer(host, relay_eu).await;
        (
            answer.map(|a| match a {
                DnsAnswer::Addresses(ips) => ips,
                DnsAnswer::Negative(_) => Vec::new(),
            }),
            via,
        )
    }

    pub(crate) async fn resolve_answer(
        &self,
        host: &str,
        relay_eu: Option<Arc<TokenRelayClient>>,
    ) -> (Option<DnsAnswer>, Option<&'static str>) {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || !h.contains('.') {
            return (Some(DnsAnswer::Negative(NegativeAnswer::NoData)), None);
        }
        if let Some(cached) = self.cached_ips(&h) {
            return (Some(DnsAnswer::Addresses(cached)), Some("cache"));
        }
        if let Some(kind) = self.negative_cached(&h) {
            return (Some(DnsAnswer::Negative(kind)), Some("neg-cache"));
        }

        // Deduplicate concurrent lookups for the same hostname (simple poll, no lost-wakeup races)
        let is_waiter = {
            let mut inf = self.in_flight.lock().unwrap();
            if inf.contains(&h) {
                true
            } else {
                inf.insert(h.clone());
                false
            }
        };
        if is_waiter {
            let deadline = Instant::now() + Duration::from_millis(3500);
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(40)).await;
                if let Some(cached) = self.cached_ips(&h) {
                    return (Some(DnsAnswer::Addresses(cached)), Some("cache"));
                }
                if let Some(kind) = self.negative_cached(&h) {
                    return (Some(DnsAnswer::Negative(kind)), Some("neg-cache"));
                }
                if !self.in_flight.lock().unwrap().contains(&h) {
                    break;
                }
            }
            return (None, None);
        }

        let mut resolved = None;
        let mut winner_lbl: Option<&'static str> = None;

        if let Some(query) = build_simple_a_query(&h, 0x4251) {
            let n = ENDPOINTS.len();
            let start = self.preferred_idx.load(Ordering::Relaxed) % n;
            for step in 0..n {
                let idx = (start + step) % n;
                let ep = ENDPOINTS[idx];
                let res = match ep.transport {
                    DnsTransport::Dot => self.query_dot(ep, &query).await,
                    DnsTransport::Doh => self.query_doh(ep, &query).await,
                    DnsTransport::Tcp53 => self.query_tcp53(ep, &query).await,
                };
                let Some(ips) = res else {
                    continue;
                };
                self.preferred_idx.store(idx, Ordering::Relaxed);
                winner_lbl = Some(ep.label);
                resolved = Some(ips);
                break;
            }
        }

        if resolved.is_none() {
            if let Some(relay) = relay_eu {
                let h_clone = h.clone();
                if let Ok(Some(ip)) = tokio::task::spawn_blocking(move || {
                    relay.resolve_host(&h_clone, Duration::from_secs(2))
                })
                .await
                {
                    if ip.parse::<Ipv4Addr>().is_ok_and(is_public_unicast_ipv4) {
                        resolved = Some(DnsAnswer::Addresses(vec![ip]));
                        winner_lbl = Some("helper");
                    }
                }
            }
        }

        match &resolved {
            Some(DnsAnswer::Addresses(ips)) => self.put_cache(&h, ips),
            Some(DnsAnswer::Negative(kind)) => self.put_negative(&h, *kind),
            None => {}
        }
        self.in_flight.lock().unwrap().remove(&h);
        (resolved, winner_lbl)
    }

    fn negative_cached(&self, h: &str) -> Option<NegativeAnswer> {
        let mut neg = self.neg_cache.lock().unwrap();
        let &(kind, until) = neg.get(h)?;
        if Instant::now() < until {
            return Some(kind);
        }
        neg.remove(h);
        None
    }

    fn put_negative(&self, h: &str, kind: NegativeAnswer) {
        let mut neg = self.neg_cache.lock().unwrap();
        if neg.len() >= MAX_CACHE_ENTRIES && !neg.contains_key(h) {
            if let Some(key) = neg.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| k.clone()) {
                neg.remove(&key);
            }
        }
        neg.insert(
            h.to_string(),
            (kind, Instant::now() + Duration::from_secs(60)),
        );
    }

    async fn connect_tcp_excluded(
        &self,
        ip: &str,
        port: u16,
        timeout: Duration,
    ) -> Option<(tokio::net::TcpStream, PortGuard)> {
        let v4: Ipv4Addr = ip.parse().ok()?;
        let sa = SocketAddr::new(IpAddr::V4(v4), port);
        let sock = TcpSocket::new_v4().ok()?;
        sock.bind("0.0.0.0:0".parse().unwrap()).ok()?;
        let lport = sock.local_addr().ok()?.port();
        let guard = self.exclusions.guard_tcp(lport);
        let stream = tokio::time::timeout(timeout, sock.connect(sa))
            .await
            .ok()?
            .ok()?;
        let _ = stream.set_nodelay(true);
        Some((stream, guard))
    }

    async fn query_dot(&self, ep: SecureDnsEndpoint, query: &[u8]) -> Option<DnsAnswer> {
        let Some((tcp, _guard)) = self
            .connect_tcp_excluded(ep.ip, ep.port, Duration::from_millis(1500))
            .await
        else {
            return None;
        };
        let Ok(sni) = ServerName::try_from(ep.sni_host.to_string()) else {
            return None;
        };
        let Ok(Ok(mut tls)) = tokio::time::timeout(
            Duration::from_millis(1500),
            self.tls_connector
                .connect(sni, SplitClientHelloStream::new(tcp)),
        )
        .await
        else {
            return None;
        };

        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(query);

        if tokio::time::timeout(Duration::from_millis(1500), tls.write_all(&frame))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), tls.flush()).await;

        let mut len_hdr = [0u8; 2];
        if tokio::time::timeout(Duration::from_millis(1500), tls.read_exact(&mut len_hdr))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        let resp_len = u16::from_be_bytes(len_hdr) as usize;
        if !(12..=4096).contains(&resp_len) {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        if tokio::time::timeout(Duration::from_millis(1500), tls.read_exact(&mut resp))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        extract_public_a_ips(query, &resp)
    }

    async fn query_tcp53(&self, ep: SecureDnsEndpoint, query: &[u8]) -> Option<DnsAnswer> {
        let Some((mut tcp, _guard)) = self
            .connect_tcp_excluded(ep.ip, ep.port, Duration::from_millis(1400))
            .await
        else {
            return None;
        };
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(query);
        if tokio::time::timeout(Duration::from_millis(1400), tcp.write_all(&frame))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        let mut len_hdr = [0u8; 2];
        if tokio::time::timeout(Duration::from_millis(1400), tcp.read_exact(&mut len_hdr))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        let resp_len = u16::from_be_bytes(len_hdr) as usize;
        if !(12..=4096).contains(&resp_len) {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        if tokio::time::timeout(Duration::from_millis(1400), tcp.read_exact(&mut resp))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        extract_public_a_ips(query, &resp)
    }

    async fn query_doh(&self, ep: SecureDnsEndpoint, query: &[u8]) -> Option<DnsAnswer> {
        let Some((tcp, _guard)) = self
            .connect_tcp_excluded(ep.ip, ep.port, Duration::from_millis(1800))
            .await
        else {
            return None;
        };
        let Ok(sni) = ServerName::try_from(ep.sni_host.to_string()) else {
            return None;
        };
        let Ok(Ok(mut tls)) = tokio::time::timeout(
            Duration::from_millis(1800),
            self.tls_connector
                .connect(sni, SplitClientHelloStream::new(tcp)),
        )
        .await
        else {
            return None;
        };

        let req_hdr = format!(
            "POST /dns-query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ep.sni_host,
            query.len()
        );
        let mut req = Vec::with_capacity(req_hdr.len() + query.len());
        req.extend_from_slice(req_hdr.as_bytes());
        req.extend_from_slice(query);

        if tokio::time::timeout(Duration::from_millis(1800), tls.write_all(&req))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return None;
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), tls.flush()).await;

        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let mut hdr_end: Option<usize> = None;
        let mut content_len: Option<usize> = None;
        let mut is_chunked = false;

        while buf.len() < 8192 {
            let n =
                match tokio::time::timeout(Duration::from_millis(1800), tls.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => break,
                };
            buf.extend_from_slice(&tmp[..n]);
            if hdr_end.is_none() {
                if let Some(pos) = find_crlf_crlf(&buf) {
                    hdr_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    let mut lines = head.split("\r\n");
                    let Some(status) = lines.next() else {
                        return None;
                    };
                    if !status.contains(" 200 ") {
                        return None;
                    }
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim();
                            if kl == "content-length" {
                                content_len = vt.parse::<usize>().ok();
                            } else if kl == "transfer-encoding"
                                && vt.to_ascii_lowercase().contains("chunked")
                            {
                                is_chunked = true;
                            }
                        }
                    }
                }
            }
            if let (Some(he), Some(cl)) = (hdr_end, content_len) {
                if buf.len() >= he + cl {
                    break;
                }
            }
        }

        let Some(he) = hdr_end else {
            return None;
        };
        let body = if let Some(cl) = content_len {
            let end = (he + cl).min(buf.len());
            buf[he..end].to_vec()
        } else if is_chunked {
            match decode_chunked_body(&buf[he..]) {
                Some(b) => b,
                None => return None,
            }
        } else {
            buf[he..].to_vec()
        };
        if body.len() < 12 {
            return None;
        }
        extract_public_a_ips(query, &body)
    }
}

pub fn build_simple_a_query(host: &str, txid: u16) -> Option<Vec<u8>> {
    let clean = host.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    if clean.is_empty() || !clean.contains('.') {
        return None;
    }
    let mut out = Vec::with_capacity(12 + clean.len() + 6);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for lbl in clean.split('.') {
        let b = lbl.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return None;
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Some(out)
}

/// Reject unrelated or truncated replies; cache only explicit DNS outcomes.
fn extract_public_a_ips(query: &[u8], resp: &[u8]) -> Option<DnsAnswer> {
    let (id, host, _, _, _, _) = super::windivert::parse_dns_question(query)?;
    let (txid, rcode, qname, qtype, all_ips) = parse_dns_response_info(resp)?;
    if txid != id || qname != host || qtype != 1 || resp[2] & 2 != 0 {
        return None;
    }
    if rcode == 3 {
        return Some(DnsAnswer::Negative(NegativeAnswer::NxDomain));
    }
    if rcode != 0 {
        return None;
    }
    if all_ips.is_empty() {
        return Some(DnsAnswer::Negative(NegativeAnswer::NoData));
    }
    let mut out = Vec::new();
    for ip in all_ips {
        if ip.parse::<Ipv4Addr>().is_ok_and(is_public_unicast_ipv4) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    (!out.is_empty()).then_some(DnsAnswer::Addresses(out))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[pos..pos + rel]).ok()?;
        let size_hex = line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        if pos + chunk_len > raw.len() || out.len() + chunk_len > 8192 {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::windivert::{
        build_dns_a_multi_response, build_dns_empty_noerror, is_clean_dns_a_response,
        parse_dns_question,
    };

    #[test]
    fn test_secure_dns_query_and_poisoning_detection() {
        let q = build_simple_a_query("www.youtube.com", 0x1A2B).unwrap();
        let query = &q[..];
        let (txid, qname, qtype, qclass, q_end, _ar) = parse_dns_question(&q).unwrap();
        assert_eq!(txid, [0x1A, 0x2B]);
        assert_eq!(qname, "www.youtube.com");
        assert_eq!(qtype, 1);
        assert_eq!(qclass, 1);

        let clean = build_dns_a_multi_response(
            &q,
            q_end,
            &["142.250.74.110".to_string(), "142.251.1.190".to_string()],
            120,
            true,
        )
        .unwrap();
        assert!(is_clean_dns_a_response(&clean));
        assert_eq!(
            extract_public_a_ips(query, &clean),
            Some(DnsAnswer::Addresses(vec![
                "142.250.74.110".to_string(),
                "142.251.1.190".to_string()
            ]))
        );

        let spoof_127 =
            build_dns_a_multi_response(&q, q_end, &["127.0.0.1".to_string()], 60, false).unwrap();
        assert!(!is_clean_dns_a_response(&spoof_127));

        let spoof_priv =
            build_dns_a_multi_response(&q, q_end, &["10.0.0.1".to_string()], 60, false).unwrap();
        assert!(!is_clean_dns_a_response(&spoof_priv));

        let empty_noerr = build_dns_empty_noerror(&q, q_end, false);
        assert!(!is_clean_dns_a_response(&empty_noerr));

        let mut nx = empty_noerr.clone();
        nx[3] = (nx[3] & 0xF0) | 3; // NXDOMAIN
        assert!(!is_clean_dns_a_response(&nx));
        let (r_txid, rcode, r_qname, r_qtype, r_ips) = parse_dns_response_info(&nx).unwrap();
        assert_eq!(r_txid, [0x1A, 0x2B]);
        assert_eq!(rcode, 3);
        assert_eq!(r_qname, "www.youtube.com");
        assert_eq!(r_qtype, 1);
        assert!(r_ips.is_empty());
        // NXDOMAIN from an encrypted resolver is an authoritative negative, SERVFAIL is a failure
        assert_eq!(
            extract_public_a_ips(query, &nx),
            Some(DnsAnswer::Negative(NegativeAnswer::NxDomain))
        );
        let mut servfail = empty_noerr.clone();
        servfail[3] = (servfail[3] & 0xF0) | 2;
        assert_eq!(extract_public_a_ips(query, &servfail), None);
        assert_eq!(
            extract_public_a_ips(query, &empty_noerr),
            Some(DnsAnswer::Negative(NegativeAnswer::NoData))
        );
        let wrong = build_simple_a_query("other.example", 0x1A2B).unwrap();
        assert_eq!(extract_public_a_ips(&wrong, &clean), None);
        assert_eq!(extract_public_a_ips(query, &spoof_priv), None);

        let chunked = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked).unwrap(), b"Wikipedia");
    }

    #[test]
    fn test_secure_dns_cache_and_poisoned_flag() {
        let resolver = SecureDnsResolver::new(PortExclusions::new());
        resolver.put_negative("nx.test", NegativeAnswer::NxDomain);
        resolver.put_negative("empty.test", NegativeAnswer::NoData);
        assert_eq!(
            resolver.negative_cached("nx.test"),
            Some(NegativeAnswer::NxDomain)
        );
        assert_eq!(
            resolver.negative_cached("empty.test"),
            Some(NegativeAnswer::NoData)
        );
        assert!(!resolver.is_poisoned());
        assert!(resolver.mark_poisoned());
        assert!(!resolver.mark_poisoned()); // second call returns false (log once)
        assert!(resolver.is_poisoned());

        assert!(resolver.cached_ips("www.youtube.com").is_none());
        resolver.put_cache(
            "www.youtube.com",
            &["142.250.74.110".to_string(), "142.251.1.190".to_string()],
        );
        assert_eq!(
            resolver.cached_ips("WWW.YOUTUBE.COM.").unwrap(),
            vec!["142.250.74.110".to_string(), "142.251.1.190".to_string()]
        );
    }

    #[tokio::test]
    async fn test_split_client_hello_stream_splits_first_record_and_passes_tail() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut wrapped = SplitClientHelloStream::new(client_io);

        let (ch_body, _, _) =
            crate::net::quic_core::build_tls13_client_hello("dns.google", false, &[], false);
        let mut rec = Vec::with_capacity(5 + ch_body.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(ch_body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ch_body);

        // Write header separately from body to verify fragmented write buffering
        wrapped.write_all(&rec[..5]).await.unwrap();
        wrapped.write_all(&rec[5..]).await.unwrap();
        wrapped.write_all(b"APP_DATA_TAIL").await.unwrap();
        wrapped.flush().await.unwrap();
        drop(wrapped);

        let mut received = Vec::new();
        server_io.read_to_end(&mut received).await.unwrap();
        // First split TLS record must start with 0x16 0x03 0x00, second with 0x16 0x03 0x04
        assert_eq!(&received[0..3], &[0x16, 0x03, 0x00]);
        let r0_len = u16::from_be_bytes([received[3], received[4]]) as usize;
        assert!(r0_len > 0 && r0_len < ch_body.len());
        assert_eq!(&received[5 + r0_len..8 + r0_len], &[0x16, 0x03, 0x04]);
        assert!(received.ends_with(b"APP_DATA_TAIL"));
    }
}
