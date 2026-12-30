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

use super::protocol::transform_client_hello_split;
use super::relay_client::TokenRelayClient;
use super::types::{is_public_unicast_ipv4, PortExclusions, PortGuard};
use super::protocol::parse_dns_response_info;

const SECURE_DNS_CACHE_TTL: Duration = Duration::from_secs(120);
const UDP_DNS_POISONED_TTL: Duration = Duration::from_secs(600);
const MAX_CACHE_ENTRIES: usize = 512;
const DOH_POOL_MAX_IDLE: usize = 4;
const DOH_POOL_TTL: Duration = Duration::from_secs(25);
const DOH_EXCHANGE_DEADLINE: Duration = Duration::from_millis(2500);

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

fn dns_provider_family(ip: &str) -> &'static str {
    match ip {
        "1.1.1.1" | "1.0.0.1" => "cloudflare",
        "8.8.8.8" | "8.8.4.4" => "google",
        "9.9.9.9" => "quad9",
        _ => "other",
    }
}

fn should_try_helper_after_public(
    resolved: &Option<DnsAnswer>,
    first_neg: Option<(NegativeAnswer, &'static str)>,
) -> bool {
    resolved.is_none()
        && match first_neg {
            None => true,
            Some((NegativeAnswer::NoData, _)) => true,
            Some((NegativeAnswer::NxDomain, _)) => false,
        }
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

type DohTlsStream = tokio_rustls::client::TlsStream<SplitClientHelloStream<tokio::net::TcpStream>>;

struct PooledDohConn {
    key: String,
    stream: DohTlsStream,
    _port_guard: PortGuard,
    last_used: Instant,
}

pub struct SecureDnsResolver {
    exclusions: PortExclusions,
    tls_connector: TlsConnector,
    so_mark: Option<u32>,
    doh_pool: Mutex<Vec<PooledDohConn>>,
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
            so_mark: None,
            doh_pool: Mutex::new(Vec::new()),
            cache: Mutex::new(HashMap::new()),
            neg_cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashSet::new()),
            preferred_idx: AtomicUsize::new(0),
            poisoned_until: Mutex::new(None),
            logged_poisoned: AtomicBool::new(false),
        }
    }

    pub fn with_so_mark(exclusions: PortExclusions, mark: u32) -> Self {
        let mut resolver = Self::new(exclusions);
        resolver.so_mark = Some(mark);
        resolver
    }

    pub fn set_so_mark(&mut self, mark: u32) {
        self.so_mark = Some(mark);
    }

    pub fn so_mark(&self) -> Option<u32> {
        self.so_mark
    }

    #[cfg(test)]
    fn with_tls_connector(exclusions: PortExclusions, tls_connector: TlsConnector) -> Self {
        let mut resolver = Self::new(exclusions);
        resolver.tls_connector = tls_connector;
        resolver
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

        // Deduplicate concurrent lookups for the same hostname with an RAII Drop guard so
        // future cancellation or timeout NEVER leaks an entry in `in_flight`.
        struct InFlightGuard<'a> {
            map: &'a Mutex<HashSet<String>>,
            key: String,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut inf) = self.map.lock() {
                    inf.remove(&self.key);
                }
            }
        }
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
        let _in_flight_guard = InFlightGuard {
            map: &self.in_flight,
            key: h.clone(),
        };

        let mut resolved = None;
        let mut winner_lbl: Option<&'static str> = None;
        let mut first_neg: Option<(NegativeAnswer, &'static str)> = None;
        let mut first_neg_family: Option<&'static str> = None;

        let txid_enc: u16 = rand::random();
        if let Some(query) = build_simple_a_query(&h, txid_enc) {
            let n = ENDPOINTS.len();
            let start = self.preferred_idx.load(Ordering::Relaxed) % n;
            // Phase 1: Encrypted DoT / DoH endpoints ONLY (never prefer plaintext TCP:53 over EU helper).
            for step in 0..n {
                let idx = (start + step) % n;
                let ep = ENDPOINTS[idx];
                if matches!(ep.transport, DnsTransport::Tcp53) {
                    continue;
                }
                let fam = dns_provider_family(ep.ip);
                // If an ECS-forwarding provider (e.g. 8.8.8.8) returned Negative/NoData (like tr.rbxcdn.com),
                // skip other transports of that same provider and cross-check a different provider (1.1.1.1 / 9.9.9.9).
                if first_neg_family == Some(fam) {
                    continue;
                }
                let res = match ep.transport {
                    DnsTransport::Dot => self.query_dot(ep, &query).await,
                    DnsTransport::Doh => self.query_doh(ep, &query).await,
                    DnsTransport::Tcp53 => None,
                };
                match res {
                    None => continue,
                    Some(DnsAnswer::Addresses(ips)) => {
                        self.preferred_idx.store(idx, Ordering::Relaxed);
                        winner_lbl = Some(ep.label);
                        resolved = Some(DnsAnswer::Addresses(ips));
                        break;
                    }
                    Some(DnsAnswer::Negative(kind)) => {
                        if first_neg.is_none() {
                            first_neg = Some((kind, ep.label));
                            first_neg_family = Some(fam);
                            continue;
                        }
                        // Two distinct providers agreed on Negative: stop scanning further public resolvers.
                        break;
                    }
                }
            }
        }

        // Phase 2: Encrypted EU helper DNS BEFORE any plaintext TCP:53 fallback.
        if should_try_helper_after_public(&resolved, first_neg) {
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

        // Phase 3: Last-resort plaintext TCP:53 only when all encrypted DoT/DoH AND EU helper failed.
        // NEVER pin preferred_idx to plaintext TCP:53.
        if resolved.is_none() && first_neg.is_none() {
            let txid_tcp53: u16 = rand::random();
            if let Some(query) = build_simple_a_query(&h, txid_tcp53) {
                for ep in ENDPOINTS.iter().filter(|e| matches!(e.transport, DnsTransport::Tcp53)) {
                    match self.query_tcp53(*ep, &query).await {
                        Some(DnsAnswer::Addresses(ips)) => {
                            winner_lbl = Some(ep.label);
                            resolved = Some(DnsAnswer::Addresses(ips));
                            break;
                        }
                        Some(DnsAnswer::Negative(kind)) if first_neg.is_none() => {
                            first_neg = Some((kind, ep.label));
                        }
                        _ => {}
                    }
                }
            }
        }

        if resolved.is_none() {
            if let Some((kind, lbl)) = first_neg {
                resolved = Some(DnsAnswer::Negative(kind));
                winner_lbl = Some(lbl);
            }
        }

        match &resolved {
            Some(DnsAnswer::Addresses(ips)) => self.put_cache(&h, ips),
            Some(DnsAnswer::Negative(kind)) => self.put_negative(&h, *kind),
            None => {}
        }
        drop(_in_flight_guard);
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
        #[cfg(target_os = "ios")]
        crate::ios_socket::bind_ios_outbound_tcp(&sock, false).ok()?;
        #[cfg(target_os = "linux")]
        if let Some(mark) = self.so_mark {
            use std::os::unix::io::AsRawFd;
            let fd = sock.as_raw_fd();
            let mark_val: libc::c_uint = mark;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mark_val as *const libc::c_uint as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return None;
            }
        }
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
        let (tcp, _guard) = self
            .connect_tcp_excluded(ep.ip, ep.port, Duration::from_millis(1500))
            .await?;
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

        tokio::time::timeout(Duration::from_millis(1500), tls.write_all(&frame))
            .await
            .ok()?
            .ok()?;
        let _ = tokio::time::timeout(Duration::from_millis(500), tls.flush()).await;

        let mut len_hdr = [0u8; 2];
        tokio::time::timeout(Duration::from_millis(1500), tls.read_exact(&mut len_hdr))
            .await
            .ok()?
            .ok()?;
        let resp_len = u16::from_be_bytes(len_hdr) as usize;
        if !(12..=4096).contains(&resp_len) {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        tokio::time::timeout(Duration::from_millis(1500), tls.read_exact(&mut resp))
            .await
            .ok()?
            .ok()?;
        extract_public_a_ips(query, &resp)
    }

    async fn query_tcp53(&self, ep: SecureDnsEndpoint, query: &[u8]) -> Option<DnsAnswer> {
        let (mut tcp, _guard) = self
            .connect_tcp_excluded(ep.ip, ep.port, Duration::from_millis(1400))
            .await?;
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(query);
        tokio::time::timeout(Duration::from_millis(1400), tcp.write_all(&frame))
            .await
            .ok()?
            .ok()?;
        let mut len_hdr = [0u8; 2];
        tokio::time::timeout(Duration::from_millis(1400), tcp.read_exact(&mut len_hdr))
            .await
            .ok()?
            .ok()?;
        let resp_len = u16::from_be_bytes(len_hdr) as usize;
        if !(12..=4096).contains(&resp_len) {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        tokio::time::timeout(Duration::from_millis(1400), tcp.read_exact(&mut resp))
            .await
            .ok()?
            .ok()?;
        extract_public_a_ips(query, &resp)
    }

    fn take_pooled_doh(&self, key: &str) -> Option<(DohTlsStream, PortGuard)> {
        let now = Instant::now();
        let mut pool = self.doh_pool.lock().unwrap();
        pool.retain(|entry| now.saturating_duration_since(entry.last_used) < DOH_POOL_TTL);
        let pos = pool.iter().rposition(|entry| entry.key == key)?;
        let conn = pool.remove(pos);
        Some((conn.stream, conn._port_guard))
    }

    fn put_pooled_doh(&self, key: String, stream: DohTlsStream, port_guard: PortGuard) {
        let now = Instant::now();
        let mut pool = self.doh_pool.lock().unwrap();
        pool.retain(|entry| now.saturating_duration_since(entry.last_used) < DOH_POOL_TTL);
        while pool.len() >= DOH_POOL_MAX_IDLE {
            pool.remove(0);
        }
        pool.push(PooledDohConn {
            key,
            stream,
            _port_guard: port_guard,
            last_used: now,
        });
    }

    async fn connect_doh_tls(
        &self,
        ip: &str,
        port: u16,
        sni_host: &str,
    ) -> Option<(DohTlsStream, PortGuard)> {
        let (tcp, guard) = self
            .connect_tcp_excluded(ip, port, Duration::from_millis(1800))
            .await?;
        let Ok(sni) = ServerName::try_from(sni_host.to_string()) else {
            return None;
        };
        let Ok(Ok(tls)) = tokio::time::timeout(
            Duration::from_millis(1800),
            self.tls_connector
                .connect(sni, SplitClientHelloStream::new(tcp)),
        )
        .await
        else {
            return None;
        };
        Some((tls, guard))
    }

    async fn query_doh_on_addr(
        &self,
        ip: &str,
        port: u16,
        sni_host: &str,
        query: &[u8],
    ) -> Option<DnsAnswer> {
        let pool_key = format!("{}:{}:{}", ip, port, sni_host);
        for attempt in 0..2 {
            let (mut tls, guard, reused) = if attempt == 0 {
                if let Some((pooled, pooled_guard)) = self.take_pooled_doh(&pool_key) {
                    (pooled, pooled_guard, true)
                } else {
                    let (fresh, fresh_guard) = self.connect_doh_tls(ip, port, sni_host).await?;
                    (fresh, fresh_guard, false)
                }
            } else {
                let (fresh, fresh_guard) = self.connect_doh_tls(ip, port, sni_host).await?;
                (fresh, fresh_guard, false)
            };

            let deadline = tokio::time::Instant::now() + DOH_EXCHANGE_DEADLINE;
            match execute_doh_http11_exchange(&mut tls, sni_host, query, deadline).await {
                Some((answer, keep_alive_ok)) => {
                    if keep_alive_ok {
                        self.put_pooled_doh(pool_key, tls, guard);
                    }
                    return Some(answer);
                }
                None => {
                    // Drop the broken/stale socket; only retry once if we took it from the pool.
                    drop(tls);
                    drop(guard);
                    if !reused {
                        return None;
                    }
                }
            }
        }
        None
    }

    async fn query_doh(&self, ep: SecureDnsEndpoint, query: &[u8]) -> Option<DnsAnswer> {
        self.query_doh_on_addr(ep.ip, ep.port, ep.sni_host, query)
            .await
    }
}

/// Execute a single HTTP/1.1 DoH POST over `tls` within a unified total `deadline`.
/// Enforces RFC 9112 Section 6.3 (`Transfer-Encoding: chunked` takes precedence over
/// `Content-Length`, and dual-framed responses disable keep-alive reuse).
async fn execute_doh_http11_exchange<S>(
    tls: &mut S,
    sni_host: &str,
    query: &[u8],
    deadline: tokio::time::Instant,
) -> Option<(DnsAnswer, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req_hdr = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        sni_host,
        query.len()
    );
    let mut req = Vec::with_capacity(req_hdr.len() + query.len());
    req.extend_from_slice(req_hdr.as_bytes());
    req.extend_from_slice(query);

    tokio::time::timeout_at(deadline, tls.write_all(&req))
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout_at(deadline, tls.flush())
        .await
        .ok()?
        .ok()?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let mut hdr_end: Option<usize> = None;
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = false;
    let mut server_keep_alive = false;
    let mut http_version: Option<u8> = None;
    let mut eof = false;

    while buf.len() < 8192 {
        let n = match tokio::time::timeout_at(deadline, tls.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                eof = true;
                break;
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => return None,
        };
        buf.extend_from_slice(&tmp[..n]);
        if hdr_end.is_none() {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut resp = httparse::Response::new(&mut headers);
            match resp.parse(&buf) {
                Ok(httparse::Status::Complete(he)) => {
                    if resp.code != Some(200) {
                        return None;
                    }
                    http_version = resp.version;
                    for h in resp.headers.iter() {
                        if h.name.eq_ignore_ascii_case("transfer-encoding") {
                            if let Ok(v) = std::str::from_utf8(h.value) {
                                if v.to_ascii_lowercase().contains("chunked") {
                                    is_chunked = true;
                                }
                            }
                        } else if h.name.eq_ignore_ascii_case("content-length") {
                            let Ok(v) = std::str::from_utf8(h.value) else {
                                return None;
                            };
                            let parsed_cl = v.trim().parse::<usize>().ok()?;
                            if let Some(prev) = content_len {
                                if prev != parsed_cl {
                                    return None;
                                }
                            }
                            content_len = Some(parsed_cl);
                        } else if h.name.eq_ignore_ascii_case("connection") {
                            if let Ok(v) = std::str::from_utf8(h.value) {
                                for tok in v.split(',').map(|s| s.trim()) {
                                    if tok.eq_ignore_ascii_case("close") {
                                        server_close = true;
                                    } else if tok.eq_ignore_ascii_case("keep-alive") {
                                        server_keep_alive = true;
                                    }
                                }
                            }
                        }
                    }
                    hdr_end = Some(he);
                }
                Ok(httparse::Status::Partial) => {}
                Err(_) => return None,
            }
        }
        // RFC 9112 Section 6.3: Transfer-Encoding takes strict precedence over Content-Length.
        if let Some(he) = hdr_end {
            if is_chunked {
                if decode_chunked_body_with_consumed(&buf[he..]).is_some() {
                    break;
                }
            } else if let Some(cl) = content_len {
                if buf.len() >= he.saturating_add(cl) {
                    break;
                }
            }
        }
    }

    let he = hdr_end?;
    // RFC 9112 Section 9.3: HTTP/1.0 is non-persistent by default unless an explicit
    // `Connection: keep-alive` token is present without `close`.
    let version_keep_alive_ok = match http_version {
        Some(1) => !server_close,
        Some(0) => server_keep_alive && !server_close,
        _ => false,
    };
    let (body, keep_alive_ok) = if is_chunked {
        let (decoded, consumed) = decode_chunked_body_with_consumed(&buf[he..])?;
        // Per RFC 9112 Section 6.3, disable keep-alive if BOTH Transfer-Encoding and
        // Content-Length were sent, or if unexpected trailing bytes remain on the socket.
        let reusable =
            !eof && version_keep_alive_ok && content_len.is_none() && (he + consumed == buf.len());
        (decoded, reusable)
    } else if let Some(cl) = content_len {
        if buf.len() < he.saturating_add(cl) {
            return None;
        }
        let reusable = !eof && version_keep_alive_ok && (he + cl == buf.len());
        (buf[he..he + cl].to_vec(), reusable)
    } else {
        (buf[he..].to_vec(), false)
    };
    if body.len() < 12 {
        return None;
    }
    let answer = extract_public_a_ips(query, &body)?;
    Some((answer, keep_alive_ok))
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
    let (id, host, _, _, _, _) = super::protocol::parse_dns_question(query)?;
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

fn decode_chunked_body_with_consumed(raw: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(raw.len().min(8192));
    let mut pos = 0usize;
    while pos < raw.len() {
        let (consumed, chunk_len_u64) = match httparse::parse_chunk_size(&raw[pos..]) {
            Ok(httparse::Status::Complete(pair)) => pair,
            Ok(httparse::Status::Partial) | Err(_) => return None,
        };
        pos = pos.checked_add(consumed)?;
        let chunk_len = usize::try_from(chunk_len_u64).ok()?;
        if chunk_len == 0 {
            // Require terminating CRLF (or trailer section ending in CRLFCRLF).
            if raw[pos..].starts_with(b"\r\n") {
                return Some((out, pos + 2));
            }
            if let Some(idx) = raw[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Some((out, pos + idx + 4));
            }
            return None;
        }
        if pos.checked_add(chunk_len)? > raw.len() || out.len().checked_add(chunk_len)? > 8192 {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 > raw.len() || &raw[pos..pos + 2] != b"\r\n" {
            return None;
        }
        pos += 2;
    }
    None
}

/// RFC 9112 chunked transfer-encoding decoder backed by `httparse::parse_chunk_size`.
/// Strictly rejects truncated streams missing the terminating `0\r\n` chunk or trailing CRLF.
pub fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    decode_chunked_body_with_consumed(raw).map(|(body, _)| body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::protocol::{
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
        // Truncated chunked stream without 0\r\n\r\n terminator MUST return None!
        assert!(decode_chunked_body(b"4\r\nWiki\r\n").is_none());
        assert!(decode_chunked_body(b"4\r\nWiki\r\n5\r\nped").is_none());
        assert!(decode_chunked_body(b"4\r\nWiki\r\n0\r\n").is_none());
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
            crate::net::protocol::build_tls13_client_hello("dns.google", false, &[], false);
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

    #[test]
    fn test_dns_provider_family_and_nodata_helper_policy() {
        assert_eq!(dns_provider_family("1.1.1.1"), "cloudflare");
        assert_eq!(dns_provider_family("1.0.0.1"), "cloudflare");
        assert_eq!(dns_provider_family("8.8.8.8"), "google");
        assert_eq!(dns_provider_family("8.8.4.4"), "google");
        assert_eq!(dns_provider_family("9.9.9.9"), "quad9");

        // All public failed -> try EU helper
        assert!(should_try_helper_after_public(&None, None));
        // GeoDNS NoData (e.g. tr.rbxcdn.com) -> try EU helper before accepting NoData
        assert!(should_try_helper_after_public(
            &None,
            Some((NegativeAnswer::NoData, "DoT 8.8.8.8"))
        ));
        // Consensus NxDomain -> do NOT bother EU helper
        assert!(!should_try_helper_after_public(
            &None,
            Some((NegativeAnswer::NxDomain, "DoT 1.1.1.1"))
        ));
        // Already resolved -> do NOT bother EU helper
        assert!(!should_try_helper_after_public(
            &Some(DnsAnswer::Addresses(vec!["13.249.8.58".to_string()])),
            Some((NegativeAnswer::NoData, "DoT 8.8.8.8"))
        ));
    }

    #[tokio::test]
    async fn test_in_flight_raii_guard_clears_on_cancellation() {
        let resolver = Arc::new(SecureDnsResolver::new(PortExclusions::new()));
        let r_clone = resolver.clone();
        // Start a real lookup and cancel it immediately after 10ms; in_flight MUST be cleaned up!
        let fut = r_clone.resolve_answer("nonexistent-cancel-guard-test.invalid", None);
        let _ = tokio::time::timeout(Duration::from_millis(10), fut).await;
        assert!(
            !resolver
                .in_flight
                .lock()
                .unwrap()
                .contains("nonexistent-cancel-guard-test.invalid"),
            "cancelled resolve_answer future must never leak entries in in_flight"
        );
    }

    #[test]
    fn test_random_txid_validation_and_64_doh_headers() {
        let mut seen = HashSet::new();
        for _ in 0..16 {
            let txid: u16 = rand::random();
            let q = build_simple_a_query("example.com", txid).unwrap();
            assert_eq!(&q[0..2], &txid.to_be_bytes());
            seen.insert(txid);
        }
        assert!(seen.len() > 1, "random DNS TXIDs must vary across queries");

        // Verify httparse with 64-header capacity parses responses with >32 headers cleanly
        let mut raw = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..48 {
            raw.push_str(&format!("X-Extra-{}: val{}\r\n", i, i));
        }
        raw.push_str("Content-Length: 4\r\n\r\nBODY");
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        let parsed = resp
            .parse(raw.as_bytes())
            .expect("49 headers must fit in 64-header buffer");
        assert!(matches!(parsed, httparse::Status::Complete(_)));
        assert_eq!(resp.code, Some(200));
    }

    #[tokio::test]
    async fn test_doh_keep_alive_pool_reuse_stale_retry_rfc9112_and_so_mark() {
        use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
        use rustls::{DigitallySignedStruct, SignatureScheme};
        use tokio::net::TcpListener;

        #[derive(Debug)]
        struct TestExactCertVerifier {
            expected_der: Vec<u8>,
            inner: Arc<rustls::client::WebPkiServerVerifier>,
        }

        impl ServerCertVerifier for TestExactCertVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                if end_entity.as_ref() == self.expected_der.as_slice() {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(rustls::Error::General("cert mismatch".to_string()))
                }
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                self.inner.verify_tls12_signature(message, cert, dss)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                self.inner.verify_tls13_signature(message, cert, dss)
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.inner.supported_verify_schemes()
            }
        }

        // Verify SO_MARK builder/setter API
        let mut marked = SecureDnsResolver::with_so_mark(PortExclusions::new(), 0x101);
        assert_eq!(marked.so_mark(), Some(0x101));
        marked.set_so_mark(0x202);
        assert_eq!(marked.so_mark(), Some(0x202));

        crate::ensure_crypto_provider();
        const TEST_CERT_B64: &str = "MIIBSjCB8KADAgECAhRc8+tavQjRBHgCXo0XTl9mxKbGxTAKBggqhkjOPQQDAjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMkB2TfAnO+QshloQveQZvbqJMT9JRC6o6pP4iyJ1pNjIbGbBSC2kjr82sAOAvntsZLWNeIo0xYzospJMQC0zUOjHjAcMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNJADBGAiEA7eipDojtypwGYA/lU6BQjTgZHoKPHpXfA/SQh2Xz56oCIQCZZGRK+Z9VIAs/GHArATqzR07TGBW3jv7pKy5Rbh7I7A==";
        const TEST_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpALN/UjzNnfZHjiA76uMZxaLsOOgYUMUXHSB+T55cVShRANCAATJAdk3wJzvkLIZaEL3kGb26iTE/SUQuqOqT+IsidaTYyGxmwUgtpI6/NrADgL57bGS1jXiKNMWM6LKSTEAtM1D";

        let cert_bytes = B64_STD.decode(TEST_CERT_B64).unwrap();
        let key_bytes = B64_STD.decode(TEST_KEY_B64).unwrap();

        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_bytes.clone())],
                    PrivateKeyDer::Pkcs8(key_bytes.into()),
                )
                .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let inner_v = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            crate::ring_provider(),
        )
        .build()
        .unwrap();
        let cli_cfg = rustls::ClientConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestExactCertVerifier {
                expected_der: cert_bytes,
                inner: inner_v,
            }))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cli_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let http_reqs = Arc::new(AtomicUsize::new(0));
        let accepts_srv = tcp_accepts.clone();
        let reqs_srv = http_reqs.clone();

        // Loopback TLS DoH server:
        // - Connection 1 serves 3 keep-alive POST /dns-query requests on ONE TLS socket, then closes
        //   (simulating idle server close while connection sits in client pool).
        // - Connection 2 serves a dual-framed response (both Transfer-Encoding: chunked AND bogus
        //   Content-Length: 4) to verify RFC 9112 TE precedence + non-reuse of ambiguous sockets.
        let srv_task = tokio::spawn(async move {
            async fn read_one_doh_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let mut hdr_end = None;
                let mut cl = 0usize;
                loop {
                    let n = stream.read(&mut tmp).await.ok()?;
                    if n == 0 {
                        return None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let htxt = std::str::from_utf8(&buf[..pos]).ok()?;
                            for line in htxt.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        cl = v.trim().parse().ok()?;
                                    }
                                }
                            }
                            hdr_end = Some(pos + 4);
                        }
                    }
                    if let Some(he) = hdr_end {
                        if buf.len() >= he + cl {
                            return Some(buf[he..he + cl].to_vec());
                        }
                    }
                }
            }

            // Connection 1: handle 3 keep-alive requests, then close socket cleanly.
            let (sock1, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut tls1 = acceptor.accept(sock1).await.unwrap();
            for _ in 0..3 {
                let q = read_one_doh_request(&mut tls1).await.unwrap();
                reqs_srv.fetch_add(1, Ordering::SeqCst);
                let (_, _, _, _, q_end, _) = parse_dns_question(&q).unwrap();
                let dns_resp = build_dns_a_multi_response(
                    &q,
                    q_end,
                    &["93.184.216.34".to_string()],
                    120,
                    true,
                )
                .unwrap();
                let resp_hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    dns_resp.len()
                );
                tls1.write_all(resp_hdr.as_bytes()).await.unwrap();
                tls1.write_all(&dns_resp).await.unwrap();
                tls1.flush().await.unwrap();
            }
            let _ = tls1.shutdown().await;
            drop(tls1);

            // Connection 2: fresh connection created by 1-shot stale-pool retry, serving
            // Transfer-Encoding: chunked + bogus Content-Length: 4 (RFC 9112 TE precedence test).
            let (sock2, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut tls2 = acceptor.accept(sock2).await.unwrap();
            let q = read_one_doh_request(&mut tls2).await.unwrap();
            reqs_srv.fetch_add(1, Ordering::SeqCst);
            let (_, _, _, _, q_end, _) = parse_dns_question(&q).unwrap();
            let dns_resp = build_dns_a_multi_response(
                &q,
                q_end,
                &["142.250.74.110".to_string()],
                120,
                true,
            )
            .unwrap();
            let chunk_hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n",
                dns_resp.len()
            );
            tls2.write_all(chunk_hdr.as_bytes()).await.unwrap();
            tls2.write_all(&dns_resp).await.unwrap();
            tls2.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            tls2.flush().await.unwrap();
            let _ = tls2.shutdown().await;
        });

        let resolver = SecureDnsResolver::with_tls_connector(PortExclusions::new(), connector);

        // 1) 3 sequential queries MUST reuse 1 single pooled TLS connection!
        for txid in [0x1101u16, 0x1102, 0x1103] {
            let q = build_simple_a_query("keepalive.example", txid).unwrap();
            let ans = resolver
                .query_doh_on_addr("127.0.0.1", port, "localhost", &q)
                .await
                .expect("keep-alive DoH query must succeed");
            assert_eq!(ans, DnsAnswer::Addresses(vec!["93.184.216.34".to_string()]));
        }
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            1,
            "3 sequential DoH queries must reuse ONE single TCP+TLS keep-alive connection"
        );
        assert_eq!(http_reqs.load(Ordering::SeqCst), 3);
        assert_eq!(resolver.doh_pool.lock().unwrap().len(), 1);

        // Allow server's shutdown/close of Connection 1 to arrive so pooled socket becomes stale
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 2) Query 4 hits the stale pooled socket -> automatic 1-shot retry on fresh TLS socket!
        //    Response carries BOTH Content-Length: 4 and Transfer-Encoding: chunked -> RFC 9112
        //    must obey Transfer-Encoding FIRST and NOT return the ambiguous socket to the pool!
        let q4 = build_simple_a_query("chunked-rfc9112.example", 0x1104).unwrap();
        let ans4 = resolver
            .query_doh_on_addr("127.0.0.1", port, "localhost", &q4)
            .await
            .expect("stale pooled socket must auto-retry once and decode chunked over bogus CL");
        assert_eq!(ans4, DnsAnswer::Addresses(vec!["142.250.74.110".to_string()]));
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            2,
            "stale pooled socket must trigger exactly one reconnect"
        );
        assert_eq!(http_reqs.load(Ordering::SeqCst), 4);
        assert!(
            resolver.doh_pool.lock().unwrap().is_empty(),
            "RFC 9112 dual-framed TE+CL response must NOT be returned to keep-alive pool"
        );

        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_r6_medium5_doh_http10_without_keep_alive_is_not_pooled() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use base64::Engine as _;
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
        use rustls::{DigitallySignedStruct, SignatureScheme};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        #[derive(Debug)]
        struct TestExactCertVerifier {
            expected_der: Vec<u8>,
            inner: Arc<dyn ServerCertVerifier>,
        }
        impl ServerCertVerifier for TestExactCertVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                if end_entity.as_ref() == self.expected_der.as_slice() {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(rustls::Error::General("unexpected test cert".into()))
                }
            }
            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                self.inner.verify_tls12_signature(message, cert, dss)
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                self.inner.verify_tls13_signature(message, cert, dss)
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.inner.supported_verify_schemes()
            }
        }

        crate::ensure_crypto_provider();
        const TEST_CERT_B64: &str = "MIIBSjCB8KADAgECAhRc8+tavQjRBHgCXo0XTl9mxKbGxTAKBggqhkjOPQQDAjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMkB2TfAnO+QshloQveQZvbqJMT9JRC6o6pP4iyJ1pNjIbGbBSC2kjr82sAOAvntsZLWNeIo0xYzospJMQC0zUOjHjAcMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNJADBGAiEA7eipDojtypwGYA/lU6BQjTgZHoKPHpXfA/SQh2Xz56oCIQCZZGRK+Z9VIAs/GHArATqzR07TGBW3jv7pKy5Rbh7I7A==";
        const TEST_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpALN/UjzNnfZHjiA76uMZxaLsOOgYUMUXHSB+T55cVShRANCAATJAdk3wJzvkLIZaEL3kGb26iTE/SUQuqOqT+IsidaTYyGxmwUgtpI6/NrADgL57bGS1jXiKNMWM6LKSTEAtM1D";

        let cert_bytes = B64_STD.decode(TEST_CERT_B64).unwrap();
        let key_bytes = B64_STD.decode(TEST_KEY_B64).unwrap();

        let srv_cfg = rustls::ServerConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_bytes.clone())],
                PrivateKeyDer::Pkcs8(key_bytes.into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let inner_v = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            crate::ring_provider(),
        )
        .build()
        .unwrap();
        let cli_cfg = rustls::ClientConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestExactCertVerifier {
                expected_der: cert_bytes,
                inner: inner_v,
            }))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cli_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = tcp_accepts.clone();

        let srv_task = tokio::spawn(async move {
            async fn read_one_doh_req<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let mut hdr_end = None;
                let mut cl = 0usize;
                loop {
                    let n = stream.read(&mut tmp).await.ok()?;
                    if n == 0 {
                        return None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let htxt = std::str::from_utf8(&buf[..pos]).ok()?;
                            for line in htxt.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        cl = v.trim().parse().ok()?;
                                    }
                                }
                            }
                            hdr_end = Some(pos + 4);
                        }
                    }
                    if let Some(he) = hdr_end {
                        if buf.len() >= he + cl {
                            return Some(buf[he..he + cl].to_vec());
                        }
                    }
                }
            }

            // Connection 1: HTTP/1.0 response WITHOUT Connection: keep-alive (socket stays open
            // briefly so only the version guard prevents pooling).
            let (sock1, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut tls1 = acceptor.accept(sock1).await.unwrap();
            let q1 = read_one_doh_req(&mut tls1).await.unwrap();
            let (_, _, _, _, q_end1, _) = parse_dns_question(&q1).unwrap();
            let dns1 = build_dns_a_multi_response(&q1, q_end1, &["93.184.216.34".to_string()], 60, true).unwrap();
            let hdr1 = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                dns1.len()
            );
            tls1.write_all(hdr1.as_bytes()).await.unwrap();
            tls1.write_all(&dns1).await.unwrap();
            tls1.flush().await.unwrap();

            // Connection 2: HTTP/1.0 response WITH explicit Connection: keep-alive -> reusable!
            let (sock2, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut tls2 = acceptor.accept(sock2).await.unwrap();
            for _ in 0..2 {
                let q = read_one_doh_req(&mut tls2).await.unwrap();
                let (_, _, _, _, q_end, _) = parse_dns_question(&q).unwrap();
                let dns = build_dns_a_multi_response(&q, q_end, &["142.250.74.110".to_string()], 60, true).unwrap();
                let hdr = format!(
                    "HTTP/1.0 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    dns.len()
                );
                tls2.write_all(hdr.as_bytes()).await.unwrap();
                tls2.write_all(&dns).await.unwrap();
                tls2.flush().await.unwrap();
            }
            let _ = tls2.shutdown().await;
            let _ = tls1.shutdown().await;
        });

        let resolver = SecureDnsResolver::with_tls_connector(PortExclusions::new(), connector);

        // Query 1 gets HTTP/1.0 with no Connection: keep-alive -> MUST NOT enter doh_pool!
        let q1 = build_simple_a_query("http10-noka.example", 0x2201).unwrap();
        let ans1 = resolver
            .query_doh_on_addr("127.0.0.1", port, "localhost", &q1)
            .await
            .expect("HTTP/1.0 query without keep-alive must still decode response");
        assert_eq!(ans1, DnsAnswer::Addresses(vec!["93.184.216.34".to_string()]));
        assert!(
            resolver.doh_pool.lock().unwrap().is_empty(),
            "HTTP/1.0 response without Connection: keep-alive must NOT be pooled"
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);

        // Queries 2 & 3 get HTTP/1.0 WITH explicit Connection: keep-alive -> opens conn 2 and reuses it!
        let q2 = build_simple_a_query("http10-ka1.example", 0x2202).unwrap();
        let ans2 = resolver
            .query_doh_on_addr("127.0.0.1", port, "localhost", &q2)
            .await
            .unwrap();
        assert_eq!(ans2, DnsAnswer::Addresses(vec!["142.250.74.110".to_string()]));
        assert_eq!(resolver.doh_pool.lock().unwrap().len(), 1);
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        let q3 = build_simple_a_query("http10-ka2.example", 0x2203).unwrap();
        let ans3 = resolver
            .query_doh_on_addr("127.0.0.1", port, "localhost", &q3)
            .await
            .unwrap();
        assert_eq!(ans3, DnsAnswer::Addresses(vec!["142.250.74.110".to_string()]));
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            2,
            "HTTP/1.0 with explicit Connection: keep-alive must reuse connection 2"
        );

        srv_task.await.unwrap();
    }
}
