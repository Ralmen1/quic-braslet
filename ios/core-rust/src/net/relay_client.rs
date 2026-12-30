#![allow(dead_code, unused_imports)]
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::FromDer;

use super::autonomous_brain::FlowTermination as BrainFlowTermination;
use super::protocol::parse_sni_from_client_hello;
use super::types::{
    domain_matches, is_local_infra_or_direct, safe_log, HelperProbeResult,
    PortExclusions,
};

pub use super::autonomous_brain::FlowTermination;

pub fn compute_cert_spki_sha256(der_cert: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der_cert)
        .map_err(|e| format!("x509 parse error: {:?}", e))?;
    let spki = cert.public_key().raw;
    let hash = Sha256::digest(spki);
    Ok(data_encoding::HEXLOWER.encode(&hash))
}

#[derive(Debug)]
struct SpkiPinVerifier {
    pins: Vec<String>,
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl SpkiPinVerifier {
    fn new(pins: Vec<String>) -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            crate::ring_provider(),
        )
        .build()
        .expect("webpki verifier");
        Self { pins, inner }
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = compute_cert_spki_sha256(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if self.pins.iter().any(|p| p == &got) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "TLS_PIN_MISMATCH: отпечаток ключа сервера не совпадает с доверенным.".to_string(),
            ))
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

#[derive(Debug)]
struct NoCertVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl NoCertVerifier {
    fn new() -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            crate::ring_provider(),
        )
        .build()
        .expect("webpki verifier");
        Self { inner }
    }
}

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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

enum HelperTlsAuth {
    SpkiPins(Vec<String>),
    WebPki,
    InsecureOptIn,
}

fn build_helper_tls_config(auth: HelperTlsAuth) -> Arc<rustls::ClientConfig> {
    crate::ensure_crypto_provider();
    match auth {
        HelperTlsAuth::SpkiPins(norm_pins) => Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::new(norm_pins)))
                .with_no_client_auth(),
        ),
        HelperTlsAuth::WebPki => {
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
        HelperTlsAuth::InsecureOptIn => Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerifier::new()))
                .with_no_client_auth(),
        ),
    }
}

fn is_numeric_ipv4_shorthand(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn is_ip_literal(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    trimmed.parse::<IpAddr>().is_ok() || is_numeric_ipv4_shorthand(trimmed)
}

pub enum HelperStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl tokio::io::AsyncRead for HelperStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            HelperStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            HelperStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for HelperStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            HelperStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            HelperStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            HelperStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            HelperStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            HelperStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            HelperStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Return `true` when `ip` is a non-globally-reachable address (IANA RFC 6890 / RFC 9637 SSRF risk).
/// Delegates directly to the canonical `types::is_public_unicast_ip` guard.
pub fn is_forbidden_helper_ssrf_ip(ip: IpAddr) -> bool {
    !super::types::is_public_unicast_ip(ip)
}

#[cfg(any(not(test), test))]
fn validate_helper_connect_addrs(addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("no resolved address".to_string());
    }
    for addr in addrs {
        if is_forbidden_helper_ssrf_ip(addr.ip()) {
            return Err(format!(
                "SSRF_BLOCKED: helper target IP {} is forbidden",
                addr.ip()
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_linux_so_mark(sock: &TcpSocket, mark: u32) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let val: u32 = mark;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&val as *const u32).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "setsockopt(SO_MARK={:#x}) failed: {}",
            mark,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

async fn connect_tcp_with_exclusions_pinned(
    host: &str,
    port: u16,
    pinned_addrs: Option<&[SocketAddr]>,
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
    so_mark: Option<u32>,
) -> Result<(TcpStream, Option<super::types::PortGuard>), String> {
    #[cfg(not(target_os = "linux"))]
    let _ = so_mark;

    let addrs: Vec<SocketAddr> = if let Some(pinned) = pinned_addrs {
        let mut list: Vec<SocketAddr> = pinned.to_vec();
        list.sort_by_key(|a| !a.is_ipv4());
        list.truncate(4);
        if list.is_empty() {
            return Err("no pinned address".to_string());
        }
        list
    } else if let Ok(ip) = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
    {
        vec![SocketAddr::new(ip, port)]
    } else {
        let mut resolved: Vec<SocketAddr> =
            tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| "DNS lookup timed out".to_string())?
                .map_err(|e| format!("DNS error: {}", e))?
                .collect();
        // Prefer IPv4 before IPv6 when both are returned, while still falling back across all addresses.
        resolved.sort_by_key(|a| !a.is_ipv4());
        resolved.truncate(4);
        if resolved.is_empty() {
            return Err("no resolved address".to_string());
        }
        resolved
    };

    #[cfg(not(test))]
    validate_helper_connect_addrs(&addrs)?;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err = "connect failed".to_string();
    for addr in addrs {
        #[cfg(not(test))]
        if is_forbidden_helper_ssrf_ip(addr.ip()) {
            return Err(format!(
                "SSRF_BLOCKED: helper target IP {} is forbidden",
                addr.ip()
            ));
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out".to_string());
        }
        let need_custom_sock = exclusions.is_some() || so_mark.is_some() || cfg!(target_os = "ios");
        let attempt = if need_custom_sock {
            let sock = match if addr.is_ipv4() {
                TcpSocket::new_v4()
            } else {
                TcpSocket::new_v6()
            } {
                Ok(s) => s,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            #[cfg(target_os = "ios")]
            if let Err(e) = crate::ios_socket::bind_ios_outbound_tcp(&sock, addr.is_ipv6()) {
                last_err = format!("IP_BOUND_IF failed: {}", e);
                continue;
            }
            #[cfg(target_os = "linux")]
            if let Some(mark) = so_mark {
                if let Err(e) = apply_linux_so_mark(&sock, mark) {
                    last_err = e;
                    continue;
                }
            }
            let guard = if let Some(ex) = exclusions {
                let bind_addr: SocketAddr = if addr.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                };
                if let Err(e) = sock.bind(bind_addr) {
                    last_err = e.to_string();
                    continue;
                }
                let lport = sock.local_addr().map(|a| a.port()).unwrap_or(0);
                Some(ex.guard_tcp(lport))
            } else {
                None
            };
            match tokio::time::timeout(rem, sock.connect(addr)).await {
                Ok(Ok(stream)) => Ok((stream, guard)),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("timed out".to_string()),
            }
        } else {
            match tokio::time::timeout(rem, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => Ok((stream, None)),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("timed out".to_string()),
            }
        };
        match attempt {
            Ok((stream, guard)) => {
                stream.set_nodelay(true).ok();
                return Ok((stream, guard));
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[allow(dead_code)]
async fn connect_tcp_with_exclusions(
    host: &str,
    port: u16,
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
) -> Result<(TcpStream, Option<super::types::PortGuard>), String> {
    connect_tcp_with_exclusions_pinned(host, port, None, timeout, exclusions, None).await
}

pub async fn connect_helper_stream_async(
    host: &str,
    port: u16,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
) -> Result<(HelperStream, Option<super::types::PortGuard>), String> {
    connect_helper_stream_async_typed(host, port, use_tls, timeout, spki_pins, exclusions)
        .await
        .map_err(|e| e.to_string())
}

pub async fn connect_helper_stream_async_typed(
    host: &str,
    port: u16,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
) -> Result<(HelperStream, Option<super::types::PortGuard>), BridgeOpenError> {
    connect_helper_stream_async_typed_with_policy_pinned_with_mark(
        host, port, None, use_tls, timeout, spki_pins, exclusions, false, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_helper_stream_async_typed_with_mark(
    host: &str,
    port: u16,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
    so_mark: Option<u32>,
) -> Result<(HelperStream, Option<super::types::PortGuard>), BridgeOpenError> {
    connect_helper_stream_async_typed_with_policy_pinned_with_mark(
        host, port, None, use_tls, timeout, spki_pins, exclusions, false, so_mark,
    )
    .await
}

pub async fn connect_helper_stream_async_typed_with_policy(
    host: &str,
    port: u16,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
    allow_insecure_ip_tls: bool,
) -> Result<(HelperStream, Option<super::types::PortGuard>), BridgeOpenError> {
    connect_helper_stream_async_typed_with_policy_pinned_with_mark(
        host,
        port,
        None,
        use_tls,
        timeout,
        spki_pins,
        exclusions,
        allow_insecure_ip_tls,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_helper_stream_async_typed_with_policy_pinned(
    host: &str,
    port: u16,
    pinned_addrs: Option<&[SocketAddr]>,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
    allow_insecure_ip_tls: bool,
) -> Result<(HelperStream, Option<super::types::PortGuard>), BridgeOpenError> {
    connect_helper_stream_async_typed_with_policy_pinned_with_mark(
        host,
        port,
        pinned_addrs,
        use_tls,
        timeout,
        spki_pins,
        exclusions,
        allow_insecure_ip_tls,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_helper_stream_async_typed_with_policy_pinned_with_mark(
    host: &str,
    port: u16,
    pinned_addrs: Option<&[SocketAddr]>,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
    allow_insecure_ip_tls: bool,
    so_mark: Option<u32>,
) -> Result<(HelperStream, Option<super::types::PortGuard>), BridgeOpenError> {
    let norm_pins: Vec<String> = spki_pins
        .iter()
        .map(|p| p.trim().to_ascii_lowercase().replace(':', ""))
        .filter(|p| !p.is_empty())
        .collect();
    if !norm_pins.is_empty() && !use_tls {
        return Err(BridgeOpenError::TlsOrPin(
            "Для защищённого профиля помощника требуется TLS.".to_string(),
        ));
    }

    let ip_literal = is_ip_literal(host);
    if use_tls && norm_pins.is_empty() && ip_literal && !allow_insecure_ip_tls {
        return Err(BridgeOpenError::TlsOrPin(
            "TLS_PIN_REQUIRED: IP helper endpoint requires SPKI pin for TLS verification."
                .to_string(),
        ));
    }

    let (tcp, guard) = connect_tcp_with_exclusions_pinned(
        host,
        port,
        pinned_addrs,
        timeout,
        exclusions,
        so_mark,
    )
    .await
    .map_err(BridgeOpenError::RelayConnect)?;
    if !use_tls {
        return Ok((HelperStream::Plain(tcp), guard));
    }

    let (auth, server_name) = if !norm_pins.is_empty() {
        let sni_host = if ip_literal {
            "braslet-helper".to_string()
        } else {
            host.to_string()
        };
        let sn = ServerName::try_from(sni_host)
            .map_err(|_| BridgeOpenError::TlsOrPin("invalid server name for TLS".to_string()))?;
        (HelperTlsAuth::SpkiPins(norm_pins), sn)
    } else if !ip_literal {
        let sn = ServerName::try_from(host.to_string())
            .map_err(|_| BridgeOpenError::TlsOrPin("invalid server name for TLS".to_string()))?;
        (HelperTlsAuth::WebPki, sn)
    } else {
        // Only reachable when caller explicitly opted into allow_insecure_ip_tls == true.
        let sn = ServerName::try_from("braslet-helper".to_string())
            .map_err(|_| BridgeOpenError::TlsOrPin("invalid server name for TLS".to_string()))?;
        (HelperTlsAuth::InsecureOptIn, sn)
    };

    let cfg = build_helper_tls_config(auth);
    let conn = TlsConnector::from(cfg);
    let tls = tokio::time::timeout(timeout, conn.connect(server_name, tcp))
        .await
        .map_err(|_| BridgeOpenError::TlsOrPin("TLS handshake timed out".to_string()))?
        .map_err(|e| BridgeOpenError::TlsOrPin(format!("TLS error: {}", e)))?;
    Ok((HelperStream::Tls(Box::new(tls)), guard))
}

pub type RelayRxCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

struct RelayShared {
    callbacks: HashMap<String, RelayRxCallback>,
    dns_waiters: HashMap<String, std::sync::mpsc::SyncSender<String>>,
    dns_seq: u64,
}

const MAX_RELAY_LINE_BYTES: usize = 64 * 1024;

/// Tokio cancel-safe bounded line reader capping in-memory buffering per line at `max_line_bytes`.
/// Prevents unbounded allocation / OOM abort if a malicious peer or MITM streams endless bytes
/// without `\n`.
///
/// Cancel safety: every read appends into `self.buf` only upon completion of a single cancel-safe
/// `AsyncReadExt::read` poll; dropping the future inside `tokio::select!` before completion loses
/// zero bytes and preserves all previously buffered bytes in `self.buf`.
struct BoundedLineReader<R> {
    reader: R,
    buf: Vec<u8>,
    max_line_bytes: usize,
}

impl<R: tokio::io::AsyncRead + Unpin> BoundedLineReader<R> {
    fn new(reader: R, max_line_bytes: usize) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096.min(max_line_bytes)),
            max_line_bytes,
        }
    }

    fn take_buffered_line(&mut self) -> Option<std::io::Result<String>> {
        let nl_pos = self.buf.iter().position(|&b| b == b'\n')?;
        if nl_pos > self.max_line_bytes {
            self.buf.clear();
            return Some(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("relay line exceeded {} byte limit", self.max_line_bytes),
            )));
        }
        let mut line_bytes: Vec<u8> = self.buf.drain(..=nl_pos).collect();
        if line_bytes.last() == Some(&b'\n') {
            line_bytes.pop();
        }
        if line_bytes.last() == Some(&b'\r') {
            line_bytes.pop();
        }
        match String::from_utf8(line_bytes) {
            Ok(s) => Some(Ok(s)),
            Err(_) => Some(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "relay line contained invalid UTF-8",
            ))),
        }
    }

    async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if let Some(res) = self.take_buffered_line() {
                return res.map(Some);
            }
            if self.buf.len() > self.max_line_bytes {
                self.buf.clear();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("relay line exceeded {} byte limit", self.max_line_bytes),
                ));
            }

            let mut tmp = [0u8; 4096];
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                if self.buf.len() > self.max_line_bytes {
                    self.buf.clear();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("relay line exceeded {} byte limit", self.max_line_bytes),
                    ));
                }
                let mut tail = std::mem::take(&mut self.buf);
                if tail.last() == Some(&b'\r') {
                    tail.pop();
                }
                let s = String::from_utf8(tail).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "relay line contained invalid UTF-8",
                    )
                })?;
                return Ok(Some(s));
            }

            let chunk = &tmp[..n];
            if let Some(rel_nl) = chunk.iter().position(|&b| b == b'\n') {
                if self.buf.len() + rel_nl > self.max_line_bytes {
                    self.buf.clear();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("relay line exceeded {} byte limit", self.max_line_bytes),
                    ));
                }
                self.buf.extend_from_slice(chunk);
            } else {
                if self.buf.len() + n > self.max_line_bytes {
                    self.buf.clear();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("relay line exceeded {} byte limit", self.max_line_bytes),
                    ));
                }
                self.buf.extend_from_slice(chunk);
            }
        }
    }
}

pub struct TokenRelayClient {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub so_mark: Option<u32>,
    shared: Arc<Mutex<RelayShared>>,
    tx_cmd: mpsc::Sender<String>,
    shutdown: Arc<tokio::sync::Notify>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    connected: Arc<AtomicBool>,
    user_closed: Arc<AtomicBool>,
    connect_rtt_ms: Arc<AtomicU32>,
    reconnect_count: Arc<AtomicU64>,
}

impl TokenRelayClient {
    pub const KEEPALIVE_INTERVAL_S: u64 = 45;

    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        name: &str,
        host: &str,
        port: u16,
        token: &str,
        use_tls: bool,
        timeout: Duration,
        spki_pins: &[String],
        auto_reconnect: bool,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
        exclusions: Option<PortExclusions>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_pinned_with_mark(
            name,
            host,
            port,
            None,
            token,
            use_tls,
            timeout,
            spki_pins,
            auto_reconnect,
            log_cb,
            exclusions,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_mark(
        name: &str,
        host: &str,
        port: u16,
        token: &str,
        use_tls: bool,
        timeout: Duration,
        spki_pins: &[String],
        auto_reconnect: bool,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
        exclusions: Option<PortExclusions>,
        so_mark: Option<u32>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_pinned_with_mark(
            name,
            host,
            port,
            None,
            token,
            use_tls,
            timeout,
            spki_pins,
            auto_reconnect,
            log_cb,
            exclusions,
            so_mark,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_pinned(
        name: &str,
        host: &str,
        port: u16,
        pinned_addrs: Option<&[SocketAddr]>,
        token: &str,
        use_tls: bool,
        timeout: Duration,
        spki_pins: &[String],
        auto_reconnect: bool,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
        exclusions: Option<PortExclusions>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_pinned_with_mark(
            name,
            host,
            port,
            pinned_addrs,
            token,
            use_tls,
            timeout,
            spki_pins,
            auto_reconnect,
            log_cb,
            exclusions,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_pinned_with_mark(
        name: &str,
        host: &str,
        port: u16,
        pinned_addrs: Option<&[SocketAddr]>,
        token: &str,
        use_tls: bool,
        timeout: Duration,
        spki_pins: &[String],
        auto_reconnect: bool,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
        exclusions: Option<PortExclusions>,
        so_mark: Option<u32>,
    ) -> Result<Arc<Self>, String> {
        let (tx_cmd, mut rx_cmd) = mpsc::channel::<String>(512);
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let stop = shutdown.clone();
        let shared = Arc::new(Mutex::new(RelayShared {
            callbacks: HashMap::new(),
            dns_waiters: HashMap::new(),
            dns_seq: 0,
        }));
        let connected = Arc::new(AtomicBool::new(false));
        let user_closed = Arc::new(AtomicBool::new(false));
        let connect_rtt_ms = Arc::new(AtomicU32::new(0));
        let reconnect_count = Arc::new(AtomicU64::new(0));

        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let name_s = name.to_string();
        let host_s = host.to_string();
        let pinned_v: Option<Vec<SocketAddr>> = pinned_addrs.map(|a| a.to_vec());
        let tok_s = token.to_string();
        let pins_v = spki_pins.to_vec();
        let shared_c = shared.clone();
        let connected_c = connected.clone();
        let closed_c = user_closed.clone();
        let rtt_c = connect_rtt_ms.clone();
        let reconn_c = reconnect_count.clone();
        let ex_c = exclusions.clone();

        let worker = std::thread::Builder::new()
            .name(format!("relay-{}", name))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("tokio relay runtime");
                rt.block_on(async move {
                    let session = async move {
                        let mut first_attempt = true;
                        let mut backoff = Duration::from_millis(500);
                        let mut init_tx = Some(init_tx);

                        while !closed_c.load(Ordering::Relaxed) {
                            let t0 = Instant::now();
                            let conn_res = Self::connect_and_auth(
                                &name_s,
                                &host_s,
                                port,
                                pinned_v.as_deref(),
                                &tok_s,
                                use_tls,
                                timeout,
                                &pins_v,
                                ex_c.as_ref(),
                                so_mark,
                            )
                            .await;

                            let (stream, _guard) = match conn_res {
                                Ok((s, g)) => {
                                    let rtt = t0.elapsed().as_millis().max(1) as u32;
                                    rtt_c.store(rtt, Ordering::Relaxed);
                                    connected_c.store(true, Ordering::Relaxed);
                                    if let Some(tx) = init_tx.take() {
                                        let _ = tx.send(Ok(()));
                                    } else {
                                        let rc = reconn_c.fetch_add(1, Ordering::Relaxed) + 1;
                                        let _ = rc;
                                        safe_log(
                                            &format!(
                                            "[РЕЛЕ] Соединение QUIC_MUX восстановлено ({}, {} мс)",
                                            name_s, rtt
                                        ),
                                            log_cb.as_ref(),
                                        );
                                    }
                                    first_attempt = false;
                                    backoff = Duration::from_millis(500);
                                    (s, g)
                                }
                                Err(e) => {
                                    if first_attempt {
                                        if let Some(tx) = init_tx.take() {
                                            let _ = tx.send(Err(e));
                                        }
                                        return;
                                    }
                                    if !auto_reconnect || closed_c.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    tokio::time::sleep(backoff).await;
                                    backoff = (backoff * 2).min(Duration::from_secs(5));
                                    continue;
                                }
                            };

                            let (rh, mut wh) = tokio::io::split(stream);
                            let mut lines = BoundedLineReader::new(rh, MAX_RELAY_LINE_BYTES);
                            let mut keepalive = tokio::time::interval(Duration::from_secs(
                                Self::KEEPALIVE_INTERVAL_S,
                            ));
                            keepalive.tick().await;

                            loop {
                                tokio::select! {
                                    _ = keepalive.tick() => {
                                        if super::types::write_all_flush_timeout(
                                            &mut wh,
                                            b"P\n",
                                            super::types::PRE_PIPE_WRITE_TIMEOUT,
                                        )
                                        .await
                                        .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    cmd_opt = rx_cmd.recv() => {
                                        match cmd_opt {
                                            None => {
                                                closed_c.store(true, Ordering::Relaxed);
                                                let _ = tokio::time::timeout(
                                                    Duration::from_millis(500),
                                                    async {
                                                        let _ = wh.write_all(b"Q\n").await;
                                                        let _ = wh.flush().await;
                                                        let _ = wh.shutdown().await;
                                                    },
                                                )
                                                .await;
                                                break;
                                            }
                                            Some(line) => {
                                                if super::types::write_slices_flush_timeout(
                                                    &mut wh,
                                                    &[line.as_bytes(), b"\n"],
                                                    super::types::PRE_PIPE_WRITE_TIMEOUT,
                                                )
                                                .await
                                                .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    line_res = lines.next_line() => {
                                        match line_res {
                                            Ok(Some(line)) => {
                                                Self::handle_server_line(&shared_c, line.trim());
                                            }
                                            Ok(None) | Err(_) => break,
                                        }
                                    }
                                }
                            }

                            connected_c.store(false, Ordering::Relaxed);
                            {
                                let mut sh = shared_c.lock().unwrap();
                                sh.callbacks.clear();
                                sh.dns_waiters.clear();
                                while rx_cmd.try_recv().is_ok() {}
                            }
                            if !auto_reconnect || closed_c.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                    };
                    // Cancellation must work even when the writer or command queue is full.
                    tokio::select! {
                        biased;
                        _ = stop.notified() => {}
                        _ = session => {}
                    }
                });
            })
            .map_err(|e| format!("failed to spawn relay thread: {}", e))?;

        match init_rx.recv_timeout(timeout + Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(Arc::new(Self {
                name: name.to_string(),
                host: host.to_string(),
                port,
                so_mark,
                shared,
                tx_cmd,
                shutdown,
                worker: Mutex::new(Some(worker)),
                connected,
                user_closed,
                connect_rtt_ms,
                reconnect_count,
            })),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                shutdown.notify_one();
                Err("Timed out connecting to helper".to_string())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_and_auth(
        name: &str,
        host: &str,
        port: u16,
        pinned_addrs: Option<&[SocketAddr]>,
        token: &str,
        use_tls: bool,
        timeout: Duration,
        spki_pins: &[String],
        exclusions: Option<&PortExclusions>,
        so_mark: Option<u32>,
    ) -> Result<(HelperStream, Option<super::types::PortGuard>), String> {
        if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(
                "invalid helper token: empty or contains whitespace/control characters".to_string(),
            );
        }
        let (mut stream, guard) = connect_helper_stream_async_typed_with_policy_pinned_with_mark(
            host,
            port,
            pinned_addrs,
            use_tls,
            timeout,
            spki_pins,
            exclusions,
            false,
            so_mark,
        )
        .await
        .map_err(|e| e.to_string())?;
        let auth = format!("AUTH {} QUIC_MUX\n", token);
        tokio::time::timeout(timeout, async {
            stream.write_all(auth.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| "AUTH write timeout".to_string())?
        .map_err(|e| e.to_string())?;
        let mut resp = Vec::with_capacity(64);
        let mut b = [0u8; 1];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err("AUTH response timeout".to_string());
            }
            match tokio::time::timeout(rem, stream.read(&mut b)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => {
                    if b[0] == b'\n' {
                        break;
                    }
                    resp.push(b[0]);
                    if resp.len() >= 1024 {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_) => return Err("AUTH response timeout".to_string()),
            }
        }
        let line = String::from_utf8_lossy(&resp).trim().to_string();
        if !line.starts_with("OK") {
            return Err(format!(
                "Helper {} ({}:{}) rejected auth: {}",
                name, host, port, line
            ));
        }
        Ok((stream, guard))
    }

    fn handle_server_line(shared: &Arc<Mutex<RelayShared>>, line: &str) {
        if line.is_empty() || line == "PONG" {
            return;
        }
        let mut parts = line.splitn(3, ' ');
        let cmd = parts.next().unwrap_or("");
        if cmd == "R" {
            if let (Some(fid), Some(b64)) = (parts.next(), parts.next()) {
                let cb = {
                    let sh = shared.lock().unwrap();
                    sh.callbacks.get(fid).cloned()
                };
                if let Some(cb) = cb {
                    if let Ok(decoded) = B64_STD.decode(b64.as_bytes()) {
                        cb(decoded);
                    }
                }
            }
        } else if cmd == "DNS" {
            if let Some(req_id) = parts.next() {
                let ip = parts.next().unwrap_or("").trim().to_string();
                let waiter = {
                    let mut sh = shared.lock().unwrap();
                    sh.dns_waiters.remove(req_id)
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(ip);
                }
            }
        }
    }

    pub fn is_connected(&self) -> bool {
        !self.user_closed.load(Ordering::Relaxed) && self.connected.load(Ordering::Relaxed)
    }

    pub fn connect_rtt_ms(&self) -> u32 {
        self.connect_rtt_ms.load(Ordering::Relaxed)
    }

    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::Relaxed)
    }

    pub fn resolve_host(&self, host: &str, timeout: Duration) -> Option<String> {
        let host = host.trim();
        if host.is_empty()
            || host.len() > 255
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1);
        let req_id = {
            let mut sh = self.shared.lock().unwrap();
            if self.user_closed.load(Ordering::Relaxed) || !self.connected.load(Ordering::Relaxed) {
                return None;
            }
            sh.dns_seq += 1;
            let rid = sh.dns_seq.to_string();
            self.tx_cmd.try_send(format!("D {} {}", rid, host)).ok()?;
            sh.dns_waiters.insert(rid.clone(), tx);
            rid
        };
        match rx.recv_timeout(timeout) {
            Ok(ip) => {
                if ip.is_empty() {
                    None
                } else {
                    Some(ip)
                }
            }
            Err(_) => {
                self.shared.lock().unwrap().dns_waiters.remove(&req_id);
                None
            }
        }
    }

    pub fn open_flow(&self, fid: &str, dst_ip: &str, dst_port: u16, on_recv: RelayRxCallback) {
        {
            let mut sh = self.shared.lock().unwrap();
            if self.user_closed.load(Ordering::Relaxed) || !self.connected.load(Ordering::Relaxed) {
                return;
            }
            if self
                .tx_cmd
                .try_send(format!("O {} {} {}", fid, dst_ip, dst_port))
                .is_err()
            {
                return;
            }
            sh.callbacks.insert(fid.to_string(), on_recv);
        }
    }

    pub fn send(&self, fid: &str, data: &[u8]) {
        {
            let sh = self.shared.lock().unwrap();
            if self.user_closed.load(Ordering::Relaxed)
                || !self.connected.load(Ordering::Relaxed)
                || !sh.callbacks.contains_key(fid)
            {
                return;
            }
            // Drop excess UDP datagrams, reserving room for control commands.
            if self.tx_cmd.capacity() <= 16 {
                return;
            }
            let b64 = B64_STD.encode(data);
            let _ = self.tx_cmd.try_send(format!("S {} {}", fid, b64));
        }
    }

    pub fn close_flow(&self, fid: &str) {
        let mut sh = self.shared.lock().unwrap();
        if sh.callbacks.remove(fid).is_some() {
            let _ = self.tx_cmd.try_send(format!("C {}", fid));
        }
    }

    pub fn close(&self) {
        if self.user_closed.swap(true, Ordering::Relaxed) {
            return;
        }
        self.connected.store(false, Ordering::Relaxed);
        {
            let mut sh = self.shared.lock().unwrap();
            sh.callbacks.clear();
            sh.dns_waiters.clear();
        }
        self.shutdown.notify_one();
        let worker = self.worker.lock().unwrap().take();
        if let Some(worker) = worker {
            if worker.thread().id() != std::thread::current().id() {
                let _ = worker.join();
            }
        }
    }
}

pub fn test_helper_connection_detailed(
    host: &str,
    port: u16,
    token: &str,
    use_tls: bool,
    timeout_ms: u64,
    spki_pins: &[String],
    cancel_flag: Option<Arc<AtomicBool>>,
) -> HelperProbeResult {
    test_helper_connection_pinned(
        host,
        port,
        None,
        token,
        use_tls,
        timeout_ms,
        spki_pins,
        cancel_flag,
    )
}

/// Probe a helper endpoint while dialing already-validated `pinned_addrs` directly (eliminating
/// DNS-rebinding TOCTOU) while preserving `host` as the TLS SNI / WebPKI server name.
#[allow(clippy::too_many_arguments)]
pub fn test_helper_connection_pinned(
    host: &str,
    port: u16,
    pinned_addrs: Option<&[SocketAddr]>,
    token: &str,
    use_tls: bool,
    timeout_ms: u64,
    spki_pins: &[String],
    cancel_flag: Option<Arc<AtomicBool>>,
) -> HelperProbeResult {
    test_helper_connection_pinned_with_mark(
        host,
        port,
        pinned_addrs,
        token,
        use_tls,
        timeout_ms,
        spki_pins,
        cancel_flag,
        None,
    )
}

/// Probe a helper endpoint while dialing already-validated `pinned_addrs` directly (eliminating
/// DNS-rebinding TOCTOU) while preserving `host` as the TLS SNI / WebPKI server name, optionally
/// applying Linux `SO_MARK` (`so_mark`) so router health probes bypass TPROXY/fwmark loops.
#[allow(clippy::too_many_arguments)]
pub fn test_helper_connection_pinned_with_mark(
    host: &str,
    port: u16,
    pinned_addrs: Option<&[SocketAddr]>,
    token: &str,
    use_tls: bool,
    timeout_ms: u64,
    spki_pins: &[String],
    cancel_flag: Option<Arc<AtomicBool>>,
    so_mark: Option<u32>,
) -> HelperProbeResult {
    if cancel_flag
        .as_ref()
        .map(|f| f.load(Ordering::Relaxed))
        .unwrap_or(false)
    {
        return HelperProbeResult {
            ok: false,
            category: "cancelled".to_string(),
            rtt_ms: None,
            used_tls: use_tls,
            dns_ok: false,
            message: "Проверка отменена".to_string(),
        };
    }

    let t0 = Instant::now();
    let timeout = Duration::from_millis(timeout_ms.max(500));
    match TokenRelayClient::connect_pinned_with_mark(
        "TEST",
        host,
        port,
        pinned_addrs,
        token,
        use_tls,
        timeout,
        spki_pins,
        false,
        None,
        None,
        so_mark,
    ) {
        Ok(rc) => {
            let rtt_ms = t0.elapsed().as_millis().max(1) as u32;
            if cancel_flag
                .as_ref()
                .map(|f| f.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                rc.close();
                return HelperProbeResult {
                    ok: false,
                    category: "cancelled".to_string(),
                    rtt_ms: Some(rtt_ms),
                    used_tls: use_tls,
                    dns_ok: false,
                    message: "Проверка отменена".to_string(),
                };
            }
            let dns_ip = rc.resolve_host("example.com", Duration::from_millis(2500));
            rc.close();
            if cancel_flag
                .as_ref()
                .map(|f| f.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                return HelperProbeResult {
                    ok: false,
                    category: "cancelled".to_string(),
                    rtt_ms: Some(rtt_ms),
                    used_tls: use_tls,
                    dns_ok: dns_ip.is_some(),
                    message: "Проверка отменена".to_string(),
                };
            }
            let proto = if use_tls { "TLS" } else { "TCP" };
            if dns_ip.is_some() {
                HelperProbeResult {
                    ok: true,
                    category: "ok".to_string(),
                    rtt_ms: Some(rtt_ms),
                    used_tls: use_tls,
                    dns_ok: true,
                    message: format!("Ответ за {} мс · {} · DNS ОК", rtt_ms, proto),
                }
            } else {
                HelperProbeResult {
                    ok: true,
                    category: "ok".to_string(),
                    rtt_ms: Some(rtt_ms),
                    used_tls: use_tls,
                    dns_ok: false,
                    message: format!("Ответ за {} мс · {} · без ответа DNS", rtt_ms, proto),
                }
            }
        }
        Err(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("ssrf_blocked") {
                HelperProbeResult {
                    ok: false,
                    category: "ssrf".to_string(),
                    rtt_ms: None,
                    used_tls: use_tls,
                    dns_ok: false,
                    message: "Адрес помощника запрещен политикой безопасности (SSRF)".to_string(),
                }
            } else if low.contains("tls_pin_mismatch") || low.contains("отпечаток") || low.contains("tls")
            {
                HelperProbeResult {
                    ok: false,
                    category: "tls".to_string(),
                    rtt_ms: None,
                    used_tls: use_tls,
                    dns_ok: false,
                    message: "Ошибка TLS: неверный сертификат или пин".to_string(),
                }
            } else if low.contains("rejected auth")
                || low.contains("unauthorized")
                || low.contains("rate_limited")
                || low.contains("bad_auth")
            {
                let m = if low.contains("rate_limited") {
                    "Отказ авторизации: слишком много попыток"
                } else {
                    "Отказ авторизации: неверный токен"
                };
                HelperProbeResult {
                    ok: false,
                    category: "auth".to_string(),
                    rtt_ms: None,
                    used_tls: use_tls,
                    dns_ok: false,
                    message: m.to_string(),
                }
            } else if low.contains("timed out") || low.contains("timeout") {
                HelperProbeResult {
                    ok: false,
                    category: "timeout".to_string(),
                    rtt_ms: None,
                    used_tls: use_tls,
                    dns_ok: false,
                    message: "Таймаут ожидания ответа от сервера".to_string(),
                }
            } else {
                HelperProbeResult {
                    ok: false,
                    category: "unreachable".to_string(),
                    rtt_ms: None,
                    used_tls: use_tls,
                    dns_ok: false,
                    message: "Сервер недоступен или отклонил соединение".to_string(),
                }
            }
        }
    }
}

/// Return true when a socket `std::io::Error` indicates local WAN unreachability
/// (Linux ENETDOWN=100, ENETUNREACH=101, EHOSTUNREACH=113; Windows WSAENETDOWN=10050,
/// WSAENETUNREACH=10051, WSAEHOSTUNREACH=10065) rather than a remote server or TSPU block.
pub fn is_wan_unreachable_io_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkDown
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(100 | 101 | 113 | 10050 | 10051 | 10065)
    )
}

/// Extract an exact integer OS error code from a formatted `std::io::Error` string such as
/// `"... (os error 10054)"` so substring prefixes like `"os error 100"` never falsely match
/// Winsock `10053`/`10054`/`10060`/`10061`.
pub fn extract_os_error_code(msg: &str) -> Option<i32> {
    let lower = msg.to_ascii_lowercase();
    let idx = lower.find("os error ")?;
    let rest = &lower[idx + "os error ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<i32>().ok()
}

/// Return true when a formatted helper/socket error string indicates local WAN unreachability.
pub fn is_wan_unreachable_err_str(msg: &str) -> bool {
    if let Some(code) = extract_os_error_code(msg) {
        return matches!(code, 100 | 101 | 113 | 10050 | 10051 | 10065);
    }
    let lower = msg.to_ascii_lowercase();
    lower.contains("network unreachable")
        || lower.contains("network is unreachable")
        || lower.contains("unreachable network")
        || lower.contains("host unreachable")
        || lower.contains("unreachable host")
        || lower.contains("no route to host")
        || lower.contains("network is down")
        || lower.contains("dead network")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeOpenError {
    RelayConnect(String),
    TlsOrPin(String),
    AuthWrite(String),
    HelperPolicyOrAuth(String),
    Busy(String),
    TargetDnsFailed(String),
    TargetConnectFailed(String),
    BridgeReplyTimeout(String),
}

impl std::fmt::Display for BridgeOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RelayConnect(s)
            | Self::TlsOrPin(s)
            | Self::AuthWrite(s)
            | Self::HelperPolicyOrAuth(s)
            | Self::Busy(s)
            | Self::TargetDnsFailed(s)
            | Self::TargetConnectFailed(s)
            | Self::BridgeReplyTimeout(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for BridgeOpenError {}

impl BridgeOpenError {
    /// Returns true when the error represents an EU-side target reachability failure rather
    /// than relay/TLS/auth/policy/busy/timeout infrastructure failure.
    pub fn is_target_side(&self, _relay_connected: bool) -> bool {
        match self {
            Self::TargetDnsFailed(_) | Self::TargetConnectFailed(_) => true,
            Self::BridgeReplyTimeout(_)
            | Self::RelayConnect(_)
            | Self::TlsOrPin(_)
            | Self::AuthWrite(_)
            | Self::HelperPolicyOrAuth(_)
            | Self::Busy(_) => false,
        }
    }

    pub fn is_explicit_target_reject(&self) -> bool {
        matches!(self, Self::TargetDnsFailed(_) | Self::TargetConnectFailed(_))
    }

    pub fn is_helper_busy(&self) -> bool {
        matches!(self, Self::Busy(_))
    }

    /// Return the sanitized policy rejection token (`"DOMAIN_FORBIDDEN"` or `"PORT_FORBIDDEN"`)
    /// ONLY for explicit helper policy denials (never for auth errors or empty/malformed lines).
    pub fn policy_forbidden_code(&self) -> Option<&'static str> {
        let Self::HelperPolicyOrAuth(line) = self else {
            return None;
        };
        let code_token = line
            .trim()
            .strip_prefix("ERR ")
            .or_else(|| line.trim().strip_prefix("ERROR "))
            .unwrap_or(line.trim())
            .split(|c: char| c.is_ascii_whitespace() || c == ':')
            .next()
            .unwrap_or("");
        if code_token.eq_ignore_ascii_case("DOMAIN_FORBIDDEN") {
            Some("DOMAIN_FORBIDDEN")
        } else if code_token.eq_ignore_ascii_case("PORT_FORBIDDEN") {
            Some("PORT_FORBIDDEN")
        } else {
            None
        }
    }

    pub fn is_explicit_policy_forbidden(&self) -> bool {
        self.policy_forbidden_code().is_some()
    }

    pub fn is_wan_unreachable(&self) -> bool {
        match self {
            Self::RelayConnect(msg) | Self::AuthWrite(msg) => is_wan_unreachable_err_str(msg),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HelperBackoffState {
    strikes: u32,
    until: Instant,
}

static HELPER_BUSY_BACKOFF: std::sync::OnceLock<Mutex<HashMap<String, HelperBackoffState>>> =
    std::sync::OnceLock::new();

fn helper_backoff_map() -> &'static Mutex<HashMap<String, HelperBackoffState>> {
    HELPER_BUSY_BACKOFF.get_or_init(|| Mutex::new(HashMap::new()))
}

fn helper_backoff_key(host: &str, port: u16) -> String {
    format!("{}:{}", host.trim().to_ascii_lowercase(), port)
}

const HELPER_BACKOFF_IDLE_TTL: Duration = Duration::from_secs(60);

fn helper_busy_backoff_remaining_at(host: &str, port: u16, now: Instant) -> Option<Duration> {
    let key = helper_backoff_key(host, port);
    let mut map = helper_backoff_map().lock().unwrap();
    if let Some(st) = map.get(&key).copied() {
        if st.until > now {
            return Some(st.until.saturating_duration_since(now));
        }
        // Keep `strikes` intact across the retry window until either `record_helper_ok` clears
        // the entry or the idle TTL elapses after `st.until`.
        if now.saturating_duration_since(st.until) >= HELPER_BACKOFF_IDLE_TTL {
            map.remove(&key);
        }
    }
    None
}

pub fn helper_busy_backoff_remaining(host: &str, port: u16) -> Option<Duration> {
    helper_busy_backoff_remaining_at(host, port, Instant::now())
}

fn record_helper_busy_at(host: &str, port: u16, now: Instant) -> Duration {
    let key = helper_backoff_key(host, port);
    let mut map = helper_backoff_map().lock().unwrap();
    if let Some(st) = map.get(&key).copied() {
        if st.until > now {
            // Coalesce concurrent ERR BUSY bursts within an active backoff window so parallel
            // in-flight connections do not escalate strikes prematurely.
            return st.until.saturating_duration_since(now);
        }
    }
    if map.len() >= 64 && !map.contains_key(&key) {
        map.retain(|_, st| now.saturating_duration_since(st.until) < HELPER_BACKOFF_IDLE_TTL);
        if map.len() >= 64 {
            map.clear();
        }
    }
    let strikes = map
        .get(&key)
        .filter(|st| now.saturating_duration_since(st.until) < HELPER_BACKOFF_IDLE_TTL)
        .map(|st| st.strikes.saturating_add(1).min(5))
        .unwrap_or(1);
    let secs = (1u64 << (strikes - 1)).min(15);
    let dur = Duration::from_secs(secs);
    map.insert(
        key,
        HelperBackoffState {
            strikes,
            until: now + dur,
        },
    );
    dur
}

fn record_helper_busy(host: &str, port: u16) -> Duration {
    record_helper_busy_at(host, port, Instant::now())
}

fn record_helper_ok(host: &str, port: u16) {
    let key = helper_backoff_key(host, port);
    let mut map = helper_backoff_map().lock().unwrap();
    map.remove(&key);
}

#[cfg(test)]
pub(crate) fn reset_helper_busy_backoff() {
    helper_backoff_map().lock().unwrap().clear();
}

pub type HelperTcpBridgeStream = (HelperStream, Option<super::types::PortGuard>, String);

#[allow(clippy::too_many_arguments)]
pub async fn open_helper_tcp_bridge_async_typed(
    helper_host: &str,
    helper_port: u16,
    token: &str,
    target_host: &str,
    target_port: u16,
    use_tls: bool,
    spki_pins: &[String],
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
) -> Result<HelperTcpBridgeStream, BridgeOpenError> {
    open_helper_tcp_bridge_async_typed_with_mark(
        helper_host,
        helper_port,
        token,
        target_host,
        target_port,
        use_tls,
        spki_pins,
        timeout,
        exclusions,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn open_helper_tcp_bridge_async_typed_with_mark(
    helper_host: &str,
    helper_port: u16,
    token: &str,
    target_host: &str,
    target_port: u16,
    use_tls: bool,
    spki_pins: &[String],
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
    so_mark: Option<u32>,
) -> Result<HelperTcpBridgeStream, BridgeOpenError> {
    if token.is_empty()
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
        || target_host.is_empty()
        || target_host.len() > 255
        || target_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(BridgeOpenError::HelperPolicyOrAuth(
            "invalid helper token or target_host control/whitespace characters".to_string(),
        ));
    }
    if let Some(rem) = helper_busy_backoff_remaining(helper_host, helper_port) {
        return Err(BridgeOpenError::Busy(format!(
            "ERR BUSY helper backoff active ({}ms remaining)",
            rem.as_millis()
        )));
    }
    let (mut stream, guard) = connect_helper_stream_async_typed_with_mark(
        helper_host,
        helper_port,
        use_tls,
        timeout,
        spki_pins,
        exclusions,
        so_mark,
    )
    .await?;
    let auth = format!(
        "AUTH {} TCP_BRIDGE {} {}\n",
        token, target_host, target_port
    );
    tokio::time::timeout(timeout, async {
        stream.write_all(auth.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| BridgeOpenError::AuthWrite("AUTH write timeout".to_string()))?
    .map_err(|e| BridgeOpenError::AuthWrite(e.to_string()))?;

    let mut resp = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(BridgeOpenError::BridgeReplyTimeout(
                "TCP_BRIDGE timeout".to_string(),
            ));
        }
        match tokio::time::timeout(rem, stream.read(&mut b)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(_)) => {
                if b[0] == b'\n' {
                    break;
                }
                resp.push(b[0]);
                if resp.len() >= 1024 {
                    break;
                }
            }
            Ok(Err(e)) => return Err(BridgeOpenError::RelayConnect(e.to_string())),
            Err(_) => {
                return Err(BridgeOpenError::BridgeReplyTimeout(
                    "TCP_BRIDGE timeout".to_string(),
                ))
            }
        }
    }
    let line = String::from_utf8_lossy(&resp).trim().to_string();
    if line.is_empty() {
        return Err(BridgeOpenError::RelayConnect(
            "empty EOF from helper".to_string(),
        ));
    }
    if line.starts_with("OK") {
        record_helper_ok(helper_host, helper_port);
        let resolved_ip = line
            .split_once(' ')
            .map(|(_, r)| r.trim().to_string())
            .unwrap_or_else(|| target_host.to_string());
        return Ok((stream, guard, resolved_ip));
    }
    let code_token = line
        .strip_prefix("ERR ")
        .or_else(|| line.strip_prefix("ERROR "))
        .unwrap_or(&line)
        .split(|c: char| c.is_ascii_whitespace() || c == ':')
        .next()
        .unwrap_or("");
    if code_token.eq_ignore_ascii_case("BUSY")
        || code_token.eq_ignore_ascii_case("RATE_LIMIT")
        || code_token.eq_ignore_ascii_case("RATE_LIMITED")
        || code_token.eq_ignore_ascii_case("OVERLOADED")
    {
        let _ = record_helper_busy(helper_host, helper_port);
        return Err(BridgeOpenError::Busy(line));
    }
    if code_token.eq_ignore_ascii_case("DNS_FAILED") {
        return Err(BridgeOpenError::TargetDnsFailed(line));
    }
    if code_token.eq_ignore_ascii_case("CONNECT_FAILED") {
        return Err(BridgeOpenError::TargetConnectFailed(line));
    }
    Err(BridgeOpenError::HelperPolicyOrAuth(line))
}

#[allow(clippy::too_many_arguments)]
pub async fn open_helper_tcp_bridge_async(
    helper_host: &str,
    helper_port: u16,
    token: &str,
    target_host: &str,
    target_port: u16,
    use_tls: bool,
    spki_pins: &[String],
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
) -> Result<HelperTcpBridgeStream, String> {
    open_helper_tcp_bridge_async_typed(
        helper_host,
        helper_port,
        token,
        target_host,
        target_port,
        use_tls,
        spki_pins,
        timeout,
        exclusions,
    )
    .await
    .map_err(|e| e.to_string())
}

/// Set SO_LINGER(Some(0)) on a tokio TcpStream so dropping it emits a clean TCP RST (StallBreak).
#[cfg(windows)]
pub fn abort_tcp_with_rst(stream: &TcpStream) {
    let sock_ref = socket2::SockRef::from(stream);
    let _ = sock_ref.set_linger(Some(Duration::ZERO));
}

#[cfg(unix)]
pub fn abort_tcp_with_rst(stream: &TcpStream) {
    use std::os::unix::io::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        let _ = libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(windows, unix)))]
pub fn abort_tcp_with_rst(_stream: &TcpStream) {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientHelloReadStatus {
    /// Read at least 1 byte from the client (TLS ClientHello, non-TLS bytes, or partial record).
    GotBytes,
    /// Client closed or errored with 0 bytes sent.
    EmptyEofOrError,
    /// Client sent 0 bytes before `first_byte_timeout` expired (server-speaks-first protocol, e.g. SSH-over-443).
    EmptyTimeout,
}

pub async fn read_tls_client_hello_and_sni_with_timeout(
    cli: &mut TcpStream,
    first_byte_timeout: Duration,
) -> (Vec<u8>, Option<String>, ClientHelloReadStatus) {
    let mut raw_all = Vec::new();
    let mut hs_buf = Vec::new();
    for iter in 0..4 {
        let mut hdr = [0u8; 5];
        let mut hdr_got = 0usize;
        let wait = if iter == 0 {
            first_byte_timeout
        } else {
            Duration::from_secs(4)
        };
        let hdr_deadline = tokio::time::Instant::now() + wait;
        let mut hdr_timed_out = false;
        while hdr_got < 5 {
            let rem = hdr_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                hdr_timed_out = true;
                break;
            }
            match tokio::time::timeout(rem, cli.read(&mut hdr[hdr_got..])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => hdr_got += n,
                Ok(Err(_)) => break,
                Err(_) => {
                    hdr_timed_out = true;
                    break;
                }
            }
        }
        if hdr_got < 5 {
            if hdr_got > 0 {
                raw_all.extend_from_slice(&hdr[..hdr_got]);
            }
            let status = if !raw_all.is_empty() {
                ClientHelloReadStatus::GotBytes
            } else if hdr_timed_out {
                ClientHelloReadStatus::EmptyTimeout
            } else {
                ClientHelloReadStatus::EmptyEofOrError
            };
            return (raw_all, None, status);
        }
        if hdr[0] != 0x16 {
            raw_all.extend_from_slice(&hdr);
            if hs_buf.is_empty() {
                let mut extra = vec![0u8; 4096];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(200), cli.read(&mut extra)).await
                {
                    raw_all.extend_from_slice(&extra[..n]);
                }
            }
            return (raw_all, None, ClientHelloReadStatus::GotBytes);
        }
        if hdr[1] != 0x03 || hdr[2] > 0x04 {
            raw_all.extend_from_slice(&hdr);
            return (raw_all, None, ClientHelloReadStatus::GotBytes);
        }
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len == 0 || rec_len > 16384 || raw_all.len() + 5 + rec_len > 20480 {
            raw_all.extend_from_slice(&hdr);
            return (raw_all, None, ClientHelloReadStatus::GotBytes);
        }
        let mut body = vec![0u8; rec_len];
        let mut body_got = 0usize;
        let body_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while body_got < rec_len {
            let rem = body_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, cli.read(&mut body[body_got..])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => body_got += n,
                Ok(Err(_)) | Err(_) => break,
            }
        }
        if body_got < rec_len {
            raw_all.extend_from_slice(&hdr);
            if body_got > 0 {
                raw_all.extend_from_slice(&body[..body_got]);
            }
            return (raw_all, None, ClientHelloReadStatus::GotBytes);
        }
        raw_all.extend_from_slice(&hdr);
        raw_all.extend_from_slice(&body);
        hs_buf.extend_from_slice(&body);
        if hs_buf.len() >= 4 && hs_buf[0] == 0x01 {
            let decl_len = u32::from_be_bytes([0, hs_buf[1], hs_buf[2], hs_buf[3]]) as usize;
            if hs_buf.len() >= 4 + decl_len {
                let sni = parse_sni_from_client_hello(&hs_buf);
                return (raw_all, sni, ClientHelloReadStatus::GotBytes);
            }
        } else {
            return (raw_all, None, ClientHelloReadStatus::GotBytes);
        }
    }
    let sni = parse_sni_from_client_hello(&hs_buf);
    (raw_all, sni, ClientHelloReadStatus::GotBytes)
}

pub async fn read_tls_client_hello_and_sni(cli: &mut TcpStream) -> (Vec<u8>, Option<String>) {
    let (raw, sni, _) = read_tls_client_hello_and_sni_with_timeout(cli, Duration::from_secs(4)).await;
    (raw, sni)
}

#[derive(Clone, Debug, Default)]
pub struct TlsRecordStreamTracker {
    hdr_buf: [u8; 5],
    hdr_len: usize,
    cur_rec_type: u8,
    cur_rec_len: usize,
    rec_rem: usize,
    rec_first_byte_checked: bool,
    pub server_hello_seen: bool,
    pub app_data_complete_recs: u64,
    pub last_app_rec_len: usize,
    pub same_len_app_streak: u32,
    pub total_bytes: usize,
    pub desynced: bool,
}

impl TlsRecordStreamTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn record_completed_app_data(&mut self, rec_len: usize) {
        self.app_data_complete_recs = self.app_data_complete_recs.saturating_add(1);
        if rec_len >= 1_300 {
            if rec_len == self.last_app_rec_len {
                self.same_len_app_streak = self.same_len_app_streak.saturating_add(1);
            } else {
                self.same_len_app_streak = 1;
            }
        } else {
            self.same_len_app_streak = 0;
        }
        self.last_app_rec_len = rec_len;
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        if self.desynced || data.is_empty() {
            return;
        }
        let mut i = 0usize;
        while i < data.len() {
            if self.rec_rem > 0 {
                if self.cur_rec_type == 0x16 && !self.rec_first_byte_checked {
                    self.rec_first_byte_checked = true;
                    if data[i] == 0x02 {
                        self.server_hello_seen = true;
                    }
                }
                let take = self.rec_rem.min(data.len() - i);
                self.rec_rem -= take;
                i += take;
                if self.rec_rem == 0 && self.cur_rec_type == 0x17 {
                    let rec_len = self.cur_rec_len;
                    self.record_completed_app_data(rec_len);
                }
            } else {
                let need = 5 - self.hdr_len;
                let take = need.min(data.len() - i);
                self.hdr_buf[self.hdr_len..self.hdr_len + take].copy_from_slice(&data[i..i + take]);
                self.hdr_len += take;
                i += take;
                if self.hdr_len == 5 {
                    let ct = self.hdr_buf[0];
                    let ver_hi = self.hdr_buf[1];
                    let rec_len = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                    if !matches!(ct, 0x14..=0x17)
                        || ver_hi != 0x03
                        || rec_len > 18_432
                    {
                        self.desynced = true;
                        self.hdr_len = 0;
                        self.rec_rem = 0;
                        return;
                    }
                    self.hdr_len = 0;
                    self.cur_rec_type = ct;
                    self.cur_rec_len = rec_len;
                    self.rec_rem = rec_len;
                    self.rec_first_byte_checked = false;
                    if rec_len == 0 && ct == 0x17 {
                        self.record_completed_app_data(0);
                    }
                }
            }
        }
    }

    pub fn is_incomplete_record(&self) -> bool {
        !self.desynced && (self.hdr_len > 0 || self.rec_rem > 0)
    }

    pub fn should_stall_break(
        &self,
        cli_app_seen: bool,
        since_start_ms: u64,
        silent_srv_ms: u64,
        since_cli_tx_ms: u64,
    ) -> bool {
        self.should_stall_break_with_post_hs(
            cli_app_seen,
            None,
            since_start_ms,
            silent_srv_ms,
            since_cli_tx_ms,
        )
    }

    pub fn should_stall_break_with_post_hs(
        &self,
        cli_app_seen: bool,
        rx_at_first_cli_app: Option<usize>,
        since_start_ms: u64,
        silent_srv_ms: u64,
        since_cli_tx_ms: u64,
    ) -> bool {
        if !self.server_hello_seen
            || self.desynced
            || since_start_ms > 15_000
            || self.total_bytes > 32_768
        {
            return false;
        }
        // 1. Mid-TLS-record TSPU stall (4..32 KB, server record cut off mid-flight)
        if self.is_incomplete_record() && self.total_bytes >= 4_096 && silent_srv_ms >= 3_000 {
            return true;
        }
        // 2. Post-handshake blackhole: server sent 0 new bytes after the client's first AppData
        //    (TLS 1.3 compatible via rx_at_first_cli_app; <= 10 KB handshake band, 6.5s spares slow 5s APIs).
        let zero_new_after_cli = match rx_at_first_cli_app {
            Some(rx0) => self.total_bytes == rx0,
            None => self.app_data_complete_recs == 0,
        };
        if cli_app_seen
            && zero_new_after_cli
            && self.total_bytes <= 10_240
            && silent_srv_ms >= 6_500
            && since_cli_tx_ms >= 6_500
        {
            return true;
        }
        // 3. Record-boundary TSPU cut-off (e.g. Cloudflare dynamic TLS record sizing 1369-1386 B x N):
        //    require >= 3 consecutive identical full-size streaming AppData records (>= 1300 B)
        //    in 4..32 KB band, excluding 1-2 record HTML/JSON keep-alive pages and trailing tails.
        if cli_app_seen
            && self.same_len_app_streak >= 3
            && self.total_bytes >= 4_096
            && self.last_app_rec_len >= 1_300
            && silent_srv_ms >= 3_500
            && since_cli_tx_ms >= 3_500
        {
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeDpiOutcome {
    Normal,
    PreHelloRst { duration_ms: u64, is_alert: bool },
    PreHelloTimeout { duration_ms: u64 },
    PostHelloStall { stalled_bytes: usize },
    PostHelloUploadStall { uploaded_bytes: usize, rx_bytes: usize },
    SplitIncompatible { reason: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpiPipeConfig {
    pub is_tls: bool,
    pub detect_pre_hello: bool,
    pub tls_record_split_used: bool,
}

impl Default for DpiPipeConfig {
    fn default() -> Self {
        Self {
            is_tls: true,
            detect_pre_hello: false,
            tls_record_split_used: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PipeTelemetry {
    pub read_count: u32,
    pub rx_total: u64,
    pub tx_total: u64,
    pub tls_handshake_ms: f32,
    pub alert_code: Option<u8>,
    pub server_hello_seen: bool,
    pub first_rx_ms: f32,
    pub active_duration_ms: f32,
    pub tail_idle_ms: f32,
    pub peer_closed_first: bool,
    pub rst_seen: bool,
    pub termination: BrainFlowTermination,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FlowTimingSummary {
    pub read_count: u32,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub first_rx_ms: f32,
    pub active_duration_ms: f32,
    pub tail_idle_ms: f32,
    pub ttfb_ms: f32,
    pub tls_ok: bool,
    pub server_hello_seen: bool,
    pub tls_handshake_ms: f32,
    pub peer_closed_first: bool,
    pub rst_seen: bool,
    pub termination: BrainFlowTermination,
}

#[derive(Debug, Clone, Copy)]
struct DeferredCloseCandidate {
    /// Active duration to fold back into `active_burst_us` if subsequent traffic proves this
    /// record was NOT a trailing `close_notify` (`gap_us` for server-first, `resp_us` for client-first).
    fold_us: u64,
    rx_us: u64,
    is_plaintext_alert: bool,
    client_ack_seen: bool,
}

/// Check if a chunk at a clean TLS record boundary is a single complete close-alert-sized TLS
/// record: either a plaintext TLS alert (`0x15 0x03`, len <= 64) or a single short TLS 1.3
/// encrypted control/close record (`0x17 0x03`, total wire len <= 64).
fn is_single_short_tls_close_record(data: &[u8], at_record_boundary: bool) -> Option<bool> {
    if !at_record_boundary || data.len() < 7 || data[1] != 0x03 || data[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len != data.len() {
        return None;
    }
    if data[0] == 0x15 && rec_len <= 64 {
        return Some(true);
    }
    if data[0] == 0x17 && data.len() <= 64 {
        return Some(false);
    }
    None
}

/// Canonical flow-timing, TLS-record framing, request-burst latching, deferred `close_notify`,
/// and typed `FlowTermination` tracker shared identically by BOTH `pipe_full_duplex_with_dpi_outcome_cfg_ex`
/// (Local DPI Bypass / Windows proxy) and `proxy_and_measure_flow_for_host` (EU Bridge / raw-IP proxy).
#[derive(Debug)]
pub struct FlowTimingTracker {
    is_tls: bool,
    read_count: u32,
    bytes_up: u64,
    bytes_down: u64,
    cli_tls_tracker: ClientTlsAppTracker,
    srv_tls_tracker: TlsRecordStreamTracker,
    first_rx_us: u64,
    prev_rx_us: u64,
    active_burst_us: u64,
    pending_req_start_us: Option<u64>,
    pending_client_short_close_us: Option<u64>,
    deferred_close_candidate: Option<DeferredCloseCandidate>,
    consecutive_small_folds: u32,
    first_hello_us: u64,
    rst_seen: bool,
    up_write_rst: bool,
    c2u_closed_us: Option<u64>,
    u2c_closed_us: Option<u64>,
    c2u_closed_first: bool,
    u2c_closed_first: bool,
    c2u_clean_eof: bool,
}

impl FlowTimingTracker {
    pub fn new(is_tls: bool, initial_up_bytes: u64) -> Self {
        Self {
            is_tls,
            read_count: 0,
            bytes_up: initial_up_bytes,
            bytes_down: 0,
            cli_tls_tracker: ClientTlsAppTracker::new(),
            srv_tls_tracker: TlsRecordStreamTracker::new(),
            first_rx_us: 0,
            prev_rx_us: 0,
            active_burst_us: 0,
            pending_req_start_us: None,
            pending_client_short_close_us: None,
            deferred_close_candidate: None,
            consecutive_small_folds: 0,
            first_hello_us: 0,
            rst_seen: false,
            up_write_rst: false,
            c2u_closed_us: None,
            u2c_closed_us: None,
            c2u_closed_first: false,
            u2c_closed_first: false,
            c2u_clean_eof: false,
        }
    }

    /// Record a client-to-upstream write. Returns `true` iff this write contained real client
    /// application data (non-handshake, non-CCS, non-alert, non-TLS-1.3-ClientFinished).
    pub fn on_client_write(&mut self, data: &[u8], elapsed_us: u64) -> bool {
        if data.is_empty() {
            return false;
        }
        self.bytes_up = self.bytes_up.saturating_add(data.len() as u64);
        let cli_at_boundary = self.is_tls && self.cli_tls_tracker.is_at_record_boundary();
        let cli_close_kind = if self.is_tls {
            is_single_short_tls_close_record(data, cli_at_boundary)
        } else {
            None
        };
        let is_app_write = if self.is_tls {
            let srv_app_now = self.srv_tls_tracker.app_data_complete_recs > 0;
            self.cli_tls_tracker.feed(data, srv_app_now)
        } else {
            true
        };
        if is_app_write {
            // RFC 8446 s6.1 reciprocal close_notify: if server sent a short deferred close_notify
            // after >= 1s idle and client replies with a SINGLE short close-alert-sized TLS record
            // (<= 64B), keep the candidate deferred until either upstream sends more bytes or
            // client sends a non-close record or a second app write.
            if let Some(ref mut cand) = self.deferred_close_candidate {
                if !cand.client_ack_seen && cli_close_kind.is_some() {
                    cand.client_ack_seen = true;
                    return true;
                }
            }
            // Otherwise the stream stayed alive with real client traffic: fold the candidate back.
            if let Some(cand) = self.deferred_close_candidate.take() {
                self.active_burst_us = self.active_burst_us.saturating_add(cand.fold_us);
                self.prev_rx_us = cand.rx_us;
            }
            // Latch the FIRST unanswered client application request timestamp per burst so
            // pipelined follow-up frames never overwrite the start of an active server stall.
            if self.pending_req_start_us.is_none() {
                let req_us = elapsed_us.max(1);
                self.pending_req_start_us = Some(req_us);
                if self.is_tls
                    && cli_close_kind.is_some()
                    && self.first_rx_us > 0
                    && self.bytes_down >= 256
                    && elapsed_us.saturating_sub(self.prev_rx_us) >= 1_000_000
                {
                    self.pending_client_short_close_us = Some(req_us);
                } else {
                    self.pending_client_short_close_us = None;
                }
            } else {
                // Second client app write before upstream replies: not a single close_notify.
                self.pending_client_short_close_us = None;
            }
        }
        is_app_write
    }

    /// Record an upstream-to-client read chunk.
    pub fn on_upstream_read(&mut self, data: &[u8], elapsed_us: u64) {
        if data.is_empty() {
            return;
        }
        self.read_count = self.read_count.saturating_add(1);
        let was_at_boundary = self.is_tls
            && !self.srv_tls_tracker.is_incomplete_record()
            && !self.srv_tls_tracker.desynced;
        let close_cand_kind = if self.is_tls {
            is_single_short_tls_close_record(data, was_at_boundary)
        } else {
            None
        };

        if self.is_tls {
            let had_hello = self.srv_tls_tracker.server_hello_seen;
            self.srv_tls_tracker.feed(data);
            if !had_hello && self.srv_tls_tracker.server_hello_seen && self.first_hello_us == 0 {
                self.first_hello_us = elapsed_us.max(1);
            }
        }

        let payload_bytes_before = self.bytes_down;
        self.bytes_down = self.bytes_down.saturating_add(data.len() as u64);

        if self.first_rx_us == 0 {
            self.first_rx_us = elapsed_us.max(1);
            self.prev_rx_us = elapsed_us;
            self.active_burst_us = self.first_rx_us;
            self.pending_req_start_us = None;
            self.pending_client_short_close_us = None;
            return;
        }

        // If a previous small TLS record was deferred as a potential trailing close_notify
        // and more upstream payload bytes just arrived, it was NOT a trailing close alert:
        // fold ONLY its fold_us (gap_us for server-first, resp_us for client-first) back into
        // active_burst_us so slow-trickle chunks and real HPACK HEADERS replies are measured cleanly.
        if let Some(cand) = self.deferred_close_candidate.take() {
            self.active_burst_us = self.active_burst_us.saturating_add(cand.fold_us);
            self.prev_rx_us = cand.rx_us;
            if !cand.is_plaintext_alert {
                self.consecutive_small_folds = self.consecutive_small_folds.saturating_add(1);
            }
        }

        let gap_us = elapsed_us.saturating_sub(self.prev_rx_us);
        let cli_req_in_gap = self
            .pending_req_start_us
            .filter(|&ts| ts > self.prev_rx_us && ts <= elapsed_us);
        let cli_short_close_in_gap = self
            .pending_client_short_close_us
            .filter(|&ts| Some(ts) == cli_req_in_gap);

        let should_defer_server_first = if let Some(is_plaintext_alert) = close_cand_kind {
            gap_us >= 1_000_000
                && cli_req_in_gap.is_none()
                && self.pending_req_start_us.is_none()
                && payload_bytes_before >= 256
                && (is_plaintext_alert || self.consecutive_small_folds == 0)
        } else {
            false
        };

        if should_defer_server_first {
            self.deferred_close_candidate = Some(DeferredCloseCandidate {
                fold_us: gap_us,
                rx_us: elapsed_us,
                is_plaintext_alert: close_cand_kind.unwrap_or(false),
                client_ack_seen: false,
            });
            self.pending_client_short_close_us = None;
            return;
        }

        // Client-first RFC 8446 s6.1 close_notify (or single short 35B HPACK HEADERS followed
        // by a short <=64B reply): hold with fold_us = resp_us (excluding the idle gap before
        // cli_req_us). If the socket closes immediately, the idle gap is preserved; if more
        // upstream bytes follow, only resp_us is folded into active_burst_us.
        if let (Some(is_plaintext_alert), Some(req_ts)) = (close_cand_kind, cli_short_close_in_gap)
        {
            let resp_us = elapsed_us.saturating_sub(req_ts);
            if gap_us >= 1_000_000
                && resp_us < 1_000_000
                && payload_bytes_before >= 256
                && (is_plaintext_alert || self.consecutive_small_folds == 0)
            {
                self.deferred_close_candidate = Some(DeferredCloseCandidate {
                    fold_us: resp_us,
                    rx_us: elapsed_us,
                    is_plaintext_alert,
                    client_ack_seen: true,
                });
                self.pending_req_start_us = None;
                self.pending_client_short_close_us = None;
                return;
            }
        }

        if data.len() > 64 {
            self.consecutive_small_folds = 0;
        }

        if gap_us >= 1_000_000 {
            if let Some(req_ts) = cli_req_in_gap {
                // Client sent a new request after an idle keep-alive pause: exclude the idle pause
                // before the FIRST latched client frame, include the full uncapped server stall.
                let resp_us = elapsed_us.saturating_sub(req_ts);
                self.active_burst_us = self.active_burst_us.saturating_add(resp_us);
            } else {
                // Slow-trickle chunk with no intervening client write: accumulate full gap_us.
                self.active_burst_us = self.active_burst_us.saturating_add(gap_us);
            }
        } else {
            self.active_burst_us = self.active_burst_us.saturating_add(gap_us);
        }
        self.prev_rx_us = elapsed_us;
        self.pending_req_start_us = None;
        self.pending_client_short_close_us = None;
    }

    pub fn on_upstream_rst(&mut self) {
        self.rst_seen = true;
    }

    pub fn on_upstream_write_rst(&mut self) {
        self.rst_seen = true;
        self.up_write_rst = true;
    }

    pub fn on_c2u_closed(&mut self, elapsed_us: u64) {
        self.on_c2u_closed_ex(elapsed_us, true);
    }

    pub fn on_c2u_closed_ex(&mut self, elapsed_us: u64, clean_eof: bool) {
        if self.c2u_closed_us.is_none() {
            self.c2u_closed_us = Some(elapsed_us);
            self.c2u_clean_eof = clean_eof;
            if self.u2c_closed_us.is_none() {
                self.c2u_closed_first = true;
            }
        }
    }

    pub fn on_u2c_closed(&mut self, elapsed_us: u64) {
        if self.u2c_closed_us.is_none() {
            self.u2c_closed_us = Some(elapsed_us);
            if self.c2u_closed_us.is_none() {
                self.u2c_closed_first = true;
            }
        }
    }

    pub fn srv_tracker(&self) -> &TlsRecordStreamTracker {
        &self.srv_tls_tracker
    }

    pub fn client_real_app_seen(&self) -> bool {
        if self.is_tls {
            self.cli_tls_tracker.real_app_seen
        } else {
            self.bytes_up > 0
        }
    }

    pub fn bytes_down(&self) -> u64 {
        self.bytes_down
    }

    pub fn bytes_up(&self) -> u64 {
        self.bytes_up
    }

    pub fn rst_seen(&self) -> bool {
        self.rst_seen
    }

    pub fn up_write_rst(&self) -> bool {
        self.up_write_rst
    }

    pub fn peer_closed_first(&self) -> bool {
        self.u2c_closed_first || self.up_write_rst
    }

    pub fn finalize(
        &self,
        total_us: u64,
        upstream_timed_out: bool,
        is_normal_outcome: bool,
    ) -> FlowTimingSummary {
        let peer_closed_first = self.u2c_closed_first || self.up_write_rst;
        let c2u_closed_first = self.c2u_closed_first && !self.u2c_closed_first && !self.up_write_rst;
        // RFC 9293 half-close: on non-TLS protocols a clean SHUT_WR (Ok(0)) before the server's
        // response is a valid half-closed request, NOT a pre-response client cancellation.
        let is_pre_resp_client_cancel = c2u_closed_first
            && !self.rst_seen
            && (self.is_tls || !self.c2u_clean_eof);
        let termination = if upstream_timed_out {
            BrainFlowTermination::UpstreamTimeout
        } else if self.bytes_down == 0 && is_pre_resp_client_cancel {
            BrainFlowTermination::ClientCancelledPreResponse
        } else if self.bytes_down == 0
            && (peer_closed_first || self.rst_seen || self.u2c_closed_us.is_some())
        {
            BrainFlowTermination::UpstreamResetOrEof
        } else {
            BrainFlowTermination::Normal
        };

        let effective_end_us = match (self.c2u_closed_us, self.u2c_closed_us) {
            (Some(c), Some(u)) => {
                if !self.is_tls && self.c2u_clean_eof && c < self.prev_rx_us {
                    u
                } else {
                    c.min(u)
                }
            }
            (Some(c), None) => c,
            (None, Some(u)) => u,
            (None, None) => total_us,
        };
        let client_close_us = self.c2u_closed_us.unwrap_or(total_us);
        let client_aborted_waiting_reply = !peer_closed_first
            && self.first_rx_us > 0
            && self.pending_req_start_us.is_some_and(|req_us| {
                req_us > self.prev_rx_us && client_close_us.saturating_sub(req_us) >= 2_500_000
            });
        let incomplete_tls = self.is_tls && self.srv_tls_tracker.is_incomplete_record();
        let tail_idle_us = if self.first_rx_us > 0 {
            effective_end_us.saturating_sub(self.prev_rx_us)
        } else {
            0
        };
        let is_idle_timeout_rst = self.rst_seen
            && self.bytes_down >= 256
            && !incomplete_tls
            && !client_aborted_waiting_reply
            && self.first_rx_us > 0
            && tail_idle_us >= 2_000_000;

        let (active_duration_ms, tail_idle_ms) = if is_normal_outcome
            && (!self.rst_seen || is_idle_timeout_rst)
            && self.bytes_down > 0
            && self.first_rx_us > 0
            && !incomplete_tls
            && !client_aborted_waiting_reply
        {
            let act_us = if self.active_burst_us > 0 {
                self.active_burst_us
            } else {
                self.prev_rx_us
            };
            (
                ((act_us as f32) / 1000.0).max(1.0),
                ((tail_idle_us as f32) / 1000.0).max(0.0),
            )
        } else {
            let fall_us = if is_normal_outcome {
                effective_end_us
            } else {
                total_us
            };
            (((fall_us as f32) / 1000.0).max(1.0), 0.0)
        };

        let first_rx_ms = if self.first_rx_us > 0 {
            (self.first_rx_us as f32) / 1000.0
        } else {
            0.0
        };
        let ttfb_ms = if self.first_rx_us > 0 {
            first_rx_ms.max(0.1)
        } else {
            active_duration_ms
        };
        let active_duration_ms = active_duration_ms.max(ttfb_ms).max(1.0);
        let server_hello_seen = self.srv_tls_tracker.server_hello_seen;
        let tls_ok = if self.is_tls {
            server_hello_seen
        } else {
            self.bytes_down > 0 && (!self.rst_seen || is_idle_timeout_rst)
        };
        let tls_handshake_ms = if self.first_hello_us > 0 {
            (self.first_hello_us as f32) / 1000.0
        } else {
            0.0
        };

        FlowTimingSummary {
            read_count: self.read_count,
            bytes_up: self.bytes_up,
            bytes_down: self.bytes_down,
            first_rx_ms,
            active_duration_ms,
            tail_idle_ms,
            ttfb_ms,
            tls_ok,
            server_hello_seen,
            tls_handshake_ms,
            peer_closed_first,
            rst_seen: self.rst_seen,
            termination,
        }
    }
}

#[cfg(target_os = "linux")]
pub const PIPE_BUF_SIZE: usize = 16 * 1024;
#[cfg(not(target_os = "linux"))]
pub const PIPE_BUF_SIZE: usize = 64 * 1024;

pub const DEFAULT_PIPE_IDLE_TIMEOUT_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct PipeStallTimings {
    pub pre_hello_ms: u64,
    pub mid_rec_ms: u64,
    pub boundary_16k_ms: u64,
    pub post_hs_ms: u64,
    pub upload_ms: u64,
    pub write_stall_ms: u64,
    pub half_close_ms: u64,
    pub max_monitor_ms: u64,
    pub tick_ms: u64,
    pub idle_timeout_ms: u64,
}

impl Default for PipeStallTimings {
    fn default() -> Self {
        Self {
            pre_hello_ms: 4_000,
            mid_rec_ms: 3_000,
            boundary_16k_ms: 3_500,
            post_hs_ms: 6_500,
            upload_ms: 8_000,
            write_stall_ms: 4_000,
            half_close_ms: 5_000,
            max_monitor_ms: 15_500,
            tick_ms: 250,
            idle_timeout_ms: DEFAULT_PIPE_IDLE_TIMEOUT_MS,
        }
    }
}

/// Full-duplex concurrent TCP pipe with TLS-record-aware StallBreak and clean half-close drain.
/// Runs `cli -> up` and `up -> cli` on two independent Tokio tasks so downstream backpressure
/// (e.g. YouTube HTTP/2 seek cancelling a video stream) never blocks upstream `RST_STREAM` / new `Range` headers.
/// Returns `Some(stalled_bytes)` if a genuine TSPU stall triggered `SO_LINGER(0)` RST, or `None` on normal close.
pub(crate) async fn pipe_full_duplex_with_stall_break(
    cli: TcpStream,
    up: TcpStream,
    tx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    rx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    on_healthy_rx: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Option<usize> {
    match pipe_full_duplex_with_dpi_outcome(cli, up, tx_counters, rx_counters, on_healthy_rx, false)
        .await
    {
        PipeDpiOutcome::PostHelloStall { stalled_bytes } => Some(stalled_bytes),
        PipeDpiOutcome::PostHelloUploadStall { uploaded_bytes, .. } => Some(uploaded_bytes),
        _ => None,
    }
}

fn is_client_cert_alert_record(buf: &[u8]) -> bool {
    if !(7..=48).contains(&buf.len()) || buf[1] != 0x03 || buf[2] > 0x04 {
        return false;
    }
    // 1) Plaintext TLS Fatal Alert record (0x15 0x03 0x0X len=2 level=fatal, excluding close_notify/user_canceled)
    if buf[0] == 0x15 {
        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if 5 + rec_len != buf.len() {
            return false;
        }
        return rec_len == 2 && buf[5] == 0x02 && buf[6] != 0x00 && buf[6] != 90;
    }
    // 2) ChangeCipherSpec (0x14 0x03 0x0X 0x00 0x01 0x01) immediately followed by
    //    TLS Alert (0x15) or a single short TLS 1.3 encrypted Alert record (0x17, 19..=37B).
    if buf[0] == 0x14
        && buf.len() >= 13
        && buf[3] == 0x00
        && buf[4] == 0x01
        && buf[5] == 0x01
        && buf[7] == 0x03
        && buf[8] <= 0x04
    {
        let rec_len = u16::from_be_bytes([buf[9], buf[10]]) as usize;
        if 6 + 5 + rec_len != buf.len() {
            return false;
        }
        if buf[6] == 0x15 {
            if rec_len == 2 {
                return buf[11] == 0x02 && buf[12] != 0x00 && buf[12] != 90;
            }
            return (18..=37).contains(&rec_len);
        }
        if buf[6] == 0x17 {
            return (19..=37).contains(&rec_len);
        }
    }
    false
}

#[derive(Clone, Debug, Default)]
pub struct ClientTlsAppTracker {
    hdr_buf: [u8; 5],
    hdr_len: usize,
    cur_rec_is_real_app: bool,
    rec_rem: usize,
    first_app_seen: bool,
    pub real_app_seen: bool,
    pub desynced: bool,
}

impl ClientTlsAppTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_at_record_boundary(&self) -> bool {
        !self.desynced && self.hdr_len == 0 && self.rec_rem == 0
    }

    /// Parse client-to-upstream TLS record headers continuously after ClientHello.
    /// Returns `true` iff THIS `data` chunk contains real client Application Data (`0x17`)
    /// (never matching `0x16` Handshake, `0x14` ChangeCipherSpec, `0x15` Alert, or the first
    /// TLS 1.3 encrypted `ClientFinished` record per RFC 8446 Appendix D.4, regardless of
    /// optional `0x14` CCS or RFC 8446 s5.4 padding length). Recognizes any subsequent `0x17`
    /// record of ANY length (including short 30-45 B HTTP/2 HPACK `HEADERS` frames).
    pub fn feed(&mut self, data: &[u8], srv_app_seen: bool) -> bool {
        if self.desynced || data.is_empty() {
            return false;
        }
        let mut wrote_real_app = false;
        let mut i = 0usize;
        while i < data.len() {
            if self.rec_rem > 0 {
                if self.cur_rec_is_real_app {
                    wrote_real_app = true;
                }
                let take = self.rec_rem.min(data.len() - i);
                self.rec_rem -= take;
                i += take;
            } else {
                let need = 5 - self.hdr_len;
                let take = need.min(data.len() - i);
                self.hdr_buf[self.hdr_len..self.hdr_len + take].copy_from_slice(&data[i..i + take]);
                self.hdr_len += take;
                i += take;
                if self.hdr_len == 5 {
                    let ct = self.hdr_buf[0];
                    let ver_hi = self.hdr_buf[1];
                    let ver_lo = self.hdr_buf[2];
                    let rec_len = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                    if !matches!(ct, 0x14..=0x17)
                        || ver_hi != 0x03
                        || ver_lo > 0x04
                        || rec_len > 18_432
                    {
                        self.desynced = true;
                        self.hdr_len = 0;
                        self.rec_rem = 0;
                        return wrote_real_app;
                    }
                    self.hdr_len = 0;
                    self.rec_rem = rec_len;
                    match ct {
                        0x14..=0x16 => {
                            self.cur_rec_is_real_app = false;
                        }
                        0x17 => {
                            // Per RFC 5246 vs RFC 8446 Appendix D.4: TLS 1.2 servers never send
                            // 0x17 before the client's first 0x17, while TLS 1.3 servers always
                            // send 0x17 encrypted handshake records before ClientFinished even
                            // when the client omits the optional 0x14 CCS.
                            let is_tls13_client_finished = !self.first_app_seen && srv_app_seen;
                            self.first_app_seen = true;
                            if is_tls13_client_finished {
                                self.cur_rec_is_real_app = false;
                            } else {
                                self.real_app_seen = true;
                                self.cur_rec_is_real_app = true;
                                wrote_real_app = true;
                            }
                        }
                        _ => {
                            self.cur_rec_is_real_app = false;
                        }
                    }
                }
            }
        }
        wrote_real_app
    }
}

pub(crate) async fn pipe_full_duplex_with_dpi_outcome(
    cli: TcpStream,
    up: TcpStream,
    tx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    rx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    on_healthy_rx: Option<Arc<dyn Fn() + Send + Sync>>,
    detect_pre_hello: bool,
) -> PipeDpiOutcome {
    pipe_full_duplex_with_dpi_outcome_ex(
        cli,
        up,
        tx_counters,
        rx_counters,
        on_healthy_rx,
        detect_pre_hello,
    )
    .await
    .0
}

pub async fn pipe_full_duplex_with_dpi_outcome_with_config(
    cli: TcpStream,
    up: TcpStream,
    tx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    rx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    on_healthy_rx: Option<Arc<dyn Fn() + Send + Sync>>,
    cfg: DpiPipeConfig,
) -> (PipeDpiOutcome, PipeTelemetry) {
    pipe_full_duplex_with_dpi_outcome_cfg_ex(
        cli,
        up,
        tx_counters,
        rx_counters,
        on_healthy_rx,
        cfg,
        PipeStallTimings::default(),
    )
    .await
}

pub async fn pipe_full_duplex_with_dpi_outcome_ex(
    cli: TcpStream,
    up: TcpStream,
    tx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    rx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    on_healthy_rx: Option<Arc<dyn Fn() + Send + Sync>>,
    detect_pre_hello: bool,
) -> (PipeDpiOutcome, PipeTelemetry) {
    pipe_full_duplex_with_dpi_outcome_cfg_ex(
        cli,
        up,
        tx_counters,
        rx_counters,
        on_healthy_rx,
        DpiPipeConfig {
            is_tls: true,
            detect_pre_hello,
            tls_record_split_used: detect_pre_hello,
        },
        PipeStallTimings::default(),
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn pipe_full_duplex_with_dpi_outcome_cfg(
    cli: TcpStream,
    up: TcpStream,
    tx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    rx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    on_healthy_rx: Option<Arc<dyn Fn() + Send + Sync>>,
    detect_pre_hello: bool,
    timings: PipeStallTimings,
) -> PipeDpiOutcome {
    pipe_full_duplex_with_dpi_outcome_cfg_ex(
        cli,
        up,
        tx_counters,
        rx_counters,
        on_healthy_rx,
        DpiPipeConfig {
            is_tls: true,
            detect_pre_hello,
            tls_record_split_used: detect_pre_hello,
        },
        timings,
    )
    .await
    .0
}

pub(crate) async fn pipe_full_duplex_with_dpi_outcome_cfg_ex(
    cli: TcpStream,
    up: TcpStream,
    tx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    rx_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    on_healthy_rx: Option<Arc<dyn Fn() + Send + Sync>>,
    cfg: DpiPipeConfig,
    timings: PipeStallTimings,
) -> (PipeDpiOutcome, PipeTelemetry) {
    use std::sync::atomic::AtomicUsize;

    const STALL_MONITOR_MAX_BYTES: usize = 32_768;
    const DOWNLOAD_STALL_MIN_BYTES: usize = 4_096;
    const POST_HS_STALL_MAX_BYTES: usize = 10_240;
    const HEALTHY_THRESHOLD_BYTES: usize = 36_864;
    const UPLOAD_STALL_MIN_BYTES: usize = 8_192;

    cli.set_nodelay(true).ok();
    up.set_nodelay(true).ok();

    let (mut cr, mut cw) = cli.into_split();
    let (mut ur, mut uw) = up.into_split();
    let (abort_tx, mut abort_rx_c2u) = tokio::sync::watch::channel(false);
    let mut abort_rx_u2c = abort_tx.subscribe();
    let upload_watch_notify = Arc::new(tokio::sync::Notify::new());

    let t_start = Instant::now();
    let started_at = tokio::time::Instant::now();
    let timing = Arc::new(Mutex::new(FlowTimingTracker::new(cfg.is_tls, 0)));

    let cli_app_seen = Arc::new(AtomicBool::new(false));
    let rx_at_first_cli_app = Arc::new(AtomicU64::new(u64::MAX));
    let last_cli_tx_ms = Arc::new(AtomicU64::new(0));
    let srv_hello_seen = Arc::new(AtomicBool::new(false));
    let srv_last_app_len = Arc::new(AtomicUsize::new(0));
    let srv_same_len_streak = Arc::new(AtomicU32::new(0));
    let srv_incomplete_rec = Arc::new(AtomicBool::new(false));
    let srv_desynced = Arc::new(AtomicBool::new(false));
    let srv_rx_total = Arc::new(AtomicUsize::new(0));
    let last_srv_rx_ms = Arc::new(AtomicU64::new(0));
    let u2c_alert_early = Arc::new(AtomicBool::new(false));
    let u2c_split_alert = Arc::new(AtomicBool::new(false));
    let u2c_alert_code = Arc::new(AtomicU16::new(u16::MAX));
    let u2c_clean_eof = Arc::new(AtomicBool::new(false));
    let u2c_write_err = Arc::new(AtomicBool::new(false));
    let c2u_tx_total = Arc::new(AtomicUsize::new(0));
    let c2u_post_tls_bytes = Arc::new(AtomicUsize::new(0));
    let c2u_first_alert_like = Arc::new(AtomicBool::new(false));
    let c2u_clean_eof = Arc::new(AtomicBool::new(false));
    let c2u_write_err = Arc::new(AtomicBool::new(false));
    let c2u_in_write = Arc::new(AtomicBool::new(false));
    let c2u_write_start_ms = Arc::new(AtomicU64::new(0));
    let tx_since_last_srv_rx = Arc::new(AtomicUsize::new(0));
    let healthy_notified = Arc::new(AtomicBool::new(false));
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let c_timing = timing.clone();
    let c_app = cli_app_seen.clone();
    let c_rx_at_first_app = rx_at_first_cli_app.clone();
    let c_tx_ms = last_cli_tx_ms.clone();
    let c_tx_tot = c2u_tx_total.clone();
    let c_post_tls_bytes = c2u_post_tls_bytes.clone();
    let c_first_alert = c2u_first_alert_like.clone();
    let c_clean_eof = c2u_clean_eof.clone();
    let c_write_err = c2u_write_err.clone();
    let c_in_write = c2u_in_write.clone();
    let c_write_start_ms = c2u_write_start_ms.clone();
    let c_srv_hello = srv_hello_seen.clone();
    let c_srv_tot = srv_rx_total.clone();
    let c_tx_since_rx = tx_since_last_srv_rx.clone();
    let c_upload_notify = upload_watch_notify.clone();
    let c_last_act = last_activity_ms.clone();
    let mut t_c2u = tokio::spawn(async move {
        let mut buf = vec![0u8; PIPE_BUF_SIZE];
        let mut first_c2u_buf = Vec::with_capacity(48);
        let mut tx_total: usize = 0;
        loop {
            let n = tokio::select! {
                biased;
                _ = abort_rx_c2u.changed() => {
                    if *abort_rx_c2u.borrow() {
                        break;
                    }
                    continue;
                }
                res = cr.read(&mut buf) => {
                    match res {
                        Ok(0) => {
                            c_clean_eof.store(true, Ordering::Release);
                            let _ = uw.shutdown().await;
                            break;
                        }
                        Err(_) => {
                            c_clean_eof.store(false, Ordering::Release);
                            let _ = uw.shutdown().await;
                            break;
                        }
                        Ok(n) => n,
                    }
                }
            };
            let now_ms = started_at.elapsed().as_millis() as u64;
            c_last_act.store(now_ms, Ordering::Release);
            if tx_total.saturating_add(n) <= 48 {
                first_c2u_buf.extend_from_slice(&buf[..n]);
                c_first_alert.store(
                    is_client_cert_alert_record(&first_c2u_buf),
                    Ordering::Relaxed,
                );
            } else if tx_total <= 48 {
                c_first_alert.store(false, Ordering::Relaxed);
            }
            let tx_elapsed_us = t_start
                .elapsed()
                .as_micros()
                .min((u64::MAX - 1) as u128) as u64;
            let (srv_hello_now, client_real_app) = {
                let mut ft = c_timing.lock().unwrap();
                let wrote_app = ft.on_client_write(&buf[..n], tx_elapsed_us);
                (ft.srv_tracker().server_hello_seen, wrote_app)
            };

            tx_total = tx_total.saturating_add(n);
            c_tx_tot.store(tx_total, Ordering::Release);
            // Publish last_cli_tx_ms BEFORE rx_at_first_cli_app, cli_app_seen, and tx_since_last_srv_rx
            // so the monitor never observes cli_app==true paired with stale last_cli_tx_ms==0.
            c_tx_ms.store(now_ms, Ordering::Release);
            if client_real_app {
                if srv_hello_now && c_rx_at_first_app.load(Ordering::Acquire) == u64::MAX {
                    let rx_now = c_srv_tot.load(Ordering::Acquire) as u64;
                    let _ = c_rx_at_first_app.compare_exchange(
                        u64::MAX,
                        rx_now,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    );
                }
                c_app.store(true, Ordering::Release);
            }
            let mut should_notify_upload = false;
            if srv_hello_now {
                let prev = c_tx_since_rx.fetch_add(n, Ordering::AcqRel);
                if prev.saturating_add(n) >= UPLOAD_STALL_MIN_BYTES {
                    should_notify_upload = true;
                }
            }

            c_write_start_ms.store(now_ms, Ordering::Relaxed);
            c_in_write.store(true, Ordering::Release);
            if should_notify_upload {
                c_upload_notify.notify_one();
            }
            let write_res = tokio::select! {
                biased;
                _ = abort_rx_c2u.changed() => {
                    if *abort_rx_c2u.borrow() {
                        None
                    } else {
                        Some(Ok(()))
                    }
                }
                w = uw.write_all(&buf[..n]) => Some(w),
            };
            c_in_write.store(false, Ordering::Release);
            match write_res {
                None => break,
                Some(Err(e)) => {
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ) {
                        c_timing.lock().unwrap().on_upstream_write_rst();
                    }
                    c_write_err.store(true, Ordering::Release);
                    break;
                }
                Some(Ok(())) => {}
            }
            if srv_hello_now || c_srv_hello.load(Ordering::Acquire) {
                c_post_tls_bytes.fetch_add(n, Ordering::Relaxed);
            }
            if let Some((ref tot, ref tx)) = tx_counters {
                tot.fetch_add(n as u64, Ordering::Relaxed);
                tx.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        (cr, uw)
    });

    let u_timing = timing.clone();
    let s_hello = srv_hello_seen.clone();
    let s_last_app_len = srv_last_app_len.clone();
    let s_same_len_streak = srv_same_len_streak.clone();
    let s_inc = srv_incomplete_rec.clone();
    let s_desync = srv_desynced.clone();
    let s_tot = srv_rx_total.clone();
    let s_rx_ms = last_srv_rx_ms.clone();
    let s_alert_early = u2c_alert_early.clone();
    let s_split_alert = u2c_split_alert.clone();
    let s_alert_code = u2c_alert_code.clone();
    let u_clean_eof = u2c_clean_eof.clone();
    let u_write_err = u2c_write_err.clone();
    let u_tx_since_rx = tx_since_last_srv_rx.clone();
    let u_healthy_notified = healthy_notified.clone();
    let u_on_healthy_rx = on_healthy_rx.clone();
    let u_last_act = last_activity_ms.clone();
    let mut t_u2c = tokio::spawn(async move {
        let mut buf = vec![0u8; PIPE_BUF_SIZE];
        loop {
            let n = tokio::select! {
                biased;
                _ = abort_rx_u2c.changed() => {
                    if *abort_rx_u2c.borrow() {
                        break;
                    }
                    continue;
                }
                res = ur.read(&mut buf) => {
                    match res {
                        Ok(0) => {
                            u_clean_eof.store(true, Ordering::Release);
                            let _ = cw.shutdown().await;
                            break;
                        }
                        Err(e) => {
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::BrokenPipe
                            ) {
                                u_timing.lock().unwrap().on_upstream_rst();
                            }
                            u_clean_eof.store(false, Ordering::Release);
                            let _ = cw.shutdown().await;
                            break;
                        }
                        Ok(n) => n,
                    }
                }
            };
            let rx_elapsed_us = t_start
                .elapsed()
                .as_micros()
                .min((u64::MAX - 1) as u128) as u64;
            let rx_now_ms = started_at.elapsed().as_millis() as u64;
            u_last_act.store(rx_now_ms, Ordering::Release);
            u_tx_since_rx.store(0, Ordering::Release);

            let (total_rx, hello_now, inc_now, desync_now, last_app_len, same_streak) = {
                let mut ft = u_timing.lock().unwrap();
                if cfg.is_tls
                    && ft.bytes_down() == 0
                    && !ft.srv_tracker().server_hello_seen
                    && n >= 7
                    && buf[0] == 0x15
                    && buf[1] == 0x03
                {
                    let _ = s_alert_code.compare_exchange(
                        u16::MAX,
                        buf[6] as u16,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                    if n <= 40 {
                        if buf[3] == 0x00
                            && buf[4] == 0x02
                            && buf[5] == 0x02
                            && matches!(buf[6], 10 | 50 | 70 | 112)
                        {
                            s_split_alert.store(true, Ordering::Relaxed);
                        } else {
                            s_alert_early.store(true, Ordering::Relaxed);
                        }
                    }
                }
                ft.on_upstream_read(&buf[..n], rx_elapsed_us);
                let tr = ft.srv_tracker();
                (
                    ft.bytes_down().min(usize::MAX as u64) as usize,
                    tr.server_hello_seen,
                    tr.is_incomplete_record(),
                    tr.desynced,
                    tr.last_app_rec_len,
                    tr.same_len_app_streak,
                )
            };

            if total_rx <= STALL_MONITOR_MAX_BYTES + 131_072 {
                s_last_app_len.store(last_app_len, Ordering::Relaxed);
                s_same_len_streak.store(same_streak, Ordering::Relaxed);
            }
            s_inc.store(inc_now, Ordering::Release);
            s_desync.store(desync_now, Ordering::Relaxed);
            s_rx_ms.store(rx_now_ms, Ordering::Release);
            s_tot.store(total_rx, Ordering::Release);
            s_hello.store(hello_now, Ordering::Release);

            if total_rx >= HEALTHY_THRESHOLD_BYTES
                && !u_healthy_notified.swap(true, Ordering::AcqRel)
            {
                if let Some(ref cb) = u_on_healthy_rx {
                    cb();
                }
            }

            let write_res = tokio::select! {
                biased;
                _ = abort_rx_u2c.changed() => {
                    if *abort_rx_u2c.borrow() {
                        None
                    } else {
                        Some(Ok(()))
                    }
                }
                w = cw.write_all(&buf[..n]) => Some(w),
            };
            match write_res {
                None => break,
                Some(Err(_)) => {
                    u_write_err.store(true, Ordering::Release);
                    break;
                }
                Some(Ok(())) => {}
            }
            if let Some((ref tot, ref rx)) = rx_counters {
                tot.fetch_add(n as u64, Ordering::Relaxed);
                rx.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        (ur, cw)
    });

    let mut c2u_done: Option<(
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
    )> = None;
    let mut u2c_done: Option<(
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
    )> = None;
    let mut half_close_deadline: Option<tokio::time::Instant> = None;
    let mut abort_deadline: Option<tokio::time::Instant> = None;
    let mut stalled_bytes: Option<usize> = None;
    let mut upload_stalled: Option<(usize, usize)> = None;
    let mut pre_hello_timeout = false;
    let mut half_close_timed_out = false;
    let mut u2c_finished_before_c2u = false;

    while c2u_done.is_none() || u2c_done.is_none() {
        let now = tokio::time::Instant::now();
        let elapsed_ms = now.saturating_duration_since(started_at).as_millis() as u64;
        let hello = srv_hello_seen.load(Ordering::Acquire);
        let rx_total = srv_rx_total.load(Ordering::Acquire);
        let unacked_upload = tx_since_last_srv_rx.load(Ordering::Acquire);
        let desync = srv_desynced.load(Ordering::Relaxed);
        let in_write = c2u_in_write.load(Ordering::Acquire);
        let client_waiting_for_reply =
            u2c_done.is_none() && (c2u_done.is_none() || c2u_clean_eof.load(Ordering::Acquire));

        // Gate immediate pre-response Ok(0) client-cancel abort STRICTLY on is_tls == true (a TLS
        // client cannot legally half-close SHUT_WR before ServerHello + ClientFinished). For !is_tls
        // (HTTP/80 and raw TCP), RFC 9293 SHUT_WR clean EOF is forwarded to upstream and u2c keeps
        // delivering the full response; only a client socket error (RST) aborts immediately.
        let pre_resp_client_cancel = if cfg.is_tls {
            true
        } else {
            !c2u_clean_eof.load(Ordering::Acquire)
        };
        if abort_deadline.is_none()
            && c2u_done.is_some()
            && u2c_done.is_none()
            && rx_total == 0
            && pre_resp_client_cancel
            && !c2u_write_err.load(Ordering::Acquire)
            && !timing.lock().unwrap().rst_seen()
        {
            let _ = abort_tx.send(true);
            abort_deadline = Some(now + Duration::from_millis(250));
        }

        if (c2u_done.is_some() || u2c_done.is_some())
            && half_close_deadline.is_none()
            && abort_deadline.is_none()
        {
            let hcd_ms = if u2c_done.is_none()
                && c2u_clean_eof.load(Ordering::Acquire)
                && unacked_upload >= UPLOAD_STALL_MIN_BYTES
                && rx_total <= STALL_MONITOR_MAX_BYTES
            {
                timings
                    .half_close_ms
                    .max(timings.upload_ms.saturating_add(500))
            } else {
                timings.half_close_ms
            };
            half_close_deadline = Some(now + Duration::from_millis(hcd_ms));
        }

        if let Some(ad) = abort_deadline {
            if now >= ad {
                t_c2u.abort();
                t_u2c.abort();
                break;
            }
        } else {
            if stalled_bytes.is_none()
                && upload_stalled.is_none()
                && !pre_hello_timeout
                && client_waiting_for_reply
            {
                let in_initial_window =
                    elapsed_ms <= timings.max_monitor_ms && rx_total <= STALL_MONITOR_MAX_BYTES;

                if cfg.detect_pre_hello
                    && c2u_done.is_none()
                    && !hello
                    && rx_total == 0
                    && elapsed_ms >= timings.pre_hello_ms
                {
                    pre_hello_timeout = true;
                    let _ = abort_tx.send(true);
                    abort_deadline = Some(now + Duration::from_millis(250));
                } else if cfg.is_tls && hello && !desync {
                    // Load cli_app_seen (Acquire) BEFORE last_cli_tx_ms (Acquire) to pair with
                    // t_c2u's Release order (last_cli_tx_ms -> rx_at_first_cli_app -> cli_app_seen).
                    let cli_app = cli_app_seen.load(Ordering::Acquire);
                    let rx_at_first = rx_at_first_cli_app.load(Ordering::Acquire);
                    let last_srv = last_srv_rx_ms.load(Ordering::Acquire);
                    let last_cli = last_cli_tx_ms.load(Ordering::Acquire);
                    let silent_srv = elapsed_ms.saturating_sub(last_srv);
                    let since_cli = elapsed_ms.saturating_sub(last_cli);

                    let dl_stall = if in_initial_window {
                        let inc = srv_incomplete_rec.load(Ordering::Relaxed);
                        let last_app_len = srv_last_app_len.load(Ordering::Relaxed);
                        let same_len_streak = srv_same_len_streak.load(Ordering::Relaxed);
                        let is_mid_rec_stall = inc
                            && rx_total >= DOWNLOAD_STALL_MIN_BYTES
                            && silent_srv >= timings.mid_rec_ms;
                        let is_post_hs_stall = cli_app
                            && rx_at_first != u64::MAX
                            && (rx_total as u64) == rx_at_first
                            && unacked_upload < UPLOAD_STALL_MIN_BYTES
                            && rx_total <= POST_HS_STALL_MAX_BYTES
                            && silent_srv >= timings.post_hs_ms
                            && since_cli >= timings.post_hs_ms;
                        let is_boundary_16k_stall = cli_app
                            && same_len_streak >= 3
                            && rx_total >= DOWNLOAD_STALL_MIN_BYTES
                            && last_app_len >= 1_300
                            && silent_srv >= timings.boundary_16k_ms
                            && since_cli >= timings.boundary_16k_ms;
                        is_mid_rec_stall || is_post_hs_stall || is_boundary_16k_stall
                    } else {
                        false
                    };

                    let write_stalled_ms = if in_write {
                        elapsed_ms.saturating_sub(c2u_write_start_ms.load(Ordering::Relaxed))
                    } else {
                        0
                    };
                    let is_kernel_write_stall = in_write
                        && unacked_upload >= UPLOAD_STALL_MIN_BYTES
                        && write_stalled_ms >= timings.write_stall_ms
                        && silent_srv >= timings.write_stall_ms;
                    let is_initial_upload_stall = !in_write
                        && rx_total <= STALL_MONITOR_MAX_BYTES
                        && unacked_upload >= UPLOAD_STALL_MIN_BYTES
                        && silent_srv >= timings.upload_ms
                        && since_cli >= timings.upload_ms;
                    let is_upload_stall = is_kernel_write_stall || is_initial_upload_stall;

                    if dl_stall {
                        stalled_bytes = Some(rx_total);
                        let _ = abort_tx.send(true);
                        abort_deadline = Some(now + Duration::from_millis(250));
                    } else if is_upload_stall {
                        upload_stalled = Some((unacked_upload, rx_total));
                        let _ = abort_tx.send(true);
                        abort_deadline = Some(now + Duration::from_millis(250));
                    }
                }
            }

            if abort_deadline.is_none() {
                if let Some(hcd) = half_close_deadline {
                    if now >= hcd {
                        half_close_timed_out = true;
                        let _ = abort_tx.send(true);
                        abort_deadline = Some(now + Duration::from_millis(250));
                    }
                }
            }
            if abort_deadline.is_none() && timings.idle_timeout_ms > 0 {
                let last_act = last_activity_ms.load(Ordering::Acquire);
                if elapsed_ms.saturating_sub(last_act) >= timings.idle_timeout_ms {
                    let _ = abort_tx.send(true);
                    abort_deadline = Some(now + Duration::from_millis(250));
                }
            }
        }

        let dl_monitor_active = cfg.is_tls
            && stalled_bytes.is_none()
            && upload_stalled.is_none()
            && !pre_hello_timeout
            && client_waiting_for_reply
            && elapsed_ms <= timings.max_monitor_ms
            && rx_total <= STALL_MONITOR_MAX_BYTES;
        let ul_monitor_active = cfg.is_tls
            && stalled_bytes.is_none()
            && upload_stalled.is_none()
            && !pre_hello_timeout
            && client_waiting_for_reply
            && hello
            && !desync
            && unacked_upload >= UPLOAD_STALL_MIN_BYTES
            && (in_write || rx_total <= STALL_MONITOR_MAX_BYTES);
        let timer_dur = if let Some(ad) = abort_deadline {
            Some(ad.saturating_duration_since(now))
        } else {
            let hcd_dur = half_close_deadline.map(|hcd| hcd.saturating_duration_since(now));
            let mon_dur = if dl_monitor_active || ul_monitor_active {
                Some(Duration::from_millis(timings.tick_ms))
            } else {
                None
            };
            let idle_dur = if timings.idle_timeout_ms > 0 {
                let last_act = last_activity_ms.load(Ordering::Acquire);
                let idle_elapsed = elapsed_ms.saturating_sub(last_act);
                Some(Duration::from_millis(
                    timings.idle_timeout_ms.saturating_sub(idle_elapsed).max(1),
                ))
            } else {
                None
            };
            [hcd_dur, mon_dur, idle_dur]
                .into_iter()
                .flatten()
                .min()
        };

        tokio::select! {
            res = &mut t_c2u, if c2u_done.is_none() => {
                let closed_us = t_start
                    .elapsed()
                    .as_micros()
                    .min((u64::MAX - 1) as u128) as u64;
                let clean_eof = c2u_clean_eof.load(Ordering::Acquire);
                timing.lock().unwrap().on_c2u_closed_ex(closed_us, clean_eof);
                c2u_done = res.ok();
            }
            res = &mut t_u2c, if u2c_done.is_none() => {
                let closed_us = t_start
                    .elapsed()
                    .as_micros()
                    .min((u64::MAX - 1) as u128) as u64;
                timing.lock().unwrap().on_u2c_closed(closed_us);
                if c2u_done.is_none() {
                    u2c_finished_before_c2u = true;
                }
                u2c_done = res.ok();
            }
            _ = upload_watch_notify.notified(), if !dl_monitor_active && !ul_monitor_active && abort_deadline.is_none() => {}
            _ = tokio::time::sleep(timer_dur.unwrap_or_default()), if timer_dur.is_some() => {}
        }
    }

    let make_tel = |outcome: PipeDpiOutcome| -> PipeTelemetry {
        let total_us = Instant::now()
            .saturating_duration_since(t_start)
            .as_micros()
            .min((u64::MAX - 1) as u128) as u64;
        let upstream_timed_out = pre_hello_timeout
            || (half_close_timed_out
                && !cfg.is_tls
                && c2u_clean_eof.load(Ordering::Acquire)
                && srv_rx_total.load(Ordering::Acquire) == 0)
            || matches!(
                outcome,
                PipeDpiOutcome::PreHelloTimeout { .. }
                    | PipeDpiOutcome::PostHelloStall { .. }
                    | PipeDpiOutcome::PostHelloUploadStall { .. }
            );
        let sum = timing
            .lock()
            .unwrap()
            .finalize(total_us, upstream_timed_out, outcome == PipeDpiOutcome::Normal);
        let alert_raw = u2c_alert_code.load(Ordering::Acquire);
        PipeTelemetry {
            read_count: sum.read_count,
            rx_total: sum.bytes_down,
            tx_total: sum.bytes_up,
            tls_handshake_ms: sum.tls_handshake_ms,
            alert_code: if alert_raw <= 255 {
                Some(alert_raw as u8)
            } else {
                None
            },
            server_hello_seen: sum.server_hello_seen,
            first_rx_ms: sum.first_rx_ms,
            active_duration_ms: sum.active_duration_ms,
            tail_idle_ms: sum.tail_idle_ms,
            peer_closed_first: sum.peer_closed_first,
            rst_seen: sum.rst_seen,
            termination: sum.termination,
        }
    };

    if let Some(sb) = stalled_bytes {
        if let (Some((cr, _uw)), Some((_ur, cw))) = (c2u_done, u2c_done) {
            if let Ok(cli_reunited) = cr.reunite(cw) {
                abort_tcp_with_rst(&cli_reunited);
                drop(cli_reunited);
            }
        }
        let out = PipeDpiOutcome::PostHelloStall { stalled_bytes: sb };
        return (out, make_tel(out));
    }
    if let Some((uploaded_bytes, rx_bytes)) = upload_stalled {
        if let (Some((cr, _uw)), Some((_ur, cw))) = (c2u_done, u2c_done) {
            if let Ok(cli_reunited) = cr.reunite(cw) {
                abort_tcp_with_rst(&cli_reunited);
                drop(cli_reunited);
            }
        }
        let out = PipeDpiOutcome::PostHelloUploadStall {
            uploaded_bytes,
            rx_bytes,
        };
        let mut tel = make_tel(out);
        tel.tx_total = tel.tx_total.max(uploaded_bytes as u64);
        tel.rx_total = tel.rx_total.max(rx_bytes as u64);
        return (out, tel);
    }
    if pre_hello_timeout {
        if let (Some((cr, _uw)), Some((_ur, cw))) = (c2u_done, u2c_done) {
            if let Ok(cli_reunited) = cr.reunite(cw) {
                abort_tcp_with_rst(&cli_reunited);
                drop(cli_reunited);
            }
        }
        let out = PipeDpiOutcome::PreHelloTimeout {
            duration_ms: started_at.elapsed().as_millis() as u64,
        };
        return (out, make_tel(out));
    }
    if cfg.detect_pre_hello {
        let split_alert_seen = u2c_split_alert.load(Ordering::Relaxed);
        if cfg.tls_record_split_used && split_alert_seen {
            let out = PipeDpiOutcome::SplitIncompatible {
                reason: "server_tls_alert",
            };
            return (out, make_tel(out));
        }
        let is_alert =
            u2c_alert_early.load(Ordering::Relaxed) || (!cfg.tls_record_split_used && split_alert_seen);
        let rx_total = srv_rx_total.load(Ordering::Relaxed);
        let hello = srv_hello_seen.load(Ordering::Relaxed);
        let c_tx = c2u_tx_total.load(Ordering::Relaxed);
        let c_alert_like = c2u_first_alert_like.load(Ordering::Relaxed);
        // Scope SplitIncompatible STRICTLY to tls_record_split_used == true: when ClientHello was
        // sent intact (arm 5/6/PLAIN), a client cert alert after ServerHello may indicate MITM DPI
        // and must stay a genuine observable anomaly instead of being suppressed as SplitIncompatible.
        if cfg.tls_record_split_used
            && hello
            && rx_total < 8192
            && (7..=48).contains(&c_tx)
            && c_alert_like
            && started_at.elapsed() < Duration::from_secs(5)
        {
            let out = PipeDpiOutcome::SplitIncompatible {
                reason: "client_cert_alert",
            };
            return (out, make_tel(out));
        }
        if is_alert || (u2c_finished_before_c2u && !hello && rx_total == 0) {
            let out = PipeDpiOutcome::PreHelloRst {
                duration_ms: started_at.elapsed().as_millis() as u64,
                is_alert,
            };
            return (out, make_tel(out));
        }
    }
    let hello = srv_hello_seen.load(Ordering::Acquire);
    let rx_at_first = rx_at_first_cli_app.load(Ordering::Acquire);
    let rx_total = srv_rx_total.load(Ordering::Acquire) as u64;
    let rx_after_cli_app = if rx_at_first != u64::MAX {
        rx_total.saturating_sub(rx_at_first)
    } else {
        0
    };
    let c2u_post_tls = c2u_post_tls_bytes.load(Ordering::Relaxed);
    let clean_close = c2u_clean_eof.load(Ordering::Acquire)
        && u2c_clean_eof.load(Ordering::Acquire)
        && !c2u_write_err.load(Ordering::Acquire)
        && !u2c_write_err.load(Ordering::Acquire)
        && !half_close_timed_out;
    let unacked_tail = tx_since_last_srv_rx.load(Ordering::Acquire);
    if hello
        && clean_close
        && c2u_post_tls >= UPLOAD_STALL_MIN_BYTES
        && rx_after_cli_app > 0
        && unacked_tail < UPLOAD_STALL_MIN_BYTES
        && !healthy_notified.swap(true, Ordering::AcqRel)
    {
        if let Some(ref cb) = on_healthy_rx {
            cb();
        }
    }
    (PipeDpiOutcome::Normal, make_tel(PipeDpiOutcome::Normal))
}

fn youtube_bridge_target(host: &str, port: u16) -> bool {
    port == 443
        && domain_matches(
            host,
            &[
                "youtube.com",
                "youtubei.googleapis.com",
                "ytimg.com",
                "googlevideo.com",
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
                "twitch.tv",
                "ttvnw.net",
                "live-video.net",
                "jtvnw.net",
            ],
        )
}

fn is_bridge_open_no_retry_error(resp: &str) -> bool {
    let low = resp.to_ascii_lowercase();
    resp.contains("TCP_BRIDGE_DISABLED")
        || resp.contains("DOMAIN_FORBIDDEN")
        || resp.contains("PORT_FORBIDDEN")
        || resp.contains("DNS_FAILED")
        || resp.contains("CONNECT_FAILED")
        || resp.contains("BAD_TOKEN")
        || resp.contains("AUTH_FAILED")
        || resp.contains("BUSY")
        || resp.contains("RATE_LIMIT")
        || resp.contains("OVERLOADED")
        || low.contains("busy backoff")
        || low.contains("timed out")
        || low.contains("timeout")
}

// Race only the setup of a slow private bridge. No client bytes have been sent yet.
// Dropping the other future also releases its socket and port exclusion.
async fn open_with_spare<T, F, Fut>(
    open: F,
    delay: Duration,
    slots: &tokio::sync::Semaphore,
) -> Result<T, String>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let first = open();
    tokio::pin!(first);
    if let Ok(result) = tokio::time::timeout(delay, &mut first).await {
        return result;
    }
    let Ok(permit) = slots.try_acquire() else {
        return first.await;
    };
    let spare = open();
    tokio::pin!(spare);
    tokio::select! {
        biased;
        result = &mut first => match result {
            Ok(stream) => Ok(stream),
            Err(_) => spare.await,
        },
        result = &mut spare => match result {
            Ok(stream) => Ok(stream),
            Err(_) => {
                drop(permit);
                first.await
            }
        },
    }
}

pub type IpHostLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type HostCallback = Arc<dyn Fn(&str) + Send + Sync>;
pub type AppOrigPortLookup = Arc<dyn Fn(&str, u16) -> Option<u16> + Send + Sync>;

