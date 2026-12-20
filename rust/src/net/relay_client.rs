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
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::FromDer;

use super::evo_engine::{recipe_for_host, HelloPlan, StrategyGenome};
use super::quic_core::parse_sni_from_client_hello;
use super::types::{
    domain_matches, is_local_infra_or_direct, safe_log, HelperProbeResult,
    PortExclusions,
};

pub fn compute_cert_spki_sha256(der_cert: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der_cert)
        .map_err(|e| format!("x509 parse error: {:?}", e))?;
    let spki = cert.public_key().raw;
    let hash = Sha256::digest(spki);
    Ok(hash.iter().map(|b| format!("{:02x}", b)).collect())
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

fn build_helper_tls_config(spki_pins: &[String], verify_ca: bool) -> Arc<rustls::ClientConfig> {
    crate::ensure_crypto_provider();
    let norm_pins: Vec<String> = spki_pins
        .iter()
        .map(|p| p.trim().to_ascii_lowercase().replace(':', ""))
        .filter(|p| !p.is_empty())
        .collect();
    if !norm_pins.is_empty() {
        return Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::new(norm_pins)))
                .with_no_client_auth(),
        );
    }
    if verify_ca {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        return Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier::new()))
            .with_no_client_auth(),
    )
}

fn is_ip_literal(host: &str) -> bool {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .is_ok()
}

pub enum HelperStream {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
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

async fn connect_tcp_with_exclusions(
    host: &str,
    port: u16,
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
) -> Result<(TcpStream, Option<super::types::PortGuard>), String> {
    let addr = if let Ok(ip) = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
    {
        SocketAddr::new(ip, port)
    } else {
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| "DNS lookup timed out".to_string())?
            .map_err(|e| format!("DNS error: {}", e))?
            .next()
            .ok_or_else(|| "no resolved address".to_string())?
    };

    if let Some(ex) = exclusions {
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|e| e.to_string())?;
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        sock.bind(bind_addr).map_err(|e| e.to_string())?;
        let lport = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let guard = ex.guard_tcp(lport);
        let stream = tokio::time::timeout(timeout, sock.connect(addr))
            .await
            .map_err(|_| "timed out".to_string())?
            .map_err(|e| e.to_string())?;
        stream.set_nodelay(true).ok();
        return Ok((stream, Some(guard)));
    }

    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    Ok((stream, None))
}

pub async fn connect_helper_stream_async(
    host: &str,
    port: u16,
    use_tls: bool,
    timeout: Duration,
    spki_pins: &[String],
    exclusions: Option<&PortExclusions>,
) -> Result<(HelperStream, Option<super::types::PortGuard>), String> {
    let norm_pins: Vec<String> = spki_pins
        .iter()
        .map(|p| p.trim().to_ascii_lowercase().replace(':', ""))
        .filter(|p| !p.is_empty())
        .collect();
    if !norm_pins.is_empty() && !use_tls {
        return Err("Для защищённого профиля помощника требуется TLS.".to_string());
    }

    let (tcp, guard) = connect_tcp_with_exclusions(host, port, timeout, exclusions).await?;
    if !use_tls {
        return Ok((HelperStream::Plain(tcp), guard));
    }

    let sni_host = if is_ip_literal(host) {
        "braslet-helper".to_string()
    } else {
        host.to_string()
    };
    let server_name = ServerName::try_from(sni_host.clone())
        .map_err(|_| "invalid server name for TLS".to_string())?;

    if norm_pins.is_empty() && !is_ip_literal(host) {
        let cfg_ca = build_helper_tls_config(&[], true);
        let conn = TlsConnector::from(cfg_ca);
        match tokio::time::timeout(timeout, conn.connect(server_name.clone(), tcp)).await {
            Ok(Ok(tls)) => return Ok((HelperStream::Tls(tls), guard)),
            Ok(Err(_)) => {
                // Retry with unverified TLS (for self-signed helper without pin)
                let (tcp2, guard2) =
                    connect_tcp_with_exclusions(host, port, timeout, exclusions).await?;
                let cfg_no = build_helper_tls_config(&[], false);
                let conn_no = TlsConnector::from(cfg_no);
                let tls = tokio::time::timeout(timeout, conn_no.connect(server_name, tcp2))
                    .await
                    .map_err(|_| "TLS handshake timed out".to_string())?
                    .map_err(|e| format!("TLS error: {}", e))?;
                return Ok((HelperStream::Tls(tls), guard2));
            }
            Err(_) => return Err("TLS handshake timed out".to_string()),
        }
    }

    let cfg = build_helper_tls_config(&norm_pins, false);
    let conn = TlsConnector::from(cfg);
    let tls = tokio::time::timeout(timeout, conn.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS error: {}", e))?;
    Ok((HelperStream::Tls(tls), guard))
}

pub type RelayRxCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

struct RelayShared {
    callbacks: HashMap<String, RelayRxCallback>,
    dns_waiters: HashMap<String, std::sync::mpsc::SyncSender<String>>,
    dns_seq: u64,
}

pub struct TokenRelayClient {
    pub name: String,
    pub host: String,
    pub port: u16,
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
                                &tok_s,
                                use_tls,
                                timeout,
                                &pins_v,
                                ex_c.as_ref(),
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
                            let mut lines = BufReader::new(rh).lines();
                            let mut keepalive = tokio::time::interval(Duration::from_secs(
                                Self::KEEPALIVE_INTERVAL_S,
                            ));
                            keepalive.tick().await;

                            loop {
                                tokio::select! {
                                    _ = keepalive.tick() => {
                                        if wh.write_all(b"P\n").await.is_err() {
                                            break;
                                        }
                                    }
                                    cmd_opt = rx_cmd.recv() => {
                                        match cmd_opt {
                                            None => {
                                                closed_c.store(true, Ordering::Relaxed);
                                                let _ = wh.write_all(b"Q\n").await;
                                                let _ = wh.shutdown().await;
                                                break;
                                            }
                                            Some(line) => {
                                                if wh.write_all(line.as_bytes()).await.is_err() {
                                                    break;
                                                }
                                                if wh.write_all(b"\n").await.is_err() {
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

    async fn connect_and_auth(
        name: &str,
        host: &str,
        port: u16,
        token: &str,
        use_tls: bool,
        timeout: Duration,
        spki_pins: &[String],
        exclusions: Option<&PortExclusions>,
    ) -> Result<(HelperStream, Option<super::types::PortGuard>), String> {
        let (mut stream, guard) =
            connect_helper_stream_async(host, port, use_tls, timeout, spki_pins, exclusions)
                .await?;
        let auth = format!("AUTH {} QUIC_MUX\n", token);
        tokio::time::timeout(timeout, stream.write_all(auth.as_bytes()))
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
    match TokenRelayClient::connect(
        "TEST", host, port, token, use_tls, timeout, spki_pins, false, None, None,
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
            let dns_ip = rc.resolve_host("chatgpt.com", Duration::from_millis(2500));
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
            if low.contains("tls_pin_mismatch") || low.contains("отпечаток") || low.contains("tls")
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
) -> Result<(HelperStream, Option<super::types::PortGuard>, String), String> {
    let (mut stream, guard) = connect_helper_stream_async(
        helper_host,
        helper_port,
        use_tls,
        timeout,
        spki_pins,
        exclusions,
    )
    .await?;
    let auth = format!(
        "AUTH {} TCP_BRIDGE {} {}\n",
        token, target_host, target_port
    );
    tokio::time::timeout(timeout, stream.write_all(auth.as_bytes()))
        .await
        .map_err(|_| "AUTH write timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let mut resp = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("TCP_BRIDGE timeout".to_string());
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
            Err(_) => return Err("TCP_BRIDGE timeout".to_string()),
        }
    }
    let line = String::from_utf8_lossy(&resp).trim().to_string();
    if line.starts_with("OK") {
        let resolved_ip = line
            .split_once(' ')
            .map(|(_, r)| r.trim().to_string())
            .unwrap_or_else(|| target_host.to_string());
        return Ok((stream, guard, resolved_ip));
    }
    Err(line)
}

/// Set SO_LINGER(Some(0)) on a tokio TcpStream so dropping it emits a clean TCP RST (StallBreak).
#[cfg(windows)]
pub fn abort_tcp_with_rst(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, LINGER, SOCKET, SOL_SOCKET, SO_LINGER,
    };
    let linger = LINGER {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        let _ = setsockopt(
            stream.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_LINGER,
            &linger as *const LINGER as *const u8,
            std::mem::size_of::<LINGER>() as i32,
        );
    }
}

#[cfg(not(windows))]
pub fn abort_tcp_with_rst(_stream: &TcpStream) {}

pub async fn read_tls_client_hello_and_sni(cli: &mut TcpStream) -> (Vec<u8>, Option<String>) {
    let mut raw_all = Vec::new();
    let mut hs_buf = Vec::new();
    for _ in 0..4 {
        let mut hdr = [0u8; 5];
        match tokio::time::timeout(Duration::from_secs(4), cli.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            _ => return (raw_all, None),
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
            return (raw_all, None);
        }
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len == 0 || rec_len > 16384 || raw_all.len() + 5 + rec_len > 20480 {
            raw_all.extend_from_slice(&hdr);
            return (raw_all, None);
        }
        let mut body = vec![0u8; rec_len];
        match tokio::time::timeout(Duration::from_secs(4), cli.read_exact(&mut body)).await {
            Ok(Ok(_)) => {}
            _ => {
                raw_all.extend_from_slice(&hdr);
                return (raw_all, None);
            }
        }
        raw_all.extend_from_slice(&hdr);
        raw_all.extend_from_slice(&body);
        hs_buf.extend_from_slice(&body);
        if hs_buf.len() >= 4 && hs_buf[0] == 0x01 {
            if let Some(sni) = parse_sni_from_client_hello(&hs_buf) {
                return (raw_all, Some(sni));
            }
            let decl_len = u32::from_be_bytes([0, hs_buf[1], hs_buf[2], hs_buf[3]]) as usize;
            if hs_buf.len() >= 4 + decl_len {
                return (raw_all, None);
            }
        } else {
            return (raw_all, None);
        }
    }
    let sni = parse_sni_from_client_hello(&hs_buf);
    (raw_all, sni)
}

#[derive(Clone, Debug, Default)]
pub struct TlsRecordStreamTracker {
    hdr_buf: [u8; 5],
    hdr_len: usize,
    cur_rec_type: u8,
    rec_rem: usize,
    rec_first_byte_checked: bool,
    pub server_hello_seen: bool,
    pub app_data_complete_recs: u64,
    pub total_bytes: usize,
    pub desynced: bool,
}

impl TlsRecordStreamTracker {
    pub fn new() -> Self {
        Self::default()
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
                    self.app_data_complete_recs = self.app_data_complete_recs.saturating_add(1);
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
                    if !matches!(ct, 0x14 | 0x15 | 0x16 | 0x17)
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
                    self.rec_rem = rec_len;
                    self.rec_first_byte_checked = false;
                    if rec_len == 0 && ct == 0x17 {
                        self.app_data_complete_recs = self.app_data_complete_recs.saturating_add(1);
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
        if !self.server_hello_seen
            || self.desynced
            || since_start_ms > 15_000
            || self.total_bytes > 32_768
        {
            return false;
        }
        // 1. Mid-TLS-record TSPU 16KB blackhole (server record cut off mid-flight)
        if self.is_incomplete_record() && self.total_bytes >= 12_000 && silent_srv_ms >= 3_000 {
            return true;
        }
        // 2. Post-ServerHello blackhole before any complete Application Data record arrives
        if cli_app_seen
            && self.app_data_complete_recs == 0
            && self.total_bytes <= 10_240
            && silent_srv_ms >= 3_500
            && since_cli_tx_ms >= 3_500
        {
            return true;
        }
        false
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
    use std::sync::atomic::AtomicUsize;

    const STALL_MONITOR_MAX_BYTES: usize = 32_768;
    const HEALTHY_THRESHOLD_BYTES: usize = 24_576;

    let (mut cr, mut cw) = cli.into_split();
    let (mut ur, mut uw) = up.into_split();
    let (abort_tx, mut abort_rx_c2u) = tokio::sync::watch::channel(false);
    let mut abort_rx_u2c = abort_tx.subscribe();

    let started_at = tokio::time::Instant::now();
    let cli_app_seen = Arc::new(AtomicBool::new(false));
    let last_cli_tx_ms = Arc::new(AtomicU64::new(0));
    let srv_hello_seen = Arc::new(AtomicBool::new(false));
    let srv_app_recs = Arc::new(AtomicU64::new(0));
    let srv_incomplete_rec = Arc::new(AtomicBool::new(false));
    let srv_desynced = Arc::new(AtomicBool::new(false));
    let srv_rx_total = Arc::new(AtomicUsize::new(0));
    let last_srv_rx_ms = Arc::new(AtomicU64::new(0));

    let c_app = cli_app_seen.clone();
    let c_tx_ms = last_cli_tx_ms.clone();
    let mut t_c2u = tokio::spawn(async move {
        let mut buf = vec![0u8; 131_072];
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
                        Ok(0) | Err(_) => {
                            let _ = uw.shutdown().await;
                            break;
                        }
                        Ok(n) => n,
                    }
                }
            };
            if tx_total > 0 || buf[0] == 0x17 || buf[..n].windows(2).any(|w| w == [0x17, 0x03]) {
                c_app.store(true, Ordering::Relaxed);
            }
            tx_total = tx_total.saturating_add(n);
            c_tx_ms.store(started_at.elapsed().as_millis() as u64, Ordering::Relaxed);

            let write_ok = tokio::select! {
                biased;
                _ = abort_rx_c2u.changed() => {
                    !*abort_rx_c2u.borrow()
                }
                w = uw.write_all(&buf[..n]) => w.is_ok(),
            };
            if !write_ok {
                break;
            }
            if let Some((ref tot, ref tx)) = tx_counters {
                tot.fetch_add(n as u64, Ordering::Relaxed);
                tx.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        (cr, uw)
    });

    let s_hello = srv_hello_seen.clone();
    let s_app = srv_app_recs.clone();
    let s_inc = srv_incomplete_rec.clone();
    let s_desync = srv_desynced.clone();
    let s_tot = srv_rx_total.clone();
    let s_rx_ms = last_srv_rx_ms.clone();
    let mut t_u2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 131_072];
        let mut tracker = TlsRecordStreamTracker::new();
        let mut healthy_notified = false;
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
                        Ok(0) | Err(_) => {
                            let _ = cw.shutdown().await;
                            break;
                        }
                        Ok(n) => n,
                    }
                }
            };
            if tracker.total_bytes <= STALL_MONITOR_MAX_BYTES + 131_072 {
                tracker.feed(&buf[..n]);
                s_hello.store(tracker.server_hello_seen, Ordering::Relaxed);
                s_app.store(tracker.app_data_complete_recs, Ordering::Relaxed);
                s_inc.store(tracker.is_incomplete_record(), Ordering::Relaxed);
                s_desync.store(tracker.desynced, Ordering::Relaxed);
                s_tot.store(tracker.total_bytes, Ordering::Relaxed);
            } else {
                s_tot.fetch_add(n, Ordering::Relaxed);
            }
            s_rx_ms.store(started_at.elapsed().as_millis() as u64, Ordering::Relaxed);

            if !healthy_notified && s_tot.load(Ordering::Relaxed) > HEALTHY_THRESHOLD_BYTES {
                healthy_notified = true;
                if let Some(ref cb) = on_healthy_rx {
                    cb();
                }
            }

            let write_ok = tokio::select! {
                biased;
                _ = abort_rx_u2c.changed() => {
                    !*abort_rx_u2c.borrow()
                }
                w = cw.write_all(&buf[..n]) => w.is_ok(),
            };
            if !write_ok {
                break;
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

    while c2u_done.is_none() || u2c_done.is_none() {
        let now = tokio::time::Instant::now();
        let elapsed_ms = now.saturating_duration_since(started_at).as_millis() as u64;
        let rx_total = srv_rx_total.load(Ordering::Relaxed);

        if (c2u_done.is_some() || u2c_done.is_some()) && half_close_deadline.is_none() {
            half_close_deadline = Some(now + Duration::from_secs(5));
        }

        if let Some(ad) = abort_deadline {
            if now >= ad {
                t_c2u.abort();
                t_u2c.abort();
                break;
            }
        } else if let Some(hcd) = half_close_deadline {
            if now >= hcd {
                let _ = abort_tx.send(true);
                abort_deadline = Some(now + Duration::from_millis(250));
            }
        } else if stalled_bytes.is_none()
            && elapsed_ms <= 15_500
            && rx_total <= STALL_MONITOR_MAX_BYTES
        {
            let hello = srv_hello_seen.load(Ordering::Relaxed);
            let desync = srv_desynced.load(Ordering::Relaxed);
            if hello && !desync {
                let last_srv = last_srv_rx_ms.load(Ordering::Relaxed);
                let last_cli = last_cli_tx_ms.load(Ordering::Relaxed);
                let silent_srv = elapsed_ms.saturating_sub(last_srv);
                let since_cli = elapsed_ms.saturating_sub(last_cli);
                let inc = srv_incomplete_rec.load(Ordering::Relaxed);
                let app_recs = srv_app_recs.load(Ordering::Relaxed);
                let cli_app = cli_app_seen.load(Ordering::Relaxed);
                let is_mid_rec_stall = inc && rx_total >= 12_000 && silent_srv >= 3_000;
                let is_post_hs_stall = cli_app
                    && app_recs == 0
                    && rx_total <= 10_240
                    && silent_srv >= 3_500
                    && since_cli >= 3_500;
                if is_mid_rec_stall || is_post_hs_stall {
                    stalled_bytes = Some(rx_total);
                    let _ = abort_tx.send(true);
                    abort_deadline = Some(now + Duration::from_millis(250));
                }
            }
        }

        let monitor_active = stalled_bytes.is_none()
            && half_close_deadline.is_none()
            && elapsed_ms <= 15_500
            && rx_total <= STALL_MONITOR_MAX_BYTES;
        let timer_dur = if let Some(ad) = abort_deadline {
            Some(ad.saturating_duration_since(now))
        } else if let Some(hcd) = half_close_deadline {
            Some(hcd.saturating_duration_since(now))
        } else if monitor_active {
            Some(Duration::from_millis(250))
        } else {
            None
        };

        tokio::select! {
            res = &mut t_c2u, if c2u_done.is_none() => {
                c2u_done = res.ok();
            }
            res = &mut t_u2c, if u2c_done.is_none() => {
                u2c_done = res.ok();
            }
            _ = tokio::time::sleep(timer_dur.unwrap_or_default()), if timer_dur.is_some() => {}
        }
    }

    if let Some(sb) = stalled_bytes {
        if let (Some((cr, _uw)), Some((_ur, cw))) = (c2u_done, u2c_done) {
            if let Ok(cli_reunited) = cr.reunite(cw) {
                abort_tcp_with_rst(&cli_reunited);
                drop(cli_reunited);
            }
        }
        return Some(sb);
    }
    None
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
            ],
        )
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
    let Ok(_permit) = slots.try_acquire() else {
        return first.await;
    };
    tokio::select! {
        biased;
        result = &mut first => result,
        spare = open() => match spare {
            Ok(stream) => Ok(stream),
            Err(_) => first.await,
        },
    }
}

pub struct TokenSniBridge {
    pub listen_ip: String,
    pub helper_host: String,
    pub helper_port: u16,
    token: String,
    use_tls: bool,
    spki_pins: Vec<String>,
    tcp_bridge_disabled: Arc<AtomicBool>,
    bridge_domains: Option<Vec<String>>,
    spare_slots: tokio::sync::Semaphore,
    relay_resolver: Option<Arc<TokenRelayClient>>,
    ip_host_lookup: Option<Arc<dyn Fn(&str) -> Option<String> + Send + Sync>>,
    on_bridge_unreachable: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    on_stall_break: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
    exclusions: Option<PortExclusions>,
    evo_recipes: Arc<Mutex<HashMap<String, String>>>,
    app_reflect_port: AtomicU16,
    app_orig_port_lookup: Mutex<Option<Arc<dyn Fn(&str, u16) -> u16 + Send + Sync>>>,
    on_app_sni_seen: Mutex<Option<Arc<dyn Fn(&str) + Send + Sync>>>,

    running: Arc<AtomicBool>,
    bound_endpoints: Arc<Mutex<HashSet<(String, u16)>>>,
    dns_cache: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    domain_fail_counts: Arc<Mutex<HashMap<String, usize>>>,
    seen_hosts: Arc<Mutex<HashSet<String>>>,
    rt_handle: Arc<Mutex<Option<tokio::runtime::Handle>>>,
    stop_tx: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>>,
    server_thread: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,

    pub total_conns: Arc<AtomicU64>,
    pub total_bytes: Arc<AtomicU64>,
    pub rx_bytes: Arc<AtomicU64>,
    pub tx_bytes: Arc<AtomicU64>,
    pub local_fallback_bytes: Arc<AtomicU64>,
    pub local_rx_bytes: Arc<AtomicU64>,
    pub local_tx_bytes: Arc<AtomicU64>,
    pub stall_breaks: Arc<AtomicU64>,
}

impl TokenSniBridge {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listen_ip: &str,
        helper_host: &str,
        helper_port: u16,
        token: &str,
        use_tls: bool,
        spki_pins: Vec<String>,
        bridge_domains: Option<Vec<String>>,
        relay_resolver: Option<Arc<TokenRelayClient>>,
        ip_host_lookup: Option<Arc<dyn Fn(&str) -> Option<String> + Send + Sync>>,
        on_bridge_unreachable: Option<Arc<dyn Fn(&str) + Send + Sync>>,
        on_stall_break: Option<Arc<dyn Fn(&str) + Send + Sync>>,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
        exclusions: Option<PortExclusions>,
        evo_recipes: Arc<Mutex<HashMap<String, String>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            listen_ip: listen_ip.to_string(),
            helper_host: helper_host.to_string(),
            helper_port,
            token: token.to_string(),
            use_tls,
            spki_pins,
            tcp_bridge_disabled: Arc::new(AtomicBool::new(false)),
            spare_slots: tokio::sync::Semaphore::new(2),
            bridge_domains: bridge_domains.map(|v| {
                v.into_iter()
                    .map(|s| {
                        s.trim()
                            .to_ascii_lowercase()
                            .trim_start_matches('.')
                            .to_string()
                    })
                    .collect()
            }),
            relay_resolver,
            ip_host_lookup,
            on_bridge_unreachable,
            on_stall_break,
            log_cb,
            exclusions,
            evo_recipes,
            app_reflect_port: AtomicU16::new(0),
            app_orig_port_lookup: Mutex::new(None),
            on_app_sni_seen: Mutex::new(None),
            running: Arc::new(AtomicBool::new(false)),
            bound_endpoints: Arc::new(Mutex::new(HashSet::new())),
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            domain_fail_counts: Arc::new(Mutex::new(HashMap::new())),
            seen_hosts: Arc::new(Mutex::new(HashSet::new())),
            rt_handle: Arc::new(Mutex::new(None)),
            stop_tx: Arc::new(Mutex::new(None)),
            server_thread: Arc::new(Mutex::new(None)),
            total_conns: Arc::new(AtomicU64::new(0)),
            total_bytes: Arc::new(AtomicU64::new(0)),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            tx_bytes: Arc::new(AtomicU64::new(0)),
            local_fallback_bytes: Arc::new(AtomicU64::new(0)),
            local_rx_bytes: Arc::new(AtomicU64::new(0)),
            local_tx_bytes: Arc::new(AtomicU64::new(0)),
            stall_breaks: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn start(self: &Arc<Self>, extra_listen_ips: &[&str], ports: &[u16]) -> Result<(), String> {
        let (stx, mut srx) = tokio::sync::broadcast::channel::<()>(1);
        *self.stop_tx.lock().unwrap() = Some(stx);
        self.running.store(true, Ordering::Relaxed);

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let me = self.clone();
        let ips: Vec<String> = std::iter::once(self.listen_ip.clone())
            .chain(extra_listen_ips.iter().map(|s| s.to_string()))
            .collect();
        let ports_v = ports.to_vec();

        let jh = std::thread::Builder::new()
            .name("sni-bridge-rt".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .expect("sni bridge runtime");
                *me.rt_handle.lock().unwrap() = Some(rt.handle().clone());
                let me_rt = me.clone();
                rt.block_on(async move {
                    for ip in &ips {
                        if let Err(e) = me_rt.ensure_listen_ip_in_rt(ip, &ports_v) {
                            if ip == &me_rt.listen_ip {
                                let _ = ready_tx.send(Err(e));
                                return;
                            }
                        }
                    }
                    let _ = ready_tx.send(Ok(()));
                    // Wait for stop() without holding ANY MutexGuard across .await!
                    let _ = srx.recv().await;
                    // Yield briefly so listener tasks observe stop_rx and drop TcpListeners
                    tokio::task::yield_now().await;
                });
                *me.rt_handle.lock().unwrap() = None;
                rt.shutdown_timeout(Duration::from_millis(250));
            })
            .map_err(|e| format!("spawn sni bridge failed: {}", e))?;
        *self.server_thread.lock().unwrap() = Some(jh);

        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "sni bridge startup timeout".to_string())?
    }

    pub fn start_app_reflector(
        self: &Arc<Self>,
        reflect_port: u16,
        orig_port_lookup: Arc<dyn Fn(&str, u16) -> u16 + Send + Sync>,
        on_sni_seen: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> bool {
        if reflect_port == 0 {
            return false;
        }
        *self.app_orig_port_lookup.lock().unwrap() = Some(orig_port_lookup);
        *self.on_app_sni_seen.lock().unwrap() = Some(on_sni_seen);
        self.app_reflect_port.store(reflect_port, Ordering::Relaxed);
        self.ensure_listen_ip_with_ports("0.0.0.0", &[reflect_port])
    }

    pub fn ensure_listen_ip(self: &Arc<Self>, ip: &str, extra_ports: &[u16]) -> bool {
        let mut ports = vec![443u16, 80u16];
        for &p in extra_ports {
            if p > 0 && !ports.contains(&p) {
                ports.push(p);
            }
        }
        self.ensure_listen_ip_with_ports(ip, &ports)
    }

    pub(crate) fn ensure_listen_ip_with_ports(self: &Arc<Self>, ip: &str, ports: &[u16]) -> bool {
        if !self.running.load(Ordering::Relaxed) {
            return false;
        }
        let handle = self.rt_handle.lock().unwrap().clone();
        let Some(h) = handle else {
            return false;
        };
        let _enter = h.enter();
        self.ensure_listen_ip_in_rt(ip, ports).is_ok()
    }

    fn ensure_listen_ip_in_rt(self: &Arc<Self>, ip: &str, ports: &[u16]) -> Result<(), String> {
        let stop_tx_snap = self.stop_tx.lock().unwrap().clone();
        if !self.running.load(Ordering::Relaxed) {
            return Err("bridge stopped".to_string());
        }
        let mut bound = self.bound_endpoints.lock().unwrap();
        for &port in ports {
            let key = (ip.to_string(), port);
            if bound.contains(&key) {
                continue;
            }
            let addr: SocketAddr = format!("{}:{}", ip, port)
                .parse()
                .map_err(|e: std::net::AddrParseError| e.to_string())?;
            let std_listener = StdTcpListener::bind(addr).map_err(|e| e.to_string())?;
            std_listener
                .set_nonblocking(true)
                .map_err(|e| e.to_string())?;
            let listener = TcpListener::from_std(std_listener).map_err(|e| e.to_string())?;
            bound.insert(key);

            let me = self.clone();
            let mut stop_rx = stop_tx_snap.as_ref().map(|s| s.subscribe());
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = listener.accept() => {
                            match res {
                                Ok((cli, _)) => {
                                    let me2 = me.clone();
                                    tokio::spawn(async move {
                                        me2.handle_client(cli, port).await;
                                    });
                                }
                                Err(_) => break,
                            }
                        }
                        _ = async {
                            if let Some(ref mut rx) = stop_rx {
                                let _ = rx.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            break;
                        }
                    }
                }
            });
        }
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
        *self.rt_handle.lock().unwrap() = None;
        self.bound_endpoints.lock().unwrap().clear();
    }

    fn resolve_direct_ipv4(&self, host: &str) -> Option<String> {
        if host.parse::<std::net::Ipv4Addr>().is_ok() {
            return Some(host.to_string());
        }
        {
            let cache = self.dns_cache.lock().unwrap();
            if let Some((ip, ts)) = cache.get(host) {
                if ts.elapsed().as_secs_f64() < 300.0 {
                    return Some(ip.clone());
                }
            }
        }
        let mut ip: Option<String> = None;
        if let Some(ref rel) = self.relay_resolver {
            ip = rel.resolve_host(host, Duration::from_millis(2500));
        }
        if ip.is_none() {
            ip = super::evo_engine::resolve_real_ipv4(host, self.exclusions.as_ref())
                .ok()
                .map(|v| v.to_string());
        }
        if let Some(ref resolved) = ip {
            if !resolved.starts_with("127.") {
                let mut cache = self.dns_cache.lock().unwrap();
                if cache.len() >= 1024 {
                    cache.clear();
                }
                cache.insert(host.to_string(), (resolved.clone(), Instant::now()));
                return Some(resolved.clone());
            }
        }
        None
    }

    async fn handle_client(self: Arc<Self>, mut cli: TcpStream, listen_port: u16) {
        cli.set_nodelay(true).ok();

        let reflect_port = self.app_reflect_port.load(Ordering::Relaxed);
        let is_app_reflect = reflect_port != 0 && listen_port == reflect_port;
        let (peer_ip, port) = if is_app_reflect {
            let (pip, pport) = cli
                .peer_addr()
                .map(|a| (a.ip().to_string(), a.port()))
                .unwrap_or_default();
            let orig_p = self
                .app_orig_port_lookup
                .lock()
                .unwrap()
                .as_ref()
                .map(|f| f(&pip, pport))
                .unwrap_or(443);
            (pip, orig_p)
        } else {
            (String::new(), listen_port)
        };

        let is_tls_port = matches!(port, 443 | 2053 | 2083 | 2087 | 2096 | 8443);
        let (initial, target_host) = if is_tls_port {
            let (raw, sni) = read_tls_client_hello_and_sni(&mut cli).await;
            if let Some(sni) = sni {
                if is_app_reflect {
                    if let Some(cb) = self.on_app_sni_seen.lock().unwrap().clone() {
                        cb(&sni);
                    }
                }
                (raw, sni)
            } else if is_app_reflect && !peer_ip.is_empty() {
                (raw, peer_ip.clone())
            } else {
                return;
            }
        } else if port == 9339 {
            let local_ip = cli
                .local_addr()
                .map(|a| a.ip().to_string())
                .unwrap_or_default();
            let host = self
                .ip_host_lookup
                .as_ref()
                .and_then(|f| f(&local_ip))
                .map(|s| {
                    s.trim()
                        .to_ascii_lowercase()
                        .trim_end_matches('.')
                        .to_string()
                })
                .unwrap_or_default();
            if host.is_empty() {
                return;
            }
            (Vec::new(), host)
        } else {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, cli.read(&mut tmp)).await {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let txt = String::from_utf8_lossy(&buf);
            let mut host = String::new();
            for line in txt.lines() {
                if line.to_ascii_lowercase().starts_with("host:") {
                    host = line
                        .split_once(':')
                        .map(|(_, v)| {
                            v.trim()
                                .split(':')
                                .next()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                        })
                        .unwrap_or_default();
                    break;
                }
            }
            if host.is_empty() {
                if is_app_reflect && !peer_ip.is_empty() {
                    (buf, peer_ip.clone())
                } else {
                    return;
                }
            } else {
                if is_app_reflect {
                    if let Some(cb) = self.on_app_sni_seen.lock().unwrap().clone() {
                        cb(&host);
                    }
                }
                (buf, host)
            }
        };

        let mut allow_bridge = !self.tcp_bridge_disabled.load(Ordering::Relaxed);
        if allow_bridge && is_app_reflect && is_local_infra_or_direct(&target_host) {
            allow_bridge = false;
        } else if allow_bridge {
            if let Some(ref bdoms) = self.bridge_domains {
                let refs: Vec<&str> = bdoms.iter().map(|s| s.as_str()).collect();
                allow_bridge = domain_matches(&target_host, &refs);
            }
        }

        if allow_bridge {
            let open = || {
                open_helper_tcp_bridge_async(
                    &self.helper_host,
                    self.helper_port,
                    &self.token,
                    &target_host,
                    port,
                    self.use_tls,
                    &self.spki_pins,
                    Duration::from_secs(8),
                    self.exclusions.as_ref(),
                )
            };
            let result =
                if self.bridge_domains.is_none() && youtube_bridge_target(&target_host, port) {
                    open_with_spare(open, Duration::from_millis(1200), &self.spare_slots).await
                } else {
                    open().await
                };
            match result {
                Ok((mut up, _guard, resolved_ip)) => {
                    self.total_conns.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut seen = self.seen_hosts.lock().unwrap();
                        if seen.len() < 2048 && seen.insert(target_host.clone()) {
                            safe_log(
                                &format!(
                                    "[TCP-МОСТ] {}:{} -> Zero-MITM IPv4 ({})",
                                    target_host, port, resolved_ip
                                ),
                                self.log_cb.as_ref(),
                            );
                        }
                    }
                    let mut fallback_local = false;
                    if !initial.is_empty() {
                        if up.write_all(&initial).await.is_err() {
                            return;
                        }
                        self.total_bytes
                            .fetch_add(initial.len() as u64, Ordering::Relaxed);
                        self.tx_bytes
                            .fetch_add(initial.len() as u64, Ordering::Relaxed);

                        if port == 443 && target_host.ends_with(".googlevideo.com") {
                            let mut first_rx = vec![0u8; 16384];
                            match tokio::time::timeout(
                                Duration::from_millis(1500),
                                up.read(&mut first_rx),
                            )
                            .await
                            {
                                Ok(Ok(n)) if n > 0 => {
                                    if cli.write_all(&first_rx[..n]).await.is_err() {
                                        return;
                                    }
                                    self.total_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                    self.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                _ => {
                                    if let Some(ref cb) = self.on_bridge_unreachable {
                                        cb(&target_host);
                                    }
                                    // Fall through cleanly to local SPLIT_0300_0304 fallback
                                    // instead of dropping the browser socket on a silent Russian GGC.
                                    fallback_local = true;
                                }
                            }
                        }
                    }

                    if !fallback_local {
                        let (mut cr, mut cw) = cli.into_split();
                        let (mut ur, mut uw) = tokio::io::split(up);
                        let tot1 = self.total_bytes.clone();
                        let tot2 = self.total_bytes.clone();
                        let tx = self.tx_bytes.clone();
                        let rx = self.rx_bytes.clone();

                        let t1 = tokio::spawn(async move {
                            let mut buf = [0u8; 65536];
                            while let Ok(n) = cr.read(&mut buf).await {
                                if n == 0 || uw.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                                tot1.fetch_add(n as u64, Ordering::Relaxed);
                                tx.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            let _ = uw.shutdown().await;
                        });
                        let t2 = tokio::spawn(async move {
                            let mut buf = [0u8; 65536];
                            while let Ok(n) = ur.read(&mut buf).await {
                                if n == 0 || cw.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                                tot2.fetch_add(n as u64, Ordering::Relaxed);
                                rx.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            let _ = cw.shutdown().await;
                        });
                        let _ = tokio::join!(t1, t2);
                        return;
                    }
                    drop(up);
                    drop(_guard);
                }
                Err(resp) => {
                    if resp.contains("TCP_BRIDGE_DISABLED") {
                        self.tcp_bridge_disabled.store(true, Ordering::Relaxed);
                    } else if resp.contains("DOMAIN_FORBIDDEN") || resp.contains("PORT_FORBIDDEN") {
                        // Fall through to local SPLIT_0300_0304 fallback
                    } else if (resp.contains("DNS_FAILED") || resp.contains("CONNECT_FAILED"))
                        && target_host.ends_with(".googlevideo.com")
                    {
                        if let Some(ref cb) = self.on_bridge_unreachable {
                            cb(&target_host);
                        }
                        // Fall through cleanly to local SPLIT_0300_0304 fallback
                    } else {
                        return;
                    }
                }
            }
        }

        // Local fallback with SPLIT_0300_0304 + Evo-Engine recipe + StallBreak (DNS off worker pool!)
        let me_res = self.clone();
        let host_res = target_host.clone();
        let direct_ip_opt =
            tokio::task::spawn_blocking(move || me_res.resolve_direct_ipv4(&host_res))
                .await
                .ok()
                .flatten();
        let Some(direct_ip) = direct_ip_opt else {
            return;
        };
        let Ok((mut up, _guard)) = connect_tcp_with_exclusions(
            &direct_ip,
            port,
            Duration::from_secs(6),
            self.exclusions.as_ref(),
        )
        .await
        else {
            return;
        };
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        let plan = if !initial.is_empty() && is_tls_port {
            self.select_local_split_payload(&target_host, &initial)
        } else if !initial.is_empty() {
            HelloPlan::raw(vec![initial], "PLAIN")
        } else {
            HelloPlan::raw(Vec::new(), "EMPTY")
        };
        let strat_lbl = plan.label;

        {
            let mut seen = self.seen_hosts.lock().unwrap();
            if seen.len() < 2048 && seen.insert(format!("{}:{}", target_host, strat_lbl)) {
                safe_log(
                    &format!(
                        "[ЛОКАЛ-TCP] {}:{} -> {} ({})",
                        target_host, port, strat_lbl, direct_ip
                    ),
                    self.log_cb.as_ref(),
                );
            }
        }

        let Ok(sent) = plan.write_to(&mut up.split().1).await else { return; };
        self.local_fallback_bytes.fetch_add(sent as u64, Ordering::Relaxed);
        self.local_tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);

        // True full-duplex concurrent pipe with TLS-record-aware StallBreak
        self.pipe_with_stall_break(cli, up, &target_host).await;
    }

    fn select_local_split_payload(&self, host: &str, raw_ch: &[u8]) -> HelloPlan {
        let fails = self.domain_fail_counts.lock().unwrap().get(host).copied().unwrap_or(0);
        HelloPlan::select(raw_ch, host, fails, || self.lookup_evo_recipe(host))
    }

    fn lookup_evo_recipe(&self, host: &str) -> Option<StrategyGenome> {
        recipe_for_host(&self.evo_recipes.lock().unwrap(), host)
    }

    async fn pipe_with_stall_break(&self, cli: TcpStream, up: TcpStream, host: &str) {
        let fail_map = self.domain_fail_counts.clone();
        let host_ok = host.to_string();
        let on_healthy: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            fail_map.lock().unwrap().remove(&host_ok);
        });
        if let Some(stalled_bytes) = pipe_full_duplex_with_stall_break(
            cli,
            up,
            Some((
                self.local_fallback_bytes.clone(),
                self.local_tx_bytes.clone(),
            )),
            Some((
                self.local_fallback_bytes.clone(),
                self.local_rx_bytes.clone(),
            )),
            Some(on_healthy),
        )
        .await
        {
            self.stall_breaks.fetch_add(1, Ordering::Relaxed);
            let fails = {
                let mut map = self.domain_fail_counts.lock().unwrap();
                if map.len() >= 1024 {
                    map.clear();
                }
                let c = map.entry(host.to_string()).or_insert(0);
                *c += 1;
                *c
            };
            safe_log(
                &format!(
                    "[STALLBREAK] {} завис на {} Б -> RST (ротация #{})",
                    host, stalled_bytes, fails
                ),
                self.log_cb.as_ref(),
            );
            if let Some(ref cb) = self.on_stall_break {
                cb(host);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader as StdBufReader, Read as _, Write as _};

    #[test]
    fn saturated_relay_does_not_accumulate_waiters() {
        let (tx_cmd, _rx) = mpsc::channel(32);
        let relay = TokenRelayClient {
            name: String::new(),
            host: String::new(),
            port: 0,
            shared: Arc::new(Mutex::new(RelayShared {
                callbacks: HashMap::new(),
                dns_waiters: HashMap::new(),
                dns_seq: 0,
            })),
            tx_cmd,
            shutdown: Arc::new(tokio::sync::Notify::new()),
            worker: Mutex::new(None),
            connected: Arc::new(AtomicBool::new(true)),
            user_closed: Arc::new(AtomicBool::new(false)),
            connect_rtt_ms: Arc::new(AtomicU32::new(0)),
            reconnect_count: Arc::new(AtomicU64::new(0)),
        };
        relay.open_flow("a", "192.0.2.1", 443, Arc::new(|_| {}));
        for _ in 0..10000 {
            relay.send("a", &[0; 1200]);
        }
        assert_eq!(relay.tx_cmd.capacity(), 16);
        while relay.tx_cmd.try_send(String::new()).is_ok() {}
        relay.open_flow("b", "192.0.2.2", 443, Arc::new(|_| {}));
        assert_eq!(relay.resolve_host("test.example", Duration::ZERO), None);
        assert!(relay.shared.lock().unwrap().dns_waiters.is_empty());
        assert_eq!(relay.shared.lock().unwrap().callbacks.len(), 1);
        relay.close();
        assert!(!relay.is_connected());
    }

    #[tokio::test]
    async fn youtube_spare_is_bounded_and_only_for_slow_setup() {
        use std::sync::atomic::AtomicUsize;
        assert!(youtube_bridge_target("i.ytimg.com", 443));
        assert!(youtube_bridge_target("www.youtube.com", 443));
        assert!(!youtube_bridge_target("notyoutube.com", 443));
        assert!(!youtube_bridge_target("www.youtube.com", 80));
        let slots = tokio::sync::Semaphore::new(1);
        let calls = AtomicUsize::new(0);
        let delay = Duration::from_millis(5);
        let quick = || async {
            calls.fetch_add(1, Ordering::Relaxed);
            Err::<(), _>("DOMAIN_FORBIDDEN".to_string())
        };
        assert!(open_with_spare(quick, delay, &slots).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let slow = || async {
            let n = calls.fetch_add(1, Ordering::Relaxed);
            if n == 1 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Ok(n)
        };
        assert_eq!(open_with_spare(slow, delay, &slots).await.unwrap(), 2);
        assert_eq!(slots.available_permits(), 1);
        let _held = slots.try_acquire().unwrap();
        calls.store(1, Ordering::Relaxed);
        assert_eq!(open_with_spare(slow, delay, &slots).await.unwrap(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_token_relay_client_auto_reconnect_and_dns() {
        let srv = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let th = std::thread::spawn(move || {
            // Conn 1: accept auth, send OK, then immediately close
            if let Ok((mut c1, _)) = srv.accept() {
                let mut tmp = [0u8; 256];
                let _ = c1.read(&mut tmp);
                let _ = c1.write_all(b"OK QUIC_MUX\n");
            }
            // Conn 2: accept reconnect auth and answer D query
            if let Ok((mut c2, _)) = srv.accept() {
                let mut reader = StdBufReader::new(c2.try_clone().unwrap());
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let _ = c2.write_all(b"OK QUIC_MUX\n");
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let parts: Vec<&str> = line.trim().split(' ').collect();
                    if parts.first() == Some(&"D") && parts.len() == 3 {
                        let resp = format!("DNS {} 1.1.1.1\n", parts[1]);
                        let _ = c2.write_all(resp.as_bytes());
                    } else if parts.first() == Some(&"Q") {
                        break;
                    }
                }
            }
        });

        let rc = TokenRelayClient::connect(
            "TEST",
            "127.0.0.1",
            port,
            "tok_reconnect_1234",
            false,
            Duration::from_secs(3),
            &[],
            true,
            None,
            None,
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(4);
        while rc.reconnect_count() < 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(rc.reconnect_count() >= 1);
        assert_eq!(
            rc.resolve_host("example.com", Duration::from_secs(2))
                .as_deref(),
            Some("1.1.1.1")
        );
        rc.close();
        let _ = th.join();
    }

    #[test]
    fn test_token_sni_bridge_ensure_listen_ip_accept_and_clean_stop_rebind() {
        let pick_free_port = || -> u16 {
            let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let p1 = pick_free_port();
        let p2 = pick_free_port();
        let p3 = pick_free_port();

        let sb = TokenSniBridge::new(
            "127.0.0.1",
            "127.0.0.1",
            9,
            "test_token_1234",
            false,
            Vec::new(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Arc::new(Mutex::new(HashMap::new())),
        );
        sb.start(&[], &[p1]).unwrap();

        // Must bind dynamic ports without deadlocking stop_tx or starving workers
        let t0 = Instant::now();
        assert!(sb.ensure_listen_ip_with_ports("127.0.0.1", &[p2, p3]));
        assert!(t0.elapsed() < Duration::from_secs(1));

        // Verify accept loop actually handles incoming connections (does NOT hang in CloseWait)
        for p in [p1, p2, p3] {
            let mut cli = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            cli.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
            let mut buf = [0u8; 32];
            let n = cli.read(&mut buf).unwrap_or(0);
            assert_eq!(
                n, 0,
                "port {} should close invalid/hostless HTTP promptly",
                p
            );
        }

        // Stop must complete promptly without deadlocking stop_tx, and release all ports
        let t_stop = Instant::now();
        sb.stop();
        assert!(t_stop.elapsed() < Duration::from_secs(2));

        // Immediate rebind on all 3 ports proves zero WSAEADDRINUSE race on mode switch
        for p in [p1, p2, p3] {
            let rebound = StdTcpListener::bind(("127.0.0.1", p));
            assert!(rebound.is_ok(), "port {} was not released by stop()", p);
        }
    }

    #[test]
    #[ignore]
    fn live_e2e_sni_bridge_and_eu_helper() {
        use crate::net::types::{
            default_public_ai_domains, PUBLIC_EU_ENDPOINT, PUBLIC_EU_SPKI_PINS, PUBLIC_QUIC_TOKEN,
        };
        let (eu_host, eu_port) =
            crate::net::types::parse_endpoint(PUBLIC_EU_ENDPOINT, 8443).unwrap();
        let pins: Vec<String> = PUBLIC_EU_SPKI_PINS.iter().map(|s| s.to_string()).collect();

        let rel = TokenRelayClient::connect(
            "EU",
            &eu_host,
            eu_port,
            PUBLIC_QUIC_TOKEN,
            true,
            Duration::from_secs(8),
            &pins,
            false,
            None,
            None,
        )
        .expect("EU helper connect failed");
        println!("EU relay connected in {} ms", rel.connect_rtt_ms());

        let sb = TokenSniBridge::new(
            "127.32.88.1",
            &eu_host,
            eu_port,
            PUBLIC_QUIC_TOKEN,
            true,
            pins,
            Some(default_public_ai_domains()),
            Some(rel.clone()),
            None,
            None,
            None,
            Some(Arc::new(|m| println!("LOG: {}", m))),
            None,
            Arc::new(Mutex::new(HashMap::new())),
        );
        sb.start(&["127.32.88.2"], &[443, 80])
            .expect("sni bridge start");
        assert!(
            sb.ensure_listen_ip("127.32.88.3", &[]),
            "dynamic ensure_listen_ip failed"
        );

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::ring_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        // Exercise all routes and verify cleanup even if a single upstream is down.
        let mut failures = Vec::new();
        for (ip, host) in [
            ("127.32.88.1", "www.youtube.com"),
            ("127.32.88.2", "discord.com"),
            ("127.32.88.3", "www.instagram.com"),
            ("127.32.88.1", "chatgpt.com"),
            ("127.32.88.2", "claude.ai"),
        ] {
            let t0 = Instant::now();
            let probe = || -> std::io::Result<String> {
                let tcp = std::net::TcpStream::connect((ip, 443))?;
                // Allow the upstream bridge's own 8-second connect timeout to elapse.
                tcp.set_read_timeout(Some(Duration::from_secs(12)))?;
                tcp.set_write_timeout(Some(Duration::from_secs(12)))?;
                let sn = ServerName::try_from(host.to_string()).unwrap();
                let conn = rustls::ClientConnection::new(tls_cfg.clone(), sn).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let req = format!(
                    "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", host
                );
                stream.write_all(req.as_bytes())?;
                let mut status = String::new();
                StdBufReader::new(stream)
                    .take(4096)
                    .read_line(&mut status)?;
                if !status.starts_with("HTTP/") {
                    return Err(std::io::Error::other("missing HTTP status"));
                }
                Ok(status.trim().to_owned())
            };
            match probe() {
                Ok(status) => println!("PASS {host} via {ip}:443 in {:?}: {status}", t0.elapsed()),
                Err(err) => {
                    eprintln!("FAIL {host} via {ip}:443 in {:?}: {err}", t0.elapsed());
                    failures.push((host, err));
                }
            }
        }

        let t_stop = Instant::now();
        sb.stop();
        rel.close();
        println!("Clean stop in {} ms", t_stop.elapsed().as_millis());
        assert!(t_stop.elapsed() < Duration::from_secs(2));
        // Prove immediate rebind after stop
        assert!(StdTcpListener::bind("127.32.88.1:443").is_ok());
        assert!(StdTcpListener::bind("127.32.88.3:80").is_ok());
        assert!(failures.is_empty(), "failed routes: {failures:?}");
    }

    #[test]
    fn test_tls_record_stream_tracker_completed_vs_truncated_16kb() {
        // 1. Completed ServerHello + 16 KB Application Data record (e.g. YouTube init/audio chunk)
        let mut tr = TlsRecordStreamTracker::new();
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x40, 0x02];
        sh.extend(vec![0xAA; 0x3F]);
        tr.feed(&sh);
        assert!(tr.server_hello_seen);
        assert!(!tr.is_incomplete_record());

        let mut app = vec![0x17, 0x03, 0x03, 0x40, 0x00];
        app.extend(vec![0xBB; 16_384]);
        tr.feed(&app[..5000]);
        assert!(tr.is_incomplete_record());
        tr.feed(&app[5000..]);
        assert!(!tr.is_incomplete_record());
        assert_eq!(tr.app_data_complete_recs, 1);
        // Idle 4.5s after a COMPLETE 16KB record must NEVER trigger StallBreak!
        assert!(!tr.should_stall_break(true, 5_000, 4_500, 4_600));

        // 2. Truncated mid-TLS-record 16 KB TSPU cut (only 13,000 of 16,384 bytes delivered)
        let mut tr_cut = TlsRecordStreamTracker::new();
        tr_cut.feed(&sh);
        tr_cut.feed(&app[..13_000]);
        assert!(tr_cut.is_incomplete_record());
        assert_eq!(tr_cut.app_data_complete_recs, 0);
        // After 3.1s silence mid-record, StallBreak MUST trigger!
        assert!(tr_cut.should_stall_break(true, 4_000, 3_100, 3_500));
    }

    #[test]
    fn test_full_duplex_pipe_no_deadlock_under_seek_backpressure_and_idle_pause() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Pair 1: client <-> proxy_cli; Pair 2: proxy_up <-> upstream
            let l_cli = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cli_addr = l_cli.local_addr().unwrap();
            let l_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = l_up.local_addr().unwrap();

            let (c_res, a_cli_res) = tokio::join!(TcpStream::connect(cli_addr), l_cli.accept());
            let mut c_end = c_res.unwrap();
            let p_cli = a_cli_res.unwrap().0;

            let (u_res, a_up_res) = tokio::join!(TcpStream::connect(up_addr), l_up.accept());
            let p_up = u_res.unwrap();
            let u_end = a_up_res.unwrap().0;

            let pipe_task = tokio::spawn(async move {
                pipe_full_duplex_with_stall_break(p_cli, p_up, None, None, None).await
            });

            let (mut ur, mut uw) = u_end.into_split();

            // Phase 1: Send complete ServerHello + 18 KB AppData chunk, pause 3.3s, verify NO false StallBreak!
            let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x40, 0x02];
            sh.extend(vec![0x11; 0x3F]);
            let mut app18k = vec![0x17, 0x03, 0x03, 0x40, 0x00];
            app18k.extend(vec![0x22; 16_384]);
            uw.write_all(&sh).await.unwrap();
            uw.write_all(&app18k).await.unwrap();

            let mut got = vec![0u8; sh.len() + app18k.len()];
            c_end.read_exact(&mut got).await.unwrap();
            tokio::time::sleep(Duration::from_millis(3300)).await;

            // Phase 2: Simulate YouTube seek backpressure!
            // Upstream floods 4 MB while client DOES NOT READ, yet client sends SEEK command immediately.
            let flood_task = tokio::spawn(async move {
                let big = vec![0x5Au8; 65_536];
                for _ in 0..64 {
                    if uw.write_all(&big).await.is_err() {
                        break;
                    }
                }
                uw
            });

            // Wait briefly so downstream socket buffer fills and cw.write_all hits backpressure
            tokio::time::sleep(Duration::from_millis(60)).await;

            // Client writes seek command while NOT reading downstream flood!
            let seek_cmd = b"SEEK_RST_STREAM_RANGE_10485760";
            c_end.write_all(seek_cmd).await.unwrap();

            let mut rx_cmd = vec![0u8; seek_cmd.len()];
            tokio::time::timeout(Duration::from_millis(800), ur.read_exact(&mut rx_cmd))
                .await
                .expect("seek command deadlocked under downstream backpressure!")
                .expect("upstream read seek cmd failed");
            assert_eq!(&rx_cmd, seek_cmd);

            // Clean close
            drop(c_end);
            drop(ur);
            let _ = flood_task.await;
            let stalled = tokio::time::timeout(Duration::from_secs(3), pipe_task)
                .await
                .expect("pipe did not exit cleanly")
                .unwrap();
            assert_eq!(
                stalled, None,
                "healthy seek stream must not trigger StallBreak"
            );
        });
    }
}
