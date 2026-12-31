//! QuicBraslet iOS native Rust core staticlib + C-ABI entrypoints.

pub mod ios_socket;
pub mod net;
pub mod socks5_engine;
pub mod tg_ws;

use once_cell::sync::Lazy;
use std::ffi::{c_char, CStr};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::runtime::{Builder, Runtime};

use crate::net::types::parse_endpoint;
use crate::socks5_engine::{CoreStatusSnapshot, IosCoreConfig, Socks5Engine};

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct CoreHandle {
    runtime: Runtime,
    engine: Arc<Socks5Engine>,
}

static CORE_STATE: Lazy<Mutex<Option<CoreHandle>>> = Lazy::new(|| Mutex::new(None));

fn write_c_string(buf: *mut c_char, buf_len: usize, text: &str) -> usize {
    let bytes = text.as_bytes();
    if buf.is_null() || buf_len == 0 {
        return bytes.len();
    }
    let copy_len = bytes.len().min(buf_len.saturating_sub(1));
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), copy_len);
        *buf.add(copy_len) = 0;
    }
    bytes.len()
}

/// Start the QuicBraslet iOS core SOCKS5 engine.
///
/// # Safety
/// - `config_json` must be a valid NUL-terminated UTF-8 C string.
/// - `out_socks_port` must be a valid non-null writable pointer to `u16`.
/// - If `err_buf` is non-null, it must be writable for `err_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qb_ios_start(
    config_json: *const c_char,
    out_socks_port: *mut u16,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    if config_json.is_null() || out_socks_port.is_null() {
        write_c_string(err_buf, err_len, "Передан пустой указатель конфигурации");
        return -1;
    }
    let cfg_str = match CStr::from_ptr(config_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            write_c_string(err_buf, err_len, "Конфигурация не является валидным UTF-8");
            return -2;
        }
    };
    let cfg: IosCoreConfig = match serde_json::from_str(cfg_str) {
        Ok(c) => c,
        Err(e) => {
            write_c_string(err_buf, err_len, &format!("Ошибка JSON конфигурации: {}", e));
            return -3;
        }
    };

    // Stop any previous running instance cleanly first
    qb_ios_stop();

    let runtime = match Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(512 * 1024)
        .thread_name("qb-ios-core")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            write_c_string(err_buf, err_len, &format!("Ошибка запуска runtime: {}", e));
            return -4;
        }
    };

    let started = runtime.block_on(Socks5Engine::start(cfg));
    match started {
        Ok((engine, port)) => {
            *out_socks_port = port;
            let mut guard = CORE_STATE.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(CoreHandle { runtime, engine });
            0
        }
        Err(msg) => {
            runtime.shutdown_timeout(std::time::Duration::from_millis(200));
            write_c_string(err_buf, err_len, &msg);
            -5
        }
    }
}

/// Stop the QuicBraslet iOS core engine cleanly.
#[no_mangle]
pub extern "C" fn qb_ios_stop() {
    let prev = {
        let mut guard = CORE_STATE.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(handle) = prev {
        handle.engine.stop();
        handle
            .runtime
            .shutdown_timeout(std::time::Duration::from_millis(500));
    }
}

/// Set active physical outbound interface index (`IP_BOUND_IF` / `IPV6_BOUND_IF`).
#[no_mangle]
pub extern "C" fn qb_ios_set_outbound_iface(ifindex: u32) {
    ios_socket::set_outbound_iface(ifindex);
}

/// Serialize live core status and secret-redacted logs into `out_buf` as JSON.
///
/// # Safety
/// If `out_buf` is non-null, it must be writable for `out_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qb_ios_status_json(out_buf: *mut c_char, out_len: usize) -> usize {
    let snapshot = {
        let guard = CORE_STATE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(handle) => handle.engine.status_snapshot(),
            None => CoreStatusSnapshot {
                running: false,
                mode: "local".to_string(),
                socks_port: 0,
                outbound_ifindex: ios_socket::outbound_iface(),
                active_conns: 0,
                total_conns: 0,
                bridge_conns: 0,
                local_bypass_conns: 0,
                direct_conns: 0,
                dns_queries: 0,
                quic_dropped: 0,
                brain_model_sha: net::autonomous_brain::EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256
                    [..12]
                    .to_string(),
                brain_model_loaded: net::autonomous_brain::embedded_model().is_some(),
                brain_flows: 0,
                brain_auto_bridge_hosts: 0,
                helper_connected: false,
                tx_bytes: 0,
                rx_bytes: 0,
                logs: Vec::new(),
            },
        }
    };
    let json = serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string());
    write_c_string(out_buf, out_len, &json)
}

/// Clear the in-memory ring buffer of core operational logs.
#[no_mangle]
pub extern "C" fn qb_ios_clear_logs() {
    let guard = CORE_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(handle) = guard.as_ref() {
        handle.engine.clear_logs();
    }
}

/// Parsed `quicbraslet://v1?...` invite profile (parity with Android/Windows/Swift).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProfileUri {
    pub name: String,
    pub eu_endpoint: String,
    pub msk_endpoint: String,
    pub token: String,
    pub use_tls: bool,
    pub spki_pin: String,
    pub msk_spki_pin: String,
    pub route_all_apps: bool,
}

fn percent_decode(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Некорректная percent-кодировка".to_string());
                }
                let hi = (bytes[i + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| "Некорректный hex в ссылке".to_string())?;
                let lo = (bytes[i + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| "Некорректный hex в ссылке".to_string())?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "Некорректный UTF-8 в ссылке".to_string())
}

pub fn parse_profile_uri(raw: &str) -> Result<ParsedProfileUri, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("Вставьте ссылку вида quicbraslet://v1?eu=...&token=...".to_string());
    }
    if text.len() > 2048 {
        return Err("Ссылка слишком длинная".to_string());
    }
    if text.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7F) {
        return Err("Ссылка содержит управляющие символы".to_string());
    }
    let sep = text
        .find("://")
        .ok_or_else(|| "Ссылка должна начинаться с quicbraslet://".to_string())?;
    if !text[..sep].eq_ignore_ascii_case("quicbraslet") {
        return Err("Ссылка должна начинаться с quicbraslet://".to_string());
    }
    let after = &text[sep + 3..];
    let q_idx = after
        .find('?')
        .ok_or_else(|| "В ссылке отсутствуют параметры подключения".to_string())?;
    let host_ver = after[..q_idx]
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !matches!(host_ver.as_str(), "v1" | "import" | "profile" | "") {
        return Err(format!("Неподдерживаемая версия ссылки: {}", host_ver));
    }
    let query = after[q_idx + 1..].split('#').next().unwrap_or("");
    let mut eu = String::new();
    let mut token = String::new();
    let mut name = String::new();
    let mut tls_raw = "1".to_string();
    let mut pin = String::new();
    let mut msk = String::new();
    let mut msk_pin = String::new();
    let mut all_raw = "0".to_string();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = percent_decode(v)?;
        match key.as_str() {
            "eu" => eu = val.trim().to_string(),
            "token" => token = val.trim().to_string(),
            "name" => name = val.trim().chars().take(40).collect(),
            "tls" => tls_raw = val.trim().to_ascii_lowercase(),
            "pin" => pin = val.trim().replace(':', "").to_ascii_lowercase(),
            "msk" => msk = val.trim().to_string(),
            "msk_pin" | "mskpin" => msk_pin = val.trim().replace(':', "").to_ascii_lowercase(),
            "all" => all_raw = val.trim().to_ascii_lowercase(),
            _ => {}
        }
    }

    let (eu_host, eu_port) = parse_endpoint(&eu, 8443)
        .ok_or_else(|| "Некорректный адрес сервера (eu)".to_string())?;
    if token.len() < 8 || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Токен должен быть не короче 8 символов без пробелов".to_string());
    }
    let pin_ok = |p: &str| p.is_empty() || (p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !pin_ok(&pin) {
        return Err("Некорректный SPKI-пин (должно быть 64 hex-символа)".to_string());
    }
    if !pin_ok(&msk_pin) {
        return Err("Некорректный MSK SPKI-пин (должно быть 64 hex-символа)".to_string());
    }
    let msk_formatted = if !msk.is_empty() {
        let (mh, mp) = parse_endpoint(&msk, 8443)
            .ok_or_else(|| "Некорректный адрес резервного сервера (msk)".to_string())?;
        if mh == eu_host && mp == eu_port {
            return Err("Резервный сервер не должен совпадать с основным".to_string());
        }
        format_endpoint(&mh, mp)
    } else {
        String::new()
    };

    let use_tls = if !pin.is_empty() || !msk_pin.is_empty() {
        true
    } else {
        !matches!(tls_raw.as_str(), "0" | "false" | "no" | "off")
    };
    let route_all_apps = matches!(all_raw.as_str(), "1" | "true" | "yes" | "on");
    let eu_formatted = format_endpoint(&eu_host, eu_port);
    let final_name = if name.is_empty() {
        eu_host
    } else {
        name
    };

    Ok(ParsedProfileUri {
        name: final_name,
        eu_endpoint: eu_formatted,
        msk_endpoint: msk_formatted,
        token,
        use_tls,
        spki_pin: pin,
        msk_spki_pin: if msk.is_empty() {
            String::new()
        } else {
            msk_pin
        },
        route_all_apps,
    })
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::autonomous_brain::{
        FlowCriticNet, EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256,
    };
    use crate::net::protocol::{
        build_dns_a_multi_response, build_tls13_client_hello, parse_dns_question,
    };
    use crate::net::secure_dns::build_simple_a_query;
    use std::ffi::CString;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn test_flow_critic_v3_embedded_model_verified() {
        let model = FlowCriticNet::from_embedded().expect("embedded FlowCriticNet v3 must load");
        assert!(model.version() >= 3);
        assert_eq!(
            &EXPECTED_FLOW_CRITIC_V3_PAYLOAD_SHA256[..12],
            "f10f163bba83"
        );
    }

    #[test]
    fn test_profile_uri_parser_parity() {
        let pin = "a".repeat(64);
        let uri = format!(
            "quicbraslet://v1?eu=203.0.113.10:8443&token=secretToken123&name=My%20EU%20Box&tls=1&pin={}&all=1",
            pin
        );
        let parsed = parse_profile_uri(&uri).expect("valid URI must parse");
        assert_eq!(parsed.name, "My EU Box");
        assert_eq!(parsed.eu_endpoint, "203.0.113.10:8443");
        assert_eq!(parsed.token, "secretToken123");
        assert!(parsed.use_tls);
        assert_eq!(parsed.spki_pin, pin);
        assert!(parsed.route_all_apps);

        assert!(parse_profile_uri("https://example.com").is_err());
        assert!(parse_profile_uri("quicbraslet://v1?eu=203.0.113.10:8443&token=short").is_err());
        assert!(
            parse_profile_uri("quicbraslet://v1?eu=203.0.113.10:8443&token=longenough&pin=deadbeef")
                .is_err()
        );
    }

    #[test]
    fn test_c_abi_lifecycle_and_status_json() {
        qb_ios_set_outbound_iface(7);
        let cfg = CString::new(r#"{"mode":"local"}"#).unwrap();
        let mut port: u16 = 0;
        let mut err_buf = [0 as c_char; 256];

        let rc = unsafe {
            qb_ios_start(cfg.as_ptr(), &mut port, err_buf.as_mut_ptr(), err_buf.len())
        };
        assert_eq!(rc, 0, "qb_ios_start must succeed in local mode");
        assert!(port > 0, "ephemeral SOCKS5 port must be bound");

        let mut status_buf = [0 as c_char; 8192];
        let written = unsafe { qb_ios_status_json(status_buf.as_mut_ptr(), status_buf.len()) };
        assert!(written > 10);
        let status_str = unsafe { CStr::from_ptr(status_buf.as_ptr()) }
            .to_str()
            .unwrap();
        let status: CoreStatusSnapshot = serde_json::from_str(status_str).unwrap();
        assert!(status.running);
        assert_eq!(status.mode, "local");
        assert_eq!(status.socks_port, port);
        assert_eq!(status.outbound_ifindex, 7);
        assert!(status.brain_model_loaded);
        assert_eq!(status.brain_model_sha, "f10f163bba83");

        qb_ios_stop();
        qb_ios_set_outbound_iface(0);

        let _ = unsafe { qb_ios_status_json(status_buf.as_mut_ptr(), status_buf.len()) };
        let after_str = unsafe { CStr::from_ptr(status_buf.as_ptr()) }
            .to_str()
            .unwrap();
        let after: CoreStatusSnapshot = serde_json::from_str(after_str).unwrap();
        assert!(!after.running);
    }

    async fn socks5_handshake_no_auth(s: &mut TcpStream) {
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x05, 0x00]);
    }

    #[tokio::test]
    async fn test_socks5_ssrf_rejection_private_and_nat64_ips() {
        let cfg = IosCoreConfig {
            mode: "local".to_string(),
            ..IosCoreConfig::default()
        };
        let (engine, port) = Socks5Engine::start(cfg).await.unwrap();

        // 1. Loopback IPv4 127.0.0.1:80 must be rejected with REP=0x02
        {
            let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            socks5_handshake_no_auth(&mut cli).await;
            cli.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            cli.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x02, "127.0.0.1 must be blocked by SSRF ruleset");
        }

        // 2. RFC 1918 192.168.1.1:443 must be rejected
        {
            let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            socks5_handshake_no_auth(&mut cli).await;
            cli.write_all(&[0x05, 0x01, 0x00, 0x01, 192, 168, 1, 1, 0x01, 0xBB])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            cli.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x02, "192.168.1.1 must be blocked by SSRF ruleset");
        }

        // 3. NAT64-embedded loopback 64:ff9b::127.0.0.1 must be rejected
        {
            let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            socks5_handshake_no_auth(&mut cli).await;
            let nat64: std::net::Ipv6Addr = "64:ff9b::127.0.0.1".parse().unwrap();
            let mut req = vec![0x05, 0x01, 0x00, 0x04];
            req.extend_from_slice(&nat64.octets());
            req.extend_from_slice(&443u16.to_be_bytes());
            cli.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            cli.read_exact(&mut rep).await.unwrap();
            assert_eq!(
                rep[1], 0x02,
                "NAT64-embedded loopback IPv6 must be blocked by SSRF ruleset"
            );
        }

        engine.stop();
    }

    #[tokio::test]
    async fn test_socks5_local_tls_split_bypass_live_socket() {
        // Real loopback TLS-like echo server verifying the ClientHello arrived split into >=2 records
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await.unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(120), s.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        got.extend_from_slice(&tmp[..n]);
                        if got.len() >= 120 {
                            break;
                        }
                    }
                    _ => {
                        if !got.is_empty() {
                            break;
                        }
                    }
                }
            }
            s.write_all(b"OK_SPLIT_SEEN").await.unwrap();
            let _ = s.shutdown().await;
            got
        });

        let cfg = IosCoreConfig {
            mode: "local".to_string(),
            allow_loopback_target_for_test: true,
            override_direct_connect_for_test: Some(up_addr),
            ..IosCoreConfig::default()
        };
        let (engine, port) = Socks5Engine::start(cfg).await.unwrap();

        let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        socks5_handshake_no_auth(&mut cli).await;
        // Connect to public IP 1.1.1.1:443 (redirected to up_addr in test)
        cli.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        cli.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        let (hs, _, _) = build_tls13_client_hello("example.org", false, &[], true);
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        cli.write_all(&rec).await.unwrap();

        let mut reply = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), cli.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..n], b"OK_SPLIT_SEEN");

        let received = srv_task.await.unwrap();
        assert!(
            received.len() > rec.len(),
            "ClientHello must be split into multiple TLS records on wire"
        );
        assert_eq!(
            &received[0..3],
            &[0x16, 0x03, 0x00],
            "First split record must carry SPLIT_0300_0304 header 0x0300"
        );

        let snap = engine.status_snapshot();
        assert!(snap.local_bypass_conns >= 1);
        engine.stop();
    }

    #[tokio::test]
    async fn test_socks5_online_eu_bridge_fallback_after_local_dpi_reset() {
        // 1. Mock DPI-poisoned local upstream that accepts and immediately drops (EOF 0 bytes)
        let dpi_drop_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dpi_addr = dpi_drop_srv.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((s, _)) = dpi_drop_srv.accept().await {
                drop(s);
            }
        });

        // 2. Mock EU Helper server (plaintext TCP for loopback unit test) speaking AUTH TCP_BRIDGE
        let mock_eu = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eu_addr = mock_eu.local_addr().unwrap();
        let eu_task = tokio::spawn(async move {
            let (mut s, _) = mock_eu.accept().await.unwrap();
            let mut auth_line = Vec::new();
            let mut b = [0u8; 1];
            loop {
                if s.read_exact(&mut b).await.is_err() {
                    break;
                }
                auth_line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            let auth_str = String::from_utf8_lossy(&auth_line).trim().to_string();
            s.write_all(b"OK 93.184.216.34\n").await.unwrap();
            let mut ch = vec![0u8; 2048];
            let n = s.read(&mut ch).await.unwrap();
            assert!(n > 40, "EU bridge must receive full replayed ClientHello");
            s.write_all(b"BRIDGE_RESCUED_OK").await.unwrap();
            let _ = s.shutdown().await;
            auth_str
        });

        let cfg = IosCoreConfig {
            mode: "online".to_string(),
            helper_endpoint: eu_addr.to_string(),
            helper_token: "test-helper-secret-99".to_string(),
            helper_use_tls: false,
            allow_loopback_target_for_test: true,
            override_direct_connect_for_test: Some(dpi_addr),
            ..IosCoreConfig::default()
        };
        let (engine, port) = Socks5Engine::start(cfg).await.unwrap();

        let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        socks5_handshake_no_auth(&mut cli).await;
        cli.write_all(&[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        cli.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        let (hs, _, _) = build_tls13_client_hello("blocked-app.example", false, &[], false);
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        cli.write_all(&rec).await.unwrap();

        let mut reply = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(4), cli.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..n], b"BRIDGE_RESCUED_OK");

        let auth_seen = eu_task.await.unwrap();
        assert_eq!(
            auth_seen,
            "AUTH test-helper-secret-99 TCP_BRIDGE blocked-app.example 443"
        );

        let snap = engine.status_snapshot();
        assert!(snap.bridge_conns >= 1);
        assert!(snap.brain_flows >= 1, "AutonomousFlowBrain must evaluate flows");
        // Verify helper token is NEVER leaked in logs
        for line in &snap.logs {
            assert!(!line.contains("test-helper-secret-99"));
        }
        engine.stop();
    }

    #[tokio::test]
    async fn test_socks5_udp_associate_virtual_dns_and_quic_drop() {
        // Mock direct UDP DNS responder for `.ru` queries
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_dns_addr = mock_dns.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
                if let Some((_, _, _, _, q_end, ar)) = parse_dns_question(&buf[..n]) {
                    if let Some(resp) = build_dns_a_multi_response(
                        &buf[..n],
                        q_end,
                        &["95.182.96.140".to_string()],
                        60,
                        ar > 0,
                    ) {
                        let _ = mock_dns.send_to(&resp, peer).await;
                    }
                }
            }
        });

        let cfg = IosCoreConfig {
            mode: "local".to_string(),
            override_direct_dns_for_test: Some(mock_dns_addr),
            ..IosCoreConfig::default()
        };
        let (engine, port) = Socks5Engine::start(cfg).await.unwrap();

        let mut ctrl = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        socks5_handshake_no_auth(&mut ctrl).await;
        // UDP ASSOCIATE (0x03)
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let udp_port = u16::from_be_bytes([rep[8], rep[9]]);
        let udp_relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Virtual DNS query to 198.18.0.2:53 for a .ru host -> answered via direct UDP DNS
        let dns_q = build_simple_a_query("example.ru", 0x4242).unwrap();
        let mut frame = vec![0x00, 0x00, 0x00, 0x01, 198, 18, 0, 2, 0x00, 0x35];
        frame.extend_from_slice(&dns_q);
        cli_udp.send_to(&frame, udp_relay_addr).await.unwrap();

        let mut resp_buf = [0u8; 1024];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut resp_buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 20);
        assert_eq!(&resp_buf[10..12], &[0x42, 0x42]);

        // 2. UDP:443 QUIC packet to Telegram DC IP 149.154.167.51:443 -> dropped & counted
        let mut quic_frame = vec![0x00, 0x00, 0x00, 0x01, 149, 154, 167, 51, 0x01, 0xBB];
        quic_frame.extend_from_slice(&[0xC0; 64]);
        cli_udp.send_to(&quic_frame, udp_relay_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let snap = engine.status_snapshot();
        assert!(snap.dns_queries >= 1);
        assert!(snap.quic_dropped >= 1);

        drop(ctrl);
        engine.stop();
    }

    #[tokio::test]
    async fn test_socks5_rfc1929_auth_and_tcp_dns() {
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_dns_addr = mock_dns.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
                if let Some((_, _, _, _, q_end, ar)) = parse_dns_question(&buf[..n]) {
                    if let Some(resp) = build_dns_a_multi_response(
                        &buf[..n],
                        q_end,
                        &["1.1.1.1".to_string()],
                        60,
                        ar > 0,
                    ) {
                        let _ = mock_dns.send_to(&resp, peer).await;
                    }
                }
            }
        });

        let cfg = IosCoreConfig {
            mode: "local".to_string(),
            socks_username: "qbuser".to_string(),
            socks_password: "qbpass-secret-99".to_string(),
            override_direct_dns_for_test: Some(mock_dns_addr),
            ..IosCoreConfig::default()
        };
        let (engine, port) = Socks5Engine::start(cfg).await.unwrap();

        // Wrong password must fail RFC 1929 auth
        {
            let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            cli.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            cli.write_all(&[0x01, 6, b'q', b'b', b'u', b's', b'e', b'r', 3, b'b', b'a', b'd'])
                .await
                .unwrap();
            let mut ar = [0u8; 2];
            cli.read_exact(&mut ar).await.unwrap();
            assert_eq!(ar, [0x01, 0x01]);
        }

        // Valid credentials + TCP:53 virtual DNS (198.18.0.2:53)
        {
            let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            cli.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            cli.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            let mut auth = vec![0x01, 6];
            auth.extend_from_slice(b"qbuser");
            auth.push(16);
            auth.extend_from_slice(b"qbpass-secret-99");
            cli.write_all(&auth).await.unwrap();
            let mut ar = [0u8; 2];
            cli.read_exact(&mut ar).await.unwrap();
            assert_eq!(ar, [0x01, 0x00]);

            cli.write_all(&[0x05, 0x01, 0x00, 0x01, 198, 18, 0, 2, 0x00, 0x35])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            cli.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);

            let q = build_simple_a_query("test.ru", 0x5151).unwrap();
            cli.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
            cli.write_all(&q).await.unwrap();
            let mut rlen = [0u8; 2];
            cli.read_exact(&mut rlen).await.unwrap();
            let mut resp = vec![0u8; u16::from_be_bytes(rlen) as usize];
            cli.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp[0..2], &[0x51, 0x51]);
        }

        engine.stop();
    }

    #[tokio::test]
    async fn test_split_tls_alert_retries_plain_direct_without_leaking_alert() {
        // Mock strict TLS server: returns TLS Alert (0x15) if it receives split record (ver 0x0300),
        // returns synthetic ServerHello (0x16 0x03 0x03 ... 0x02) on clean unsplit ClientHello.
        let mock_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_up_addr = mock_up.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut s, _)) = mock_up.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        if let Ok(n) = s.read(&mut buf).await {
                            if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] == 0x00 {
                                // Reject SPLIT_0300_0304 with TLS protocol_version alert
                                let _ = s
                                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                                    .await;
                            } else if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] == 0x01 {
                                let _ = s
                                    .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                                    .await;
                            }
                        }
                    });
                }
            }
        });

        let cfg = IosCoreConfig {
            mode: "local".to_string(),
            allow_loopback_target_for_test: true,
            override_direct_connect_for_test: Some(mock_up_addr),
            ..IosCoreConfig::default()
        };
        let (engine, port) = Socks5Engine::start(cfg).await.unwrap();

        let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        cli.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);

        // CONNECT to example-strict.com:443
        let host = b"strict-tls.example.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        cli.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        cli.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        // Send valid synthetic TLS ClientHello (record version 0x0301) with SNI
        let ch = build_synthetic_client_hello("strict-tls.example.com");
        cli.write_all(&ch).await.unwrap();

        let mut resp = [0u8; 9];
        cli.read_exact(&mut resp).await.unwrap();
        // Client must receive clean ServerHello (0x16), NEVER the rejected TLS Alert (0x15)!
        assert_eq!(resp[0], 0x16);
        assert_eq!(resp[5], 0x02);

        engine.clear_logs();
        assert!(engine.status_snapshot().logs.is_empty());
        engine.stop();
    }

    #[tokio::test]
    async fn test_loopback_status_http_auth_and_clear_logs() {
        // Reserve a free ephemeral port and pass it to Socks5Engine
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let status_port = probe.local_addr().unwrap().port();
        drop(probe);

        let token = "0123456789abcdef0123456789abcdef".to_string();
        let cfg = IosCoreConfig {
            mode: "local".to_string(),
            status_port,
            status_token: token.clone(),
            ..IosCoreConfig::default()
        };
        let (engine, _socks_port) = Socks5Engine::start(cfg).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 1) Missing/wrong token must return 403
        {
            let mut cli = TcpStream::connect(("127.0.0.1", status_port)).await.unwrap();
            cli.write_all(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QB-Token: wrong\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            cli.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 403"));
        }

        // 2) Valid token returns live JSON status with logs
        {
            let mut cli = TcpStream::connect(("127.0.0.1", status_port)).await.unwrap();
            let req = format!(
                "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QB-Token: {}\r\n\r\n",
                token
            );
            cli.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            cli.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"));
            let body = resp.split("\r\n\r\n").nth(1).unwrap();
            let snap: crate::socks5_engine::CoreStatusSnapshot =
                serde_json::from_str(body).unwrap();
            assert!(snap.running);
            assert!(!snap.logs.is_empty());
        }

        // 3) POST /clear_logs clears the log ring
        {
            let mut cli = TcpStream::connect(("127.0.0.1", status_port)).await.unwrap();
            let req = format!(
                "POST /clear_logs HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QB-Token: {}\r\n\r\n",
                token
            );
            cli.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            cli.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"));
            assert!(engine.status_snapshot().logs.is_empty());
        }

        engine.stop();
    }

    fn build_synthetic_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut ext = Vec::new();
        let list_len = (3 + name.len()) as u16;
        let ext_len = (2 + 3 + name.len()) as u16;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }
}
