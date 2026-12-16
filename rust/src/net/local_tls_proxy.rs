use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use tokio::net::TcpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use super::evo_engine::{parse_evo_code, transform_client_hello_chunks, StrategyGenome};
use super::quic_core::transform_client_hello_split;
use super::relay_client::{pipe_full_duplex_with_stall_break, read_tls_client_hello_and_sni};
use super::types::{safe_log, PortExclusions, LOCAL_TLS_PROXY_PORT};

#[derive(Clone, Debug)]
pub struct TrackedTlsProxyIps {
    inner: Arc<Mutex<TrackedIpsInner>>,
}

#[derive(Debug)]
struct TrackedIpsInner {
    map: HashMap<String, (String, Instant)>,
    generation: u64,
}

impl Default for TrackedTlsProxyIps {
    fn default() -> Self {
        Self::new()
    }
}

impl TrackedTlsProxyIps {
    pub const MAX_IPS: usize = 128;
    pub const TTL_S: f64 = 1800.0;

    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TrackedIpsInner {
                map: HashMap::new(),
                generation: 0,
            })),
        }
    }

    pub fn insert(&self, dst_ip: &str, reason: &str) -> bool {
        let Ok(ip) = dst_ip.trim().parse::<Ipv4Addr>() else {
            return false;
        };
        if ip.is_loopback() || ip.is_unspecified() {
            return false;
        }
        let key = ip.to_string();
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        if let Some(entry) = g.map.get_mut(&key) {
            entry.1 = now;
            return false;
        }
        if g.map.len() >= Self::MAX_IPS {
            if let Some(oldest_k) = g
                .map
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
            {
                g.map.remove(&oldest_k);
            }
        }
        g.map.insert(key, (reason.to_string(), now));
        g.generation += 1;
        true
    }

    pub fn contains(&self, dst_ip: &str) -> bool {
        let g = self.inner.lock().unwrap();
        g.map.contains_key(dst_ip)
    }

    pub fn touch(&self, dst_ip: &str) {
        let mut g = self.inner.lock().unwrap();
        if let Some(entry) = g.map.get_mut(dst_ip) {
            entry.1 = Instant::now();
        }
    }

    pub fn snapshot(&self) -> (u64, Vec<String>) {
        let g = self.inner.lock().unwrap();
        let ips: Vec<String> = g.map.keys().cloned().collect();
        (g.generation, ips)
    }

    pub fn cleanup(&self) -> bool {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        let before = g.map.len();
        g.map
            .retain(|_, (_, ts)| now.duration_since(*ts).as_secs_f64() < Self::TTL_S);
        if g.map.len() != before {
            g.generation += 1;
            true
        } else {
            false
        }
    }
}

pub fn ensure_tls_proxy_firewall_rule(port: u16) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let rule_name = "QuicBraslet-LocalTlsProxy";
        let chk = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                &format!("name={}", rule_name),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let exists = chk.map(|o| o.status.success()).unwrap_or(false);
        if !exists {
            let _ = std::process::Command::new("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={}", rule_name),
                    "dir=in",
                    "action=allow",
                    "protocol=TCP",
                    &format!("localport={}", port),
                    "profile=any",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = port;
    }
}

pub struct LocalTlsProxy {
    pub port: u16,
    exclusions: PortExclusions,
    orig_port_map: Arc<Mutex<HashMap<(String, u16), u16>>>,
    evo_recipes: Arc<Mutex<HashMap<String, String>>>,
    on_stall_rotate: Option<Arc<dyn Fn(&str, usize) + Send + Sync>>,
    log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,

    running: Arc<AtomicBool>,
    stop_tx: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>>,
    server_thread: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    domain_fail_counts: Arc<Mutex<HashMap<String, usize>>>,
    seen_hosts: Arc<Mutex<HashSet<String>>>,

    pub total_conns: Arc<AtomicU64>,
    pub stall_breaks: Arc<AtomicU64>,
}

impl LocalTlsProxy {
    pub fn new(
        port: u16,
        exclusions: PortExclusions,
        orig_port_map: Arc<Mutex<HashMap<(String, u16), u16>>>,
        evo_recipes: Arc<Mutex<HashMap<String, String>>>,
        on_stall_rotate: Option<Arc<dyn Fn(&str, usize) + Send + Sync>>,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            port: if port == 0 { LOCAL_TLS_PROXY_PORT } else { port },
            exclusions,
            orig_port_map,
            evo_recipes,
            on_stall_rotate,
            log_cb,
            running: Arc::new(AtomicBool::new(false)),
            stop_tx: Arc::new(Mutex::new(None)),
            server_thread: Arc::new(Mutex::new(None)),
            domain_fail_counts: Arc::new(Mutex::new(HashMap::new())),
            seen_hosts: Arc::new(Mutex::new(HashSet::new())),
            total_conns: Arc::new(AtomicU64::new(0)),
            stall_breaks: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        ensure_tls_proxy_firewall_rule(self.port);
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
            .name("local-tls-proxy".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .expect("local tls proxy runtime");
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
                                        tokio::spawn(async move {
                                            me2.handle_client(cli, peer).await;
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
            .map_err(|e| format!("spawn local tls proxy failed: {}", e))?;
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

    fn select_split_payload(&self, sni: &str, raw_ch: &[u8]) -> (Vec<Vec<u8>>, &'static str) {
        let fails = self
            .domain_fail_counts
            .lock()
            .unwrap()
            .get(sni)
            .copied()
            .unwrap_or(0);

        if fails == 0 {
            if let Some(g) = self.lookup_evo_recipe(sni) {
                if g.split_mode != "plain" {
                    return (
                        transform_client_hello_chunks(raw_ch, sni, &g),
                        "EVO_RECIPE",
                    );
                }
            }
            return (
                vec![transform_client_hello_split(raw_ch, 0x0300, 0x0304, true)],
                "SPLIT_0300_0304",
            );
        }
        if fails == 1 {
            return (
                vec![transform_client_hello_split(raw_ch, 0x0300, 0x0300, true)],
                "SPLIT_0300_0300",
            );
        }
        let shred = StrategyGenome {
            ver1: 0x0300,
            ver2: 0x0304,
            split_mode: "tls_shred2".to_string(),
            cut_mode: "sni_mid".to_string(),
            delay_ms: 0,
            extra: "none".to_string(),
        };
        (transform_client_hello_chunks(raw_ch, sni, &shred), "TLS_SHRED2")
    }

    fn lookup_evo_recipe(&self, host: &str) -> Option<StrategyGenome> {
        let recipes = self.evo_recipes.lock().unwrap();
        let h = host.to_ascii_lowercase();
        let fam = if h.contains("instagram") || h.contains("fbcdn") || h.contains("facebook") {
            "meta"
        } else if h.contains("discord") {
            "discord"
        } else if h.contains("rutracker") || h.contains("cloudflare") {
            "ech"
        } else {
            "youtube"
        };
        for (k, v) in recipes.iter() {
            if k == fam || k.ends_with(&format!(":{}", fam)) {
                if let Ok(g) = parse_evo_code(v) {
                    return Some(g);
                }
            }
        }
        None
    }

    async fn connect_upstream_excluded(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> Result<(TcpStream, super::types::PortGuard), String> {
        let sock = TcpSocket::new_v4().map_err(|e| e.to_string())?;
        sock.bind("0.0.0.0:0".parse::<SocketAddr>().unwrap())
            .map_err(|e| e.to_string())?;
        let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let guard = self.exclusions.guard_tcp(local_port);
        let target = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
        let stream = tokio::time::timeout(Duration::from_secs(5), sock.connect(target))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|e| e.to_string())?;
        stream.set_nodelay(true).ok();
        Ok((stream, guard))
    }

    async fn handle_client(self: Arc<Self>, mut cli: TcpStream, peer: SocketAddr) {
        cli.set_nodelay(true).ok();
        let IpAddr::V4(dst_ip) = peer.ip() else {
            return;
        };
        let dst_ip_str = dst_ip.to_string();
        let orig_dst_port = {
            let map = self.orig_port_map.lock().unwrap();
            map.get(&(dst_ip_str.clone(), peer.port()))
                .copied()
                .unwrap_or(443)
        };

        let (raw_ch, sni_opt) = read_tls_client_hello_and_sni(&mut cli).await;
        if raw_ch.is_empty() {
            return;
        }
        let sni = sni_opt.unwrap_or_else(|| dst_ip_str.clone());

        let Ok((mut up, _guard)) = self.connect_upstream_excluded(dst_ip, orig_dst_port).await else {
            return;
        };
        self.total_conns.fetch_add(1, Ordering::Relaxed);

        let (chunks, strat_lbl) = self.select_split_payload(&sni, &raw_ch);
        {
            let mut seen = self.seen_hosts.lock().unwrap();
            if seen.len() < 2048 && seen.insert(format!("{}:{}", sni, strat_lbl)) {
                safe_log(
                    &format!(
                        "[TLS-ПРОКСИ] {}:{} ({}) -> {}",
                        sni, orig_dst_port, dst_ip_str, strat_lbl
                    ),
                    self.log_cb.as_ref(),
                );
            }
        }
        for ch in chunks {
            if up.write_all(&ch).await.is_err() {
                return;
            }
        }

        self.pipe_with_stall_break(cli, up, &sni).await;
    }

    async fn pipe_with_stall_break(&self, cli: TcpStream, up: TcpStream, sni: &str) {
        let fail_map = self.domain_fail_counts.clone();
        let sni_ok = sni.to_string();
        let on_healthy: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            fail_map.lock().unwrap().remove(&sni_ok);
        });
        if let Some(stalled_bytes) =
            pipe_full_duplex_with_stall_break(cli, up, None, None, Some(on_healthy)).await
        {
            self.stall_breaks.fetch_add(1, Ordering::Relaxed);
            let fails = {
                let mut map = self.domain_fail_counts.lock().unwrap();
                if map.len() >= 1024 {
                    map.clear();
                }
                let c = map.entry(sni.to_string()).or_insert(0);
                *c += 1;
                *c
            };
            safe_log(
                &format!(
                    "[STALLBREAK] {} завис на {} Б после ServerHello -> RST (ротация #{})",
                    sni, stalled_bytes, fails
                ),
                self.log_cb.as_ref(),
            );
            if let Some(ref cb) = self.on_stall_rotate {
                cb(sni, fails);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracked_tls_proxy_ips_bound_and_gen() {
        let tracked = TrackedTlsProxyIps::new();
        assert_eq!(tracked.snapshot().0, 0);
        assert!(tracked.insert("172.67.182.196", "ech"));
        assert!(!tracked.insert("172.67.182.196", "ech")); // duplicate doesn't bump gen
        assert!(!tracked.insert("127.0.0.1", "loopback")); // rejects loopback
        let (gen, ips) = tracked.snapshot();
        assert_eq!(gen, 1);
        assert_eq!(ips, vec!["172.67.182.196".to_string()]);

        for i in 0..70u8 {
            tracked.insert(&format!("8.8.{}.1", i), "test");
        }
        let (_, ips_after) = tracked.snapshot();
        assert!(ips_after.len() <= TrackedTlsProxyIps::MAX_IPS);
    }

    #[test]
    fn test_local_tls_proxy_split_0300_0304_and_stall_rotation() {
        use crate::net::quic_core::build_tls13_client_hello;

        let recipes = Arc::new(Mutex::new(HashMap::new()));
        let proxy = LocalTlsProxy::new(
            0,
            PortExclusions::new(),
            Arc::new(Mutex::new(HashMap::new())),
            recipes.clone(),
            None,
            None,
        );
        let (ch, _, _) = build_tls13_client_hello("www.instagram.com", false, b"", true);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ch);

        // Fail 0 -> SPLIT_0300_0304
        let (chunks0, lbl0) = proxy.select_split_payload("www.instagram.com", &rec);
        assert_eq!(lbl0, "SPLIT_0300_0304");
        assert_eq!(chunks0.len(), 1);
        assert_eq!(&chunks0[0][0..3], &[0x16, 0x03, 0x00]);

        // Fail 1 -> SPLIT_0300_0300
        proxy.domain_fail_counts.lock().unwrap().insert("www.instagram.com".into(), 1);
        let (chunks1, lbl1) = proxy.select_split_payload("www.instagram.com", &rec);
        assert_eq!(lbl1, "SPLIT_0300_0300");
        assert_eq!(&chunks1[0][0..3], &[0x16, 0x03, 0x00]);

        // Fail 2 -> TLS_SHRED2
        proxy.domain_fail_counts.lock().unwrap().insert("www.instagram.com".into(), 2);
        let (_chunks2, lbl2) = proxy.select_split_payload("www.instagram.com", &rec);
        assert_eq!(lbl2, "TLS_SHRED2");

        // Evo recipe override when fails == 0
        proxy.domain_fail_counts.lock().unwrap().remove("www.instagram.com");
        recipes.lock().unwrap().insert(
            "meta".to_string(),
            "evo1:0300/0304:tls_shred2:sni_mid:0ms:none".to_string(),
        );
        let (_chunks_evo, lbl_evo) = proxy.select_split_payload("www.instagram.com", &rec);
        assert_eq!(lbl_evo, "EVO_RECIPE");
    }

    #[test]
    fn test_local_tls_proxy_start_stop_rebind() {
        let free_port = {
            let l = StdTcpListener::bind("0.0.0.0:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let proxy = LocalTlsProxy::new(
            free_port,
            PortExclusions::new(),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            None,
            None,
        );
        proxy.start().unwrap();
        let cli = std::net::TcpStream::connect(("127.0.0.1", free_port)).unwrap();
        drop(cli);

        let t0 = Instant::now();
        proxy.stop();
        assert!(t0.elapsed() < Duration::from_secs(2));

        let rebound = StdTcpListener::bind(("0.0.0.0", free_port));
        assert!(rebound.is_ok(), "LocalTlsProxy port was not released on stop()");
    }
}
