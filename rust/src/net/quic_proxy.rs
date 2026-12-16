use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::dns_ignition::{DnsIgnitionClient, DnsIgnitionFlow};
use super::quic_core::{
    extract_crypto_from_quic_initial, extract_dcid_from_quic_initial, extract_scid_from_quic_initial,
    extract_sni_from_reasm, is_quic_initial_packet, StreamReassembler,
};
use super::relay_client::TokenRelayClient;
use super::types::{
    domain_matches, is_cf_geo_sticky_exempt, lookup_anycast_rehome, safe_log, PortExclusions,
    PortGuard, GEO_FORCE_RELAY_ONLY_SUFFIXES, GEO_POST_HEADER_SUFFIXES, GOOGLE_ANYCAST_SUFFIXES,
};

#[derive(Default, Clone, Debug)]
pub struct FlowStats {
    pub relay_tx: u64,
    pub relay_rx: u64,
    pub direct_tx: u64,
    pub direct_rx: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowStage {
    Ignition,
    Direct,
    RelayOnly,
}

pub fn extract_ggc_cluster_key(host: &str) -> Option<String> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    let sub = if let Some(s) = h.strip_suffix(".googlevideo.com") {
        s
    } else if let Some(s) = h.strip_suffix(".xn--ngstr-lra8j.com") {
        s
    } else {
        return None;
    };
    let idx = sub.find("---sn-")?;
    let parts: Vec<&str> = sub[idx + 3..].split('-').collect();
    if parts.len() < 2 || parts[0] != "sn" || parts[1].len() < 4 {
        return None;
    }
    Some(format!("ggc:{}-{}", parts[0], parts[1]))
}

#[cfg(windows)]
pub fn disable_udp_connreset(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::SOCKET;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: SOCKET,
            dwIoControlCode: u32,
            lpvInBuffer: *const core::ffi::c_void,
            cbInBuffer: u32,
            lpvOutBuffer: *mut core::ffi::c_void,
            cbOutBuffer: u32,
            lpcbBytesReturned: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
            lpCompletionRoutine: *const core::ffi::c_void,
        ) -> i32;
    }
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            sock.as_raw_socket() as SOCKET,
            SIO_UDP_CONNRESET,
            &enable as *const u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

#[cfg(not(windows))]
pub fn disable_udp_connreset(_sock: &UdpSocket) {}

pub fn detect_physical_interface() -> (String, u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = "Get-NetIPInterface -AddressFamily IPv4 | \
            Where-Object {$_.ConnectionState -eq 'Connected' -and \
            $_.InterfaceAlias -notmatch 'happ|xray|Tailscale|Radmin|Loopback|vEthernet|WireGuard|Wintun|TUN'} | \
            Sort-Object InterfaceMetric | Select-Object -First 1 | ForEach-Object { \
            $idx=$_.InterfaceIndex; \
            $ip=(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $idx | Select-Object -First 1).IPAddress; \
            Write-Output \"$ip $idx\" }";
        if let Ok(out) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = txt.split_whitespace().collect();
            if parts.len() == 2 {
                if let (Ok(_), Ok(idx)) = (parts[0].parse::<Ipv4Addr>(), parts[1].parse::<u32>()) {
                    return (parts[0].to_string(), idx);
                }
            }
        }
    }
    (String::new(), 0)
}

pub fn create_bound_udp_socket(
    bind_ip: &str,
    bind_if_index: u32,
    exclusions: Option<&PortExclusions>,
) -> Result<(UdpSocket, Option<PortGuard>), String> {
    let addr = if !bind_ip.is_empty() {
        format!("{}:0", bind_ip)
    } else {
        "0.0.0.0:0".to_string()
    };
    let sock = UdpSocket::bind(&addr).map_err(|e| e.to_string())?;
    disable_udp_connreset(&sock);
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let guard = exclusions.map(|ex| ex.guard_udp(local_port));

    #[cfg(windows)]
    if bind_if_index != 0 {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, SOCKET};
        const IP_UNICAST_IF: i32 = 31;
        let idx_be = bind_if_index.to_be_bytes();
        unsafe {
            let _ = setsockopt(
                sock.as_raw_socket() as SOCKET,
                IPPROTO_IP,
                IP_UNICAST_IF,
                idx_be.as_ptr(),
                4,
            );
        }
    }

    Ok((sock, guard))
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub struct QuicFlowKey {
    pub listen_ip: String,
    pub client_addr: SocketAddr,
}

pub struct QuicFlow {
    pub fid: String,
    pub client_addr: SocketAddr,
    pub sni: String,
    pub target_ip: String,
    pub target_port: u16,
    pub relay: Option<Arc<TokenRelayClient>>,
    pub dns_flow: Option<Arc<Mutex<DnsIgnitionFlow>>>,
    pub using_dns_ignition: bool,
    pub client_scid: Vec<u8>,
    pub initial_dcid: Vec<u8>,
    pub post_header_mode: bool,
    pub ping_pong_enabled: bool,
    pub direct_sock: Option<Arc<UdpSocket>>,
    pub direct_guard: Option<PortGuard>,
    pub stage: FlowStage,
    pub created_at: Instant,
    pub last_activity: Instant,
    pub last_client_long_at: Instant,
    pub server_short_seen: u64,
    pub server_short_bytes_phase: u64,
    pub client_short_seen: u64,
    pub switched_at: Option<Instant>,
    pub direct_rx_at_switch: u64,
    pub direct_tx_since_rx_at: Option<Instant>,
    pub direct_tx_since_rx_count: u64,
    pub direct_validated: bool,
    pub ping_pong_count: u64,
    pub relay_closed: bool,
    pub local_sock: Arc<UdpSocket>,
    pub flow_key: QuicFlowKey,
    pub stats: FlowStats,
}

pub struct QuicBoosterProxy {
    pub listen_ip: String,
    pub listen_port: u16,
    pub bind_ip: String,
    pub bind_if_index: u32,
    pub switch_delay_s: f64,
    pub public_quic_only: bool,
    pub dns_ignition_enabled: bool,
    pub cf_geo_sticky_enabled: bool,
    exclusions: Option<PortExclusions>,
    log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
    on_domain_incompatible: Option<Arc<dyn Fn(&str) + Send + Sync>>,

    listen_socks: Arc<Mutex<HashMap<String, Arc<UdpSocket>>>>,
    flows: Arc<Mutex<HashMap<QuicFlowKey, Arc<Mutex<QuicFlow>>>>>,
    pending: Arc<Mutex<HashMap<QuicFlowKey, (Vec<Vec<u8>>, StreamReassembler, Instant)>>>,
    dns_cache: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    incompatible_domains: Arc<Mutex<HashMap<String, Instant>>>,
    next_fid: AtomicU64,
    running: Arc<AtomicBool>,
    listener_threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,

    pub relay_eu: Mutex<Option<Arc<TokenRelayClient>>>,
    pub relay_msk: Mutex<Option<Arc<TokenRelayClient>>>,
    pub dns_client: Arc<DnsIgnitionClient>,

    pub relay_tx_total: AtomicU64,
    pub relay_rx_total: AtomicU64,
    pub direct_tx_total: AtomicU64,
    pub direct_rx_total: AtomicU64,
    pub total_flows_created: AtomicU64,
    pub total_switched_direct: AtomicU64,
    pub total_fallbacks: AtomicU64,
    pub total_resets_intercepted: AtomicU64,
    pub dns_ignition_used: AtomicU64,
    ggc_direct_validated: AtomicU64,
    ggc_quic_fails: AtomicU64,
}

impl QuicBoosterProxy {
    pub const INCOMPATIBLE_TTL_S: f64 = 600.0;
    pub const NEGATIVE_DNS_TTL_S: f64 = 15.0;

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listen_ip: &str,
        listen_port: u16,
        bind_ip: &str,
        bind_if_index: u32,
        switch_delay_ms: u64,
        public_quic_only: bool,
        dns_ignition_enabled: bool,
        cf_geo_sticky_enabled: bool,
        exclusions: Option<PortExclusions>,
        log_cb: Option<Arc<dyn Fn(String) + Send + Sync>>,
        on_domain_incompatible: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Result<Arc<Self>, String> {
        let (b_ip, b_idx) = if bind_ip.is_empty() && bind_if_index == 0 {
            detect_physical_interface()
        } else {
            (bind_ip.to_string(), bind_if_index)
        };

        let sock = UdpSocket::bind(format!("{}:{}", listen_ip, listen_port))
            .map_err(|e| format!("QUIC UDP bind {}:{} failed: {}", listen_ip, listen_port, e))?;
        disable_udp_connreset(&sock);
        let actual_port = sock.local_addr().map(|a| a.port()).unwrap_or(listen_port);
        sock.set_read_timeout(Some(Duration::from_millis(50))).ok();
        let sock_arc = Arc::new(sock);

        let mut map = HashMap::new();
        map.insert(listen_ip.to_string(), sock_arc);

        let dns_client = Arc::new(DnsIgnitionClient::new(exclusions.clone()));

        Ok(Arc::new(Self {
            listen_ip: listen_ip.to_string(),
            listen_port: actual_port,
            bind_ip: b_ip,
            bind_if_index: b_idx,
            switch_delay_s: (switch_delay_ms as f64) / 1000.0,
            public_quic_only,
            dns_ignition_enabled,
            cf_geo_sticky_enabled,
            exclusions,
            log_cb,
            on_domain_incompatible,
            listen_socks: Arc::new(Mutex::new(map)),
            flows: Arc::new(Mutex::new(HashMap::new())),
            pending: Arc::new(Mutex::new(HashMap::new())),
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            incompatible_domains: Arc::new(Mutex::new(HashMap::new())),
            next_fid: AtomicU64::new(1),
            running: Arc::new(AtomicBool::new(false)),
            listener_threads: Arc::new(Mutex::new(Vec::new())),
            relay_eu: Mutex::new(None),
            relay_msk: Mutex::new(None),
            dns_client,
            relay_tx_total: AtomicU64::new(0),
            relay_rx_total: AtomicU64::new(0),
            direct_tx_total: AtomicU64::new(0),
            direct_rx_total: AtomicU64::new(0),
            total_flows_created: AtomicU64::new(0),
            total_switched_direct: AtomicU64::new(0),
            total_fallbacks: AtomicU64::new(0),
            total_resets_intercepted: AtomicU64::new(0),
            dns_ignition_used: AtomicU64::new(0),
            ggc_direct_validated: AtomicU64::new(0),
            ggc_quic_fails: AtomicU64::new(0),
        }))
    }

    pub fn is_domain_incompatible(&self, sni: &str) -> bool {
        let h = sni.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.');
        let now = Instant::now();
        let mut map = self.incompatible_domains.lock().unwrap();
        if let Some(&ts) = map.get(h) {
            if now.duration_since(ts).as_secs_f64() < Self::INCOMPATIBLE_TTL_S {
                return true;
            }
            map.remove(h);
        }
        if let Some(ck) = extract_ggc_cluster_key(h) {
            if let Some(&ts) = map.get(&ck) {
                if now.duration_since(ts).as_secs_f64() < Self::INCOMPATIBLE_TTL_S {
                    return true;
                }
                map.remove(&ck);
            }
        }
        if h.ends_with(".googlevideo.com") || h.ends_with(".xn--ngstr-lra8j.com") {
            if let Some(&ts) = map.get("*.googlevideo.com") {
                if now.duration_since(ts).as_secs_f64() < Self::INCOMPATIBLE_TTL_S {
                    return true;
                }
                map.remove("*.googlevideo.com");
            }
        }
        false
    }

    pub fn mark_domain_incompatible(&self, sni: &str, mark_cluster: bool) {
        let h = sni.trim().to_ascii_lowercase();
        let h = h.trim_end_matches('.').to_string();
        if h.is_empty() {
            return;
        }
        let now = Instant::now();
        let ck = if mark_cluster {
            extract_ggc_cluster_key(&h)
        } else {
            None
        };
        {
            let mut map = self.incompatible_domains.lock().unwrap();
            if map.len() >= 512 {
                map.clear();
            }
            map.insert(h.clone(), now);
            if let Some(ref c) = ck {
                map.insert(c.clone(), now);
            }
        }
        if let Some(ref cb) = self.on_domain_incompatible {
            cb(&h);
            if let Some(ref c) = ck {
                cb(c);
            }
        }
    }

    pub fn select_target_ip(
        &self,
        sni: &str,
        relay: Option<&Arc<TokenRelayClient>>,
    ) -> Option<String> {
        // Module 3: Check ANYCAST_REHOME_MAP BEFORE _resolve(sni)!
        if let Some(pool) = lookup_anycast_rehome(sni) {
            if let Some(&ip) = pool.first() {
                return Some(ip.to_string());
            }
        }
        if let Some(rel) = relay {
            if let Some(ip) = self.resolve_via_relay(sni, rel) {
                return Some(ip);
            }
        }
        if self.dns_ignition_enabled {
            return self.dns_client.resolve_host(sni);
        }
        None
    }

    fn resolve_via_relay(&self, host: &str, relay: &Arc<TokenRelayClient>) -> Option<String> {
        let cache_key = format!("{}:{}", relay.name, host);
        {
            let cache = self.dns_cache.lock().unwrap();
            if let Some((ip, ts)) = cache.get(&cache_key) {
                let age = ts.elapsed().as_secs_f64();
                if !ip.is_empty() && age < 300.0 {
                    return Some(ip.clone());
                }
                if ip.is_empty() && age < Self::NEGATIVE_DNS_TTL_S {
                    return None;
                }
            }
        }
        let was_conn = relay.is_connected();
        if let Some(ip) = relay.resolve_host(host, Duration::from_millis(1500)) {
            if !ip.starts_with("127.") && ip != "0.0.0.0" {
                let mut cache = self.dns_cache.lock().unwrap();
                if cache.len() >= 1024 {
                    cache.clear();
                }
                cache.insert(cache_key, (ip.clone(), Instant::now()));
                return Some(ip);
            }
        }
        if was_conn && relay.is_connected() {
            let mut cache = self.dns_cache.lock().unwrap();
            if cache.len() >= 1024 {
                cache.clear();
            }
            cache.insert(cache_key, (String::new(), Instant::now()));
        }
        None
    }

    pub fn start_with_relays(
        self: &Arc<Self>,
        relay_eu: Option<Arc<TokenRelayClient>>,
        relay_msk: Option<Arc<TokenRelayClient>>,
    ) {
        *self.relay_eu.lock().unwrap() = relay_eu;
        *self.relay_msk.lock().unwrap() = relay_msk;
        self.running.store(true, Ordering::Relaxed);

        let primary_sock = {
            let map = self.listen_socks.lock().unwrap();
            map.get(&self.listen_ip).cloned()
        };
        if let Some(s) = primary_sock {
            let me = self.clone();
            let lip = self.listen_ip.clone();
            if let Ok(jh) = std::thread::Builder::new()
                .name("quic-udp-primary".to_string())
                .spawn(move || me.recv_socket_loop(s, lip))
            {
                self.listener_threads.lock().unwrap().push(jh);
            }
        }

        let me_m = self.clone();
        if let Ok(jh) = std::thread::Builder::new()
            .name("quic-maint".to_string())
            .spawn(move || me_m.maintenance_loop())
        {
            self.listener_threads.lock().unwrap().push(jh);
        }
    }

    pub fn ensure_listen_ip(self: &Arc<Self>, ip: &str) -> bool {
        if ip.is_empty() {
            return false;
        }
        let sock_arc = {
            let mut map = self.listen_socks.lock().unwrap();
            if map.contains_key(ip) {
                return true;
            }
            if map.len() >= 384 {
                return false;
            }
            let Ok(s) = UdpSocket::bind(format!("{}:{}", ip, self.listen_port)) else {
                return false;
            };
            disable_udp_connreset(&s);
            s.set_read_timeout(Some(Duration::from_millis(50))).ok();
            let arc = Arc::new(s);
            map.insert(ip.to_string(), arc.clone());
            arc
        };
        if self.running.load(Ordering::Relaxed) {
            let me = self.clone();
            let lip = ip.to_string();
            if let Ok(jh) = std::thread::Builder::new()
                .name(format!("quic-udp-{}", lip))
                .spawn(move || me.recv_socket_loop(sock_arc, lip))
            {
                self.listener_threads.lock().unwrap().push(jh);
            }
        }
        true
    }

    fn recv_socket_loop(self: Arc<Self>, sock: Arc<UdpSocket>, listen_ip: String) {
        let mut buf = [0u8; 65535];
        while self.running.load(Ordering::Relaxed) {
            match sock.recv_from(&mut buf) {
                Ok((n, cli_addr)) => {
                    self.handle_client_packet(cli_addr, &buf[..n], &sock, &listen_ip);
                }
                Err(e) => {
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                    if !self.running.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        let flows: Vec<Arc<Mutex<QuicFlow>>> = {
            let mut map = self.flows.lock().unwrap();
            let vals: Vec<_> = map.values().cloned().collect();
            map.clear();
            vals
        };
        for fl in flows {
            self.close_flow_resources(&fl);
        }
        self.pending.lock().unwrap().clear();
        self.listen_socks.lock().unwrap().clear();
        let threads: Vec<std::thread::JoinHandle<()>> = {
            let mut g = self.listener_threads.lock().unwrap();
            std::mem::take(&mut *g)
        };
        let cur_id = std::thread::current().id();
        for jh in threads {
            if jh.thread().id() != cur_id {
                let _ = jh.join();
            }
        }
    }

    fn close_flow_resources(&self, flow_arc: &Arc<Mutex<QuicFlow>>) {
        let (rel, fid, dns_fl, should_close_rel) = {
            let mut fl = flow_arc.lock().unwrap();
            let sc = !fl.relay_closed;
            fl.relay_closed = true;
            fl.direct_sock = None;
            fl.direct_guard = None;
            (fl.relay.clone(), fl.fid.clone(), fl.dns_flow.clone(), sc)
        };
        if should_close_rel {
            if let Some(r) = rel {
                r.close_flow(&fid);
            }
            if let Some(df) = dns_fl {
                if let Ok(mut g) = df.lock() {
                    g.close_via_dns();
                }
            }
        }
    }

    fn choose_relay(&self, sni: &str) -> Option<Arc<TokenRelayClient>> {
        if let Some(ref msk) = *self.relay_msk.lock().unwrap() {
            if msk.is_connected()
                && domain_matches(sni, GOOGLE_ANYCAST_SUFFIXES)
                && !sni.contains("googlevideo.com")
            {
                return Some(msk.clone());
            }
        }
        self.relay_eu.lock().unwrap().clone()
    }

    fn handle_client_packet(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        data: &[u8],
        local_sock: &Arc<UdpSocket>,
        listen_ip: &str,
    ) {
        let now = Instant::now();
        let is_long = !data.is_empty() && (data[0] & 0x80) != 0;
        let flow_key = QuicFlowKey {
            listen_ip: listen_ip.to_string(),
            client_addr,
        };

        let mut flow_opt = self.flows.lock().unwrap().get(&flow_key).cloned();

        if let Some(ref fl_arc) = flow_opt {
            if is_quic_initial_packet(data) {
                let new_dcid = extract_dcid_from_quic_initial(data);
                let new_scid = extract_scid_from_quic_initial(data);
                let should_reset = {
                    let fl = fl_arc.lock().unwrap();
                    let scid_changed = !new_scid.is_empty()
                        && !fl.client_scid.is_empty()
                        && new_scid != fl.client_scid;
                    let dcid_changed = !new_dcid.is_empty()
                        && !fl.initial_dcid.is_empty()
                        && new_dcid != fl.initial_dcid;
                    dcid_changed
                        && (scid_changed || fl.client_scid.is_empty())
                        && !extract_crypto_from_quic_initial(data).is_empty()
                };
                if should_reset {
                    let old = self.flows.lock().unwrap().remove(&flow_key);
                    if let Some(old_arc) = old {
                        self.close_flow_resources(&old_arc);
                    }
                    flow_opt = None;
                }
            }
        }

        let flow_arc = match flow_opt {
            Some(f) => f,
            None => {
                let (buffered, sni) = {
                    let mut pend = self.pending.lock().unwrap();
                    if pend.len() > 512 && !pend.contains_key(&flow_key) {
                        if let Some(k) = pend.keys().next().cloned() {
                            pend.remove(&k);
                        }
                    }
                    let entry = pend
                        .entry(flow_key.clone())
                        .or_insert_with(|| (Vec::new(), StreamReassembler::new(), now));
                    entry.0.push(data.to_vec());
                    for (off, cdata) in extract_crypto_from_quic_initial(data) {
                        entry.1.add(off, &cdata);
                    }
                    if let Some(sni) = extract_sni_from_reasm(&entry.1) {
                        let removed = pend.remove(&flow_key).unwrap();
                        (removed.0, sni)
                    } else {
                        if entry.0.len() > 10 {
                            pend.remove(&flow_key);
                        }
                        return;
                    }
                };

                let geo_exempt = is_cf_geo_sticky_exempt(&sni, self.cf_geo_sticky_enabled);
                let force_relay_only =
                    !geo_exempt && domain_matches(&sni, GEO_FORCE_RELAY_ONLY_SUFFIXES);
                let is_google_anycast_no_msk = self.relay_msk.lock().unwrap().is_none()
                    && domain_matches(&sni, GOOGLE_ANYCAST_SUFFIXES)
                    && !sni.contains("googlevideo.com");
                if self.is_domain_incompatible(&sni) || is_google_anycast_no_msk || force_relay_only
                {
                    return;
                }

                let relay = self.choose_relay(&sni);
                let relay_alive = relay.as_ref().map(|r| r.is_connected()).unwrap_or(false);
                let ip = self.select_target_ip(&sni, relay.as_ref());
                let Some(target_ip) = ip else {
                    if relay_alive {
                        self.mark_domain_incompatible(&sni, true);
                    }
                    safe_log(
                        &format!("[БРАСЛЕТ] Не удалось найти IP для {} -> перевод на локальный TCP", sni),
                        self.log_cb.as_ref(),
                    );
                    return;
                };

                let mut c_scid = Vec::new();
                let mut c_dcid = Vec::new();
                for bp in &buffered {
                    if c_scid.is_empty() {
                        c_scid = extract_scid_from_quic_initial(bp);
                    }
                    if c_dcid.is_empty() {
                        c_dcid = extract_dcid_from_quic_initial(bp);
                    }
                    if !c_scid.is_empty() && !c_dcid.is_empty() {
                        break;
                    }
                }

                let is_geo = sni.trim().to_ascii_lowercase().trim_end_matches('.')
                    != "redirector.googlevideo.com"
                    && domain_matches(&sni, GEO_POST_HEADER_SUFFIXES);

                let fid_num = self.next_fid.fetch_add(1, Ordering::Relaxed);
                let fid = format!("f{}", fid_num);
                self.total_flows_created.fetch_add(1, Ordering::Relaxed);

                let use_dns_ign = !relay_alive && self.dns_ignition_enabled;
                let dns_flow_opt = if use_dns_ign {
                    if let Ok(IpAddr::V4(v4)) = target_ip.parse::<IpAddr>() {
                        self.dns_client.open_flow(v4).map(|df| {
                            self.dns_ignition_used.fetch_add(1, Ordering::Relaxed);
                            Arc::new(Mutex::new(df))
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };

                if !relay_alive && dns_flow_opt.is_none() {
                    return;
                }

                let new_flow = Arc::new(Mutex::new(QuicFlow {
                    fid: fid.clone(),
                    client_addr,
                    sni: sni.clone(),
                    target_ip: target_ip.clone(),
                    target_port: 443,
                    relay: relay.clone(),
                    dns_flow: dns_flow_opt.clone(),
                    using_dns_ignition: dns_flow_opt.is_some(),
                    client_scid: c_scid,
                    initial_dcid: c_dcid,
                    post_header_mode: is_geo,
                    ping_pong_enabled: false,
                    direct_sock: None,
                    direct_guard: None,
                    stage: FlowStage::Ignition,
                    created_at: now,
                    last_activity: now,
                    last_client_long_at: now,
                    server_short_seen: 0,
                    server_short_bytes_phase: 0,
                    client_short_seen: 0,
                    switched_at: None,
                    direct_rx_at_switch: 0,
                    direct_tx_since_rx_at: None,
                    direct_tx_since_rx_count: 0,
                    direct_validated: false,
                    ping_pong_count: 0,
                    relay_closed: false,
                    local_sock: local_sock.clone(),
                    flow_key: flow_key.clone(),
                    stats: FlowStats::default(),
                }));

                let evicted = {
                    let mut map = self.flows.lock().unwrap();
                    let ev = if map.len() >= 512 {
                        map.keys().next().cloned().and_then(|k| map.remove(&k))
                    } else {
                        None
                    };
                    map.insert(flow_key.clone(), new_flow.clone());
                    ev
                };
                if let Some(ev) = evicted {
                    self.close_flow_resources(&ev);
                }

                if dns_flow_opt.is_some() {
                    safe_log(
                        &format!(
                            "[DNS-ЗАЖИГАНИЕ] {} {} ({}) через RFC 1035 TXT",
                            fid, sni, target_ip
                        ),
                        self.log_cb.as_ref(),
                    );
                } else if let Some(ref rel) = relay {
                    let me_cb = self.clone();
                    let fl_cb = new_flow.clone();
                    rel.open_flow(
                        &fid,
                        &target_ip,
                        443,
                        Arc::new(move |pkt| me_cb.on_relay_rx(&fl_cb, &pkt)),
                    );
                    let mode_tag = if is_geo { "VIDEO-DIRECT" } else { "POST-HS" };
                    safe_log(
                        &format!(
                            "[БРАСЛЕТ] {} {} ({}) через {} [{}]",
                            fid, sni, target_ip, rel.name, mode_tag
                        ),
                        self.log_cb.as_ref(),
                    );
                }

                for bp in buffered.iter().take(buffered.len().saturating_sub(1)) {
                    self.send_ignition_datagram(&new_flow, bp);
                }
                new_flow
            }
        };

        let mut should_switch = false;
        let mut send_via_direct: Option<Arc<UdpSocket>> = None;
        let mut target_sa: Option<SocketAddr> = None;

        {
            let mut fl = flow_arc.lock().unwrap();
            fl.last_activity = now;
            if is_long {
                fl.last_client_long_at = now;
            } else {
                fl.client_short_seen += 1;
            }

            if fl.stage == FlowStage::Ignition && !is_long {
                let elapsed_long = now.duration_since(fl.last_client_long_at).as_secs_f64();
                let ready = if fl.post_header_mode {
                    fl.server_short_bytes_phase >= 3200
                        || (fl.server_short_seen >= 1
                            && fl.client_short_seen >= 4
                            && elapsed_long >= 1.8)
                } else {
                    (fl.server_short_seen >= 1 && fl.client_short_seen >= 2)
                        || (fl.stats.relay_rx >= 2000 && elapsed_long >= self.switch_delay_s)
                };
                if ready {
                    should_switch = true;
                }
            }

            if !should_switch && fl.stage == FlowStage::Direct {
                if let Some(ref ds) = fl.direct_sock {
                    send_via_direct = Some(ds.clone());
                    if let Ok(ip) = fl.target_ip.parse::<IpAddr>() {
                        target_sa = Some(SocketAddr::new(ip, fl.target_port));
                    }
                    fl.stats.direct_tx += data.len() as u64;
                    if fl.direct_tx_since_rx_at.is_none() {
                        fl.direct_tx_since_rx_at = Some(now);
                    }
                    fl.direct_tx_since_rx_count += 1;
                }
            }
        }

        if should_switch {
            self.switch_to_direct(&flow_arc);
            let mut fl = flow_arc.lock().unwrap();
            if fl.stage == FlowStage::Direct {
                if let Some(ref ds) = fl.direct_sock {
                    send_via_direct = Some(ds.clone());
                    if let Ok(ip) = fl.target_ip.parse::<IpAddr>() {
                        target_sa = Some(SocketAddr::new(ip, fl.target_port));
                    }
                    fl.stats.direct_tx += data.len() as u64;
                    if fl.direct_tx_since_rx_at.is_none() {
                        fl.direct_tx_since_rx_at = Some(now);
                    }
                    fl.direct_tx_since_rx_count += 1;
                }
            }
        }

        if let (Some(ds), Some(sa)) = (send_via_direct, target_sa) {
            if ds.send_to(data, sa).is_ok() {
                self.direct_tx_total.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
        } else {
            self.send_ignition_datagram(&flow_arc, data);
        }
    }

    fn send_ignition_datagram(self: &Arc<Self>, flow_arc: &Arc<Mutex<QuicFlow>>, data: &[u8]) {
        let (rel, fid, dns_fl, relay_closed) = {
            let mut fl = flow_arc.lock().unwrap();
            if fl.relay_closed {
                return;
            }
            fl.stats.relay_tx += data.len() as u64;
            (fl.relay.clone(), fl.fid.clone(), fl.dns_flow.clone(), fl.relay_closed)
        };
        if relay_closed {
            return;
        }
        self.relay_tx_total.fetch_add(data.len() as u64, Ordering::Relaxed);

        if let Some(df) = dns_fl {
            let me = self.clone();
            let fl_c = flow_arc.clone();
            let d = data.to_vec();
            std::thread::spawn(move || {
                let replies = {
                    let mut g = df.lock().unwrap();
                    g.send_quic_datagram(&d)
                };
                for r in replies {
                    me.on_relay_rx(&fl_c, &r);
                }
            });
        } else if let Some(r) = rel {
            r.send(&fid, data);
        }
    }

    pub fn on_relay_rx(&self, flow_arc: &Arc<Mutex<QuicFlow>>, data: &[u8]) {
        let (lsock, caddr) = {
            let mut fl = flow_arc.lock().unwrap();
            fl.last_activity = Instant::now();
            if !data.is_empty() && (data[0] & 0x80) == 0 {
                fl.server_short_seen += 1;
                fl.server_short_bytes_phase += data.len() as u64;
            }
            fl.stats.relay_rx += data.len() as u64;
            (fl.local_sock.clone(), fl.client_addr)
        };
        self.relay_rx_total.fetch_add(data.len() as u64, Ordering::Relaxed);
        let _ = lsock.send_to(data, caddr);
    }

    fn switch_to_direct(self: &Arc<Self>, flow_arc: &Arc<Mutex<QuicFlow>>) {
        let (should_open, fid, sni, rel_kb, pp_cnt, dns_fl) = {
            let mut fl = flow_arc.lock().unwrap();
            if fl.stage != FlowStage::Ignition {
                return;
            }
            let need_sock = fl.direct_sock.is_none();
            fl.stage = FlowStage::Direct;
            fl.switched_at = Some(Instant::now());
            fl.direct_rx_at_switch = fl.stats.direct_rx;
            (
                need_sock,
                fl.fid.clone(),
                fl.sni.clone(),
                (fl.stats.relay_tx + fl.stats.relay_rx) as f64 / 1024.0,
                fl.ping_pong_count,
                fl.dns_flow.clone(),
            )
        };

        if let Some(df) = dns_fl {
            std::thread::spawn(move || {
                if let Ok(mut g) = df.lock() {
                    g.close_via_dns();
                }
            });
            flow_arc.lock().unwrap().relay_closed = true;
        }

        if should_open {
            if let Ok((ds, guard)) =
                create_bound_udp_socket(&self.bind_ip, self.bind_if_index, self.exclusions.as_ref())
            {
                ds.set_read_timeout(Some(Duration::from_millis(500))).ok();
                let ds_arc = Arc::new(ds);
                {
                    let mut fl = flow_arc.lock().unwrap();
                    fl.direct_sock = Some(ds_arc.clone());
                    fl.direct_guard = guard;
                }
                let me = self.clone();
                let fl_c = flow_arc.clone();
                std::thread::Builder::new()
                    .name(format!("direct-{}", fid))
                    .spawn(move || me.direct_rx_loop(fl_c, ds_arc))
                    .ok();
            }
        }

        if pp_cnt == 0 {
            self.total_switched_direct.fetch_add(1, Ordering::Relaxed);
            safe_log(
                &format!(
                    "[НАПРЯМУЮ] {} {} -> браслет {:.1} КБ, дальше прямой IP",
                    fid, sni, rel_kb
                ),
                self.log_cb.as_ref(),
            );
        }
    }

    fn direct_rx_loop(self: Arc<Self>, flow_arc: Arc<Mutex<QuicFlow>>, ds: Arc<UdpSocket>) {
        let mut buf = [0u8; 65535];
        while self.running.load(Ordering::Relaxed) {
            {
                let fl = flow_arc.lock().unwrap();
                if fl.stage == FlowStage::RelayOnly
                    || fl.direct_sock.as_ref().map(|s| Arc::ptr_eq(s, &ds)) != Some(true)
                {
                    break;
                }
            }
            match ds.recv_from(&mut buf) {
                Ok((n, _)) => {
                    let (lsock, caddr, close_rel_now) = {
                        let mut fl = flow_arc.lock().unwrap();
                        fl.last_activity = Instant::now();
                        fl.direct_tx_since_rx_at = None;
                        fl.direct_tx_since_rx_count = 0;
                        if !fl.direct_validated {
                            fl.direct_validated = true;
                            if fl.post_header_mode {
                                self.ggc_direct_validated.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        fl.stats.direct_rx += n as u64;
                        let cr = !fl.ping_pong_enabled
                            && !fl.relay_closed
                            && fl.stats.direct_rx >= 4096;
                        if cr {
                            fl.relay_closed = true;
                        }
                        (fl.local_sock.clone(), fl.client_addr, cr)
                    };
                    self.direct_rx_total.fetch_add(n as u64, Ordering::Relaxed);
                    if close_rel_now {
                        let (rel, fid) = {
                            let fl = flow_arc.lock().unwrap();
                            (fl.relay.clone(), fl.fid.clone())
                        };
                        if let Some(r) = rel {
                            r.close_flow(&fid);
                        }
                    }
                    if lsock.send_to(&buf[..n], caddr).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                    break;
                }
            }
        }
    }

    fn fallback_to_relay_only(&self, flow_arc: &Arc<Mutex<QuicFlow>>, reason: &str, mark_cluster: bool) {
        let (fid, sni, fkey, post_hdr) = {
            let mut fl = flow_arc.lock().unwrap();
            if fl.stage == FlowStage::RelayOnly {
                return;
            }
            fl.stage = FlowStage::RelayOnly;
            fl.ping_pong_enabled = false;
            (
                fl.fid.clone(),
                fl.sni.clone(),
                fl.flow_key.clone(),
                fl.post_header_mode,
            )
        };
        self.total_fallbacks.fetch_add(1, Ordering::Relaxed);
        self.mark_domain_incompatible(&sni, mark_cluster || post_hdr);
        if post_hdr && self.ggc_direct_validated.load(Ordering::Relaxed) == 0 {
            let fails = self.ggc_quic_fails.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= 2 {
                self.mark_domain_incompatible("*.googlevideo.com", false);
                if fails == 2 {
                    safe_log(
                        "[АВТООТКАТ->TCP] Сеть блокирует QUIC для видео -> мгновенный локальный TCP",
                        self.log_cb.as_ref(),
                    );
                }
            }
        }
        {
            let mut map = self.flows.lock().unwrap();
            if map.get(&fkey).map(|x| Arc::ptr_eq(x, flow_arc)) == Some(true) {
                map.remove(&fkey);
            }
        }
        self.close_flow_resources(flow_arc);
        safe_log(
            &format!("[АВТООТКАТ->TCP] {} {}: {}", fid, sni, reason),
            self.log_cb.as_ref(),
        );
    }

    fn maintenance_loop(self: Arc<Self>) {
        while self.running.load(Ordering::Relaxed) {
            for _ in 0..5 {
                if !self.running.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let now = Instant::now();
            {
                let mut pend = self.pending.lock().unwrap();
                pend.retain(|_, (_, _, ts)| now.duration_since(*ts).as_secs_f64() <= 5.0);
            }
            let flows: Vec<(QuicFlowKey, Arc<Mutex<QuicFlow>>)> = {
                let map = self.flows.lock().unwrap();
                map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            };
            for (key, fl_arc) in flows {
                let (
                    stage,
                    relay_rx,
                    created_at,
                    switched_at,
                    direct_rx,
                    direct_rx_sw,
                    d_tx_at,
                    d_tx_cnt,
                    last_act,
                    using_dns,
                    relay_alive,
                    target_ip,
                ) = {
                    let fl = fl_arc.lock().unwrap();
                    (
                        fl.stage,
                        fl.stats.relay_rx,
                        fl.created_at,
                        fl.switched_at,
                        fl.stats.direct_rx,
                        fl.direct_rx_at_switch,
                        fl.direct_tx_since_rx_at,
                        fl.direct_tx_since_rx_count,
                        fl.last_activity,
                        fl.using_dns_ignition,
                        fl.relay.as_ref().map(|r| r.is_connected()).unwrap_or(false),
                        fl.target_ip.clone(),
                    )
                };

                if stage == FlowStage::Ignition
                    && relay_rx == 0
                    && now.duration_since(created_at).as_secs_f64() >= 1.5
                {
                    // Only escalate to DNS-Ignition fallback when the EU relay itself is disconnected!
                    // When EU relay IS healthy and a local ISP GGC ignores EU UDP, immediately fall back
                    // to local TCP without blocking maintenance_loop on DNS TXT probes to the same EU host.
                    if !relay_alive && !using_dns && self.dns_ignition_enabled {
                        if let Ok(IpAddr::V4(v4)) = target_ip.parse::<IpAddr>() {
                            {
                                let mut fl = fl_arc.lock().unwrap();
                                fl.using_dns_ignition = true;
                                fl.created_at = Instant::now();
                            }
                            let me_dns = self.clone();
                            let fl_dns = fl_arc.clone();
                            std::thread::Builder::new()
                                .name("quic-dns-fallback".to_string())
                                .spawn(move || {
                                    if let Some(df) = me_dns.dns_client.open_flow(v4) {
                                        let mut fl = fl_dns.lock().unwrap();
                                        if fl.stage == FlowStage::Ignition && !fl.relay_closed {
                                            fl.dns_flow = Some(Arc::new(Mutex::new(df)));
                                            fl.created_at = Instant::now();
                                            me_dns.dns_ignition_used.fetch_add(1, Ordering::Relaxed);
                                            safe_log(
                                                &format!(
                                                    "[DNS-ЗАЖИГАНИЕ] {} переключён на DNS TXT fallback",
                                                    fl.sni
                                                ),
                                                me_dns.log_cb.as_ref(),
                                            );
                                        }
                                    }
                                })
                                .ok();
                            continue;
                        }
                    }
                    self.fallback_to_relay_only(
                        &fl_arc,
                        "таймаут зажигания 1.5с (узел недоступен через EU)",
                        true,
                    );
                    continue;
                }
                if stage == FlowStage::Ignition
                    && now.duration_since(created_at).as_secs_f64() >= 2.5
                {
                    self.fallback_to_relay_only(&fl_arc, "зависание зажигания 2.5с", true);
                    continue;
                }
                if stage == FlowStage::Direct {
                    if let Some(sw) = switched_at {
                        if now.duration_since(sw).as_secs_f64() >= 1.0 && direct_rx == direct_rx_sw
                        {
                            self.fallback_to_relay_only(&fl_arc, "таймаут прямого пути 1.0с", false);
                            continue;
                        }
                    }
                    if let Some(tx_at) = d_tx_at {
                        if d_tx_cnt >= 3 && now.duration_since(tx_at).as_secs_f64() >= 2.5 {
                            self.fallback_to_relay_only(
                                &fl_arc,
                                "зависание прямого пути 2.5с (NAT)",
                                false,
                            );
                            continue;
                        }
                    }
                }
                if now.duration_since(last_act).as_secs_f64() > 180.0 {
                    self.flows.lock().unwrap().remove(&key);
                    self.close_flow_resources(&fl_arc);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anycast_rehome_before_resolve() {
        let proxy = QuicBoosterProxy::new(
            "127.32.99.10",
            0,
            "127.0.0.1",
            0,
            220,
            false,
            false,
            true,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            proxy.select_target_ip("claude.ai", None).as_deref(),
            Some("104.18.32.47")
        );
        assert_eq!(
            proxy.select_target_ip("api.openai.com", None).as_deref(),
            Some("172.66.0.243")
        );
        assert_eq!(
            proxy.select_target_ip("auth.openai.com", None).as_deref(),
            Some("104.18.32.47")
        );
        assert_eq!(
            proxy.select_target_ip("platform.openai.com", None).as_deref(),
            Some("104.18.32.47")
        );
        assert!(proxy.select_target_ip("chatgpt.com", None).is_none());
    }

    #[test]
    fn test_ggc_cluster_key_and_multi_ip_reply() {
        assert_eq!(
            extract_ggc_cluster_key("rr1---sn-hxb54vo-304d.googlevideo.com").as_deref(),
            Some("ggc:sn-hxb54vo")
        );
        assert!(extract_ggc_cluster_key("www.youtube.com").is_none());

        let proxy = QuicBoosterProxy::new(
            "127.32.99.11",
            0,
            "127.0.0.1",
            0,
            220,
            false,
            false,
            true,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(proxy.ensure_listen_ip("127.32.99.12"));
        let cli_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli_udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let sock2 = proxy
            .listen_socks
            .lock()
            .unwrap()
            .get("127.32.99.12")
            .unwrap()
            .clone();
        let fl = Arc::new(Mutex::new(QuicFlow {
            fid: "f_multi".into(),
            client_addr: cli_udp.local_addr().unwrap(),
            sni: "x.com".into(),
            target_ip: "1.1.1.1".into(),
            target_port: 443,
            relay: None,
            dns_flow: None,
            using_dns_ignition: false,
            client_scid: vec![],
            initial_dcid: vec![],
            post_header_mode: false,
            ping_pong_enabled: false,
            direct_sock: None,
            direct_guard: None,
            stage: FlowStage::Ignition,
            created_at: Instant::now(),
            last_activity: Instant::now(),
            last_client_long_at: Instant::now(),
            server_short_seen: 0,
            server_short_bytes_phase: 0,
            client_short_seen: 0,
            switched_at: None,
            direct_rx_at_switch: 0,
            direct_tx_since_rx_at: None,
            direct_tx_since_rx_count: 0,
            direct_validated: false,
            ping_pong_count: 0,
            relay_closed: false,
            local_sock: sock2,
            flow_key: QuicFlowKey {
                listen_ip: "127.32.99.12".into(),
                client_addr: cli_udp.local_addr().unwrap(),
            },
            stats: FlowStats::default(),
        }));
        proxy.on_relay_rx(&fl, b"\x40hello-from-multi-ip");
        let mut buf = [0u8; 256];
        let (n, src) = cli_udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x40hello-from-multi-ip");
        assert_eq!(src.ip().to_string(), "127.32.99.12");
        assert_eq!(src.port(), proxy.listen_port);
        proxy.stop();
    }
}
