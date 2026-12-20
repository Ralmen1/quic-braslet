use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

pub const STUN_VOICE_DEC_REPEATS: usize = 6;
pub const STUN_VOICE_MAX_INJECTS_PER_BURST: usize = 3;
pub const STUN_VOICE_RETRANSMIT_WINDOW_S: f64 = 8.0;
pub const STUN_VOICE_FLOW_IDLE_RESET_S: f64 = 30.0;

pub const VOICE_PIN_MIN_OK_PINGS: u32 = 4;
pub const VOICE_PIN_PONG_FRESH_S: f64 = 12.0;
pub const VOICE_PIN_PING_OVERDUE_S: f64 = 2.0;

pub fn is_stun_voice_port(port: u16) -> bool {
    matches!(port, 3478 | 3482 | 596..=599 | 1400 | 19294..=19344 | 49152..=65535)
}

pub fn is_discord_voice_port(port: u16) -> bool {
    matches!(port, 19294..=19344 | 49152..=65535)
}

pub fn is_discord_ip_discovery(payload: &[u8]) -> bool {
    payload.len() == 74 && payload[..4] == [0x00, 0x01, 0x00, 0x46]
}

pub fn extract_discord_discovery_ssrc(payload: &[u8]) -> Option<u32> {
    if !is_discord_ip_discovery(payload) {
        return None;
    }
    Some(u32::from_be_bytes([
        payload[4], payload[5], payload[6], payload[7],
    ]))
}

pub fn is_discord_udp_ping(payload: &[u8]) -> bool {
    payload.len() == 8 && payload[..4] == [0x13, 0x37, 0xCA, 0xFE]
}

pub fn is_stun_packet(payload: &[u8]) -> bool {
    payload.len() >= 20
        && (payload[0] & 0xC0) == 0
        && payload[3] & 3 == 0
        && usize::from(u16::from_be_bytes([payload[2], payload[3]])) == payload.len() - 20
        && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

pub fn is_stun_or_discord_discovery(payload: &[u8]) -> bool {
    is_discord_ip_discovery(payload) || is_stun_packet(payload)
}

/// Default UDP fake payload matching bol-van/zapret `--filter-l7=discord,stun --dpi-desync=fake`:
/// 64 zero bytes (never mimics QUIC Initial 0xC5 00 00 00 01, which TSPU actively blocks).
pub fn build_discord_voice_decoy() -> Vec<u8> {
    vec![0u8; 64]
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub struct VoiceFlowKey {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
}

#[derive(Default)]
pub struct StunVoiceTracker {
    /// Per-flow state: (seen_packets_in_burst, injected_in_burst, last_packet_ts)
    flows: HashMap<VoiceFlowKey, (usize, usize, Instant)>,
    pub seen_dst_ips: HashSet<String>,
}

impl StunVoiceTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Smart retransmit-gated voice bypass:
    /// - First packet of a new flow (or after idle reset) passes untouched so ISPs that do not
    ///   block Discord Voice UDP never receive fake packets (zero Routing Failures).
    /// - If Discord retransmits IP Discovery / STUN within STUN_VOICE_RETRANSMIT_WINDOW_S,
    ///   inject up to STUN_VOICE_MAX_INJECTS_PER_BURST decoy bursts, then stay silent during the call.
    pub fn should_inject(
        &mut self,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
    ) -> Option<bool> {
        let is_disc = is_discord_ip_discovery(payload);
        if !is_disc && !is_stun_packet(payload) {
            return None;
        }
        let key = VoiceFlowKey {
            src_ip: src_ip.to_string(),
            src_port,
            dst_ip: dst_ip.to_string(),
            dst_port,
        };
        let (mut seen, mut injected, last_ts) =
            self.flows
                .get(&key)
                .copied()
                .unwrap_or((0, 0, now - Duration::from_secs(120)));
        let elapsed = now.duration_since(last_ts).as_secs_f64();
        if elapsed > STUN_VOICE_FLOW_IDLE_RESET_S {
            seen = 0;
            injected = 0;
        }
        if self.flows.len() >= 512 && !self.flows.contains_key(&key) {
            self.flows.retain(|_, (_, _, ts)| {
                now.duration_since(*ts).as_secs_f64() <= STUN_VOICE_FLOW_IDLE_RESET_S * 2.0
            });
            if self.flows.len() >= 512 {
                if let Some(oldest) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, v)| v.2)
                    .map(|(k, _)| k.clone())
                {
                    self.flows.remove(&oldest);
                }
            }
        }
        // First packet of a flow (or slow periodic STUN keepalive > 8s later): pass clean without fakes.
        if seen == 0 || (!is_disc && elapsed > STUN_VOICE_RETRANSMIT_WINDOW_S) {
            self.flows.insert(key, (1, 0, now));
            return None;
        }
        if injected >= STUN_VOICE_MAX_INJECTS_PER_BURST {
            self.flows.insert(key, (seen + 1, injected, now));
            return None;
        }
        self.flows.insert(key, (seen + 1, injected + 1, now));
        let newly_seen = if self.seen_dst_ips.len() < 1024 {
            self.seen_dst_ips.insert(dst_ip.to_string())
        } else {
            false
        };
        Some(newly_seen)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoAction {
    Pass,
    DropRedundantRotate { active_port: u16, log_once: bool },
}

#[derive(Debug, Clone)]
struct VoiceEndpointState {
    active_port: Option<u16>,
    active_ssrc: Option<u32>,
    consecutive_ok: u32,
    last_pong_ts: Option<Instant>,
    last_ping_seq: Option<[u8; 4]>,
    last_ping_port: Option<u16>,
    unanswered_ping_since: Option<Instant>,
    pinned_logged_port: Option<u16>,
    last_activity: Instant,
}

impl VoiceEndpointState {
    fn new(now: Instant) -> Self {
        Self {
            active_port: None,
            active_ssrc: None,
            consecutive_ok: 0,
            last_pong_ts: None,
            last_ping_seq: None,
            last_ping_port: None,
            unanswered_ping_since: None,
            pinned_logged_port: None,
            last_activity: now,
        }
    }
}

/// Local address distinguishes identical remote endpoints on different adapters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VoicePath(std::net::Ipv4Addr, std::net::Ipv4Addr);

impl VoicePath {
    pub fn new(local: &str, remote: &str) -> Option<Self> {
        Some(Self(local.parse().ok()?, remote.parse().ok()?))
    }
}

/// Prevents Discord's blind 60-second UDP socket rotation from abandoning a proven-healthy
/// local UDP port on TSPU-filtered Cloudflare voice servers (104.29.x.x:193xx).
/// Only watches 8-byte 0x1337CAFE pings/pongs and 74-byte IP Discovery echo packets;
/// never intercepts SRTP media packets and immediately unpins on any real ping stall.
#[derive(Default)]
pub struct VoiceSocketGuard {
    endpoints: HashMap<(VoicePath, u16), VoiceEndpointState>,
}

impl VoiceSocketGuard {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, key: &(VoicePath, u16), now: Instant) {
        if self.endpoints.len() >= 128 && !self.endpoints.contains_key(key) {
            self.endpoints
                .retain(|_, st| now.duration_since(st.last_activity).as_secs_f64() < 300.0);
            if self.endpoints.len() >= 128 {
                if let Some(oldest) = self
                    .endpoints
                    .iter()
                    .min_by_key(|(_, st)| st.last_activity)
                    .map(|(k, _)| *k)
                {
                    self.endpoints.remove(&oldest);
                }
            }
        }
    }

    pub fn on_outbound_ping(
        &mut self,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        let Some(path) = VoicePath::new("0.0.0.0", dst_ip) else {
            return false;
        };
        self.outbound_ping_on(src_port, path, dst_port, payload, now)
    }

    pub(crate) fn outbound_ping_on(
        &mut self,
        src_port: u16,
        path: VoicePath,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        if !is_discord_voice_port(dst_port) || !is_discord_udp_ping(payload) {
            return false;
        }
        let key = (path, dst_port);
        self.prune(&key, now);
        let seq = [payload[4], payload[5], payload[6], payload[7]];
        let st = self
            .endpoints
            .entry(key)
            .or_insert_with(|| VoiceEndpointState::new(now));
        if st.last_ping_port == Some(src_port) && st.last_ping_seq == Some(seq) {
            return false; // duplicate outbound packet, not another exchange
        }
        if st.unanswered_ping_since.is_some()
            || st.last_ping_port != Some(src_port)
            || st
                .last_pong_ts
                .is_some_and(|t| now.duration_since(t).as_secs_f64() > VOICE_PIN_PONG_FRESH_S)
        {
            st.consecutive_ok = 0;
            st.pinned_logged_port = None;
        }
        st.unanswered_ping_since = Some(now);
        st.last_ping_port = Some(src_port);
        st.last_ping_seq = Some(seq);
        st.last_activity = now;
        true
    }

    pub fn on_inbound_pong(
        &mut self,
        server_ip: &str,
        server_port: u16,
        local_port: u16,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        let Some(path) = VoicePath::new("0.0.0.0", server_ip) else {
            return false;
        };
        self.inbound_pong_on(path, server_port, local_port, payload, now)
    }

    pub(crate) fn inbound_pong_on(
        &mut self,
        path: VoicePath,
        server_port: u16,
        local_port: u16,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        if payload.len() != 8
            || !matches!(
                &payload[..4],
                [0x13, 0x37, 0xF0, 0x0D] | [0x13, 0x37, 0xCA, 0xFE]
            )
            || !is_discord_voice_port(server_port)
        {
            return false;
        }
        let key = (path, server_port);
        let Some(st) = self.endpoints.get_mut(&key) else {
            return false;
        };
        let seq = [payload[4], payload[5], payload[6], payload[7]];
        if st.last_ping_port != Some(local_port) || st.last_ping_seq != Some(seq) {
            return false;
        }
        // Consume a matching ping once. Late replies cannot restore the old streak.
        let Some(sent) = st.unanswered_ping_since.take() else {
            return false;
        };
        if now.duration_since(sent).as_secs_f64() > VOICE_PIN_PING_OVERDUE_S {
            st.consecutive_ok = 0;
            st.pinned_logged_port = None;
            return false;
        }
        if st.active_port == Some(local_port) {
            st.consecutive_ok = st.consecutive_ok.saturating_add(1);
        } else {
            st.active_port = Some(local_port);
            st.consecutive_ok = 1;
            st.pinned_logged_port = None;
        }
        st.last_pong_ts = Some(now);
        st.unanswered_ping_since = None;
        st.last_activity = now;
        true
    }

    pub fn on_outbound_echo<F>(
        &mut self,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
        is_port_bound: F,
    ) -> EchoAction
    where
        F: FnOnce(u16) -> bool,
    {
        let Some(path) = VoicePath::new("0.0.0.0", dst_ip) else {
            return EchoAction::Pass;
        };
        self.outbound_echo_on(src_port, path, dst_port, payload, now, is_port_bound)
    }

    pub(crate) fn outbound_echo_on<F>(
        &mut self,
        src_port: u16,
        path: VoicePath,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
        is_port_bound: F,
    ) -> EchoAction
    where
        F: FnOnce(u16) -> bool,
    {
        if !is_discord_voice_port(dst_port) {
            return EchoAction::Pass;
        }
        let Some(ssrc) = extract_discord_discovery_ssrc(payload) else {
            return EchoAction::Pass;
        };
        let key = (path, dst_port);
        self.prune(&key, now);
        let st = self
            .endpoints
            .entry(key)
            .or_insert_with(|| VoiceEndpointState::new(now));

        // Brand-new call / manual reconnect gets a new SSRC -> reset pin immediately.
        if let Some(prev_ssrc) = st.active_ssrc {
            if prev_ssrc != ssrc {
                *st = VoiceEndpointState::new(now);
                st.active_ssrc = Some(ssrc);
                return EchoAction::Pass;
            }
        }

        if let Some(ap) = st.active_port {
            if ap != src_port {
                let pong_fresh = st
                    .last_pong_ts
                    .map(|t| now.duration_since(t).as_secs_f64() <= VOICE_PIN_PONG_FRESH_S)
                    .unwrap_or(false);
                let no_overdue_ping = st
                    .unanswered_ping_since
                    .map(|t| now.duration_since(t).as_secs_f64() <= VOICE_PIN_PING_OVERDUE_S)
                    .unwrap_or(true);
                if st.consecutive_ok >= VOICE_PIN_MIN_OK_PINGS
                    && pong_fresh
                    && no_overdue_ping
                    && is_port_bound(ap)
                {
                    if st.active_ssrc.is_none() {
                        st.active_ssrc = Some(ssrc);
                    }
                    let log_once = st.pinned_logged_port != Some(ap);
                    st.pinned_logged_port = Some(ap);
                    st.last_activity = now;
                    return EchoAction::DropRedundantRotate {
                        active_port: ap,
                        log_once,
                    };
                }
            }
        }

        st.active_ssrc = Some(ssrc);
        st.last_activity = now;
        EchoAction::Pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_day_with_loss_reordering_and_interface_changes() {
        let mut guard = VoiceSocketGuard::new();
        let mut tracker = StunVoiceTracker::new();
        let start = Instant::now();
        let mut disc = [0; 74];
        disc[..4].copy_from_slice(&[0, 1, 0, 70]);
        let mut ping = [19, 55, 202, 254, 0, 0, 0, 0];
        let mut pong = [19, 55, 240, 13, 255, 255, 255, 255];
        for i in 0..17280u32 {
            let time = start + Duration::from_secs(u64::from(i) * 5);
            let peer = if i % 2 == 0 {
                VoicePath::new("192.0.2.1", "192.0.2.3").unwrap()
            } else {
                VoicePath::new("192.0.2.2", "192.0.2.3").unwrap()
            };
            ping[4..].copy_from_slice(&i.to_le_bytes());
            assert!(guard.outbound_ping_on(51000, peer, 50000, &ping, time));
            assert!(!guard.inbound_pong_on(peer, 50000, 51000, &pong, time));
            pong[4..].copy_from_slice(&i.to_le_bytes());
            if i % 7 != 0 {
                assert!(guard.inbound_pong_on(
                    peer,
                    50000,
                    51000,
                    &pong,
                    time + Duration::from_millis(60)
                ));
            }
            tracker.should_inject("192.0.2.1", i as u16, "192.0.2.3", 50000, &disc, time);
            assert!(tracker.flows.len() <= 512);
        }
        assert_eq!(guard.endpoints.len(), 2);
        let now = start + Duration::from_secs(86400 + 3600);
        assert_eq!(
            guard.outbound_echo_on(
                52000,
                VoicePath::new("192.0.2.1", "192.0.2.3").unwrap(),
                50000,
                &disc,
                now,
                |_| true
            ),
            EchoAction::Pass
        );
    }

    #[test]
    fn distinct_pongs_only() {
        let mut guard = VoiceSocketGuard::new();
        let now = Instant::now();
        let ping = [19, 55, 202, 254, 1, 0, 0, 0];
        let pong = [19, 55, 240, 13, 1, 0, 0, 0];
        let ip = "192.0.2.1";
        assert!(guard.on_outbound_ping(51000, ip, 50000, &ping, now));
        assert!(!guard.on_inbound_pong(ip, 50000, 51000, &[0, 0, 0, 0, 1, 0, 0, 0], now));
        for n in 0..4 {
            assert_eq!(guard.on_inbound_pong(ip, 50000, 51000, &pong, now), n == 0);
        }
        assert!(!guard.on_outbound_ping(51000, ip, 50000, &ping, now));
        assert_eq!(
            guard.endpoints[&(VoicePath::new("0.0.0.0", ip).unwrap(), 50000)].consecutive_ok,
            1
        );
        for p in 50001..=50127 {
            guard.on_outbound_ping(51000, ip, p, &ping, now);
        }
        let mut next = ping;
        next[4] = 2;
        guard.on_outbound_ping(51000, ip, 50000, &next, now + Duration::from_secs(1));
        guard.on_outbound_ping(51000, ip, 50128, &next, now + Duration::from_secs(2));
        assert_eq!(guard.endpoints.len(), 128);
        assert!(guard
            .endpoints
            .contains_key(&(VoicePath::new("0.0.0.0", ip).unwrap(), 50000)));
        assert!(!guard.on_inbound_pong(ip, 50000, 51000, &pong, now + Duration::from_secs(2)));
    }

    #[test]
    fn test_stun_and_discord_discovery_matchers() {
        for p in [
            3478, 3482, 596, 599, 1400, 19294, 19344, 49152, 50000, 50100, 52410, 65535,
        ] {
            assert!(is_stun_voice_port(p), "port {} should match", p);
        }
        assert!(!is_stun_voice_port(443));
        assert!(!is_stun_voice_port(600));

        let mut disc = vec![0u8; 74];
        disc[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        assert!(is_stun_or_discord_discovery(&disc));

        // STUN binding request (0x0001) and binding indication/success (0x0101, first 2 bits == 0)
        let mut stun_req = vec![0u8; 20];
        stun_req[0..2].copy_from_slice(&[0x00, 0x01]);
        stun_req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        assert!(is_stun_or_discord_discovery(&stun_req));

        stun_req[0] = 0x01;
        assert!(is_stun_or_discord_discovery(&stun_req));

        // RTP (first 2 bits = 10 -> 0x80) must NOT match STUN even if magic bytes appear
        stun_req[0] = 0x80;
        assert!(!is_stun_or_discord_discovery(&stun_req));
    }

    #[test]
    fn test_stun_tracker_cap_and_discovery_reset() {
        let mut tracker = StunVoiceTracker::new();
        let mut stun = vec![0u8; 20];
        stun[0..2].copy_from_slice(&[0x00, 0x01]);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);

        let t0 = Instant::now();
        // 1st packet passes clean (no fake injected on unblocked ISPs)
        assert!(tracker
            .should_inject("192.168.1.10", 51234, "66.22.244.10", 50012, &stun, t0)
            .is_none());
        // Retransmits 2..4 within 8s trigger up to 3 fake bursts
        for i in 1..=4u64 {
            let res = tracker.should_inject(
                "192.168.1.10",
                51234,
                "66.22.244.10",
                50012,
                &stun,
                t0 + Duration::from_millis(i * 500),
            );
            if i <= 3 {
                assert!(res.is_some(), "retransmit {} should inject", i);
            } else {
                assert!(res.is_none(), "packet {} should be capped", i);
            }
        }
        // Slow STUN keepalive (> 8s later) passes clean without disturbing active call
        assert!(tracker
            .should_inject(
                "192.168.1.10",
                51234,
                "66.22.244.10",
                50012,
                &stun,
                t0 + Duration::from_secs(15)
            )
            .is_none());

        // Discord IP Discovery retransmit triggers decoy
        let mut disc = vec![0u8; 74];
        disc[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        assert!(tracker
            .should_inject(
                "192.168.1.10",
                51234,
                "66.22.244.10",
                50012,
                &disc,
                t0 + Duration::from_secs(16)
            )
            .is_some());

        let decoy = build_discord_voice_decoy();
        assert_eq!(decoy.len(), 64);
        assert!(decoy.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_voice_socket_guard_pins_healthy_and_unpins_on_fail_or_new_call() {
        let mut guard = VoiceSocketGuard::new();
        let t0 = Instant::now();
        let mk_echo = |ssrc: u32| {
            let mut p = vec![0u8; 74];
            p[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
            p[4..8].copy_from_slice(&ssrc.to_be_bytes());
            p
        };
        let mk_ping = |seq: u32| {
            let mut p = [0u8; 8];
            p[..4].copy_from_slice(&[0x13, 0x37, 0xCA, 0xFE]);
            p[4..8].copy_from_slice(&seq.to_le_bytes());
            p
        };
        let mk_pong = |seq: u32| {
            let mut p = [0u8; 8];
            p[..4].copy_from_slice(&[0x13, 0x37, 0xF0, 0x0D]);
            p[4..8].copy_from_slice(&seq.to_le_bytes());
            p
        };

        // Initial TryConnect always passes
        assert_eq!(
            guard.on_outbound_echo(52918, "104.29.132.157", 19325, &mk_echo(1111), t0, |_| true),
            EchoAction::Pass
        );

        // Only 2 OK pings (< 4) -> still allow rotation (unproven socket)
        for seq in 1..=2u32 {
            let ts = t0 + Duration::from_secs((seq * 5) as u64);
            assert!(guard.on_outbound_ping(52918, "104.29.132.157", 19325, &mk_ping(seq), ts));
            assert!(guard.on_inbound_pong(
                "104.29.132.157",
                19325,
                52918,
                &mk_pong(seq),
                ts + Duration::from_millis(65)
            ));
        }
        assert_eq!(
            guard.on_outbound_echo(
                63858,
                "104.29.132.157",
                19325,
                &mk_echo(1111),
                t0 + Duration::from_secs(12),
                |_| true
            ),
            EchoAction::Pass
        );

        // After 4 OK pings -> redundant 60s rotation with same SSRC is dropped!
        for seq in 3..=4u32 {
            let ts = t0 + Duration::from_secs((seq * 5) as u64);
            assert!(guard.on_outbound_ping(52918, "104.29.132.157", 19325, &mk_ping(seq), ts));
            assert!(guard.on_inbound_pong(
                "104.29.132.157",
                19325,
                52918,
                &mk_pong(seq),
                ts + Duration::from_millis(65)
            ));
        }
        assert_eq!(
            guard.on_outbound_echo(
                63858,
                "104.29.132.157",
                19325,
                &mk_echo(1111),
                t0 + Duration::from_secs(24),
                |p| p == 52918
            ),
            EchoAction::DropRedundantRotate {
                active_port: 52918,
                log_once: true
            }
        );
        // Second redundant probe has log_once = false
        assert_eq!(
            guard.on_outbound_echo(
                63999,
                "104.29.132.157",
                19325,
                &mk_echo(1111),
                t0 + Duration::from_secs(25),
                |p| p == 52918
            ),
            EchoAction::DropRedundantRotate {
                active_port: 52918,
                log_once: false
            }
        );

        // If active port was closed (manual hangup) -> Pass!
        assert_eq!(
            guard.on_outbound_echo(
                64000,
                "104.29.132.157",
                19325,
                &mk_echo(1111),
                t0 + Duration::from_secs(26),
                |_| false
            ),
            EchoAction::Pass
        );

        // If ping goes unanswered > 2s -> immediately unpins and allows rotation!
        let t_fail = t0 + Duration::from_secs(27);
        assert!(guard.on_outbound_ping(52918, "104.29.132.157", 19325, &mk_ping(5), t_fail));
        assert_eq!(
            guard.on_outbound_echo(
                64100,
                "104.29.132.157",
                19325,
                &mk_echo(1111),
                t_fail + Duration::from_secs(3),
                |_| true
            ),
            EchoAction::Pass
        );

        // Different SSRC (new call to same server) -> immediately resets & passes!
        assert!(!guard.on_inbound_pong(
            "104.29.132.157",
            19325,
            52918,
            &mk_pong(5),
            t_fail + Duration::from_secs(4)
        ));
        assert_eq!(
            guard.on_outbound_echo(
                64200,
                "104.29.132.157",
                19325,
                &mk_echo(2222),
                t_fail + Duration::from_secs(5),
                |_| true
            ),
            EchoAction::Pass
        );
    }
}
