use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

pub const STUN_VOICE_DEC_REPEATS: usize = 6;
pub const STUN_VOICE_MAX_TRIGGERS_PER_FLOW: usize = 3;
pub const STUN_VOICE_FLOW_IDLE_RESET_S: f64 = 30.0;

pub fn is_stun_voice_port(port: u16) -> bool {
    matches!(port, 3478 | 3482 | 596..=599 | 1400 | 19294..=19344 | 50000..=50100)
}

pub fn is_discord_ip_discovery(payload: &[u8]) -> bool {
    payload.len() == 74 && payload[..4] == [0x00, 0x01, 0x00, 0x46]
}

pub fn is_stun_packet(payload: &[u8]) -> bool {
    payload.len() >= 20
        && (payload[0] & 0xC0) == 0
        && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

pub fn is_stun_or_discord_discovery(payload: &[u8]) -> bool {
    is_discord_ip_discovery(payload) || is_stun_packet(payload)
}

pub fn build_discord_voice_decoy() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut pkt = vec![0u8; 1200];
    pkt[0..6].copy_from_slice(&[0xC5, 0x00, 0x00, 0x00, 0x01, 0x14]);
    rng.fill_bytes(&mut pkt[6..26]);
    pkt[26..30].copy_from_slice(&[0x00, 0x00, 0x44, 0x9E]);
    rng.fill_bytes(&mut pkt[30..]);
    pkt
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
    flows: HashMap<VoiceFlowKey, (usize, Instant)>,
    pub seen_dst_ips: HashSet<String>,
}

impl StunVoiceTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns Some(true) if decoys should be injected (and whether this dst_ip is newly seen).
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
        let (mut count, last_ts) = self
            .flows
            .get(&key)
            .copied()
            .unwrap_or((0, now - Duration::from_secs(60)));
        if is_disc || now.duration_since(last_ts).as_secs_f64() > STUN_VOICE_FLOW_IDLE_RESET_S {
            count = 0;
        }
        if count >= STUN_VOICE_MAX_TRIGGERS_PER_FLOW {
            self.flows.insert(key, (count, now));
            return None;
        }
        if self.flows.len() >= 512 {
            self.flows.retain(|_, (_, ts)| {
                now.duration_since(*ts).as_secs_f64() <= STUN_VOICE_FLOW_IDLE_RESET_S * 2.0
            });
            if self.flows.len() >= 512 {
                self.flows.clear();
            }
        }
        self.flows.insert(key, (count + 1, now));
        let newly_seen = if self.seen_dst_ips.len() < 1024 {
            self.seen_dst_ips.insert(dst_ip.to_string())
        } else {
            false
        };
        Some(newly_seen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stun_and_discord_discovery_matchers() {
        for p in [3478, 3482, 596, 599, 1400, 19294, 19344, 50000, 50100] {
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
        for i in 0..5 {
            let res = tracker.should_inject(
                "192.168.1.10",
                51234,
                "66.22.244.10",
                50012,
                &stun,
                t0 + Duration::from_millis(i * 100),
            );
            if i < 3 {
                assert!(res.is_some());
            } else {
                assert!(res.is_none());
            }
        }

        // Discord IP Discovery resets the flow counter
        let mut disc = vec![0u8; 74];
        disc[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        assert!(tracker
            .should_inject(
                "192.168.1.10",
                51234,
                "66.22.244.10",
                50012,
                &disc,
                t0 + Duration::from_secs(1)
            )
            .is_some());

        let decoy = build_discord_voice_decoy();
        assert_eq!(decoy.len(), 1200);
        assert_eq!(&decoy[0..6], &[0xC5, 0x00, 0x00, 0x00, 0x01, 0x14]);
        assert_eq!(&decoy[26..30], &[0x00, 0x00, 0x44, 0x9E]);
    }
}
