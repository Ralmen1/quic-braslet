use super::*;
use tokio::sync::Semaphore;

const MAX_PENDING: usize = 512;
const MAX_RESOLVERS: usize = 64;

pub(super) struct DnsCoordinator {
    pending: Mutex<HashMap<PendingDnsKey, PendingDnsEntry>>,
    pub(super) timers: Arc<Semaphore>,
    pub(super) resolvers: Arc<Semaphore>,
    sequence: AtomicU64,
    failures: Mutex<Option<(Instant, u8)>>,
}

impl Default for DnsCoordinator {
    fn default() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            timers: Arc::new(Semaphore::new(MAX_PENDING)),
            resolvers: Arc::new(Semaphore::new(MAX_RESOLVERS)),
            sequence: AtomicU64::new(0),
            failures: Mutex::new(None),
        }
    }
}

impl DnsCoordinator {
    pub(super) fn clear(&self) {
        self.pending.lock().unwrap().clear();
    }
    pub(super) fn track(&self, k: PendingDnsKey, mut entry: PendingDnsEntry) -> Option<u64> {
        let mut pending = self.pending.lock().unwrap();
        if pending.len() >= MAX_PENDING && !pending.contains_key(&k) {
            return None;
        }
        entry.id = self.sequence.fetch_add(1, Ordering::Relaxed);
        let id = entry.id;
        pending.insert(k, entry);
        Some(id)
    }
    pub(super) fn take_if(
        &self,
        k: &PendingDnsKey,
        matches: impl FnOnce(&PendingDnsEntry) -> bool,
    ) -> Option<PendingDnsEntry> {
        let mut pending = self.pending.lock().unwrap();
        if !matches(pending.get(k)?) {
            return None;
        }
        pending.remove(k)
    }
    pub(super) fn clean(&self) {
        *self.failures.lock().unwrap() = None;
    }
    pub(super) fn repeated_failure(&self, now: Instant) -> bool {
        let mut failures = self.failures.lock().unwrap();
        let (start, count) = failures.get_or_insert((now, 0));
        if now.duration_since(*start) > Duration::from_secs(30) {
            *start = now;
            *count = 0;
        }
        *count += 1;
        if *count < 3 {
            return false;
        }
        *failures = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_generation_safe() {
        let dns = DnsCoordinator::default();
        let key = |i| ("192.0.2.1".into(), i, "192.0.2.2".into(), [1, 2]);
        let entry = PendingDnsEntry {
            cli_ip: String::new(),
            cli_port: 0,
            dns_ip: String::new(),
            qname: "a.test".into(),
            query_payload: vec![],
            q_end: 0,
            has_edns: false,
            is_v6: false,
            out_addr: WinDivertAddress::default(),
            id: 0,
        };
        let old = dns.track(key(0), entry.clone()).unwrap();
        let new = dns.track(key(0), entry.clone()).unwrap();
        assert!(dns.take_if(&key(0), |e| e.id == old).is_none());
        assert!(dns.take_if(&key(0), |e| e.qname == "b.test").is_none());
        assert!(dns.take_if(&key(0), |e| e.id == new).is_some());
        for i in 0..10000 {
            assert_eq!(
                dns.track(key(i), entry.clone()).is_some(),
                usize::from(i) < MAX_PENDING
            );
        }
        let now = Instant::now();
        assert!(!dns.repeated_failure(now));
        dns.clean();
        assert!(!dns.repeated_failure(now));
        assert!(!dns.repeated_failure(now));
        assert!(dns.repeated_failure(now));
    }
}
