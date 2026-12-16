use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use data_encoding::BASE32_NOPAD;
use rand::RngCore;
use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::types::{
    is_public_unicast_ipv4, lookup_anycast_rehome, PortExclusions, DNS_IGNITION_ZONE,
};

pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_QNAME_LEN: usize = 253;
pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_TXT: u16 = 16;
pub const DNS_QCLASS_IN: u16 = 1;
pub const DNS_OPT_TYPE: u16 = 41;
pub const EDNS_UDP_SIZE: u16 = 1232;
pub const UPLINK_CHUNK_RAW_BYTES: usize = 110;
pub const MAX_INFLIGHT_FRAGMENTS: usize = 11;

pub const DEFAULT_IGNITION_RESOLVERS: &[&str] = &["8.8.8.8", "77.88.8.8", "1.1.1.1"];

pub fn encode_qname(name: &str) -> Result<Vec<u8>, String> {
    let trimmed = name.trim().trim_matches('.');
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return Err("empty qname".to_string());
    }
    let total_len: usize = parts.iter().map(|p| p.len() + 1).sum::<usize>() + 1;
    if total_len > 255 {
        return Err(format!("QNAME too long ({}B > 255B)", total_len));
    }
    let mut out = Vec::with_capacity(total_len);
    for p in parts {
        let pb = p.as_bytes();
        if pb.len() > MAX_LABEL_LEN {
            return Err(format!("DNS label too long ({} > 63): {}", pb.len(), p));
        }
        out.push(pb.len() as u8);
        out.extend_from_slice(pb);
    }
    out.push(0);
    Ok(out)
}

pub fn decode_qname(packet: &[u8], offset: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut jumped = false;
    let mut end_pos = offset;
    let mut seen_ptrs = HashSet::new();

    for _ in 0..128 {
        if pos >= packet.len() {
            return Err("truncated QNAME".to_string());
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            return Ok((labels.join("."), end_pos));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated pointer".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() || !seen_ptrs.insert(ptr) {
                return Err("invalid or looping DNS pointer".to_string());
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err("reserved DNS label prefix".to_string());
        }
        pos += 1;
        let l = len as usize;
        if pos + l > packet.len() {
            return Err("truncated label".to_string());
        }
        labels.push(String::from_utf8_lossy(&packet[pos..pos + l]).to_string());
        pos += l;
    }
    Err("QNAME exceeded max 128 compression steps".to_string())
}

pub fn build_dns_query(txid: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let qwire = encode_qname(qname)?;
    let mut pkt = Vec::with_capacity(12 + qwire.len() + 4 + 11);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 (EDNS0 OPT)
    pkt.extend_from_slice(&qwire);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
    // EDNS0 OPT RR
    pkt.push(0x00);
    pkt.extend_from_slice(&DNS_OPT_TYPE.to_be_bytes());
    pkt.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    Ok(pkt)
}

pub fn build_dns_txt_query(txid: u16, qname: &str) -> Result<Vec<u8>, String> {
    build_dns_query(txid, qname, DNS_QTYPE_TXT)
}

/// Build an RFC 1035 TXT response preserving the exact mixed-case raw QNAME (DNS 0x20 safety).
pub fn build_dns_txt_response(
    txid: u16,
    raw_qname: &str,
    txt_payload: &[u8],
) -> Result<Vec<u8>, String> {
    let q_wire = encode_qname(raw_qname)?;
    let mut rdata = Vec::new();
    if txt_payload.is_empty() {
        rdata.push(0);
    } else {
        for chunk in txt_payload.chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
    }

    let mut pkt = Vec::with_capacity(12 + q_wire.len() + 4 + 12 + rdata.len() + 11);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x8580u16.to_be_bytes()); // QR=1, AA=1, RD=1, RA=1
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&q_wire);
    pkt.extend_from_slice(&DNS_QTYPE_TXT.to_be_bytes());
    pkt.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());

    // Answer RR with pointer 0xC00C, TTL=0
    pkt.extend_from_slice(&0xC00Cu16.to_be_bytes());
    pkt.extend_from_slice(&DNS_QTYPE_TXT.to_be_bytes());
    pkt.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);

    // EDNS0 OPT
    pkt.push(0x00);
    pkt.extend_from_slice(&DNS_OPT_TYPE.to_be_bytes());
    pkt.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    if pkt.len() > EDNS_UDP_SIZE as usize {
        return Err(format!(
            "DNS response {}B exceeds EDNS0 {}B",
            pkt.len(),
            EDNS_UDP_SIZE
        ));
    }
    Ok(pkt)
}

pub fn parse_dns_txt_response(packet: &[u8]) -> Result<(u16, Vec<u8>), String> {
    if packet.len() < 12 {
        return Err("short DNS response".to_string());
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    let an = u16::from_be_bytes([packet[6], packet[7]]);
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, np) = decode_qname(packet, pos)?;
        pos = np + 4;
        if pos > packet.len() {
            return Err("truncated DNS question".to_string());
        }
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let (_, np) = decode_qname(packet, pos)?;
        pos = np;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        let end = pos + rdlen;
        if end > packet.len() {
            break;
        }
        if rtype == DNS_QTYPE_TXT {
            let mut p = pos;
            while p < end {
                let slen = packet[p] as usize;
                p += 1;
                if p + slen > end {
                    break;
                }
                out.extend_from_slice(&packet[p..p + slen]);
                p += slen;
            }
        }
        pos = end;
    }
    Ok((txid, out))
}

pub fn parse_dns_a_response(packet: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    if packet.len() < 12 {
        return Err("short DNS A response".to_string());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x000F) != 0 {
        return Ok(Vec::new());
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    let an = u16::from_be_bytes([packet[6], packet[7]]);
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, np) = decode_qname(packet, pos)?;
        pos = np + 4;
        if pos > packet.len() {
            return Err("truncated DNS question".to_string());
        }
    }
    let mut ips = Vec::new();
    for _ in 0..an {
        let (_, np) = decode_qname(packet, pos)?;
        pos = np;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        let end = pos + rdlen;
        if end > packet.len() {
            break;
        }
        if rtype == DNS_QTYPE_A && rclass == DNS_QCLASS_IN && rdlen == 4 {
            let ip = Ipv4Addr::new(packet[pos], packet[pos + 1], packet[pos + 2], packet[pos + 3]);
            if is_public_unicast_ipv4(ip) {
                ips.push(ip);
            }
        }
        pos = end;
    }
    Ok(ips)
}

pub fn split_base32_labels(raw: &[u8]) -> Vec<String> {
    let b32 = BASE32_NOPAD.encode(raw).to_ascii_lowercase();
    b32.as_bytes()
        .chunks(60)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect()
}

pub fn random_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Detect OS active DNS servers on Windows (non-loopback IPv4), falling back safely.
pub fn detect_os_dns_servers() -> Vec<String> {
    let mut found = Vec::new();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("netsh")
            .args(["interface", "ipv4", "show", "dnsservers"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for tok in text.split_whitespace() {
                let clean = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if let Ok(ip) = clean.parse::<Ipv4Addr>() {
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                        let s = ip.to_string();
                        if !found.contains(&s) {
                            found.push(s);
                        }
                    }
                }
            }
        }
    }
    found
}

pub fn candidate_resolvers() -> Vec<String> {
    let mut list = Vec::new();
    for &r in DEFAULT_IGNITION_RESOLVERS {
        list.push(r.to_string());
    }
    for r in detect_os_dns_servers() {
        if !list.contains(&r) {
            list.push(r);
        }
    }
    list
}

fn dns_udp_exchange(
    resolver_ip: &str,
    pkt: &[u8],
    timeout: Duration,
    exclusions: Option<&PortExclusions>,
) -> Result<Vec<u8>, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let _guard = exclusions.map(|ex| ex.guard_udp(local_port));
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let dst: SocketAddr = format!("{}:53", resolver_ip)
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    sock.send_to(pkt, dst).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf[..n].to_vec())
}

/// Probe resolvers with `ping.<nonce>.q.rutrakcer.com` -> expects `PONG_QB_DNS_IGN`.
pub fn probe_resolvers_with_exclusions(
    exclusions: Option<&PortExclusions>,
) -> Vec<(String, Option<u32>)> {
    let resolvers = candidate_resolvers();
    let mut handles = Vec::with_capacity(resolvers.len());
    for res in resolvers {
        let ex = exclusions.cloned();
        handles.push(std::thread::spawn(move || {
            let nonce = random_hex(2);
            let qname = format!("ping.{}.{}", nonce, DNS_IGNITION_ZONE);
            let txid: u16 = rand::random();
            let Ok(pkt) = build_dns_txt_query(txid, &qname) else {
                return (res, None);
            };
            let t0 = Instant::now();
            match dns_udp_exchange(&res, &pkt, Duration::from_millis(1800), ex.as_ref()) {
                Ok(resp) => {
                    if let Ok((r_txid, txt)) = parse_dns_txt_response(&resp) {
                        if r_txid == txid && txt == b"PONG_QB_DNS_IGN" {
                            let ms = t0.elapsed().as_millis().max(1) as u32;
                            return (res, Some(ms));
                        }
                    }
                    (res, None)
                }
                Err(_) => (res, None),
            }
        }));
    }
    handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect()
}

/// Public API required by SPEC.md Section 4.
pub fn probe_resolvers() -> Vec<(String, Option<u32>)> {
    probe_resolvers_with_exclusions(None)
}

pub fn pick_fastest_resolver(exclusions: Option<&PortExclusions>) -> Option<String> {
    let mut results: Vec<(String, u32)> = probe_resolvers_with_exclusions(exclusions)
        .into_iter()
        .filter_map(|(r, ms)| ms.map(|m| (r, m)))
        .collect();
    results.sort_by_key(|(_, ms)| *ms);
    results.into_iter().next().map(|(r, _)| r)
}

/// Resolve target host to a real public unicast IPv4 (checking ANYCAST_REHOME_MAP first, else DNS A query).
pub fn resolve_target_ipv4(
    host: &str,
    resolver_ip: &str,
    exclusions: Option<&PortExclusions>,
) -> Option<String> {
    if let Some(pool) = lookup_anycast_rehome(host) {
        if let Some(&first) = pool.first() {
            return Some(first.to_string());
        }
    }
    if let Ok(ip) = host.trim().parse::<Ipv4Addr>() {
        if is_public_unicast_ipv4(ip) {
            return Some(ip.to_string());
        }
        return None;
    }
    let txid: u16 = rand::random();
    let pkt = build_dns_query(txid, host, DNS_QTYPE_A).ok()?;
    let resp = dns_udp_exchange(resolver_ip, &pkt, Duration::from_millis(2000), exclusions).ok()?;
    let ips = parse_dns_a_response(&resp).ok()?;
    ips.into_iter().next().map(|ip| ip.to_string())
}

pub struct DnsIgnitionFlow {
    pub resolver_ip: String,
    pub zone: String,
    pub fid: String,
    pub dst_ip: String,
    pub dst_ip_hex: String,
    pub seq: u64,
    pub dns_queries_sent: u64,
    pub dns_tx_wire_bytes: u64,
    pub dns_rx_wire_bytes: u64,
    pub received_chunks: BTreeMap<usize, Vec<u8>>,
    pub next_chunk_to_parse: usize,
    pub rx_stream: Vec<u8>,
    pub known_total_chunks: usize,
    pub exclusions: Option<PortExclusions>,
}

impl DnsIgnitionFlow {
    pub fn new(
        resolver_ip: String,
        dst_ip: Ipv4Addr,
        zone: Option<&str>,
        exclusions: Option<PortExclusions>,
    ) -> Self {
        let oct = dst_ip.octets();
        let dst_ip_hex = format!("{:02x}{:02x}{:02x}{:02x}", oct[0], oct[1], oct[2], oct[3]);
        Self {
            resolver_ip,
            zone: zone.unwrap_or(DNS_IGNITION_ZONE).to_string(),
            fid: random_hex(3), // 6 hex chars
            dst_ip: dst_ip.to_string(),
            dst_ip_hex,
            seq: 0,
            dns_queries_sent: 0,
            dns_tx_wire_bytes: 0,
            dns_rx_wire_bytes: 0,
            received_chunks: BTreeMap::new(),
            next_chunk_to_parse: 0,
            rx_stream: Vec::new(),
            known_total_chunks: 0,
            exclusions,
        }
    }

    fn dns_rpc(&mut self, qname: &str, timeout: Duration) -> Result<Vec<u8>, String> {
        let txid: u16 = rand::random();
        let pkt = build_dns_txt_query(txid, qname)?;
        self.dns_queries_sent += 1;
        self.dns_tx_wire_bytes += pkt.len() as u64;
        let resp = dns_udp_exchange(&self.resolver_ip, &pkt, timeout, self.exclusions.as_ref())?;
        self.dns_rx_wire_bytes += resp.len() as u64;
        let (_r_txid, txt) = parse_dns_txt_response(&resp)?;
        Ok(txt)
    }

    fn dns_rpc_static(
        resolver_ip: &str,
        qname: &str,
        timeout: Duration,
        exclusions: Option<&PortExclusions>,
    ) -> Result<(Vec<u8>, u64, u64), String> {
        let txid: u16 = rand::random();
        let pkt = build_dns_txt_query(txid, qname)?;
        let tx_len = pkt.len() as u64;
        let resp = dns_udp_exchange(resolver_ip, &pkt, timeout, exclusions)?;
        let rx_len = resp.len() as u64;
        let (_r_txid, txt) = parse_dns_txt_response(&resp)?;
        Ok((txt, tx_len, rx_len))
    }

    fn ingest_txt_reply(&mut self, txt: &[u8]) {
        if txt.is_empty() || txt == b"ACK" || txt == b"BYE" || txt == b"DENY" {
            return;
        }
        let Ok(s) = std::str::from_utf8(txt) else {
            return;
        };
        let mut parts = s.splitn(3, ':');
        let (Some(tot_s), Some(idx_s), Some(b64)) = (parts.next(), parts.next(), parts.next()) else {
            return;
        };
        let (Ok(tot), Ok(idx)) = (tot_s.parse::<usize>(), idx_s.parse::<usize>()) else {
            return;
        };
        if tot > self.known_total_chunks {
            self.known_total_chunks = tot;
        }
        if !b64.is_empty() && !self.received_chunks.contains_key(&idx) {
            if let Ok(decoded) = B64_STD.decode(b64.as_bytes()) {
                self.received_chunks.insert(idx, decoded);
            }
        }
    }

    fn extract_complete_datagrams(&mut self) -> Vec<Vec<u8>> {
        while let Some(chunk) = self.received_chunks.remove(&self.next_chunk_to_parse) {
            self.rx_stream.extend_from_slice(&chunk);
            self.next_chunk_to_parse += 1;
        }
        let mut out = Vec::new();
        while self.rx_stream.len() >= 2 {
            let dlen = u16::from_be_bytes([self.rx_stream[0], self.rx_stream[1]]) as usize;
            if self.rx_stream.len() < 2 + dlen {
                break;
            }
            out.push(self.rx_stream[2..2 + dlen].to_vec());
            self.rx_stream.drain(..2 + dlen);
        }
        out
    }

    pub fn build_uplink_qname(&self, seq: u64, idx: usize, tot: usize, frag: &[u8]) -> String {
        let lbls = split_base32_labels(frag).join(".");
        let nonce = random_hex(2);
        format!(
            "u.{}.{}.{}.{}.{}.{}.{}.{}",
            self.fid, self.dst_ip_hex, seq, idx, tot, lbls, nonce, self.zone
        )
    }

    /// Send a QUIC datagram via parallel DNS TXT fragment queries (up to 11 in flight)
    /// and collect any server QUIC datagrams returned in TXT responses.
    pub fn send_quic_datagram(&mut self, dgram: &[u8]) -> Vec<Vec<u8>> {
        let seq = self.seq;
        self.seq += 1;
        let frags: Vec<&[u8]> = dgram.chunks(UPLINK_CHUNK_RAW_BYTES).collect();
        let tot = frags.len();
        if tot == 0 || tot > 32 {
            return Vec::new();
        }

        // Send indices 0..tot-1 in parallel batches of MAX_INFLIGHT_FRAGMENTS (11)
        if tot > 1 {
            let pre_qnames: Vec<String> = (0..tot - 1)
                .map(|i| self.build_uplink_qname(seq, i, tot, frags[i]))
                .collect();
            for batch in pre_qnames.chunks(MAX_INFLIGHT_FRAGMENTS) {
                let mut handles = Vec::with_capacity(batch.len());
                for qn in batch {
                    let res_ip = self.resolver_ip.clone();
                    let qname = qn.clone();
                    let ex = self.exclusions.clone();
                    handles.push(std::thread::spawn(move || {
                        Self::dns_rpc_static(
                            &res_ip,
                            &qname,
                            Duration::from_millis(2500),
                            ex.as_ref(),
                        )
                    }));
                }
                for h in handles {
                    if let Ok(Ok((txt, tx_b, rx_b))) = h.join() {
                        self.dns_queries_sent += 1;
                        self.dns_tx_wire_bytes += tx_b;
                        self.dns_rx_wire_bytes += rx_b;
                        self.ingest_txt_reply(&txt);
                    } else {
                        self.dns_queries_sent += 1;
                    }
                }
            }
        }

        // Send final trigger fragment (tot - 1)
        let last_qname = self.build_uplink_qname(seq, tot - 1, tot, frags[tot - 1]);
        if let Ok(txt) = self.dns_rpc(&last_qname, Duration::from_millis(2500)) {
            self.ingest_txt_reply(&txt);
        }

        // Poll remaining downlink chunks in parallel
        for _round in 0..4 {
            let missing: Vec<usize> = (self.next_chunk_to_parse..self.known_total_chunks)
                .filter(|i| !self.received_chunks.contains_key(i))
                .collect();
            if missing.is_empty() {
                if self.known_total_chunks == 0 {
                    let qn = format!(
                        "p.{}.{}.{}.{}",
                        self.fid,
                        self.next_chunk_to_parse,
                        random_hex(2),
                        self.zone
                    );
                    if let Ok(txt) = self.dns_rpc(&qn, Duration::from_millis(2000)) {
                        self.ingest_txt_reply(&txt);
                    }
                    let missing2: Vec<usize> = (self.next_chunk_to_parse..self.known_total_chunks)
                        .filter(|i| !self.received_chunks.contains_key(i))
                        .collect();
                    if missing2.is_empty() {
                        break;
                    }
                } else {
                    break;
                }
            }
            let missing: Vec<usize> = (self.next_chunk_to_parse..self.known_total_chunks)
                .filter(|i| !self.received_chunks.contains_key(i))
                .collect();
            if missing.is_empty() {
                break;
            }
            for batch in missing.chunks(MAX_INFLIGHT_FRAGMENTS) {
                let mut handles = Vec::with_capacity(batch.len());
                for &cidx in batch {
                    let res_ip = self.resolver_ip.clone();
                    let qn = format!(
                        "p.{}.{}.{}.{}",
                        self.fid,
                        cidx,
                        random_hex(2),
                        self.zone
                    );
                    let ex = self.exclusions.clone();
                    handles.push(std::thread::spawn(move || {
                        Self::dns_rpc_static(
                            &res_ip,
                            &qn,
                            Duration::from_millis(2000),
                            ex.as_ref(),
                        )
                    }));
                }
                for h in handles {
                    if let Ok(Ok((txt, tx_b, rx_b))) = h.join() {
                        self.dns_queries_sent += 1;
                        self.dns_tx_wire_bytes += tx_b;
                        self.dns_rx_wire_bytes += rx_b;
                        self.ingest_txt_reply(&txt);
                    } else {
                        self.dns_queries_sent += 1;
                    }
                }
            }
        }

        self.extract_complete_datagrams()
    }

    pub fn poll_downlink(&mut self) -> Vec<Vec<u8>> {
        let qn = format!(
            "p.{}.{}.{}.{}",
            self.fid,
            self.next_chunk_to_parse,
            random_hex(2),
            self.zone
        );
        if let Ok(txt) = self.dns_rpc(&qn, Duration::from_millis(2000)) {
            self.ingest_txt_reply(&txt);
        }
        let missing: Vec<usize> = (self.next_chunk_to_parse..self.known_total_chunks)
            .filter(|i| !self.received_chunks.contains_key(i))
            .collect();
        for batch in missing.chunks(MAX_INFLIGHT_FRAGMENTS) {
            let mut handles = Vec::with_capacity(batch.len());
            for &cidx in batch {
                let res_ip = self.resolver_ip.clone();
                let qn = format!(
                    "p.{}.{}.{}.{}",
                    self.fid,
                    cidx,
                    random_hex(2),
                    self.zone
                );
                let ex = self.exclusions.clone();
                handles.push(std::thread::spawn(move || {
                    Self::dns_rpc_static(&res_ip, &qn, Duration::from_millis(2000), ex.as_ref())
                }));
            }
            for h in handles {
                if let Ok(Ok((txt, tx_b, rx_b))) = h.join() {
                    self.dns_queries_sent += 1;
                    self.dns_tx_wire_bytes += tx_b;
                    self.dns_rx_wire_bytes += rx_b;
                    self.ingest_txt_reply(&txt);
                }
            }
        }
        self.extract_complete_datagrams()
    }

    pub fn close_via_dns(&mut self) {
        let qn = format!("c.{}.{}.{}", self.fid, random_hex(2), self.zone);
        let _ = self.dns_rpc(&qn, Duration::from_millis(1000));
    }
}

pub struct DnsIgnitionClient {
    pub resolver_ip: Arc<std::sync::Mutex<Option<String>>>,
    pub exclusions: Option<PortExclusions>,
}

impl DnsIgnitionClient {
    pub fn new(exclusions: Option<PortExclusions>) -> Self {
        Self {
            resolver_ip: Arc::new(std::sync::Mutex::new(None)),
            exclusions,
        }
    }

    pub fn ensure_resolver(&self) -> Option<String> {
        {
            let guard = self.resolver_ip.lock().unwrap();
            if let Some(ref r) = *guard {
                return Some(r.clone());
            }
        }
        let picked = pick_fastest_resolver(self.exclusions.as_ref())?;
        *self.resolver_ip.lock().unwrap() = Some(picked.clone());
        Some(picked)
    }

    pub fn open_flow(&self, dst_ip: Ipv4Addr) -> Option<DnsIgnitionFlow> {
        let res = self.ensure_resolver()?;
        Some(DnsIgnitionFlow::new(
            res,
            dst_ip,
            Some(DNS_IGNITION_ZONE),
            self.exclusions.clone(),
        ))
    }

    pub fn resolve_host(&self, host: &str) -> Option<String> {
        let res = self.ensure_resolver()?;
        resolve_target_ipv4(host, &res, self.exclusions.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc1035_txt_edns0_and_0x20_case_preservation() {
        let mixed_qname = "PiNg.AbCd.Q.ruTrAkCeR.coM";
        let q = build_dns_txt_query(0x1234, mixed_qname).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&q[10..12], &[0x00, 0x01]); // ARCOUNT=1 (EDNS0)
        // Verify EDNS0 payload size 1232 (0x04D0)
        assert!(q.windows(4).any(|w| w == [0x00, 0x29, 0x04, 0xD0]));

        let (decoded_qn, qend) = decode_qname(&q, 12).unwrap();
        assert_eq!(decoded_qn, mixed_qname);
        let qtype = u16::from_be_bytes([q[qend], q[qend + 1]]);
        assert_eq!(qtype, DNS_QTYPE_TXT);

        // Response preserves exact mixed-case raw_qname (DNS 0x20) and chunks >255B TXT strings
        let big_txt = vec![b'A'; 400];
        let resp = build_dns_txt_response(0x1234, &decoded_qn, &big_txt).unwrap();
        assert!(resp.len() <= EDNS_UDP_SIZE as usize);
        let (resp_qname, _) = decode_qname(&resp, 12).unwrap();
        assert_eq!(resp_qname, mixed_qname);
        let (r_txid, parsed_txt) = parse_dns_txt_response(&resp).unwrap();
        assert_eq!(r_txid, 0x1234);
        assert_eq!(parsed_txt, big_txt);
    }

    #[test]
    fn test_base32_labels_and_uplink_qname_limits() {
        let raw = vec![0x5Au8; UPLINK_CHUNK_RAW_BYTES];
        let lbls = split_base32_labels(&raw);
        for l in &lbls {
            assert!(l.len() <= 60);
            assert!(!l.contains('='));
            assert!(l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        }
        let flow = DnsIgnitionFlow::new(
            "8.8.8.8".to_string(),
            Ipv4Addr::new(104, 18, 32, 47),
            Some(DNS_IGNITION_ZONE),
            None,
        );
        let qn = flow.build_uplink_qname(0, 0, 12, &raw);
        assert!(qn.len() <= 245, "QNAME too long: {}", qn.len());
        assert!(qn.ends_with(".q.rutrakcer.com"));
        assert!(encode_qname(&qn).is_ok());
    }

    #[test]
    fn test_downlink_framing_and_chunk_reassembly() {
        let mut flow = DnsIgnitionFlow::new(
            "8.8.8.8".to_string(),
            Ipv4Addr::new(1, 1, 1, 1),
            Some(DNS_IGNITION_ZONE),
            None,
        );
        let dg1 = vec![0xC0u8; 300];
        let dg2 = vec![0x40u8; 250];
        let mut framed = Vec::new();
        framed.extend_from_slice(&(dg1.len() as u16).to_be_bytes());
        framed.extend_from_slice(&dg1);
        framed.extend_from_slice(&(dg2.len() as u16).to_be_bytes());
        framed.extend_from_slice(&dg2);

        let c0 = &framed[..480];
        let c1 = &framed[480..];
        let r1 = format!("2:1:{}", B64_STD.encode(c1));
        let r0 = format!("2:0:{}", B64_STD.encode(c0));
        // Out of order ingestion
        flow.ingest_txt_reply(r1.as_bytes());
        flow.ingest_txt_reply(r0.as_bytes());

        let out = flow.extract_complete_datagrams();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], dg1);
        assert_eq!(out[1], dg2);
    }
}
