//! RFC-compliant protocol parsers and wire builders for TLS ClientHello (SNI, GREASE ECH 0xFE0D,
//! record splitting), HTTP Host extraction (`httparse`), and DNS wire queries/responses.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use super::types::is_public_unicast_ipv4;

const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
    "or.jp", "com.br", "com.cn", "net.cn", "org.cn", "com.tr", "com.ua", "co.il", "co.kr",
    "co.in", "com.mx", "com.ar", "com.sg", "com.hk", "com.tw", "co.nz", "co.za", "com.pl",
    "com.es", "com.de", "com.fr", "com.it", "com.ru", "org.ru", "net.ru", "spb.ru", "msk.ru",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordSpan {
    pub wire_start: usize,
    pub wire_end: usize,
    pub hs_start: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledTlsHandshake {
    pub payload: Vec<u8>,
    pub consumed: usize,
    pub spans: Vec<TlsRecordSpan>,
}

/// Reassemble one or more consecutive complete TLS handshake (`0x16 0x03 0x00..=0x04`) records.
pub fn reassemble_complete_tls_handshake_records_with_spans(
    raw: &[u8],
) -> Option<ReassembledTlsHandshake> {
    if raw.len() < 6 || raw[0] != 0x16 || raw[1] != 0x03 || raw[2] > 0x04 {
        return None;
    }
    let mut pos = 0usize;
    let mut payload = Vec::with_capacity(raw.len().min(20480));
    let mut spans = Vec::with_capacity(4);
    while pos + 5 <= raw.len() {
        if raw[pos] != 0x16 || raw[pos + 1] != 0x03 || raw[pos + 2] > 0x04 {
            break;
        }
        let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        if rec_len == 0 || rec_len > 16384 {
            break;
        }
        let wire_start = pos + 5;
        let wire_end = wire_start + rec_len;
        if wire_end > raw.len() {
            if spans.is_empty() {
                return None;
            }
            break;
        }
        if payload.len().saturating_add(rec_len) > 20480 {
            break;
        }
        let hs_start = payload.len();
        payload.extend_from_slice(&raw[wire_start..wire_end]);
        spans.push(TlsRecordSpan {
            wire_start,
            wire_end,
            hs_start,
        });
        pos = wire_end;
    }
    if payload.is_empty() {
        None
    } else {
        Some(ReassembledTlsHandshake {
            payload,
            consumed: pos,
            spans,
        })
    }
}

/// Reassemble one or more consecutive TLS handshake records (capped at 20 KiB).
pub fn reassemble_tls_handshake_records(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 6 || raw[0] != 0x16 || raw[1] != 0x03 || raw[2] > 0x04 {
        return None;
    }
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(raw.len().min(20480));
    while pos + 5 <= raw.len() {
        if raw[pos] != 0x16 || raw[pos + 1] != 0x03 || raw[pos + 2] > 0x04 {
            break;
        }
        let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        if rec_len == 0 || rec_len > 16384 {
            break;
        }
        let start = pos + 5;
        let end = (start + rec_len).min(raw.len());
        let avail = end - start;
        if out.len().saturating_add(avail) > 20480 {
            break;
        }
        out.extend_from_slice(&raw[start..end]);
        pos = end;
        if end < start + rec_len {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn parse_sni_with_offset(ch: &[u8]) -> Option<(String, usize, usize)> {
    let n = ch.len();
    if n < 42 || ch[0] != 0x01 {
        return None;
    }
    let mut pos = 38usize;
    if pos >= n {
        return None;
    }
    let sid_len = ch[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > n {
        return None;
    }
    let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= n {
        return None;
    }
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > n {
        return None;
    }
    let ext_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(n);
    while pos + 4 <= ext_end {
        let et = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let el = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
        let eb_start = pos + 4;
        let eb_end = eb_start + el;
        if eb_end > ext_end {
            return None;
        }
        pos = eb_end;
        if et == 0x0000 && el >= 5 {
            let list_len = u16::from_be_bytes([ch[eb_start], ch[eb_start + 1]]) as usize;
            if list_len + 2 > el {
                return None;
            }
            if ch[eb_start + 2] == 0x00 {
                let slen = u16::from_be_bytes([ch[eb_start + 3], ch[eb_start + 4]]) as usize;
                let name_start = eb_start + 5;
                let name_end = name_start + slen;
                if slen == 0 || name_end > eb_end {
                    return None;
                }
                let Ok(host) = std::str::from_utf8(&ch[name_start..name_end]) else {
                    return None;
                };
                let host_l = host.to_ascii_lowercase();
                if host_l.contains('.')
                    && host_l
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                {
                    return Some((host_l, name_start, slen));
                }
            }
        }
    }
    None
}

pub fn parse_sni_from_client_hello(ch: &[u8]) -> Option<String> {
    if ch.len() >= 6 && ch[0] == 0x16 && ch[1] == 0x03 && ch[2] <= 0x04 {
        let hs = reassemble_tls_handshake_records(ch)?;
        return parse_sni_with_offset(&hs).map(|(h, _, _)| h);
    }
    parse_sni_with_offset(ch).map(|(h, _, _)| h)
}

/// Detect TLS Encrypted ClientHello (ECH / GREASE ECH) extension `0xFE0D`.
pub fn has_ech_extension(ch: &[u8]) -> bool {
    let reassembled;
    let ch = if ch.len() >= 6 && ch[0] == 0x16 && ch[1] == 0x03 && ch[2] <= 0x04 {
        if let Some(hs) = reassemble_tls_handshake_records(ch) {
            reassembled = hs;
            reassembled.as_slice()
        } else {
            return false;
        }
    } else {
        ch
    };
    let n = ch.len();
    if n < 42 || ch[0] != 0x01 {
        return false;
    }
    let mut pos = 38usize;
    if pos >= n {
        return false;
    }
    let sid_len = ch[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > n {
        return false;
    }
    let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= n {
        return false;
    }
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > n {
        return false;
    }
    let ext_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(n);
    while pos + 4 <= ext_end {
        let et = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let el = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
        let eb_end = pos + 4 + el;
        if eb_end > ext_end {
            break;
        }
        if et == 0xFE0D {
            return true;
        }
        pos = eb_end;
    }
    false
}

/// Compute smart SNI cut offsets within handshake bytes (relative to handshake payload).
pub fn compute_sni_cut_offsets(sni: &str, sni_rel_idx: usize, max_offset: usize) -> Vec<usize> {
    if max_offset < 3 {
        return vec![];
    }
    let clean = sni.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    let parts: Vec<&str> = clean.split('.').collect();
    let mut cuts = Vec::with_capacity(2);
    if parts.len() >= 3 && parts[0].len() >= 4 {
        cuts.push(sni_rel_idx + 2);
    }
    if parts.len() >= 2 {
        let tail2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        let target_idx = if parts.len() >= 3 && MULTI_PART_PUBLIC_SUFFIXES.contains(&tail2.as_str())
        {
            parts.len() - 3
        } else {
            parts.len() - 2
        };
        let sld = parts[target_idx];
        let sld_start: usize = parts[..target_idx].iter().map(|p| p.len() + 1).sum();
        if !sld.is_empty() {
            let sld_mid = sni_rel_idx + sld_start + (sld.len() / 2).max(1);
            if cuts.last().map(|&prev| sld_mid > prev + 1).unwrap_or(true) {
                cuts.push(sld_mid);
            }
        }
    }
    if cuts.is_empty() {
        cuts.push(sni_rel_idx + (clean.len() / 2).max(1));
    }
    cuts.into_iter()
        .map(|c| c.clamp(1, max_offset - 1))
        .collect::<BTreeSet<usize>>()
        .into_iter()
        .collect()
}

/// Transform TLS ClientHello handshake records into split records with `ver1` on record 0 and
/// `ver2` on remaining records (e.g. SPLIT_0300_0304), preserving exact handshake bytes.
pub fn transform_client_hello_split(
    raw: &[u8],
    ver1: u16,
    ver2: u16,
    multi_cut: bool,
) -> Vec<u8> {
    let Some(reasm) = reassemble_complete_tls_handshake_records_with_spans(raw) else {
        return raw.to_vec();
    };
    let body = &reasm.payload;
    if body.len() < 42 || body[0] != 0x01 {
        return raw.to_vec();
    }
    let tail = &raw[reasm.consumed..];
    let cuts = if let Some((sni, rel_idx, slen)) = parse_sni_with_offset(body) {
        if multi_cut {
            compute_sni_cut_offsets(&sni, rel_idx, body.len())
        } else {
            vec![(rel_idx + (slen / 2).max(1)).clamp(1, body.len() - 1)]
        }
    } else {
        vec![(body.len() / 2).max(1)]
    };

    let mut pts = Vec::with_capacity(cuts.len() + 2);
    pts.push(0);
    for c in cuts {
        if c > *pts.last().unwrap() && c < body.len() {
            pts.push(c);
        }
    }
    pts.push(body.len());

    let mut out = Vec::with_capacity(raw.len() + (pts.len().saturating_sub(2)) * 5);
    let mut emitted = 0usize;
    for win in pts.windows(2) {
        let mut seg = &body[win[0]..win[1]];
        while !seg.is_empty() {
            let chunk_len = seg.len().min(16384);
            let chunk = &seg[..chunk_len];
            let ver = if emitted == 0 { ver1 } else { ver2 };
            out.push(0x16);
            out.extend_from_slice(&ver.to_be_bytes());
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            seg = &seg[chunk_len..];
            emitted += 1;
        }
    }
    out.extend_from_slice(tail);
    out
}

/// Extract the lowercase hostname from an HTTP/1.x request's `Host:` header using `httparse`.
pub fn extract_http_host(raw: &[u8]) -> Option<String> {
    if raw.len() < 12 || !raw[0].is_ascii_uppercase() {
        return None;
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(raw) {
        Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) => {
            for h in req.headers.iter() {
                if h.name.eq_ignore_ascii_case("host") {
                    let val = std::str::from_utf8(h.value).ok()?.trim();
                    if val.is_empty() {
                        return None;
                    }
                    let host = if val.starts_with('[') {
                        val.split(']').next()?.trim_start_matches('[')
                    } else {
                        val.split(':').next()?
                    };
                    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !clean.is_empty()
                        && clean.len() <= 253
                        && clean
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    {
                        return Some(clean);
                    }
                }
            }
            None
        }
        Err(_) => None,
    }
}

/// Split an HTTP request right inside the `Host:` header value to defeat plaintext DPI.
pub fn split_http_first_chunk(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if raw.len() <= 4 {
        return (raw.to_vec(), Vec::new());
    }
    let cut = raw.len().min(2);
    (raw[..cut].to_vec(), raw[cut..].to_vec())
}

// --- DNS Wire Helpers ---

pub type ParsedDnsResponseInfo = ([u8; 2], u8, String, u16, Vec<String>);

pub fn parse_dns_question(payload: &[u8]) -> Option<([u8; 2], String, u16, u16, usize, u16)> {
    if payload.len() < 17 {
        return None;
    }
    let txid = [payload[0], payload[1]];
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let arcount = u16::from_be_bytes([payload[10], payload[11]]);
    if (flags & 0x8000) != 0 || qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < payload.len() {
        let llen = payload[pos] as usize;
        pos += 1;
        if llen == 0 {
            break;
        }
        if (llen & 0xC0) != 0 || pos + llen > payload.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&payload[pos..pos + llen]).to_ascii_lowercase());
        pos += llen;
    }
    if pos + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    let qclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
    Some((txid, labels.join("."), qtype, qclass, pos + 4, arcount))
}

pub fn parse_dns_response_info(payload: &[u8]) -> Option<ParsedDnsResponseInfo> {
    if payload.len() < 17 {
        return None;
    }
    let txid = [payload[0], payload[1]];
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    if (flags & 0x8000) == 0 || qdcount != 1 {
        return None;
    }
    let rcode = (flags & 0x000F) as u8;
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < payload.len() {
        let llen = payload[pos] as usize;
        pos += 1;
        if llen == 0 {
            break;
        }
        if (llen & 0xC0) != 0 || pos + llen > payload.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&payload[pos..pos + llen]).to_ascii_lowercase());
        pos += llen;
    }
    if labels.is_empty() || pos + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    let qclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
    if qclass != 1 {
        return None;
    }
    pos += 4;
    let qname = labels.join(".").trim_end_matches('.').to_string();
    let mut ips = Vec::new();
    for _ in 0..ancount.min(32) {
        let mut steps = 0usize;
        while pos < payload.len() && steps < 64 {
            let b = payload[pos];
            if b == 0 {
                pos += 1;
                break;
            }
            if (b & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            if (b & 0xC0) != 0 {
                return Some((txid, rcode, qname, qtype, ips));
            }
            pos += 1 + (b as usize);
            steps += 1;
        }
        if pos + 10 > payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let rclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
        let rdlen = u16::from_be_bytes([payload[pos + 8], payload[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > payload.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(
                Ipv4Addr::new(
                    payload[pos],
                    payload[pos + 1],
                    payload[pos + 2],
                    payload[pos + 3],
                )
                .to_string(),
            );
        }
        pos += rdlen;
    }
    Some((txid, rcode, qname, qtype, ips))
}

#[allow(dead_code)]
pub fn is_clean_dns_a_response(payload: &[u8]) -> bool {
    let Some((_txid, rcode, _qname, qtype, ips)) = parse_dns_response_info(payload) else {
        return false;
    };
    if rcode != 0 || qtype != 1 || ips.is_empty() {
        return false;
    }
    ips.iter()
        .all(|ip| ip.parse::<Ipv4Addr>().is_ok_and(is_public_unicast_ipv4))
}

pub fn build_dns_a_multi_response(
    query_payload: &[u8],
    q_end: usize,
    ipv4s: &[String],
    ttl: u32,
    has_edns: bool,
) -> Option<Vec<u8>> {
    if query_payload.len() < q_end || q_end < 17 {
        return None;
    }
    let mut parsed: Vec<Ipv4Addr> = Vec::with_capacity(4);
    for s in ipv4s {
        if parsed.len() >= 4 {
            break;
        }
        if let Ok(v4) = s.parse::<Ipv4Addr>() {
            parsed.push(v4);
        }
    }
    if parsed.is_empty() {
        return None;
    }
    let rd = query_payload[2] & 0x01;
    let flags = 0x8080u16 | ((rd as u16) << 8);
    let ar: u16 = if has_edns { 1 } else { 0 };
    let an = parsed.len() as u16;
    let mut out = Vec::with_capacity(
        12 + (q_end - 12) + parsed.len() * 16 + if has_edns { 11 } else { 0 },
    );
    out.extend_from_slice(&query_payload[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out.extend_from_slice(&query_payload[12..q_end]);
    for v4 in parsed {
        out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&v4.octets());
    }
    if has_edns {
        out.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
    }
    Some(out)
}

pub fn build_dns_empty_noerror(query_payload: &[u8], q_end: usize, has_edns: bool) -> Vec<u8> {
    if query_payload.len() < q_end || q_end < 12 {
        return Vec::new();
    }
    let rd = query_payload[2] & 0x01;
    let flags = 0x8080u16 | ((rd as u16) << 8);
    let ar: u16 = if has_edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(12 + (q_end - 12) + if has_edns { 11 } else { 0 });
    out.extend_from_slice(&query_payload[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out.extend_from_slice(&query_payload[12..q_end]);
    if has_edns {
        out.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
    }
    out
}

pub fn build_dns_servfail(query_payload: &[u8], q_end: usize) -> Vec<u8> {
    if query_payload.len() < q_end || q_end < 12 {
        return Vec::new();
    }
    let rd = query_payload[2] & 0x01;
    let flags = 0x8082u16 | ((rd as u16) << 8);
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&query_payload[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query_payload[12..q_end]);
    out
}

#[cfg(test)]
fn tls_ext(ext_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
pub fn build_tls13_client_hello(
    server_name: &str,
    _include_quic_tp: bool,
    _scid: &[u8],
    include_ech_grease: bool,
) -> (Vec<u8>, usize, usize) {
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    let mut client_random = [0u8; 32];
    rng.fill_bytes(&mut client_random);
    let mut pub_bytes = [0u8; 32];
    rng.fill_bytes(&mut pub_bytes);

    let sni_bytes = server_name.as_bytes();
    let mut sni_entry = Vec::with_capacity(3 + sni_bytes.len());
    sni_entry.push(0x00);
    sni_entry.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_entry.extend_from_slice(sni_bytes);
    let mut sni_body = Vec::with_capacity(2 + sni_entry.len());
    sni_body.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(&sni_entry);
    let sni_ext = tls_ext(0x0000, &sni_body);

    let sv_ext = tls_ext(0x002B, &[0x02, 0x03, 0x04]);
    let sg_ext = tls_ext(0x000A, &[0x00, 0x02, 0x00, 0x1D]);
    let mut ks_entry = Vec::with_capacity(36);
    ks_entry.extend_from_slice(&[0x00, 0x1D, 0x00, 0x20]);
    ks_entry.extend_from_slice(&pub_bytes);
    let mut ks_body = Vec::with_capacity(2 + ks_entry.len());
    ks_body.extend_from_slice(&(ks_entry.len() as u16).to_be_bytes());
    ks_body.extend_from_slice(&ks_entry);
    let ks_ext = tls_ext(0x0033, &ks_body);

    let mut exts = Vec::new();
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&sv_ext);
    exts.extend_from_slice(&sg_ext);
    exts.extend_from_slice(&ks_ext);
    if include_ech_grease {
        exts.extend_from_slice(&tls_ext(0xFE0D, &[0x00, 0x01, 0x00, 0x01, 0x00, 0x00]));
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&client_random);
    body.push(0x00); // session_id_len = 0
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let blen = body.len();
    hs.push(((blen >> 16) & 0xFF) as u8);
    hs.push(((blen >> 8) & 0xFF) as u8);
    hs.push((blen & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let (_, sni_off, sni_len) = parse_sni_with_offset(&hs).unwrap_or((String::new(), 0, 0));
    (hs, sni_off, sni_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sni_ech_and_split_roundtrip() {
        let (hs, _, _) = build_tls13_client_hello("api.example.com", false, &[], true);
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(
            parse_sni_from_client_hello(&rec).as_deref(),
            Some("api.example.com")
        );
        assert!(has_ech_extension(&rec));

        let split = transform_client_hello_split(&rec, 0x0300, 0x0304, true);
        assert!(split.len() > rec.len());
        assert_eq!(&split[0..3], &[0x16, 0x03, 0x00]);
        assert_eq!(
            parse_sni_from_client_hello(&split).as_deref(),
            Some("api.example.com")
        );
        assert!(has_ech_extension(&split));
    }

    #[test]
    fn test_http_host_extraction_httparse() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: Example.ORG:8080\r\nUser-Agent: curl\r\n\r\n";
        assert_eq!(extract_http_host(req).as_deref(), Some("example.org"));
        assert_eq!(extract_http_host(b"\x16\x03\x01\x00\x05hello"), None);
    }
}
