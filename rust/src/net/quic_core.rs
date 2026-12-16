use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Sha256, Sha384};
use std::collections::BTreeMap;

use super::types::MULTI_PART_PUBLIC_SUFFIXES;

pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6B33_43CF;

pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
pub const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

pub fn encode_varint(val: u64) -> Result<Vec<u8>, &'static str> {
    if val < (1 << 6) {
        Ok(vec![val as u8])
    } else if val < (1 << 14) {
        Ok(((0x4000u16 | (val as u16))).to_be_bytes().to_vec())
    } else if val < (1 << 30) {
        Ok(((0x8000_0000u32 | (val as u32))).to_be_bytes().to_vec())
    } else if val < (1 << 62) {
        Ok(((0xC000_0000_0000_0000u64 | val)).to_be_bytes().to_vec())
    } else {
        Err("varint overflow")
    }
}

pub fn decode_varint(buf: &[u8], pos: usize) -> Result<(u64, usize), &'static str> {
    if pos >= buf.len() {
        return Err("truncated varint");
    }
    let b0 = buf[pos];
    let prefix = b0 >> 6;
    let length = 1usize << prefix;
    if pos + length > buf.len() {
        return Err("truncated varint");
    }
    let mut val = (b0 & 0x3F) as u64;
    for i in 1..length {
        val = (val << 8) | (buf[pos + i] as u64);
    }
    Ok((val, pos + length))
}

pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

pub fn hkdf_expand_label(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
    use_sha384: bool,
) -> Vec<u8> {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);

    let mut hkdf_label = Vec::with_capacity(4 + full_label.len() + context.len());
    hkdf_label.extend_from_slice(&(length as u16).to_be_bytes());
    hkdf_label.push(full_label.len() as u8);
    hkdf_label.extend_from_slice(&full_label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let mut okm = vec![0u8; length];
    if use_sha384 {
        let hk = Hkdf::<Sha384>::from_prk(secret).expect("valid prk len");
        hk.expand(&hkdf_label, &mut okm).expect("valid okm len");
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid prk len");
        hk.expand(&hkdf_label, &mut okm).expect("valid okm len");
    }
    okm
}

#[derive(Clone, Debug)]
pub struct QuicKeys {
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hp: Vec<u8>,
    pub cipher_suite: u16,
}

impl QuicKeys {
    pub fn hp_mask(&self, sample: &[u8]) -> Result<[u8; 5], &'static str> {
        if sample.len() < 16 {
            return Err("short hp sample");
        }
        let mut block = aes::Block::default();
        block.copy_from_slice(&sample[..16]);
        let cipher = Aes128::new_from_slice(&self.hp).map_err(|_| "bad hp key")?;
        cipher.encrypt_block(&mut block);
        let mut out = [0u8; 5];
        out.copy_from_slice(&block[..5]);
        Ok(out)
    }

    pub fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut pn_bytes = [0u8; 12];
        let be = pn.to_be_bytes();
        pn_bytes[4..12].copy_from_slice(&be);
        let mut out = [0u8; 12];
        for i in 0..12 {
            out[i] = self.iv.get(i).copied().unwrap_or(0) ^ pn_bytes[i];
        }
        out
    }

    pub fn encrypt(&self, pn: u64, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        let n = self.nonce(pn);
        let nonce = Nonce::from_slice(&n);
        let payload = Payload { msg: pt, aad };
        if self.cipher_suite == 0x1302 {
            let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| "bad key")?;
            cipher.encrypt(nonce, payload).map_err(|_| "encrypt failed")
        } else {
            let cipher = Aes128Gcm::new_from_slice(&self.key).map_err(|_| "bad key")?;
            cipher.encrypt(nonce, payload).map_err(|_| "encrypt failed")
        }
    }

    pub fn decrypt(&self, pn: u64, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        let n = self.nonce(pn);
        let nonce = Nonce::from_slice(&n);
        let payload = Payload { msg: ct, aad };
        if self.cipher_suite == 0x1302 {
            let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| "bad key")?;
            cipher.decrypt(nonce, payload).map_err(|_| "decrypt failed")
        } else {
            let cipher = Aes128Gcm::new_from_slice(&self.key).map_err(|_| "bad key")?;
            cipher.decrypt(nonce, payload).map_err(|_| "decrypt failed")
        }
    }
}

pub fn derive_quic_keys(secret: &[u8], version: u32, cipher_suite: u16) -> QuicKeys {
    let use_sha384 = cipher_suite == 0x1302;
    let key_len = if cipher_suite == 0x1302 || cipher_suite == 0x1303 {
        32
    } else {
        16
    };
    let (lbl_key, lbl_iv, lbl_hp) = if version == QUIC_V2 {
        (b"quicv2 key".as_slice(), b"quicv2 iv".as_slice(), b"quicv2 hp".as_slice())
    } else {
        (b"quic key".as_slice(), b"quic iv".as_slice(), b"quic hp".as_slice())
    };
    QuicKeys {
        key: hkdf_expand_label(secret, lbl_key, b"", key_len, use_sha384),
        iv: hkdf_expand_label(secret, lbl_iv, b"", 12, use_sha384),
        hp: hkdf_expand_label(secret, lbl_hp, b"", key_len, use_sha384),
        cipher_suite,
    }
}

pub fn derive_initial_keys(dcid: &[u8], version: u32) -> (QuicKeys, QuicKeys) {
    let salt = if version == QUIC_V2 {
        &INITIAL_SALT_V2
    } else {
        &INITIAL_SALT_V1
    };
    let initial_secret = hkdf_extract_sha256(salt, dcid);
    let c_secret = hkdf_expand_label(&initial_secret, b"client in", b"", 32, false);
    let s_secret = hkdf_expand_label(&initial_secret, b"server in", b"", 32, false);
    (
        derive_quic_keys(&c_secret, version, 0x1301),
        derive_quic_keys(&s_secret, version, 0x1301),
    )
}

fn long_header_type_bits(pkt_type: &str, version: u32) -> u8 {
    if version == QUIC_V2 {
        match pkt_type {
            "retry" => 0,
            "initial" => 1,
            "0rtt" => 2,
            _ => 3,
        }
    } else {
        match pkt_type {
            "initial" => 0,
            "0rtt" => 1,
            "handshake" => 2,
            _ => 3,
        }
    }
}

fn long_header_type_from_bits(bits: u8, version: u32) -> &'static str {
    if version == QUIC_V2 {
        match bits & 0x03 {
            0 => "retry",
            1 => "initial",
            2 => "0rtt",
            _ => "handshake",
        }
    } else {
        match bits & 0x03 {
            0 => "initial",
            1 => "0rtt",
            2 => "handshake",
            _ => "retry",
        }
    }
}

pub fn build_crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + 8 + data.len());
    out.push(0x06);
    out.extend_from_slice(&encode_varint(offset).unwrap());
    out.extend_from_slice(&encode_varint(data.len() as u64).unwrap());
    out.extend_from_slice(data);
    out
}

pub fn encrypt_long_packet(
    pkt_type: &str,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    payload: &[u8],
    keys: &QuicKeys,
    token: &[u8],
    pad_to: usize,
    pn_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let pn_len = pn_len.clamp(1, 4);
    let tbits = long_header_type_bits(pkt_type, version);
    let first_byte = 0xC0 | (tbits << 4) | ((pn_len - 1) as u8);
    let mut hdr_prefix = Vec::with_capacity(16 + dcid.len() + scid.len() + token.len());
    hdr_prefix.push(first_byte);
    hdr_prefix.extend_from_slice(&version.to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);
    if pkt_type == "initial" {
        hdr_prefix.extend_from_slice(&encode_varint(token.len() as u64)?);
        hdr_prefix.extend_from_slice(token);
    }

    let min_pt = (4usize.saturating_sub(pn_len)).max(1);
    let mut pt = payload.to_vec();
    if pt.len() < min_pt {
        pt.resize(min_pt, 0);
    }
    if pad_to > 0 {
        let est_len_field = encode_varint(pad_to as u64)?.len();
        let overhead = hdr_prefix.len() + est_len_field + pn_len + pt.len() + 16;
        if pad_to > overhead {
            pt.resize(pt.len() + (pad_to - overhead), 0);
        }
    }

    let pn_be = pn.to_be_bytes();
    let pn_bytes = &pn_be[8 - pn_len..8];
    let length_val = (pn_len + pt.len() + 16) as u64;
    let mut aad = hdr_prefix;
    aad.extend_from_slice(&encode_varint(length_val)?);
    aad.extend_from_slice(pn_bytes);

    let ct = keys.encrypt(pn, &pt, &aad)?;
    let sample_offset = 4 - pn_len;
    if ct.len() < sample_offset + 16 {
        return Err("ciphertext too short for sample");
    }
    let mask = keys.hp_mask(&ct[sample_offset..sample_offset + 16])?;
    let pn_pos = aad.len() - pn_len;
    let mut out = aad;
    out.extend_from_slice(&ct);
    out[0] ^= mask[0] & 0x0F;
    for i in 0..pn_len {
        out[pn_pos + i] ^= mask[1 + i];
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct DecryptedPacket {
    pub pkt_type: String,
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub pn: u64,
    pub payload: Vec<u8>,
    pub raw_len: usize,
    pub token: Vec<u8>,
    pub versions: Vec<u32>,
}

pub fn decrypt_datagram(
    datagram: &[u8],
    dcid_len_for_short: usize,
    initial_keys: Option<&QuicKeys>,
    handshake_keys: Option<&QuicKeys>,
    app_keys: Option<&QuicKeys>,
) -> Vec<DecryptedPacket> {
    let mut results = Vec::new();
    let mut pos = 0usize;
    while pos < datagram.len() {
        let b0 = datagram[pos];
        if (b0 & 0x80) != 0 {
            if pos + 7 > datagram.len() {
                break;
            }
            let version = u32::from_be_bytes(datagram[pos + 1..pos + 5].try_into().unwrap());
            let mut p = pos + 5;
            let dcid_len = datagram[p] as usize;
            p += 1;
            if p + dcid_len + 1 > datagram.len() {
                break;
            }
            let dcid = datagram[p..p + dcid_len].to_vec();
            p += dcid_len;
            let scid_len = datagram[p] as usize;
            p += 1;
            if p + scid_len > datagram.len() {
                break;
            }
            let scid = datagram[p..p + scid_len].to_vec();
            p += scid_len;

            if version == 0 {
                let mut vers = Vec::new();
                while p + 4 <= datagram.len() {
                    vers.push(u32::from_be_bytes(datagram[p..p + 4].try_into().unwrap()));
                    p += 4;
                }
                results.push(DecryptedPacket {
                    pkt_type: "version_negotiation".to_string(),
                    version: 0,
                    dcid,
                    scid,
                    pn: 0,
                    payload: Vec::new(),
                    raw_len: datagram.len() - pos,
                    token: Vec::new(),
                    versions: vers,
                });
                break;
            }

            let tbits = (b0 >> 4) & 0x03;
            let ptype = long_header_type_from_bits(tbits, version);
            if ptype == "retry" {
                if datagram.len() - p < 16 {
                    break;
                }
                let token = datagram[p..datagram.len() - 16].to_vec();
                results.push(DecryptedPacket {
                    pkt_type: "retry".to_string(),
                    version,
                    dcid,
                    scid,
                    pn: 0,
                    payload: Vec::new(),
                    raw_len: datagram.len() - pos,
                    token,
                    versions: Vec::new(),
                });
                break;
            }

            let mut token = Vec::new();
            if ptype == "initial" {
                let Ok((tlen, np)) = decode_varint(datagram, p) else {
                    break;
                };
                p = np;
                let tlen = tlen as usize;
                if p + tlen > datagram.len() {
                    break;
                }
                token = datagram[p..p + tlen].to_vec();
                p += tlen;
            }

            let Ok((pkt_len, np)) = decode_varint(datagram, p) else {
                break;
            };
            p = np;
            let pkt_end = p.saturating_add(pkt_len as usize);
            if pkt_len == 0 || pkt_end > datagram.len() {
                break;
            }

            let keys = match ptype {
                "initial" => initial_keys,
                "handshake" => handshake_keys,
                _ => None,
            };
            let Some(keys) = keys else {
                pos = pkt_end;
                continue;
            };
            if p + 20 > pkt_end {
                pos = pkt_end;
                continue;
            }

            let sample = &datagram[p + 4..p + 20];
            let Ok(mask) = keys.hp_mask(sample) else {
                pos = pkt_end;
                continue;
            };
            let unmasked_b0 = b0 ^ (mask[0] & 0x0F);
            let pn_len = ((unmasked_b0 & 0x03) + 1) as usize;
            if p + pn_len > pkt_end {
                pos = pkt_end;
                continue;
            }
            let mut pn_bytes = [0u8; 4];
            let mut pn: u64 = 0;
            for i in 0..pn_len {
                let b = datagram[p + i] ^ mask[1 + i];
                pn_bytes[i] = b;
                pn = (pn << 8) | (b as u64);
            }

            let mut aad = Vec::with_capacity(1 + (p - (pos + 1)) + pn_len);
            aad.push(unmasked_b0);
            aad.extend_from_slice(&datagram[pos + 1..p]);
            aad.extend_from_slice(&pn_bytes[..pn_len]);
            let ct = &datagram[p + pn_len..pkt_end];
            if let Ok(pt) = keys.decrypt(pn, ct, &aad) {
                results.push(DecryptedPacket {
                    pkt_type: ptype.to_string(),
                    version,
                    dcid,
                    scid,
                    pn,
                    payload: pt,
                    raw_len: pkt_end - pos,
                    token,
                    versions: Vec::new(),
                });
            }
            pos = pkt_end;
        } else {
            let Some(keys) = app_keys else {
                break;
            };
            let mut p = pos + 1;
            if p + dcid_len_for_short > datagram.len() {
                break;
            }
            let dcid = datagram[p..p + dcid_len_for_short].to_vec();
            p += dcid_len_for_short;
            if p + 20 > datagram.len() {
                break;
            }
            let sample = &datagram[p + 4..p + 20];
            let Ok(mask) = keys.hp_mask(sample) else {
                break;
            };
            let unmasked_b0 = b0 ^ (mask[0] & 0x1F);
            let pn_len = ((unmasked_b0 & 0x03) + 1) as usize;
            if p + pn_len > datagram.len() {
                break;
            }
            let mut pn_bytes = [0u8; 4];
            let mut pn: u64 = 0;
            for i in 0..pn_len {
                let b = datagram[p + i] ^ mask[1 + i];
                pn_bytes[i] = b;
                pn = (pn << 8) | (b as u64);
            }
            let mut aad = Vec::with_capacity(1 + dcid.len() + pn_len);
            aad.push(unmasked_b0);
            aad.extend_from_slice(&dcid);
            aad.extend_from_slice(&pn_bytes[..pn_len]);
            let ct = &datagram[p + pn_len..];
            if let Ok(pt) = keys.decrypt(pn, ct, &aad) {
                results.push(DecryptedPacket {
                    pkt_type: "short".to_string(),
                    version: 0,
                    dcid,
                    scid: Vec::new(),
                    pn,
                    payload: pt,
                    raw_len: datagram.len() - pos,
                    token: Vec::new(),
                    versions: Vec::new(),
                });
            }
            break;
        }
    }
    results
}

#[derive(Debug, Clone)]
pub enum QuicFrame {
    Ping,
    Ack { largest: u64 },
    Crypto { offset: u64, data: Vec<u8> },
    Stream { stream_id: u64, offset: u64, fin: bool, data: Vec<u8> },
    HandshakeDone,
    ConnectionClose { error: u64, reason: String },
    Other(u64),
}

pub fn parse_frames(payload: &[u8]) -> Vec<QuicFrame> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    let n = payload.len();
    while pos < n {
        let Ok((ftype, np)) = decode_varint(payload, pos) else {
            break;
        };
        pos = np;
        match ftype {
            0x00 => {
                while pos < n && payload[pos] == 0 {
                    pos += 1;
                }
            }
            0x01 => frames.push(QuicFrame::Ping),
            0x02 | 0x03 => {
                let Ok((largest, p1)) = decode_varint(payload, pos) else { break };
                let Ok((_, p2)) = decode_varint(payload, p1) else { break };
                let Ok((rcount, p3)) = decode_varint(payload, p2) else { break };
                let Ok((_, mut p4)) = decode_varint(payload, p3) else { break };
                for _ in 0..rcount.min(256) {
                    let Ok((_, q1)) = decode_varint(payload, p4) else { p4 = n; break };
                    let Ok((_, q2)) = decode_varint(payload, q1) else { p4 = n; break };
                    p4 = q2;
                }
                if ftype == 0x03 {
                    for _ in 0..3 {
                        let Ok((_, q)) = decode_varint(payload, p4) else { p4 = n; break };
                        p4 = q;
                    }
                }
                pos = p4;
                frames.push(QuicFrame::Ack { largest });
            }
            0x04 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                let Ok((_, p2)) = decode_varint(payload, p1) else { break };
                let Ok((_, p3)) = decode_varint(payload, p2) else { break };
                pos = p3;
            }
            0x05 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                let Ok((_, p2)) = decode_varint(payload, p1) else { break };
                pos = p2;
            }
            0x06 => {
                let Ok((off, p1)) = decode_varint(payload, pos) else { break };
                let Ok((clen, p2)) = decode_varint(payload, p1) else { break };
                let clen = clen as usize;
                if p2 + clen > n {
                    break;
                }
                let data = payload[p2..p2 + clen].to_vec();
                pos = p2 + clen;
                frames.push(QuicFrame::Crypto { offset: off, data });
            }
            0x07 => {
                let Ok((tlen, p1)) = decode_varint(payload, pos) else { break };
                let tlen = tlen as usize;
                if p1 + tlen > n {
                    break;
                }
                pos = p1 + tlen;
            }
            0x08..=0x0F => {
                let Ok((sid, p1)) = decode_varint(payload, pos) else { break };
                let mut cur = p1;
                let mut off = 0u64;
                if (ftype & 0x04) != 0 {
                    let Ok((o, p2)) = decode_varint(payload, cur) else { break };
                    off = o;
                    cur = p2;
                }
                let data = if (ftype & 0x02) != 0 {
                    let Ok((slen, p2)) = decode_varint(payload, cur) else { break };
                    let slen = slen as usize;
                    if p2 + slen > n {
                        break;
                    }
                    let d = payload[p2..p2 + slen].to_vec();
                    pos = p2 + slen;
                    d
                } else {
                    let d = payload[cur..].to_vec();
                    pos = n;
                    d
                };
                frames.push(QuicFrame::Stream {
                    stream_id: sid,
                    offset: off,
                    fin: (ftype & 0x01) != 0,
                    data,
                });
            }
            0x10 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                pos = p1;
            }
            0x11 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                let Ok((_, p2)) = decode_varint(payload, p1) else { break };
                pos = p2;
            }
            0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                pos = p1;
            }
            0x15 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                let Ok((_, p2)) = decode_varint(payload, p1) else { break };
                pos = p2;
            }
            0x18 => {
                let Ok((_, p1)) = decode_varint(payload, pos) else { break };
                let Ok((_, p2)) = decode_varint(payload, p1) else { break };
                if p2 >= n {
                    break;
                }
                let clen = payload[p2] as usize;
                if p2 + 1 + clen + 16 > n {
                    break;
                }
                pos = p2 + 1 + clen + 16;
            }
            0x1A | 0x1B => {
                if pos + 8 > n {
                    break;
                }
                pos += 8;
            }
            0x1C | 0x1D => {
                let Ok((err, p1)) = decode_varint(payload, pos) else { break };
                let mut cur = p1;
                if ftype == 0x1C {
                    let Ok((_, p2)) = decode_varint(payload, cur) else { break };
                    cur = p2;
                }
                let Ok((rlen, p3)) = decode_varint(payload, cur) else { break };
                let rlen = rlen as usize;
                if p3 + rlen > n {
                    break;
                }
                let reason = String::from_utf8_lossy(&payload[p3..p3 + rlen]).to_string();
                pos = p3 + rlen;
                frames.push(QuicFrame::ConnectionClose { error: err, reason });
            }
            0x1E => frames.push(QuicFrame::HandshakeDone),
            0x30 => pos = n,
            0x31 => {
                let Ok((dlen, p1)) = decode_varint(payload, pos) else { break };
                let dlen = dlen as usize;
                if p1 + dlen > n {
                    break;
                }
                pos = p1 + dlen;
            }
            other => {
                frames.push(QuicFrame::Other(other));
                break;
            }
        }
    }
    frames
}

#[derive(Default, Clone, Debug)]
pub struct StreamReassembler {
    chunks: BTreeMap<usize, Vec<u8>>,
}

impl StreamReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, offset: usize, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let replace = match self.chunks.get(&offset) {
            None => true,
            Some(existing) => data.len() > existing.len(),
        };
        if replace {
            self.chunks.insert(offset, data.to_vec());
        }
    }

    pub fn contiguous(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cur = 0usize;
        loop {
            let mut best_end = cur;
            let mut best_slice: Option<&[u8]> = None;
            for (&off, chunk) in &self.chunks {
                let end = off + chunk.len();
                if off <= cur && end > best_end {
                    best_end = end;
                    best_slice = Some(&chunk[cur - off..]);
                }
            }
            let Some(slice) = best_slice else {
                break;
            };
            out.extend_from_slice(slice);
            cur = best_end;
        }
        out
    }

    pub fn spans(&self) -> Vec<Vec<u8>> {
        let mut spans = Vec::new();
        let mut cur_start: Option<usize> = None;
        let mut cur_buf = Vec::new();
        for (&off, chunk) in &self.chunks {
            match cur_start {
                None => {
                    cur_start = Some(off);
                    cur_buf = chunk.clone();
                }
                Some(cs) if off <= cs + cur_buf.len() => {
                    let overlap = (cs + cur_buf.len()) - off;
                    if overlap < chunk.len() {
                        cur_buf.extend_from_slice(&chunk[overlap..]);
                    }
                }
                Some(_) => {
                    spans.push(std::mem::take(&mut cur_buf));
                    cur_start = Some(off);
                    cur_buf = chunk.clone();
                }
            }
        }
        if cur_start.is_some() {
            spans.push(cur_buf);
        }
        spans
    }
}

pub fn is_quic_initial_packet(datagram: &[u8]) -> bool {
    if datagram.len() < 7 || (datagram[0] & 0x80) == 0 {
        return false;
    }
    let ver = u32::from_be_bytes(datagram[1..5].try_into().unwrap());
    let ptype = (datagram[0] >> 4) & 0x03;
    match ver {
        QUIC_V2 => ptype == 1,
        QUIC_V1 => ptype == 0,
        _ => false,
    }
}

pub fn extract_dcid_from_quic_initial(datagram: &[u8]) -> Vec<u8> {
    if datagram.len() < 7 || (datagram[0] & 0x80) == 0 {
        return Vec::new();
    }
    let dcid_len = datagram[5] as usize;
    if dcid_len == 0 || dcid_len > 20 || 6 + dcid_len > datagram.len() {
        return Vec::new();
    }
    datagram[6..6 + dcid_len].to_vec()
}

pub fn extract_scid_from_quic_initial(datagram: &[u8]) -> Vec<u8> {
    if datagram.len() < 8 || (datagram[0] & 0x80) == 0 {
        return Vec::new();
    }
    let dcid_len = datagram[5] as usize;
    let scid_len_pos = 6 + dcid_len;
    if scid_len_pos >= datagram.len() {
        return Vec::new();
    }
    let scid_len = datagram[scid_len_pos] as usize;
    if scid_len == 0 || scid_len > 20 || scid_len_pos + 1 + scid_len > datagram.len() {
        return Vec::new();
    }
    datagram[scid_len_pos + 1..scid_len_pos + 1 + scid_len].to_vec()
}

pub fn is_stateless_reset_packet(datagram: &[u8], expected_scid: &[u8]) -> bool {
    if expected_scid.is_empty() || datagram.is_empty() || (datagram[0] & 0x80) != 0 {
        return false;
    }
    if datagram.len() < (1 + expected_scid.len() + 16).max(21) {
        return false;
    }
    &datagram[1..1 + expected_scid.len()] != expected_scid
}

pub fn extract_crypto_from_quic_initial(datagram: &[u8]) -> Vec<(usize, Vec<u8>)> {
    if datagram.len() < 25 || (datagram[0] & 0x80) == 0 {
        return Vec::new();
    }
    let version = u32::from_be_bytes(datagram[1..5].try_into().unwrap());
    if version != QUIC_V1 && version != QUIC_V2 {
        return Vec::new();
    }
    let dcid_len = datagram[5] as usize;
    if 6 + dcid_len >= datagram.len() {
        return Vec::new();
    }
    let dcid = &datagram[6..6 + dcid_len];
    let (c_init, _) = derive_initial_keys(dcid, version);
    let pkts = decrypt_datagram(datagram, 8, Some(&c_init), None, None);
    let mut chunks = Vec::new();
    for p in pkts {
        if p.pkt_type == "initial" {
            for fr in parse_frames(&p.payload) {
                if let QuicFrame::Crypto { offset, data } = fr {
                    chunks.push((offset as usize, data));
                }
            }
        }
    }
    chunks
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
    parse_sni_with_offset(ch).map(|(h, _, _)| h)
}

pub fn has_ech_extension(ch: &[u8]) -> bool {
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

fn scan_sni_in_bytes(buf: &[u8]) -> Option<String> {
    let n = buf.len();
    let mut i = 0usize;
    while i + 9 < n {
        if buf[i] == 0x00 && buf[i + 1] == 0x00 && buf[i + 6] == 0x00 {
            let ext_len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            let list_len = u16::from_be_bytes([buf[i + 4], buf[i + 5]]) as usize;
            let name_len = u16::from_be_bytes([buf[i + 7], buf[i + 8]]) as usize;
            if (4..=253).contains(&name_len)
                && list_len == name_len + 3
                && ext_len == list_len + 2
                && i + 9 + name_len <= n
            {
                if let Ok(s) = std::str::from_utf8(&buf[i + 9..i + 9 + name_len]) {
                    let host = s.to_ascii_lowercase();
                    if host.contains('.')
                        && host
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    {
                        return Some(host);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

pub fn extract_sni_from_reasm(reasm: &StreamReassembler) -> Option<String> {
    let buf = reasm.contiguous();
    if buf.len() >= 42 && buf[0] == 0x01 {
        if let Some(sni) = parse_sni_from_client_hello(&buf) {
            return Some(sni);
        }
    }
    for sp in reasm.spans() {
        if sp.len() >= 42 && sp[0] == 0x01 {
            if let Some(sni) = parse_sni_from_client_hello(&sp) {
                return Some(sni);
            }
        }
        if let Some(sni) = scan_sni_in_bytes(&sp) {
            return Some(sni);
        }
    }
    None
}

/// Compute smart SNI cut offsets within handshake bytes (relative to handshake payload).
/// Matches Kotlin ProtocolParsers.kt: leading subdomain cut when label len >= 4, SLD midpoint cut
/// (including 2-label public suffixes and 2-label domains like x.com), and no 1-byte micro-slices.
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
        let target_idx = if parts.len() >= 3 && MULTI_PART_PUBLIC_SUFFIXES.contains(&tail2.as_str()) {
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
        .collect::<std::collections::BTreeSet<usize>>()
        .into_iter()
        .collect()
}

/// Transform a TLS ClientHello record (raw wire bytes starting with 0x16) into split records
/// with `ver1` on record 0 and `ver2` on remaining records (e.g., SPLIT_0300_0304), ready for a single write.
pub fn transform_client_hello_split(
    raw: &[u8],
    ver1: u16,
    ver2: u16,
    multi_cut: bool,
) -> Vec<u8> {
    if raw.len() < 12 || raw[0] != 0x16 {
        return raw.to_vec();
    }
    let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
    if rec_len < 42 || 5 + rec_len > raw.len() {
        return raw.to_vec();
    }
    let body = &raw[5..5 + rec_len];
    let tail = &raw[5 + rec_len..];
    let cuts = if let Some((sni, rel_idx, slen)) = parse_sni_with_offset(body) {
        if multi_cut {
            compute_sni_cut_offsets(&sni, rel_idx, rec_len)
        } else {
            vec![(rel_idx + (slen / 2).max(1)).clamp(1, rec_len - 1)]
        }
    } else {
        vec![(rec_len / 2).max(1)]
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
    for (idx, win) in pts.windows(2).enumerate() {
        let seg = &body[win[0]..win[1]];
        if seg.is_empty() {
            continue;
        }
        let ver = if idx == 0 { ver1 } else { ver2 };
        out.push(0x16);
        out.extend_from_slice(&ver.to_be_bytes());
        out.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        out.extend_from_slice(seg);
    }
    out.extend_from_slice(tail);
    out
}

fn tls_ext(ext_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Build a synthetic TLS 1.3 ClientHello handshake message (starting with 0x01) for tests & QUIC probes.
pub fn build_tls13_client_hello(
    server_name: &str,
    include_quic_tp: bool,
    scid: &[u8],
    include_ech_grease: bool,
) -> (Vec<u8>, usize, usize) {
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

    let sup_vers_ext = tls_ext(0x002B, &[0x02, 0x03, 0x04]);
    let sup_groups_ext = tls_ext(0x000A, &[0x00, 0x02, 0x00, 0x1D]);
    let sig_ext = tls_ext(0x000D, &[0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01]);
    let alpn_body = if include_quic_tp {
        b"\x02h3".as_slice()
    } else {
        b"\x02h2\x08http/1.1".as_slice()
    };
    let mut alpn_wrap = Vec::with_capacity(2 + alpn_body.len());
    alpn_wrap.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
    alpn_wrap.extend_from_slice(alpn_body);
    let alpn_ext = tls_ext(0x0010, &alpn_wrap);

    let mut ks_entry = Vec::with_capacity(4 + 32);
    ks_entry.extend_from_slice(&0x001Du16.to_be_bytes());
    ks_entry.extend_from_slice(&32u16.to_be_bytes());
    ks_entry.extend_from_slice(&pub_bytes);
    let mut ks_wrap = Vec::with_capacity(2 + ks_entry.len());
    ks_wrap.extend_from_slice(&(ks_entry.len() as u16).to_be_bytes());
    ks_wrap.extend_from_slice(&ks_entry);
    let ks_ext = tls_ext(0x0033, &ks_wrap);

    let mut exts = Vec::new();
    exts.extend_from_slice(&sup_vers_ext);
    exts.extend_from_slice(&sup_groups_ext);
    exts.extend_from_slice(&sig_ext);
    exts.extend_from_slice(&alpn_ext);
    exts.extend_from_slice(&ks_ext);
    exts.extend_from_slice(&sni_ext);
    if include_quic_tp {
        let mut qtp = Vec::new();
        qtp.extend_from_slice(&encode_varint(0x0F).unwrap());
        qtp.extend_from_slice(&encode_varint(scid.len() as u64).unwrap());
        qtp.extend_from_slice(scid);
        exts.extend_from_slice(&tls_ext(0x0039, &qtp));
    }
    if include_ech_grease {
        let mut ech = [0u8; 32];
        rng.fill_bytes(&mut ech);
        exts.extend_from_slice(&tls_ext(0xFE0D, &ech));
    }

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&client_random);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len3 = (body.len() as u32).to_be_bytes();
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01);
    msg.extend_from_slice(&len3[1..4]);
    msg.extend_from_slice(&body);

    let sni_pos = msg
        .windows(sni_bytes.len())
        .position(|w| w == sni_bytes)
        .unwrap_or(0);
    (msg, sni_pos, sni_pos + sni_bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_0300_0304_and_ech_detection() {
        let (ch, _, _) = build_tls13_client_hello("rutracker.org", false, b"", true);
        assert!(has_ech_extension(&ch));
        assert_eq!(
            parse_sni_from_client_hello(&ch).as_deref(),
            Some("rutracker.org")
        );

        let mut rec = Vec::with_capacity(5 + ch.len());
        rec.push(0x16);
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ch);

        let split = transform_client_hello_split(&rec, 0x0300, 0x0304, true);
        assert_eq!(&split[0..3], &[0x16, 0x03, 0x00]);
        let r0_len = u16::from_be_bytes([split[3], split[4]]) as usize;
        assert_eq!(&split[5 + r0_len..5 + r0_len + 3], &[0x16, 0x03, 0x04]);

        // Reassemble all TLS record bodies and verify exact ClientHello + ECH preserved
        let mut reasm = Vec::new();
        let mut p = 0;
        while p + 5 <= split.len() {
            assert_eq!(split[p], 0x16);
            let rl = u16::from_be_bytes([split[p + 3], split[p + 4]]) as usize;
            reasm.extend_from_slice(&split[p + 5..p + 5 + rl]);
            p += 5 + rl;
        }
        assert_eq!(p, split.len());
        assert_eq!(reasm, ch);
        assert!(has_ech_extension(&reasm));
    }

    #[test]
    fn test_compute_sni_cut_offsets_multi_label_and_public_suffix() {
        let cuts_yt = compute_sni_cut_offsets("youtubei.googleapis.com", 50, 300);
        assert_eq!(cuts_yt, vec![52, 64]);

        let cuts_x = compute_sni_cut_offsets("x.com", 50, 300);
        assert_eq!(cuts_x, vec![51]); // x|.com, not x.|com

        let cuts_short_sub = compute_sni_cut_offsets("api.example.co.uk", 50, 300);
        assert_eq!(cuts_short_sub, vec![57]); // "api" len < 4 -> only SLD "example" cut

        let cuts_long_sub = compute_sni_cut_offsets("edge.example.co.uk", 50, 300);
        assert_eq!(cuts_long_sub, vec![52, 58]); // "edge" len 4 + "example" SLD cut
    }

    #[test]
    fn test_quic_initial_encrypt_and_decrypt_roundtrip_v1_and_v2() {
        for ver in [QUIC_V1, QUIC_V2] {
            let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
            let scid = [9u8, 8, 7, 6, 5, 4, 3, 2];
            let (ch, _, _) = build_tls13_client_hello("www.youtube.com", true, &scid, false);
            let (c_keys, _) = derive_initial_keys(&dcid, ver);

            let mid = ch.len() / 2;
            let dg0 = encrypt_long_packet(
                "initial",
                ver,
                &dcid,
                &scid,
                0,
                &build_crypto_frame(0, &ch[..mid]),
                &c_keys,
                b"",
                1200,
                2,
            )
            .unwrap();
            let dg1 = encrypt_long_packet(
                "initial",
                ver,
                &dcid,
                &scid,
                1,
                &build_crypto_frame(mid as u64, &ch[mid..]),
                &c_keys,
                b"",
                1200,
                2,
            )
            .unwrap();

            assert!(is_quic_initial_packet(&dg0));
            assert_eq!(extract_dcid_from_quic_initial(&dg0), dcid);
            assert_eq!(extract_scid_from_quic_initial(&dg0), scid);

            let mut reasm = StreamReassembler::new();
            for (off, data) in extract_crypto_from_quic_initial(&dg1) {
                reasm.add(off, &data);
            }
            for (off, data) in extract_crypto_from_quic_initial(&dg0) {
                reasm.add(off, &data);
            }
            assert_eq!(
                extract_sni_from_reasm(&reasm).as_deref(),
                Some("www.youtube.com")
            );
        }
    }

    #[test]
    fn test_stateless_reset_detection() {
        let scid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut real_short = vec![0x40];
        real_short.extend_from_slice(&scid);
        real_short.extend_from_slice(&[0xAA; 20]);
        assert!(!is_stateless_reset_packet(&real_short, &scid));

        let mut reset_pkt = vec![0x40];
        reset_pkt.extend_from_slice(&[0xBB; 28]);
        assert!(is_stateless_reset_packet(&reset_pkt, &scid));
    }
}
