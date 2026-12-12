"""Minimal RFC 9000 / 9001 / 9369 (QUIC v1 & v2) + TLS 1.3 + HTTP/3 research lab.

Supports:
- Custom Initial packet mutations (CRYPTO split, out-of-order, reverse, PING-first,
  multi-frame single packet, tiny interleaved chunks, QUIC v2).
- Full TLS 1.3 handshake (X25519 + AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305).
- Server transport parameter inspection (disable_active_migration, preferred_address, etc.).
- 1-RTT Short Header HTTP/3 requests and active Connection Migration (PATH_CHALLENGE).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF

INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
INITIAL_SALT_V2 = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")


# --- VarInt (RFC 9000 section 16) ---

def encode_varint(val: int) -> bytes:
    if val < 0:
        raise ValueError("varint must be >= 0")
    if val < (1 << 6):
        return bytes([val])
    if val < (1 << 14):
        return struct.pack("!H", 0x4000 | val)
    if val < (1 << 30):
        return struct.pack("!I", 0x80000000 | val)
    if val < (1 << 62):
        return struct.pack("!Q", 0xC000000000000000 | val)
    raise ValueError("varint overflow")


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    if pos < 0 or pos >= len(buf):
        raise ValueError("truncated varint")
    b0 = buf[pos]
    prefix = b0 >> 6
    length = 1 << prefix
    if pos + length > len(buf):
        raise ValueError("truncated varint")
    val = b0 & 0x3F
    for i in range(1, length):
        val = (val << 8) | buf[pos + i]
    return val, pos + length


# --- HKDF / TLS 1.3 Key Schedule ---

def hkdf_extract(salt: bytes, ikm: bytes, hash_cls=hashlib.sha256) -> bytes:
    if not salt:
        salt = b"\x00" * hash_cls().digest_size
    return hmac.new(salt, ikm, hash_cls).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int, hash_cls=hashlib.sha256) -> bytes:
    hlen = hash_cls().digest_size
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hash_cls).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def hkdf_expand_label(
    secret: bytes, label: bytes, context: bytes, length: int, hash_cls=hashlib.sha256
) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return hkdf_expand(secret, hkdf_label, length, hash_cls)


@dataclass
class QuicKeys:
    key: bytes
    iv: bytes
    hp: bytes
    cipher_suite: int = 0x1301  # 0x1301 AES-128-GCM, 0x1302 AES-256-GCM, 0x1303 ChaCha20

    def aead(self):
        if self.cipher_suite == 0x1303:
            return ChaCha20Poly1305(self.key)
        return AESGCM(self.key)

    def hp_mask(self, sample: bytes) -> bytes:
        if self.cipher_suite == 0x1303:
            # RFC 9001 section 5.4.4 ChaCha20 header protection
            counter = struct.unpack("<I", sample[:4])[0]
            nonce = sample[4:16]
            algo = algorithms.ChaCha20(self.hp, struct.pack("<I", counter) + nonce)
            enc = Cipher(algo, mode=None).encryptor()
            return enc.update(b"\x00" * 5)
        enc = Cipher(algorithms.AES(self.hp), modes.ECB()).encryptor()
        return enc.update(sample[:16])[:5]

    def nonce(self, pn: int) -> bytes:
        pn_bytes = pn.to_bytes(len(self.iv), "big")
        return bytes(a ^ b for a, b in zip(self.iv, pn_bytes))


def derive_quic_keys(secret: bytes, version: int, cipher_suite: int = 0x1301) -> QuicKeys:
    hash_cls = hashlib.sha384 if cipher_suite == 0x1302 else hashlib.sha256
    key_len = 32 if cipher_suite in (0x1302, 0x1303) else 16
    if version == QUIC_V2:
        lbl_key, lbl_iv, lbl_hp = b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
    else:
        lbl_key, lbl_iv, lbl_hp = b"quic key", b"quic iv", b"quic hp"
    return QuicKeys(
        key=hkdf_expand_label(secret, lbl_key, b"", key_len, hash_cls),
        iv=hkdf_expand_label(secret, lbl_iv, b"", 12, hash_cls),
        hp=hkdf_expand_label(secret, lbl_hp, b"", key_len, hash_cls),
        cipher_suite=cipher_suite,
    )


def derive_initial_keys(dcid: bytes, version: int = QUIC_V1) -> tuple[QuicKeys, QuicKeys]:
    salt = INITIAL_SALT_V2 if version == QUIC_V2 else INITIAL_SALT_V1
    initial_secret = hkdf_extract(salt, dcid, hashlib.sha256)
    c_secret = hkdf_expand_label(initial_secret, b"client in", b"", 32, hashlib.sha256)
    s_secret = hkdf_expand_label(initial_secret, b"server in", b"", 32, hashlib.sha256)
    return derive_quic_keys(c_secret, version, 0x1301), derive_quic_keys(s_secret, version, 0x1301)


# --- TLS 1.3 ClientHello builder ---

def _tp(param_id: int, val: bytes) -> bytes:
    return encode_varint(param_id) + encode_varint(len(val)) + val


def build_quic_transport_params(scid: bytes) -> bytes:
    parts = [
        _tp(0x01, encode_varint(30000)),        # max_idle_timeout (ms)
        _tp(0x03, encode_varint(1472)),         # max_udp_payload_size
        _tp(0x04, encode_varint(2_097_152)),    # initial_max_data
        _tp(0x05, encode_varint(524_288)),      # initial_max_stream_data_bidi_local
        _tp(0x06, encode_varint(524_288)),      # initial_max_stream_data_bidi_remote
        _tp(0x07, encode_varint(524_288)),      # initial_max_stream_data_uni
        _tp(0x08, encode_varint(32)),           # initial_max_streams_bidi
        _tp(0x09, encode_varint(32)),           # initial_max_streams_uni
        _tp(0x0E, encode_varint(8)),            # active_connection_id_limit
        _tp(0x0F, scid),                        # initial_source_connection_id
    ]
    return b"".join(parts)


def parse_quic_transport_params(data: bytes) -> dict[str, Any]:
    names = {
        0x00: "original_destination_connection_id",
        0x01: "max_idle_timeout",
        0x02: "stateless_reset_token",
        0x03: "max_udp_payload_size",
        0x04: "initial_max_data",
        0x05: "initial_max_stream_data_bidi_local",
        0x06: "initial_max_stream_data_bidi_remote",
        0x07: "initial_max_stream_data_uni",
        0x08: "initial_max_streams_bidi",
        0x09: "initial_max_streams_uni",
        0x0A: "ack_delay_exponent",
        0x0B: "max_ack_delay",
        0x0C: "disable_active_migration",
        0x0D: "preferred_address",
        0x0E: "active_connection_id_limit",
        0x0F: "initial_source_connection_id",
        0x10: "retry_source_connection_id",
        0x11: "version_information",
        0x20: "max_datagram_frame_size",
        0x2AB2: "grease_quic_bit",
    }
    varint_ids = {0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0E, 0x20}
    res: dict[str, Any] = {}
    pos = 0
    while pos < len(data):
        pid, pos = decode_varint(data, pos)
        plen, pos = decode_varint(data, pos)
        val = data[pos : pos + plen]
        pos += plen
        name = names.get(pid, f"0x{pid:x}")
        if pid == 0x0C:
            res[name] = True
        elif pid in varint_ids and val:
            v, _ = decode_varint(val, 0)
            res[name] = v
        elif pid == 0x0D and len(val) >= 4 + 2 + 16 + 2 + 1:
            ipv4 = ".".join(str(b) for b in val[:4])
            p4 = struct.unpack("!H", val[4:6])[0]
            cid_len = val[24]
            cid = val[25 : 25 + cid_len].hex()
            res[name] = {"ipv4": ipv4, "port4": p4, "cid": cid}
        else:
            res[name] = val.hex()
    return res


def _tls_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_tls13_client_hello(
    server_name: str,
    scid: bytes,
    x25519_priv: X25519PrivateKey,
    alpn: list[bytes] = (b"h3",),
    extra_padding: int = 0,
) -> tuple[bytes, int, int]:
    """Return (handshake_msg_bytes, sni_start_offset, sni_end_offset)."""
    client_random = os.urandom(32)
    pub_bytes = x25519_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    # Extensions
    sni_bytes = server_name.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_ext = _tls_ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    alpn_body = b"".join(bytes([len(p)]) + p for p in alpn)
    alpn_ext = _tls_ext(0x0010, struct.pack("!H", len(alpn_body)) + alpn_body)

    sup_vers_ext = _tls_ext(0x002B, b"\x02\x03\x04")  # TLS 1.3 only
    sup_groups_ext = _tls_ext(0x000A, struct.pack("!HH", 2, 0x001D))  # x25519
    sig_algs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0807]
    sig_body = b"".join(struct.pack("!H", s) for s in sig_algs)
    sig_ext = _tls_ext(0x000D, struct.pack("!H", len(sig_body)) + sig_body)

    ks_entry = struct.pack("!HH", 0x001D, len(pub_bytes)) + pub_bytes
    ks_ext = _tls_ext(0x0033, struct.pack("!H", len(ks_entry)) + ks_entry)

    qtp_ext = _tls_ext(0x0039, build_quic_transport_params(scid))

    exts = bytearray()
    exts.extend(sup_vers_ext)
    exts.extend(sup_groups_ext)
    exts.extend(sig_ext)
    exts.extend(alpn_ext)
    exts.extend(ks_ext)
    sni_ext_rel = len(exts)
    exts.extend(sni_ext)
    exts.extend(qtp_ext)
    if extra_padding > 0:
        exts.extend(_tls_ext(0x0015, b"\x00" * extra_padding))

    ciphers = struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303)
    body = (
        b"\x03\x03"         # legacy_version
        + client_random
        + b"\x00"           # legacy_session_id (empty in QUIC)
        + ciphers
        + b"\x01\x00"       # legacy_compression_methods (null)
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    msg = b"\x01" + len(body).to_bytes(3, "big") + body
    # Locate exact SNI hostname offset inside msg
    sni_pos = msg.find(sni_bytes)
    return msg, sni_pos, sni_pos + len(sni_bytes)


# --- QUIC Packet Encoding & Decoding ---

def _long_header_type_bits(pkt_type: str, version: int) -> int:
    # RFC 9000 v1: Initial=0, 0-RTT=1, Handshake=2, Retry=3
    # RFC 9369 v2: Retry=0, Initial=1, 0-RTT=2, Handshake=3
    if version == QUIC_V2:
        mapping = {"retry": 0, "initial": 1, "0rtt": 2, "handshake": 3}
    else:
        mapping = {"initial": 0, "0rtt": 1, "handshake": 2, "retry": 3}
    return mapping[pkt_type]


def _long_header_type_from_bits(bits: int, version: int) -> str:
    if version == QUIC_V2:
        return {0: "retry", 1: "initial", 2: "0rtt", 3: "handshake"}[bits]
    return {0: "initial", 1: "0rtt", 2: "handshake", 3: "retry"}[bits]


def build_crypto_frame(offset: int, data: bytes) -> bytes:
    return b"\x06" + encode_varint(offset) + encode_varint(len(data)) + data


def build_ack_frame(largest: int, ack_delay: int = 0) -> bytes:
    # Simple single-range ACK covering [largest..largest]
    return b"\x02" + encode_varint(largest) + encode_varint(ack_delay) + b"\x00\x00"


def build_stream_frame(stream_id: int, data: bytes, offset: int = 0, fin: bool = False) -> bytes:
    ftype = 0x08 | 0x02  # LEN bit set
    if offset > 0:
        ftype |= 0x04
    if fin:
        ftype |= 0x01
    out = bytearray([ftype])
    out.extend(encode_varint(stream_id))
    if offset > 0:
        out.extend(encode_varint(offset))
    out.extend(encode_varint(len(data)))
    out.extend(data)
    return bytes(out)


def encrypt_long_packet(
    pkt_type: str,
    version: int,
    dcid: bytes,
    scid: bytes,
    pn: int,
    payload: bytes,
    keys: QuicKeys,
    token: bytes = b"",
    pad_to: int = 0,
    pn_len: int = 2,
) -> bytes:
    tbits = _long_header_type_bits(pkt_type, version)
    first_byte = 0xC0 | (tbits << 4) | (pn_len - 1)
    hdr_prefix = (
        bytes([first_byte])
        + struct.pack("!I", version)
        + bytes([len(dcid)])
        + dcid
        + bytes([len(scid)])
        + scid
    )
    if pkt_type == "initial":
        hdr_prefix += encode_varint(len(token)) + token

    # Ensure plaintext + tag >= 20 - pn_len so HP sample is valid
    min_pt = max(4 - pn_len, 1)
    pt = bytearray(payload)
    if len(pt) < min_pt:
        pt.extend(b"\x00" * (min_pt - len(pt)))

    if pad_to > 0:
        # Compute length field size roughly and pad
        est_len_field = len(encode_varint(pad_to))
        need = pad_to - (len(hdr_prefix) + est_len_field + pn_len + len(pt) + 16)
        if need > 0:
            pt.extend(b"\x00" * need)

    pn_bytes = pn.to_bytes(pn_len, "big")
    length_val = pn_len + len(pt) + 16
    aad = hdr_prefix + encode_varint(length_val) + pn_bytes
    ct = keys.aead().encrypt(keys.nonce(pn), bytes(pt), aad)

    sample_offset = 4 - pn_len
    sample = ct[sample_offset : sample_offset + 16]
    mask = keys.hp_mask(sample)

    out = bytearray(aad + ct)
    out[0] ^= mask[0] & 0x0F
    pn_pos = len(aad) - pn_len
    for i in range(pn_len):
        out[pn_pos + i] ^= mask[1 + i]
    return bytes(out)


def encrypt_short_packet(
    dcid: bytes,
    pn: int,
    payload: bytes,
    keys: QuicKeys,
    pad_to: int = 0,
    pn_len: int = 2,
    spin: int = 0,
    key_phase: int = 0,
) -> bytes:
    first_byte = 0x40 | (spin << 5) | (key_phase << 2) | (pn_len - 1)
    hdr_prefix = bytes([first_byte]) + dcid
    pt = bytearray(payload)
    min_pt = max(4 - pn_len, 1)
    if len(pt) < min_pt:
        pt.extend(b"\x00" * (min_pt - len(pt)))
    if pad_to > 0:
        need = pad_to - (len(hdr_prefix) + pn_len + len(pt) + 16)
        if need > 0:
            pt.extend(b"\x00" * need)

    pn_bytes = pn.to_bytes(pn_len, "big")
    aad = hdr_prefix + pn_bytes
    ct = keys.aead().encrypt(keys.nonce(pn), bytes(pt), aad)
    sample_offset = 4 - pn_len
    sample = ct[sample_offset : sample_offset + 16]
    mask = keys.hp_mask(sample)

    out = bytearray(aad + ct)
    out[0] ^= mask[0] & 0x1F
    pn_pos = len(hdr_prefix)
    for i in range(pn_len):
        out[pn_pos + i] ^= mask[1 + i]
    return bytes(out)


@dataclass
class DecryptedPacket:
    pkt_type: str  # initial, handshake, short, version_negotiation, retry
    version: int
    dcid: bytes
    scid: bytes
    pn: int
    payload: bytes
    raw_len: int
    token: bytes = b""
    versions: list[int] = field(default_factory=list)


def decrypt_datagram(
    datagram: bytes,
    dcid_len_for_short: int,
    initial_keys: QuicKeys | None,
    handshake_keys: QuicKeys | None = None,
    app_keys: QuicKeys | None = None,
) -> list[DecryptedPacket]:
    """Parse and decrypt all coalesced QUIC packets in a UDP datagram."""
    results: list[DecryptedPacket] = []
    pos = 0
    while pos < len(datagram):
        b0 = datagram[pos]
        if b0 & 0x80:  # Long header
            if pos + 7 > len(datagram):
                break
            version = struct.unpack("!I", datagram[pos + 1 : pos + 5])[0]
            p = pos + 5
            dcid_len = datagram[p]
            p += 1
            if p + dcid_len + 1 > len(datagram):
                break
            dcid = datagram[p : p + dcid_len]
            p += dcid_len
            scid_len = datagram[p]
            p += 1
            if p + scid_len > len(datagram):
                break
            scid = datagram[p : p + scid_len]
            p += scid_len

            if version == 0:
                vers = []
                while p + 4 <= len(datagram):
                    vers.append(struct.unpack("!I", datagram[p : p + 4])[0])
                    p += 4
                results.append(
                    DecryptedPacket("version_negotiation", 0, dcid, scid, 0, b"", len(datagram) - pos, versions=vers)
                )
                break

            tbits = (b0 >> 4) & 0x03
            ptype = _long_header_type_from_bits(tbits, version)
            if ptype == "retry":
                if len(datagram) - p < 16:
                    break
                token = datagram[p : len(datagram) - 16]
                results.append(
                    DecryptedPacket("retry", version, dcid, scid, 0, b"", len(datagram) - pos, token=token)
                )
                break

            try:
                token = b""
                if ptype == "initial":
                    tlen, p = decode_varint(datagram, p)
                    if p + tlen > len(datagram):
                        break
                    token = datagram[p : p + tlen]
                    p += tlen

                pkt_len, p = decode_varint(datagram, p)
            except ValueError:
                break
            pkt_end = p + pkt_len
            if pkt_len <= 0 or pkt_end > len(datagram):
                break

            keys = initial_keys if ptype == "initial" else (handshake_keys if ptype == "handshake" else None)
            if keys is None or p + 20 > pkt_end:
                pos = pkt_end
                continue

            sample = datagram[p + 4 : p + 20]
            mask = keys.hp_mask(sample)
            unmasked_b0 = b0 ^ (mask[0] & 0x0F)
            pn_len = (unmasked_b0 & 0x03) + 1
            pn_bytes = bytes(datagram[p + i] ^ mask[1 + i] for i in range(pn_len))
            pn = int.from_bytes(pn_bytes, "big")

            aad = bytes([unmasked_b0]) + datagram[pos + 1 : p] + pn_bytes
            ct = datagram[p + pn_len : pkt_end]
            try:
                pt = keys.aead().decrypt(keys.nonce(pn), ct, aad)
                results.append(DecryptedPacket(ptype, version, dcid, scid, pn, pt, pkt_end - pos, token=token))
            except Exception:
                pass
            pos = pkt_end
        else:  # Short header (1-RTT) - consumes rest of datagram
            if app_keys is None:
                break
            p = pos + 1
            dcid = datagram[p : p + dcid_len_for_short]
            p += dcid_len_for_short
            if p + 20 > len(datagram):
                break
            sample = datagram[p + 4 : p + 20]
            mask = app_keys.hp_mask(sample)
            unmasked_b0 = b0 ^ (mask[0] & 0x1F)
            pn_len = (unmasked_b0 & 0x03) + 1
            pn_bytes = bytes(datagram[p + i] ^ mask[1 + i] for i in range(pn_len))
            pn = int.from_bytes(pn_bytes, "big")
            aad = bytes([unmasked_b0]) + dcid + pn_bytes
            ct = datagram[p + pn_len :]
            try:
                pt = app_keys.aead().decrypt(app_keys.nonce(pn), ct, aad)
                results.append(DecryptedPacket("short", 0, dcid, b"", pn, pt, len(datagram) - pos))
            except Exception:
                pass
            break
    return results


# --- Frame Parser ---

def parse_frames(payload: bytes) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    pos = 0
    n = len(payload)
    try:
        while pos < n:
            ftype, pos = decode_varint(payload, pos)
            if ftype == 0x00:  # PADDING
                while pos < n and payload[pos] == 0:
                    pos += 1
                continue
            elif ftype == 0x01:  # PING
                frames.append({"type": "PING"})
            elif ftype in (0x02, 0x03):  # ACK
                largest, pos = decode_varint(payload, pos)
                delay, pos = decode_varint(payload, pos)
                rcount, pos = decode_varint(payload, pos)
                first_range, pos = decode_varint(payload, pos)
                for _ in range(rcount):
                    _, pos = decode_varint(payload, pos)
                    _, pos = decode_varint(payload, pos)
                if ftype == 0x03:
                    for _ in range(3):
                        _, pos = decode_varint(payload, pos)
                frames.append({"type": "ACK", "largest": largest})
            elif ftype == 0x04:  # RESET_STREAM
                sid, pos = decode_varint(payload, pos)
                err, pos = decode_varint(payload, pos)
                fsize, pos = decode_varint(payload, pos)
                frames.append({"type": "RESET_STREAM", "stream_id": sid, "error": err})
            elif ftype == 0x05:  # STOP_SENDING
                sid, pos = decode_varint(payload, pos)
                err, pos = decode_varint(payload, pos)
                frames.append({"type": "STOP_SENDING", "stream_id": sid, "error": err})
            elif ftype == 0x06:  # CRYPTO
                off, pos = decode_varint(payload, pos)
                clen, pos = decode_varint(payload, pos)
                if pos + clen > n:
                    break
                data = payload[pos : pos + clen]
                pos += clen
                frames.append({"type": "CRYPTO", "offset": off, "data": data})
            elif ftype == 0x07:  # NEW_TOKEN
                tlen, pos = decode_varint(payload, pos)
                if pos + tlen > n:
                    break
                tok = payload[pos : pos + tlen]
                pos += tlen
                frames.append({"type": "NEW_TOKEN", "token": tok})
            elif 0x08 <= ftype <= 0x0F:  # STREAM
                sid, pos = decode_varint(payload, pos)
                off = 0
                if ftype & 0x04:
                    off, pos = decode_varint(payload, pos)
                if ftype & 0x02:
                    slen, pos = decode_varint(payload, pos)
                    if pos + slen > n:
                        break
                    data = payload[pos : pos + slen]
                    pos += slen
                else:
                    data = payload[pos:]
                    pos = n
                frames.append({"type": "STREAM", "stream_id": sid, "offset": off, "fin": bool(ftype & 0x01), "data": data})
            elif ftype == 0x10:  # MAX_DATA
                v, pos = decode_varint(payload, pos)
                frames.append({"type": "MAX_DATA", "val": v})
            elif ftype == 0x11:  # MAX_STREAM_DATA
                sid, pos = decode_varint(payload, pos)
                v, pos = decode_varint(payload, pos)
                frames.append({"type": "MAX_STREAM_DATA", "stream_id": sid, "val": v})
            elif ftype in (0x12, 0x13):  # MAX_STREAMS
                v, pos = decode_varint(payload, pos)
                frames.append({"type": "MAX_STREAMS", "val": v})
            elif ftype == 0x14:  # DATA_BLOCKED
                _, pos = decode_varint(payload, pos)
            elif ftype == 0x15:  # STREAM_DATA_BLOCKED
                _, pos = decode_varint(payload, pos)
                _, pos = decode_varint(payload, pos)
            elif ftype in (0x16, 0x17):
                _, pos = decode_varint(payload, pos)
            elif ftype == 0x18:  # NEW_CONNECTION_ID
                seq, pos = decode_varint(payload, pos)
                retire, pos = decode_varint(payload, pos)
                if pos >= n:
                    break
                clen = payload[pos]
                pos += 1
                if pos + clen + 16 > n:
                    break
                cid = payload[pos : pos + clen]
                pos += clen
                srt = payload[pos : pos + 16]
                pos += 16
                frames.append({"type": "NEW_CONNECTION_ID", "seq": seq, "retire": retire, "cid": cid, "token": srt})
            elif ftype == 0x19:  # RETIRE_CONNECTION_ID
                seq, pos = decode_varint(payload, pos)
                frames.append({"type": "RETIRE_CONNECTION_ID", "seq": seq})
            elif ftype == 0x1A:  # PATH_CHALLENGE
                if pos + 8 > n:
                    break
                data = payload[pos : pos + 8]
                pos += 8
                frames.append({"type": "PATH_CHALLENGE", "data": data})
            elif ftype == 0x1B:  # PATH_RESPONSE
                if pos + 8 > n:
                    break
                data = payload[pos : pos + 8]
                pos += 8
                frames.append({"type": "PATH_RESPONSE", "data": data})
            elif ftype in (0x1C, 0x1D):  # CONNECTION_CLOSE
                err, pos = decode_varint(payload, pos)
                if ftype == 0x1C:
                    _, pos = decode_varint(payload, pos)
                rlen, pos = decode_varint(payload, pos)
                if pos + rlen > n:
                    break
                reason = payload[pos : pos + rlen].decode("utf-8", "ignore")
                pos += rlen
                frames.append({"type": "CONNECTION_CLOSE", "error": err, "reason": reason})
            elif ftype == 0x1E:  # HANDSHAKE_DONE
                frames.append({"type": "HANDSHAKE_DONE"})
            elif ftype in (0x30, 0x31):  # DATAGRAM
                if ftype == 0x31:
                    dlen, pos = decode_varint(payload, pos)
                    if pos + dlen > n:
                        break
                    pos += dlen
                else:
                    pos = n
            else:
                frames.append({"type": f"UNKNOWN_0x{ftype:x}"})
                break
    except (ValueError, IndexError):
        pass
    return frames


class StreamReassembler:
    def __init__(self) -> None:
        self._chunks: dict[int, bytes] = {}

    def add(self, offset: int, data: bytes) -> None:
        if not data or offset < 0:
            return
        existing = self._chunks.get(offset)
        if existing is None or len(data) > len(existing):
            self._chunks[offset] = data

    def contiguous(self) -> bytes:
        out = bytearray()
        cur = 0
        while True:
            best_end = cur
            best_slice: bytes | None = None
            for off, chunk in self._chunks.items():
                end = off + len(chunk)
                if off <= cur < end and end > best_end:
                    best_end = end
                    best_slice = chunk[cur - off :]
            if best_slice is None:
                break
            out.extend(best_slice)
            cur = best_end
        return bytes(out)


def parse_tls_handshake_messages(buf: bytes) -> list[tuple[int, bytes, bytes]]:
    """Return list of (msg_type, full_msg_bytes, body_bytes)."""
    msgs = []
    pos = 0
    while pos + 4 <= len(buf):
        mtype = buf[pos]
        mlen = int.from_bytes(buf[pos + 1 : pos + 4], "big")
        if pos + 4 + mlen > len(buf):
            break
        full = buf[pos : pos + 4 + mlen]
        body = buf[pos + 4 : pos + 4 + mlen]
        msgs.append((mtype, full, body))
        pos += 4 + mlen
    return msgs


def parse_server_hello(body: bytes) -> dict[str, Any]:
    # legacy_version (2) + random (32) + session_id_len (1) + session_id + cipher (2) + comp (1) + exts
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    cipher = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 3
    ext_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    end = pos + ext_len
    server_x25519 = None
    while pos + 4 <= end:
        et, el = struct.unpack("!HH", body[pos : pos + 4])
        eb = body[pos + 4 : pos + 4 + el]
        pos += 4 + el
        if et == 0x0033 and len(eb) >= 4:
            grp, klen = struct.unpack("!HH", eb[:4])
            if grp == 0x001D:
                server_x25519 = eb[4 : 4 + klen]
    return {"cipher_suite": cipher, "x25519_pub": server_x25519}


def parse_encrypted_extensions_qtp(body: bytes) -> dict[str, Any]:
    if len(body) < 2:
        return {}
    ext_len = struct.unpack("!H", body[:2])[0]
    pos = 2
    end = min(2 + ext_len, len(body))
    info: dict[str, Any] = {}
    while pos + 4 <= end:
        et, el = struct.unpack("!HH", body[pos : pos + 4])
        eb = body[pos + 4 : pos + 4 + el]
        pos += 4 + el
        if et == 0x0039:
            info["transport_params"] = parse_quic_transport_params(eb)
        elif et == 0x0010 and len(eb) >= 3:
            plen = eb[2]
            info["alpn"] = eb[3 : 3 + plen].decode("ascii", "ignore")
    return info


# --- Initial Packet Mutation Strategies (Idea #2) ---

def build_mutated_initial_packets(
    strategy: str,
    server_name: str,
    dcid: bytes,
    scid: bytes,
    x25519_priv: X25519PrivateKey,
    token: bytes = b"",
    version: int = QUIC_V1,
) -> tuple[list[bytes], bytes, QuicKeys, QuicKeys]:
    """Generate one or more UDP datagrams for Client Initial using the named strategy.

    Returns (datagrams, client_hello_bytes, client_init_keys, server_init_keys).
    """
    extra_pad = 400 if strategy == "tls_pad_split_rev" else 0
    ch, sni_start, sni_end = build_tls13_client_hello(server_name, scid, x25519_priv, extra_padding=extra_pad)
    c_keys, s_keys = derive_initial_keys(dcid, version)
    sni_mid = (sni_start + sni_end) // 2

    def pkt(pn: int, frames_bytes: bytes, pad: int = 1200) -> bytes:
        return encrypt_long_packet("initial", version, dcid, scid, pn, frames_bytes, c_keys, token=token, pad_to=pad)

    dgrams: list[bytes] = []

    if strategy in ("baseline", "quic_v2"):
        dgrams.append(pkt(0, build_crypto_frame(0, ch), pad=1200))

    elif strategy == "crypto_sni_split_inorder":
        # 2 separate Initial packets splitting strictly in the middle of SNI
        dgrams.append(pkt(0, build_crypto_frame(0, ch[:sni_mid]), pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(sni_mid, ch[sni_mid:]), pad=1200))

    elif strategy == "crypto_sni_split_reverse":
        # 2 separate Initial packets: 2nd half (offset=sni_mid) FIRST, 1st half (offset=0) SECOND
        dgrams.append(pkt(0, build_crypto_frame(sni_mid, ch[sni_mid:]), pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(0, ch[:sni_mid]), pad=1200))

    elif strategy == "crypto_3part_middle_last":
        # Split into 3 parts: [0..sni_start+2], [sni_start+2..sni_end-2], [sni_end-2..]
        # Send tail first, head second, middle SNI fragment last!
        a = max(1, sni_start + 2)
        b = max(a + 1, sni_end - 2)
        dgrams.append(pkt(0, build_crypto_frame(b, ch[b:]), pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(0, ch[:a]), pad=1200))
        dgrams.append(pkt(2, build_crypto_frame(a, ch[a:b]), pad=1200))

    elif strategy == "single_pkt_multi_crypto_rev":
        # Single 1200B Initial packet, but CRYPTO frames inside are reversed & interleaved with PING/PADDING
        f_tail = build_crypto_frame(sni_mid, ch[sni_mid:])
        f_head = build_crypto_frame(0, ch[:sni_mid])
        payload = b"\x01" + b"\x00" * 16 + f_tail + b"\x01" + b"\x00" * 16 + f_head
        dgrams.append(pkt(0, payload, pad=1200))

    elif strategy == "tiny_chunks_reverse":
        # 24-byte CRYPTO chunks across multiple Initial packets in reverse order
        chunk_size = 24
        chunks = [(off, ch[off : off + chunk_size]) for off in range(0, len(ch), chunk_size)]
        chunks.reverse()
        # Pack ~3 chunks per datagram (or 1 chunk per datagram if <= 10)
        for pn, (off, data) in enumerate(chunks):
            dgrams.append(pkt(pn, build_crypto_frame(off, data), pad=1200 if pn == 0 else 0))

    elif strategy == "tiny_chunks_interleaved_1pkt":
        # Single Initial packet with 16-byte CRYPTO frames in odd-then-even interleaved order
        chunk_size = 16
        chunks = [(off, ch[off : off + chunk_size]) for off in range(0, len(ch), chunk_size)]
        ordered = chunks[1::2] + chunks[0::2]
        payload = b"".join(build_crypto_frame(off, data) for off, data in ordered)
        dgrams.append(pkt(0, payload, pad=1200))

    elif strategy == "ping_first_then_split_rev":
        # Packet 0 has ONLY PING + PADDING (no CRYPTO, no SNI at all!).
        # Packets 1 & 2 carry ClientHello split mid-SNI in reverse order.
        dgrams.append(pkt(0, b"\x01", pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(sni_mid, ch[sni_mid:]), pad=1200))
        dgrams.append(pkt(2, build_crypto_frame(0, ch[:sni_mid]), pad=1200))

    elif strategy == "tls_pad_split_rev":
        # Large ClientHello (~750B with TLS padding extension) split across 3 packets in reverse
        p1 = sni_mid
        p2 = len(ch) - 200
        dgrams.append(pkt(0, build_crypto_frame(p2, ch[p2:]), pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(p1, ch[p1:p2]), pad=1200))
        dgrams.append(pkt(2, build_crypto_frame(0, ch[:p1]), pad=1200))

    elif strategy == "quic_v2_split_rev":
        dgrams.append(pkt(0, build_crypto_frame(sni_mid, ch[sni_mid:]), pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(0, ch[:sni_mid]), pad=1200))

    elif strategy == "quic_v2_ping_split_rev":
        dgrams.append(pkt(0, b"\x01", pad=1200))
        dgrams.append(pkt(1, build_crypto_frame(sni_mid, ch[sni_mid:]), pad=1200))
        dgrams.append(pkt(2, build_crypto_frame(0, ch[:sni_mid]), pad=1200))

    else:
        raise ValueError(f"Unknown strategy: {strategy}")

    return dgrams, ch, c_keys, s_keys


# --- Full QUIC Handshake + HTTP/3 GET Session ---

def build_h3_get_request(host: str, path: str = "/generate_204") -> bytes:
    """Build minimal HTTP/3 HEADERS frame using QPACK static table + literal host/path."""
    # QPACK field section prefix: Required Insert Count=0, Delta Base=0
    qpack = bytearray(b"\x00\x00")
    # :method = GET -> static index 17 -> 0xC0 | 17 = 0xD1
    qpack.append(0xC0 | 17)
    # :scheme = https -> static index 23 -> 0xC0 | 23 = 0xD7
    qpack.append(0xC0 | 23)
    # :path -> literal with name ref static index 1 (0x51), no Huffman
    path_b = path.encode("ascii")
    if path == "/":
        qpack.append(0xC0 | 1)
    else:
        qpack.append(0x50 | 1)
        qpack.extend(_qpack_str(path_b))
    # :authority -> literal with name ref static index 0 (0x50), no Huffman
    host_b = host.encode("ascii")
    qpack.append(0x50 | 0)
    qpack.extend(_qpack_str(host_b))
    # HTTP/3 HEADERS frame: type=0x01, len, payload
    return b"\x01" + encode_varint(len(qpack)) + bytes(qpack)


def _qpack_str(val: bytes) -> bytes:
    # 7-bit prefix integer with H=0
    n = len(val)
    if n < 127:
        return bytes([n]) + val
    out = bytearray([127])
    n -= 127
    while n >= 128:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    out.extend(val)
    return bytes(out)


def parse_h3_status(stream_data: bytes) -> str:
    """Best-effort extract HTTP/3 :status from first HEADERS frame."""
    if len(stream_data) < 4:
        return f"raw({len(stream_data)}B)"
    pos = 0
    while pos < len(stream_data):
        ftype, pos = decode_varint(stream_data, pos)
        flen, pos = decode_varint(stream_data, pos)
        fbody = stream_data[pos : pos + flen]
        pos += flen
        if ftype == 0x01 and len(fbody) >= 3:
            # Skip 2-byte QPACK prefix
            b = fbody[2]
            static_statuses = {
                24: "103", 25: "200", 26: "304", 27: "404", 28: "503",
                63: "100", 64: "204", 65: "206", 66: "302", 67: "400",
                68: "403", 69: "421", 70: "425", 71: "500",
            }
            if b & 0x80 and (b & 0x40):
                idx = b & 0x3F
                if idx == 63 and len(fbody) >= 4:
                    idx = 63 + fbody[3]
                if idx in static_statuses:
                    return static_statuses[idx]
            # Fallback: search ASCII 3-digit status
            for code in (b"200", b"204", b"301", b"302", b"403", b"404"):
                if code in fbody:
                    return code.decode()
            return f"HEADERS({len(fbody)}B:{fbody[:12].hex()})"
    return f"frames({len(stream_data)}B)"


@dataclass
class HandshakeResult:
    ok: bool
    stage: str
    rtt_ms: float = 0.0
    server_scid: bytes = b""
    client_scid: bytes = b""
    cipher_suite: int = 0
    alpn: str = ""
    transport_params: dict[str, Any] = field(default_factory=dict)
    new_cids: list[dict[str, Any]] = field(default_factory=list)
    http3_status: str = ""
    client_app_keys: QuicKeys | None = None
    server_app_keys: QuicKeys | None = None
    next_app_pn: int = 0
    error: str = ""
    version_used: int = QUIC_V1
    packets_rx: int = 0


def create_udp_socket(bind_ip: str = "", bind_if_index: int = 0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if bind_if_index and sys.platform == "win32":
        IP_UNICAST_IF = 31
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", bind_if_index))
    if bind_ip:
        sock.bind((bind_ip, 0))
    return sock


def run_quic_handshake(
    ip: str,
    port: int,
    server_name: str,
    strategy: str = "baseline",
    bind_ip: str = "",
    bind_if_index: int = 0,
    timeout: float = 2.5,
    do_h3_path: str | None = "/generate_204",
    inter_pkt_delay: float = 0.0,
) -> HandshakeResult:
    version = QUIC_V2 if strategy.startswith("quic_v2") else QUIC_V1
    dcid = os.urandom(8)
    scid = os.urandom(8)
    x_priv = X25519PrivateKey.generate()

    sock = create_udp_socket(bind_ip=bind_ip, bind_if_index=bind_if_index)
    sock.settimeout(0.35)
    t0 = time.perf_counter()

    try:
        token = b""
        for attempt in range(2):
            dgrams, ch_bytes, c_init, s_init = build_mutated_initial_packets(
                strategy, server_name, dcid, scid, x_priv, token=token, version=version
            )
            for idx, dg in enumerate(dgrams):
                sock.sendto(dg, (ip, port))
                if inter_pkt_delay > 0 and idx + 1 < len(dgrams):
                    time.sleep(inter_pkt_delay)

            init_crypto = StreamReassembler()
            hs_crypto = StreamReassembler()
            server_scid = b""
            c_hs_keys = s_hs_keys = None
            c_app_keys = s_app_keys = None
            cipher_suite = 0x1301
            hash_cls = hashlib.sha256
            hs_secret = None
            c_hs_secret = None
            s_hs_secret = None
            transcript = bytearray(ch_bytes)
            sh_parsed = False
            ee_info: dict[str, Any] = {}
            new_cids: list[dict[str, Any]] = []
            client_finished_sent = False
            app_pn = 0
            hs_pn = 0
            init_ack_sent = False
            h3_sent = False
            h3_stream0 = StreamReassembler()
            rx_count = 0
            got_retry = False
            got_vn = False
            close_err = ""

            deadline = time.perf_counter() + timeout
            while time.perf_counter() < deadline:
                try:
                    raw, _ = sock.recvfrom(65535)
                except socket.timeout:
                    if sh_parsed and client_finished_sent and not do_h3_path:
                        break
                    continue
                rx_count += 1
                pkts = decrypt_datagram(raw, len(scid), s_init, s_hs_keys, s_app_keys)
                for p in pkts:
                    if p.pkt_type == "version_negotiation":
                        got_vn = True
                        return HandshakeResult(
                            ok=False, stage="version_negotiation",
                            rtt_ms=(time.perf_counter() - t0) * 1000,
                            error=f"server_versions={[hex(v) for v in p.versions]}",
                            version_used=version, packets_rx=rx_count,
                        )
                    if p.pkt_type == "retry":
                        dcid = p.scid
                        token = p.token
                        got_retry = True
                        break
                    if p.pkt_type == "initial":
                        server_scid = p.scid
                        for fr in parse_frames(p.payload):
                            if fr["type"] == "CRYPTO":
                                init_crypto.add(fr["offset"], fr["data"])
                            elif fr["type"] == "CONNECTION_CLOSE":
                                close_err = f"INIT_CLOSE({fr['error']}:{fr['reason']})"
                        if not init_ack_sent:
                            ack_dg = encrypt_long_packet(
                                "initial", version, server_scid or dcid, scid,
                                len(dgrams) + 1, build_ack_frame(p.pn), c_init, token=token, pad_to=1200
                            )
                            sock.sendto(ack_dg, (ip, port))
                            init_ack_sent = True

                        if not sh_parsed:
                            for mtype, full, body in parse_tls_handshake_messages(init_crypto.contiguous()):
                                if mtype == 0x02:  # ServerHello
                                    sh = parse_server_hello(body)
                                    cipher_suite = sh["cipher_suite"]
                                    hash_cls = hashlib.sha384 if cipher_suite == 0x1302 else hashlib.sha256
                                    hlen = hash_cls().digest_size
                                    if not sh["x25519_pub"]:
                                        return HandshakeResult(
                                            ok=False, stage="server_hello_no_x25519",
                                            rtt_ms=(time.perf_counter() - t0) * 1000,
                                            packets_rx=rx_count,
                                        )
                                    shared = x_priv.exchange(X25519PublicKey.from_public_bytes(sh["x25519_pub"]))
                                    transcript.extend(full)
                                    early = hkdf_extract(b"\x00" * hlen, b"\x00" * hlen, hash_cls)
                                    empty_h = hash_cls(b"").digest()
                                    derived = hkdf_expand_label(early, b"derived", empty_h, hlen, hash_cls)
                                    hs_secret = hkdf_extract(derived, shared, hash_cls)
                                    th = hash_cls(bytes(transcript)).digest()
                                    c_hs_secret = hkdf_expand_label(hs_secret, b"c hs traffic", th, hlen, hash_cls)
                                    s_hs_secret = hkdf_expand_label(hs_secret, b"s hs traffic", th, hlen, hash_cls)
                                    c_hs_keys = derive_quic_keys(c_hs_secret, version, cipher_suite)
                                    s_hs_keys = derive_quic_keys(s_hs_secret, version, cipher_suite)
                                    sh_parsed = True

                    elif p.pkt_type == "handshake":
                        if p.scid:
                            server_scid = p.scid
                        for fr in parse_frames(p.payload):
                            if fr["type"] == "CRYPTO":
                                hs_crypto.add(fr["offset"], fr["data"])
                            elif fr["type"] == "CONNECTION_CLOSE":
                                close_err = f"HS_CLOSE({fr['error']}:{fr['reason']})"

                        if sh_parsed and not client_finished_sent:
                            hs_msgs = parse_tls_handshake_messages(hs_crypto.contiguous())
                            has_finished = any(mt == 0x14 for mt, _, _ in hs_msgs)
                            for mt, full, body in hs_msgs:
                                if mt == 0x08:  # EncryptedExtensions
                                    ee_info = parse_encrypted_extensions_qtp(body)
                            if not has_finished and c_hs_keys is not None:
                                # Acknowledge partial Handshake flight so server lifts 3x anti-amplification limit
                                hs_ack = encrypt_long_packet(
                                    "handshake", version, server_scid, scid, hs_pn,
                                    build_ack_frame(p.pn), c_hs_keys, pad_to=0
                                )
                                hs_pn += 1
                                sock.sendto(hs_ack, (ip, port))
                            if has_finished:
                                for mt, full, _ in hs_msgs:
                                    transcript.extend(full)
                                hlen = hash_cls().digest_size
                                th_sf = hash_cls(bytes(transcript)).digest()
                                empty_h = hash_cls(b"").digest()
                                derived2 = hkdf_expand_label(hs_secret, b"derived", empty_h, hlen, hash_cls)
                                master = hkdf_extract(derived2, b"\x00" * hlen, hash_cls)
                                c_app_sec = hkdf_expand_label(master, b"c ap traffic", th_sf, hlen, hash_cls)
                                s_app_sec = hkdf_expand_label(master, b"s ap traffic", th_sf, hlen, hash_cls)
                                c_app_keys = derive_quic_keys(c_app_sec, version, cipher_suite)
                                s_app_keys = derive_quic_keys(s_app_sec, version, cipher_suite)

                                fin_key = hkdf_expand_label(c_hs_secret, b"finished", b"", hlen, hash_cls)
                                verify_data = hmac.new(fin_key, th_sf, hash_cls).digest()
                                fin_msg = b"\x14" + len(verify_data).to_bytes(3, "big") + verify_data
                                hs_payload = build_ack_frame(p.pn) + build_crypto_frame(0, fin_msg)
                                hs_pkt = encrypt_long_packet(
                                    "handshake", version, server_scid, scid, hs_pn, hs_payload, c_hs_keys
                                )
                                hs_pn += 1
                                sock.sendto(hs_pkt, (ip, port))
                                client_finished_sent = True

                                if do_h3_path is not None:
                                    # Uni control stream (id=2): stream type 0x00 + empty SETTINGS (0x04, 0x00)
                                    ctrl_frame = build_stream_frame(2, b"\x00\x04\x00", offset=0, fin=False)
                                    req_frame = build_stream_frame(
                                        0, build_h3_get_request(server_name, do_h3_path), offset=0, fin=True
                                    )
                                    app_pkt = encrypt_short_packet(
                                        server_scid, app_pn, ctrl_frame + req_frame, c_app_keys
                                    )
                                    app_pn += 1
                                    sock.sendto(app_pkt, (ip, port))
                                    h3_sent = True

                    elif p.pkt_type == "short":
                        ack_needed = False
                        for fr in parse_frames(p.payload):
                            if fr["type"] == "NEW_CONNECTION_ID":
                                new_cids.append(fr)
                            elif fr["type"] == "STREAM":
                                ack_needed = True
                                if fr["stream_id"] == 0:
                                    h3_stream0.add(fr["offset"], fr["data"])
                            elif fr["type"] == "HANDSHAKE_DONE":
                                ack_needed = True
                            elif fr["type"] == "CONNECTION_CLOSE":
                                close_err = f"APP_CLOSE({fr['error']}:{fr['reason']})"
                        if ack_needed and c_app_keys:
                            sock.sendto(
                                encrypt_short_packet(server_scid, app_pn, build_ack_frame(p.pn), c_app_keys),
                                (ip, port),
                            )
                            app_pn += 1

                if got_retry:
                    break
                if close_err:
                    break
                if h3_sent and h3_stream0.contiguous():
                    # Wait briefly if more NEW_CONNECTION_ID frames are still in flight
                    if not new_cids:
                        try:
                            raw2, _ = sock.recvfrom(65535)
                            for p2 in decrypt_datagram(raw2, len(scid), s_init, s_hs_keys, s_app_keys):
                                if p2.pkt_type == "short":
                                    for fr in parse_frames(p2.payload):
                                        if fr["type"] == "NEW_CONNECTION_ID":
                                            new_cids.append(fr)
                        except socket.timeout:
                            pass
                    break
                if client_finished_sent and do_h3_path is None and new_cids:
                    break

            if got_retry and attempt == 0:
                continue

            rtt = (time.perf_counter() - t0) * 1000
            h3_data = h3_stream0.contiguous()
            h3_status = parse_h3_status(h3_data) if h3_data else ""
            if h3_status:
                stage = "HTTP3_OK"
                ok = True
            elif client_finished_sent:
                stage = "HANDSHAKE_OK"
                ok = True
            elif sh_parsed:
                stage = "SERVER_HELLO_ONLY"
                ok = False
            else:
                stage = "TIMEOUT" if rx_count == 0 else "NO_SERVER_HELLO"
                ok = False

            return HandshakeResult(
                ok=ok,
                stage=stage,
                rtt_ms=rtt,
                server_scid=server_scid,
                client_scid=scid,
                cipher_suite=cipher_suite,
                alpn=ee_info.get("alpn", ""),
                transport_params=ee_info.get("transport_params", {}),
                new_cids=new_cids,
                http3_status=h3_status,
                client_app_keys=c_app_keys,
                server_app_keys=s_app_keys,
                next_app_pn=app_pn,
                error=close_err,
                version_used=version,
                packets_rx=rx_count,
            )
    finally:
        sock.close()
    return HandshakeResult(ok=False, stage="FAILED")
