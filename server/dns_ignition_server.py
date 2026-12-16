#!/usr/bin/env python3
"""Production isolated authoritative DNS-Ignition server for QuicBraslet.

Implements RFC 1035 TXT transport with EDNS0 1232B, DNS 0x20 mixed-case QNAME
preservation, strict SSRF filtering (public unicast IPv4 only, port 443 only),
bounded concurrent flows, and a hard 32 KB / 25s cap per flow.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import logging
import signal
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

DEFAULT_BIND_IP = "95.182.96.140"
DEFAULT_BIND_PORT = 53
DEFAULT_ZONE = "q.rutrakcer.com"
DEFAULT_NS_HOST = "nsq.rutrakcer.com"

MAX_FLOW_BYTES = 32768
FLOW_TTL_S = 25.0
MAX_CONCURRENT_FLOWS = 1024
RX_CHUNK_RAW = 480  # 640 Base64 chars -> total UDP DNS packet ~820B (< 1232B EDNS0)

DNS_QTYPE_A = 1
DNS_QTYPE_NS = 2
DNS_QTYPE_SOA = 6
DNS_QTYPE_TXT = 16
DNS_QCLASS_IN = 1
DNS_OPT_TYPE = 41
EDNS_UDP_SIZE = 1232

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_HEX_CHARS = frozenset("0123456789abcdef")
_B32_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("braslet-dns-ignition")


class MalformedPacketError(ValueError):
    """Raised when an incoming DNS packet fails strict RFC 1035 validation."""


def is_public_unicast_ipv4(ip_str: str) -> bool:
    """Strictly allow only globally routable public unicast IPv4 addresses."""
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip in _CGNAT_NET:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return bool(ip.is_global)


def encode_qname(name: str) -> bytes:
    """Encode an ASCII domain name in DNS wire format while preserving case."""
    out = bytearray()
    cleaned = name.strip(".")
    if cleaned:
        for part in cleaned.split("."):
            if not part:
                raise MalformedPacketError("empty label")
            pb = part.encode("ascii")
            if len(pb) > 63:
                raise MalformedPacketError("label exceeds 63 bytes")
            out.append(len(pb))
            out.extend(pb)
    out.append(0)
    if len(out) > 255:
        raise MalformedPacketError("qname exceeds 255 bytes")
    return bytes(out)


def decode_qname_exact(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS QNAME with strict bounds, compression-loop, and length guards."""
    pkt_len = len(packet)
    if offset < 12 or offset >= pkt_len:
        raise MalformedPacketError("invalid qname offset")

    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen_ptrs: set[int] = set()
    total_wire_len = 1  # account for terminating root zero byte

    for _ in range(128):
        if pos < 0 or pos >= pkt_len:
            raise MalformedPacketError("qname out of bounds")
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            return ".".join(labels), end_pos

        label_type = length & 0xC0
        if label_type == 0xC0:
            if pos + 1 >= pkt_len:
                raise MalformedPacketError("truncated compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr < 12 or ptr >= pkt_len or ptr in seen_ptrs:
                raise MalformedPacketError("invalid or looping compression pointer")
            seen_ptrs.add(ptr)
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            continue

        if label_type != 0:
            raise MalformedPacketError("unsupported label type")

        pos += 1
        if pos + length > pkt_len:
            raise MalformedPacketError("truncated label")
        total_wire_len += length + 1
        if total_wire_len > 255:
            raise MalformedPacketError("qname exceeds 255 bytes")

        try:
            label = packet[pos : pos + length].decode("ascii")
        except UnicodeDecodeError as exc:
            raise MalformedPacketError("non-ascii label") from exc
        if "." in label:
            raise MalformedPacketError("dot in label")

        labels.append(label)
        pos += length

    raise MalformedPacketError("qname exceeded max decompression steps")


def parse_query(packet: bytes) -> tuple[int, str, int, int, bool]:
    """Parse and strictly validate a DNS query packet.

    Returns (txid, raw_qname, qtype, qclass, rd).
    """
    if len(packet) < 12:
        raise MalformedPacketError("packet shorter than 12 bytes")

    txid, flags, qd, _an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) != 0:
        raise MalformedPacketError("ignoring response packet")
    if qd < 1:
        raise MalformedPacketError("qdcount is zero")

    raw_qname, off = decode_qname_exact(packet, 12)
    if off + 4 > len(packet):
        raise MalformedPacketError("truncated question trailer")
    qtype, qclass = struct.unpack("!HH", packet[off : off + 4])
    rd = bool(flags & 0x0100)
    return txid, raw_qname, qtype, qclass, rd


def make_txt_rdata(payload: bytes) -> bytes:
    """Encode TXT RDATA as <=255-byte length-prefixed character strings."""
    out = bytearray()
    if not payload:
        out.append(0)
        return bytes(out)
    for i in range(0, len(payload), 255):
        piece = payload[i : i + 255]
        out.append(len(piece))
        out.extend(piece)
    return bytes(out)


def build_response(
    txid: int,
    raw_qname: str,
    qtype: int,
    qclass: int,
    rd: bool,
    answers: list[tuple[int, int, bytes]],
    rcode: int = RCODE_NOERROR,
) -> bytes:
    """Build an RFC 1035 + EDNS0 1232B response preserving exact mixed-case raw_qname."""
    flags = 0x8400 | (0x0100 if rd else 0) | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, len(answers), 0, 1)
    q_wire = encode_qname(raw_qname) + struct.pack("!HH", qtype, qclass)
    ans_wire = bytearray()
    for rtype, ttl, rdata in answers:
        ans_wire.extend(struct.pack("!HHHIH", 0xC00C, rtype, DNS_QCLASS_IN, ttl, len(rdata)))
        ans_wire.extend(rdata)
    opt = b"\x00" + struct.pack("!HHIH", DNS_OPT_TYPE, EDNS_UDP_SIZE, 0, 0)
    pkt = hdr + q_wire + bytes(ans_wire) + opt
    if len(pkt) > EDNS_UDP_SIZE:
        raise ValueError(f"DNS response {len(pkt)}B exceeds EDNS0 {EDNS_UDP_SIZE}B")
    return pkt


def build_formerr_response(packet: bytes) -> bytes | None:
    """Return a minimal 12-byte FORMERR only if the packet has a valid query header."""
    if len(packet) < 12:
        return None
    txid, flags, *_ = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) != 0:
        return None
    rd = bool(flags & 0x0100)
    resp_flags = 0x8400 | (0x0100 if rd else 0) | RCODE_FORMERR
    return struct.pack("!HHHHHH", txid & 0xFFFF, resp_flags, 0, 0, 0, 0)


class LiveFlow:
    """Single short-lived UDP:443 QUIC ignition flow capped at 32 KB / 25s."""

    def __init__(
        self,
        fid: str,
        dst_ip: str,
        max_flow_bytes: int = MAX_FLOW_BYTES,
        flow_ttl_s: float = FLOW_TTL_S,
    ) -> None:
        self.fid = fid
        self.dst_ip = dst_ip
        self.max_flow_bytes = max_flow_bytes
        self.flow_ttl_s = flow_ttl_s
        self.created = time.monotonic()
        self.lock = threading.Lock()
        self.rx_cond = threading.Condition(self.lock)
        self.uplink: dict[int, dict[int, bytes]] = {}
        self.sent_seqs: set[int] = set()
        self.rx_chunks: list[bytes] = []
        self.rx_tail = bytearray()
        self.rx_seq = 0
        self.total_bytes = 0
        self.closed = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(0.2)
        self._th = threading.Thread(target=self._rx_loop, daemon=True)
        self._th.start()

    def is_expired(self, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        return self.closed or (t - self.created) >= self.flow_ttl_s

    def _rx_loop(self) -> None:
        try:
            while not self.closed and (time.monotonic() - self.created) < self.flow_ttl_s:
                try:
                    data, _ = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                with self.rx_cond:
                    if self.closed:
                        break
                    if self.total_bytes + len(data) > self.max_flow_bytes:
                        self._close_locked()
                        break
                    self.total_bytes += len(data)
                    self.rx_tail.extend(struct.pack("!H", len(data)) + data)
                    while len(self.rx_tail) >= RX_CHUNK_RAW:
                        self.rx_chunks.append(bytes(self.rx_tail[:RX_CHUNK_RAW]))
                        del self.rx_tail[:RX_CHUNK_RAW]
                    self.rx_seq += 1
                    self.rx_cond.notify_all()
        finally:
            self.close()

    def add_frag(self, seq: int, idx: int, tot: int, data: bytes) -> tuple[bool, int]:
        """Store an uplink fragment.

        Returns (completed_datagram, rx_seq_before_send).
        """
        dgram: bytes | None = None
        rx_seq_before = 0
        with self.lock:
            if (
                self.closed
                or (time.monotonic() - self.created) >= self.flow_ttl_s
                or seq in self.sent_seqs
                or tot < 1
                or tot > 32
                or idx < 0
                or idx >= tot
            ):
                return False, 0
            if seq not in self.uplink and len(self.uplink) >= 64:
                return False, 0
            bucket = self.uplink.setdefault(seq, {})
            bucket[idx] = data
            if len(bucket) == tot:
                dgram = b"".join(bucket[i] for i in range(tot))
                del self.uplink[seq]
                if len(self.sent_seqs) >= 256:
                    self._close_locked()
                    return False, 0
                self.sent_seqs.add(seq)
                if self.total_bytes + len(dgram) > self.max_flow_bytes:
                    self._close_locked()
                    return False, 0
                self.total_bytes += len(dgram)
                rx_seq_before = self.rx_seq

        if dgram is not None:
            try:
                self.sock.sendto(dgram, (self.dst_ip, 443))
            except OSError:
                self.close()
                return False, rx_seq_before
            return True, rx_seq_before
        return False, 0

    def wait_for_rx_after(self, prev_seq: int, timeout_s: float = 0.28) -> bool:
        deadline = time.monotonic() + timeout_s
        with self.rx_cond:
            while not self.closed and self.rx_seq == prev_seq:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.rx_cond.wait(timeout=remaining)
            return self.rx_seq != prev_seq

    def wait_for_chunk(self, cidx: int, timeout_s: float = 0.22) -> list[bytes]:
        deadline = time.monotonic() + timeout_s
        with self.rx_cond:
            self._flush_tail_locked()
            while not self.closed and cidx >= len(self.rx_chunks):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.rx_cond.wait(timeout=remaining)
                self._flush_tail_locked()
            return list(self.rx_chunks)

    def _flush_tail_locked(self) -> None:
        if self.rx_tail:
            self.rx_chunks.append(bytes(self.rx_tail))
            self.rx_tail.clear()

    def snapshot_chunks(self) -> list[bytes]:
        with self.lock:
            self._flush_tail_locked()
            return list(self.rx_chunks)

    def _close_locked(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.rx_cond.notify_all()
        try:
            self.sock.close()
        except OSError:
            pass

    def close(self) -> None:
        with self.rx_cond:
            self._close_locked()


class DnsIgnitionService:
    """Authoritative UDP DNS-Ignition server with bounded flows and worker pool."""

    def __init__(
        self,
        bind_ip: str = DEFAULT_BIND_IP,
        bind_port: int = DEFAULT_BIND_PORT,
        zone: str = DEFAULT_ZONE,
        ns_host: str = DEFAULT_NS_HOST,
        max_flow_bytes: int = MAX_FLOW_BYTES,
        flow_ttl_s: float = FLOW_TTL_S,
        max_flows: int = MAX_CONCURRENT_FLOWS,
        max_workers: int = 64,
    ) -> None:
        self.bind_ip = bind_ip
        self.bind_port = bind_port
        self.zone = zone.lower().strip(".")
        self.ns_host = ns_host.lower().strip(".")
        self.max_flow_bytes = max_flow_bytes
        self.flow_ttl_s = flow_ttl_s
        self.max_flows = max_flows

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind_ip, self.bind_port))
        self.sock.settimeout(0.5)
        self.actual_port = self.sock.getsockname()[1]

        self.flows: dict[str, LiveFlow] = {}
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="dns-ign")
        self.stats = {"queries": 0, "flows": 0, "denied": 0, "malformed": 0}

    def _purge_expired_locked(self, now: float | None = None) -> None:
        t = time.monotonic() if now is None else now
        stale = [k for k, v in self.flows.items() if v.is_expired(t)]
        for k in stale:
            self.flows.pop(k).close()

    def _gc_loop(self) -> None:
        while not self.stop_event.wait(5.0):
            with self.lock:
                self._purge_expired_locked()

    def _send_packet(self, pkt: bytes, addr: tuple[str, int]) -> None:
        try:
            self.sock.sendto(pkt, addr)
        except OSError:
            pass

    @staticmethod
    def _is_valid_fid(fid: str) -> bool:
        return 1 <= len(fid) <= 16 and all(ch in _HEX_CHARS for ch in fid)

    @staticmethod
    def _parse_dst_hex(dst_hex: str) -> str | None:
        if len(dst_hex) != 8 or not all(ch in _HEX_CHARS for ch in dst_hex):
            return None
        try:
            return socket.inet_ntoa(bytes.fromhex(dst_hex))
        except (ValueError, OSError):
            return None

    @staticmethod
    def _decode_b32_labels(labels: list[str]) -> bytes | None:
        b32_str = "".join(labels).upper()
        if not b32_str or not all(ch in _B32_CHARS for ch in b32_str):
            return None
        pad = "=" * ((8 - (len(b32_str) % 8)) % 8)
        try:
            return base64.b32decode(b32_str + pad, casefold=False)
        except (binascii.Error, ValueError):
            return None

    def handle_packet(self, raw: bytes, addr: tuple[str, int]) -> None:
        try:
            txid, raw_qname, qtype, qclass, rd = parse_query(raw)
        except MalformedPacketError:
            with self.lock:
                self.stats["malformed"] += 1
            err_pkt = build_formerr_response(raw)
            if err_pkt is not None:
                self._send_packet(err_pkt, addr)
            return

        if qclass != DNS_QCLASS_IN:
            self._send_packet(
                build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_REFUSED),
                addr,
            )
            return

        low = raw_qname.lower().strip(".")
        with self.lock:
            self.stats["queries"] += 1

        # Zone apex NS/SOA queries from recursive resolvers (8.8.8.8, 77.88.8.8, 1.1.1.1)
        if low == self.zone:
            if qtype == DNS_QTYPE_NS:
                ans = [(DNS_QTYPE_NS, 60, encode_qname(self.ns_host))]
                self._send_packet(build_response(txid, raw_qname, qtype, qclass, rd, ans), addr)
                return
            if qtype == DNS_QTYPE_SOA:
                soa = (
                    encode_qname(self.ns_host)
                    + encode_qname("hostmaster." + self.zone)
                    + struct.pack("!IIIII", 1, 300, 60, 3600, 10)
                )
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [(DNS_QTYPE_SOA, 60, soa)]),
                    addr,
                )
                return
            self._send_packet(build_response(txid, raw_qname, qtype, qclass, rd, []), addr)
            return

        if not low.endswith("." + self.zone):
            self._send_packet(
                build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_REFUSED),
                addr,
            )
            return

        if qtype != DNS_QTYPE_TXT:
            self._send_packet(build_response(txid, raw_qname, qtype, qclass, rd, []), addr)
            return

        prefix = low[: -(len(self.zone) + 1)]
        parts = prefix.split(".")
        cmd = parts[0]

        if cmd == "ping" and len(parts) >= 1:
            resp = build_response(
                txid,
                raw_qname,
                qtype,
                qclass,
                rd,
                [(DNS_QTYPE_TXT, 0, make_txt_rdata(b"PONG_QB_DNS_IGN"))],
            )
            self._send_packet(resp, addr)
            return

        if cmd == "u" and len(parts) >= 8:
            fid = parts[1]
            dst_ip = self._parse_dst_hex(parts[2])
            if not self._is_valid_fid(fid) or dst_ip is None:
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return

            if not is_public_unicast_ipv4(dst_ip):
                with self.lock:
                    self.stats["denied"] += 1
                resp = build_response(
                    txid,
                    raw_qname,
                    qtype,
                    qclass,
                    rd,
                    [(DNS_QTYPE_TXT, 0, make_txt_rdata(b"DENY"))],
                )
                self._send_packet(resp, addr)
                return

            if not (parts[3].isdigit() and parts[4].isdigit() and parts[5].isdigit()):
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return

            seq = int(parts[3])
            idx = int(parts[4])
            tot = int(parts[5])
            if seq < 0 or tot < 1 or tot > 32 or idx < 0 or idx >= tot:
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return

            frag = self._decode_b32_labels(parts[6:-1])
            if frag is None:
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return

            with self.lock:
                fl = self.flows.get(fid)
                if fl is not None and fl.is_expired():
                    self.flows.pop(fid, None)
                    fl.close()
                    fl = None
                if fl is None:
                    self._purge_expired_locked()
                    if len(self.flows) >= self.max_flows:
                        self._send_packet(
                            build_response(
                                txid,
                                raw_qname,
                                qtype,
                                qclass,
                                rd,
                                [],
                                rcode=RCODE_SERVFAIL,
                            ),
                            addr,
                        )
                        return
                    fl = LiveFlow(
                        fid,
                        dst_ip,
                        max_flow_bytes=self.max_flow_bytes,
                        flow_ttl_s=self.flow_ttl_s,
                    )
                    self.flows[fid] = fl
                    self.stats["flows"] += 1
                elif fl.dst_ip != dst_ip:
                    # Reject flow ID hijacking toward a different destination IP
                    self.stats["denied"] += 1
                    resp = build_response(
                        txid,
                        raw_qname,
                        qtype,
                        qclass,
                        rd,
                        [(DNS_QTYPE_TXT, 0, make_txt_rdata(b"DENY"))],
                    )
                    self._send_packet(resp, addr)
                    return

            completed, rx_seq_before = fl.add_frag(seq, idx, tot, frag)
            if completed:
                if fl.wait_for_rx_after(rx_seq_before, timeout_s=0.28):
                    time.sleep(0.04)
                chunks = fl.snapshot_chunks()
                if chunks:
                    b64 = base64.b64encode(chunks[0]).decode("ascii")
                    txt = f"{len(chunks)}:0:{b64}".encode("ascii")
                else:
                    txt = b"0:0:"
            else:
                txt = b"ACK"

            resp = build_response(
                txid,
                raw_qname,
                qtype,
                qclass,
                rd,
                [(DNS_QTYPE_TXT, 0, make_txt_rdata(txt))],
            )
            self._send_packet(resp, addr)
            return

        if cmd == "p" and len(parts) >= 4:
            fid = parts[1]
            if not self._is_valid_fid(fid) or not parts[2].isdigit():
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return
            cidx = int(parts[2])
            if cidx < 0 or cidx >= 1024:
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return

            with self.lock:
                fl = self.flows.get(fid)
                if fl is not None and fl.is_expired():
                    self.flows.pop(fid, None)
                    fl.close()
                    fl = None

            if fl is not None:
                chunks = fl.snapshot_chunks()
                if cidx >= len(chunks):
                    chunks = fl.wait_for_chunk(cidx, timeout_s=0.22)
                if cidx < len(chunks):
                    b64 = base64.b64encode(chunks[cidx]).decode("ascii")
                    txt = f"{len(chunks)}:{cidx}:{b64}".encode("ascii")
                else:
                    txt = f"{len(chunks)}:{cidx}:".encode("ascii")
            else:
                txt = b"0:0:"

            resp = build_response(
                txid,
                raw_qname,
                qtype,
                qclass,
                rd,
                [(DNS_QTYPE_TXT, 0, make_txt_rdata(txt))],
            )
            self._send_packet(resp, addr)
            return

        if cmd == "c" and len(parts) >= 3:
            fid = parts[1]
            if not self._is_valid_fid(fid):
                self._send_packet(
                    build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_FORMERR),
                    addr,
                )
                return
            with self.lock:
                fl = self.flows.pop(fid, None)
            if fl is not None:
                fl.close()
            resp = build_response(
                txid,
                raw_qname,
                qtype,
                qclass,
                rd,
                [(DNS_QTYPE_TXT, 0, make_txt_rdata(b"BYE"))],
            )
            self._send_packet(resp, addr)
            return

        self._send_packet(
            build_response(txid, raw_qname, qtype, qclass, rd, [], rcode=RCODE_NXDOMAIN),
            addr,
        )

    def serve_forever(self) -> None:
        log.info(
            "Listening on %s:%d for zone *.%s (NS %s, max_flows=%d, max_flow_bytes=%d)",
            self.bind_ip,
            self.actual_port,
            self.zone,
            self.ns_host,
            self.max_flows,
            self.max_flow_bytes,
        )
        gc_thread = threading.Thread(target=self._gc_loop, daemon=True)
        gc_thread.start()

        while not self.stop_event.is_set():
            try:
                raw, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.executor.submit(self.handle_packet, raw, addr)
            except RuntimeError:
                break

    def close(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        with self.lock:
            for fl in self.flows.values():
                fl.close()
            self.flows.clear()
        self.executor.shutdown(wait=False, cancel_futures=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="QuicBraslet isolated DNS-Ignition server")
    parser.add_argument("--bind", default=DEFAULT_BIND_IP, help="IPv4 address to bind (default: 95.182.96.140)")
    parser.add_argument("--port", type=int, default=DEFAULT_BIND_PORT, help="UDP port to bind (default: 53)")
    parser.add_argument("--zone", default=DEFAULT_ZONE, help="Authoritative DNS zone (default: q.rutrakcer.com)")
    parser.add_argument("--ns", default=DEFAULT_NS_HOST, help="NS host (default: nsq.rutrakcer.com)")
    parser.add_argument("--max-flow-bytes", type=int, default=MAX_FLOW_BYTES, help="Max uplink+downlink bytes per flow")
    parser.add_argument("--flow-ttl", type=float, default=FLOW_TTL_S, help="Flow TTL in seconds")
    parser.add_argument("--max-flows", type=int, default=MAX_CONCURRENT_FLOWS, help="Max concurrent flows")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    service = DnsIgnitionService(
        bind_ip=args.bind,
        bind_port=args.port,
        zone=args.zone,
        ns_host=args.ns,
        max_flow_bytes=args.max_flow_bytes,
        flow_ttl_s=args.flow_ttl,
        max_flows=args.max_flows,
    )

    def _shutdown(_signum: int, _frame: object) -> None:
        log.info("Shutting down DNS-Ignition service")
        service.close()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        service.serve_forever()
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
