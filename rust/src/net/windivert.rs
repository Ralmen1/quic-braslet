use libloading::Library;
use rand::RngCore;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CString};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use super::quic_core::{compute_sni_cut_offsets, parse_sni_with_offset};
use super::types::{domain_matches, is_public_unicast_ipv4, MULTI_PART_PUBLIC_SUFFIXES};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub data_rest: [u8; 56],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            if_idx: 0,
            sub_if_idx: 0,
            data_rest: [0u8; 56],
        }
    }
}

pub const WINDIVERT_LAYER_NETWORK: c_int = 0;
pub const WINDIVERT_FLAG_NONE: u64 = 0;
pub const WINDIVERT_SHUTDOWN_RECV: c_int = 1;
const WINDIVERT_SHUTDOWN_BOTH: c_int = 3;
pub const INVALID_HANDLE_VALUE: isize = -1;
pub const FLAG_OUTBOUND: u32 = 1 << 17;
pub const FLAG_IPV6: u32 = 1 << 20;
pub const FLAG_TCP_CHECKSUM: u32 = 1 << 22;
pub const FLAG_UDP_CHECKSUM: u32 = 1 << 23;

pub fn make_inbound_addr(out_addr: &WinDivertAddress, is_ipv6: bool) -> WinDivertAddress {
    WinDivertAddress {
        timestamp: 0,
        flags: if is_ipv6 { FLAG_IPV6 } else { 0 },
        reserved2: 0,
        if_idx: out_addr.if_idx,
        sub_if_idx: out_addr.sub_if_idx,
        data_rest: [0u8; 56],
    }
}

type FnWinDivertOpen = unsafe extern "C" fn(*const c_char, c_int, i16, u64) -> isize;
type FnWinDivertRecv =
    unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> c_int;
type FnWinDivertSend =
    unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> c_int;
type FnWinDivertClose = unsafe extern "C" fn(isize) -> c_int;
type FnWinDivertShutdown = unsafe extern "C" fn(isize, c_int) -> c_int;
type FnWinDivertCalcChecksums =
    unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> c_int;
type FnWinDivertCompileFilter =
    unsafe extern "C" fn(*const c_char, c_int, *mut c_char, u32, *mut *const c_char, *mut u32) -> c_int;

pub struct WinDivertDll {
    _lib: Library,
    fn_open: FnWinDivertOpen,
    fn_recv: FnWinDivertRecv,
    fn_send: FnWinDivertSend,
    fn_close: FnWinDivertClose,
    fn_shutdown: Option<FnWinDivertShutdown>,
    fn_calc_checksums: FnWinDivertCalcChecksums,
    fn_compile_filter: FnWinDivertCompileFilter,
}

unsafe impl Send for WinDivertDll {}
unsafe impl Sync for WinDivertDll {}

pub fn resolve_windivert_dll() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("bin").join("WinDivert.dll"));
            candidates.push(dir.join("WinDivert.dll"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("bin").join("WinDivert.dll"));
        candidates.push(cwd.join("..").join("bin").join("WinDivert.dll"));
    }
    #[cfg(any(debug_assertions, test))]
    {
        let manifest_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("bin")
            .join("WinDivert.dll");
        candidates.push(manifest_bin);
    }

    for p in &candidates {
        if p.exists() {
            return p.clone();
        }
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("bin/WinDivert.dll"))
}

impl WinDivertDll {
    pub fn load(dll_path: Option<&Path>) -> Result<Self, String> {
        let path = dll_path
            .map(PathBuf::from)
            .unwrap_or_else(resolve_windivert_dll);
        if !path.exists() {
            return Err(format!(
                "Не найден драйвер WinDivert.dll ({}). Скачай официальный WinDivert 2.2.2 и положи WinDivert.dll + WinDivert64.sys в папку bin/.",
                path.display()
            ));
        }
        unsafe {
            let lib = Library::new(&path)
                .map_err(|e| format!("Ошибка загрузки WinDivert.dll: {}", e))?;
            let fn_open: FnWinDivertOpen = *lib
                .get(b"WinDivertOpen\0")
                .map_err(|e| e.to_string())?;
            let fn_recv: FnWinDivertRecv = *lib
                .get(b"WinDivertRecv\0")
                .map_err(|e| e.to_string())?;
            let fn_send: FnWinDivertSend = *lib
                .get(b"WinDivertSend\0")
                .map_err(|e| e.to_string())?;
            let fn_close: FnWinDivertClose = *lib
                .get(b"WinDivertClose\0")
                .map_err(|e| e.to_string())?;
            let fn_shutdown: Option<FnWinDivertShutdown> = lib
                .get::<FnWinDivertShutdown>(b"WinDivertShutdown\0")
                .ok()
                .map(|s| *s);
            let fn_calc_checksums: FnWinDivertCalcChecksums = *lib
                .get(b"WinDivertHelperCalcChecksums\0")
                .map_err(|e| e.to_string())?;
            let fn_compile_filter: FnWinDivertCompileFilter = *lib
                .get(b"WinDivertHelperCompileFilter\0")
                .map_err(|e| e.to_string())?;
            Ok(Self {
                _lib: lib,
                fn_open,
                fn_recv,
                fn_send,
                fn_close,
                fn_shutdown,
                fn_calc_checksums,
                fn_compile_filter,
            })
        }
    }

    pub fn open(&self, filter: &str, layer: c_int, priority: i16, flags: u64) -> Result<isize, String> {
        let c_flt = CString::new(filter).map_err(|e| e.to_string())?;
        let h = unsafe { (self.fn_open)(c_flt.as_ptr(), layer, priority, flags) };
        if h == 0 || h == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "WinDivertOpen failed ({}). Запусти приложение от имени администратора.",
                err
            ));
        }
        Ok(h)
    }

    pub fn recv(&self, handle: isize, buf: &mut [u8], addr: &mut WinDivertAddress) -> Option<usize> {
        let mut recv_len: u32 = 0;
        let ok = unsafe {
            (self.fn_recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                addr as *mut WinDivertAddress,
            )
        };
        if ok != 0 {
            Some(recv_len as usize)
        } else {
            None
        }
    }

    pub fn send(&self, handle: isize, pkt: &[u8], addr: &WinDivertAddress) -> bool {
        let ok = unsafe {
            (self.fn_send)(
                handle,
                pkt.as_ptr() as *const c_void,
                pkt.len() as u32,
                std::ptr::null_mut(),
                addr as *const WinDivertAddress,
            )
        };
        ok != 0
    }

    pub fn shutdown_recv(&self, handle: isize) -> bool {
        if handle != 0 && handle != INVALID_HANDLE_VALUE {
            if let Some(f) = self.fn_shutdown {
                return unsafe { f(handle, WINDIVERT_SHUTDOWN_RECV) != 0 };
            }
        }
        false
    }

    pub fn shutdown(&self, handle: isize) {
        if handle != 0 && handle != INVALID_HANDLE_VALUE {
            if let Some(f) = self.fn_shutdown {
                unsafe {
                    f(handle, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
        }
    }

    pub fn close_raw(&self, handle: isize) {
        if handle != 0 && handle != INVALID_HANDLE_VALUE {
            unsafe {
                (self.fn_close)(handle);
            }
        }
    }

    pub fn close(&self, handle: isize) {
        if handle != 0 && handle != INVALID_HANDLE_VALUE {
            self.shutdown(handle);
            unsafe {
                (self.fn_close)(handle);
            }
        }
    }

    pub fn calc_checksums(&self, pkt: &mut [u8], addr: &mut WinDivertAddress) {
        unsafe {
            (self.fn_calc_checksums)(
                pkt.as_mut_ptr() as *mut c_void,
                pkt.len() as u32,
                addr as *mut WinDivertAddress,
                0,
            );
        }
    }

    pub fn compile_filter(&self, filter: &str) -> Result<(), String> {
        let c_flt = CString::new(filter).map_err(|e| e.to_string())?;
        let mut obj = vec![0i8; 4096];
        let mut err_str: *const c_char = std::ptr::null();
        let mut err_pos: u32 = 0;
        let ok = unsafe {
            (self.fn_compile_filter)(
                c_flt.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                obj.as_mut_ptr(),
                obj.len() as u32,
                &mut err_str,
                &mut err_pos,
            )
        };
        if ok == 0 {
            return Err(format!("WinDivert filter compile failed at pos {}", err_pos));
        }
        Ok(())
    }
}

// --- Packet Parsers & Builders ---

pub fn parse_ipv4_udp(pkt: &[u8]) -> Option<(String, u16, String, u16, &[u8])> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    let end = (ihl + udp_len).min(pkt.len());
    if end < ihl + 8 {
        return None;
    }
    Some((src_ip, src_port, dst_ip, dst_port, &pkt[ihl + 8..end]))
}

pub fn parse_ipv6_udp(pkt: &[u8]) -> Option<([u8; 16], u16, [u8; 16], u16, &[u8])> {
    if pkt.len() < 48 || (pkt[0] >> 4) != 6 || pkt[6] != 17 {
        return None;
    }
    let mut src16 = [0u8; 16];
    let mut dst16 = [0u8; 16];
    src16.copy_from_slice(&pkt[8..24]);
    dst16.copy_from_slice(&pkt[24..40]);
    let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
    let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
    let udp_len = u16::from_be_bytes([pkt[44], pkt[45]]) as usize;
    let end = (40 + udp_len).min(pkt.len());
    if end < 48 {
        return None;
    }
    Some((src16, src_port, dst16, dst_port, &pkt[48..end]))
}

pub fn build_ipv4_udp_packet(
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    payload: &[u8],
    ip_id: u16,
    ttl: u8,
) -> Option<Vec<u8>> {
    let s_v4: Ipv4Addr = src_ip.parse().ok()?;
    let d_v4: Ipv4Addr = dst_ip.parse().ok()?;
    let total_len = (20 + 8 + payload.len()) as u16;
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&ip_id.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(ttl);
    pkt.push(17);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&s_v4.octets());
    pkt.extend_from_slice(&d_v4.octets());
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    Some(pkt)
}

pub fn build_ipv6_udp_packet(
    src_ip16: &[u8; 16],
    src_port: u16,
    dst_ip16: &[u8; 16],
    dst_port: u16,
    payload: &[u8],
    hop_limit: u8,
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(40 + udp_len as usize);
    pkt.extend_from_slice(&0x6000_0000u32.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.push(17);
    pkt.push(hop_limit);
    pkt.extend_from_slice(src_ip16);
    pkt.extend_from_slice(dst_ip16);
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut total: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        total += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        total += (data[i] as u32) << 8;
    }
    while (total >> 16) != 0 {
        total = (total & 0xFFFF) + (total >> 16);
    }
    (!total as u16) & 0xFFFF
}

pub fn build_ipv4_icmp_port_unreachable(orig_pkt: &[u8], ip_id: u16) -> Option<Vec<u8>> {
    if orig_pkt.len() < 28 || (orig_pkt[0] >> 4) != 4 || orig_pkt[9] != 17 {
        return None;
    }
    let ihl = ((orig_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || orig_pkt.len() < ihl + 8 {
        return None;
    }
    let quoted = &orig_pkt[..ihl + 8];
    let mut icmp_zero = Vec::with_capacity(8 + quoted.len());
    icmp_zero.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
    icmp_zero.extend_from_slice(quoted);
    let ck = internet_checksum(&icmp_zero);
    icmp_zero[2..4].copy_from_slice(&ck.to_be_bytes());

    let total_len = (20 + icmp_zero.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&ip_id.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.extend_from_slice(&[64, 1, 0, 0]);
    pkt.extend_from_slice(&orig_pkt[16..20]); // orig_dst -> src
    pkt.extend_from_slice(&orig_pkt[12..16]); // orig_src -> dst
    pkt.extend_from_slice(&icmp_zero);
    Some(pkt)
}

pub struct ParsedTcpTls<'a> {
    pub ihl: usize,
    pub thl: usize,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub payload: &'a [u8],
    pub sni: String,
    pub sni_mid: usize,
}

pub fn parse_ipv4_tcp_tls(pkt: &[u8]) -> Option<ParsedTcpTls<'_>> {
    if pkt.len() < 60 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (frag & 0x3FFF) != 0 || total_len > pkt.len() {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || total_len < ihl + 20 {
        return None;
    }
    let thl = (((pkt[ihl + 12] >> 4) & 0x0F) as usize) * 4;
    if thl < 20 || total_len < ihl + thl + 45 {
        return None;
    }
    let payload = &pkt[ihl + thl..total_len];
    if payload[0] != 0x16 || payload[5] != 0x01 {
        return None;
    }
    let (sni, rel_off, slen) = parse_sni_with_offset(&payload[5..])?;
    let pos = 5 + rel_off;
    let labels: Vec<&str> = sni.trim_end_matches('.').split('.').collect();
    let sni_mid = if labels.len() >= 3 && (labels[0] == "youtubei" || labels[0] == "instagram") {
        pos + 2
    } else if labels.len() >= 2 && !labels[labels.len() - 2].is_empty() {
        let tail2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        let sld_idx = if labels.len() >= 3 && MULTI_PART_PUBLIC_SUFFIXES.contains(&tail2.as_str()) {
            labels.len() - 3
        } else {
            labels.len() - 2
        };
        let sld_start: usize = labels[..sld_idx].iter().map(|l| l.len() + 1).sum();
        pos + (sld_start + (labels[sld_idx].len() / 2).max(1)).max(1)
    } else {
        pos + (slen / 2).max(1)
    };
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some(ParsedTcpTls {
        ihl,
        thl,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload,
        sni,
        sni_mid,
    })
}

pub fn parse_ipv4_tcp_truncated_tls_header(
    pkt: &[u8],
) -> Option<(usize, usize, String, u16, String, u16, &[u8])> {
    if pkt.len() < 60 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (frag & 0x3FFF) != 0 || total_len > pkt.len() {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || total_len < ihl + 20 {
        return None;
    }
    let thl = (((pkt[ihl + 12] >> 4) & 0x0F) as usize) * 4;
    if thl < 20 || total_len < ihl + thl + 45 {
        return None;
    }
    let payload = &pkt[ihl + thl..total_len];
    if payload[0] != 0x16 || payload[5] != 0x01 {
        return None;
    }
    let decl_rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if decl_rec_len < 42 || (5 + decl_rec_len) <= payload.len() {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some((ihl, thl, src_ip, src_port, dst_ip, dst_port, payload))
}

pub fn build_tcp_rst_ack_packet(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 40 || (orig_pkt[0] >> 4) != 4 || orig_pkt[9] != 6 {
        return None;
    }
    let ihl = ((orig_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || orig_pkt.len() < ihl + 20 {
        return None;
    }
    let thl = (((orig_pkt[ihl + 12] >> 4) & 0x0F) as usize) * 4;
    if thl < 20 || orig_pkt.len() < ihl + thl {
        return None;
    }
    let payload_len = (orig_pkt.len() - (ihl + thl)) as u32;
    let src_port = u16::from_be_bytes([orig_pkt[ihl], orig_pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([orig_pkt[ihl + 2], orig_pkt[ihl + 3]]);
    let seq = u32::from_be_bytes(orig_pkt[ihl + 4..ihl + 8].try_into().ok()?);
    let ack = u32::from_be_bytes(orig_pkt[ihl + 8..ihl + 12].try_into().ok()?);
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&[0x45, 0x00, 0x00, 40, 0x43, 0x21, 0x40, 0x00, 64, 6, 0, 0]);
    pkt.extend_from_slice(&orig_pkt[16..20]);
    pkt.extend_from_slice(&orig_pkt[12..16]);
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.extend_from_slice(&seq.wrapping_add(payload_len.max(1)).to_be_bytes());
    pkt.push(5 << 4);
    pkt.push(0x14); // RST + ACK
    pkt.extend_from_slice(&[0u8; 6]);
    Some(pkt)
}

/// Build an inbound TCP RST+ACK packet using exact `(last_srv_seq_end, last_srv_ack)` for raw StallBreak.
pub fn build_tcp_rst_ack_exact(
    srv_ip: Ipv4Addr,
    srv_port: u16,
    cli_ip: Ipv4Addr,
    cli_port: u16,
    srv_seq_end: u32,
    srv_ack: u32,
    ip_id: u16,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&[0x45, 0x00, 0x00, 40]);
    pkt.extend_from_slice(&ip_id.to_be_bytes());
    pkt.extend_from_slice(&[0x40, 0x00, 64, 6, 0, 0]);
    pkt.extend_from_slice(&srv_ip.octets());
    pkt.extend_from_slice(&cli_ip.octets());
    pkt.extend_from_slice(&srv_port.to_be_bytes());
    pkt.extend_from_slice(&cli_port.to_be_bytes());
    pkt.extend_from_slice(&srv_seq_end.to_be_bytes());
    pkt.extend_from_slice(&srv_ack.to_be_bytes());
    pkt.push(5 << 4);
    pkt.push(0x14);
    pkt.extend_from_slice(&[0u8; 6]);
    pkt
}

pub fn parse_ipv6_tcp_tls(pkt: &[u8]) -> Option<(String, u16, String, u16, String)> {
    if pkt.len() < 105 || (pkt[0] >> 4) != 6 || pkt[6] != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_len = 40 + payload_len;
    if total_len > pkt.len() || total_len < 60 {
        return None;
    }
    let thl = (((pkt[40 + 12] >> 4) & 0x0F) as usize) * 4;
    if thl < 20 || total_len < 40 + thl + 45 {
        return None;
    }
    let payload = &pkt[40 + thl..total_len];
    if payload[0] != 0x16 || payload[5] != 0x01 {
        return None;
    }
    let (sni, _, _) = parse_sni_with_offset(&payload[5..])?;
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?).to_string();
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?).to_string();
    let sp = u16::from_be_bytes([pkt[40], pkt[41]]);
    let dp = u16::from_be_bytes([pkt[42], pkt[43]]);
    Some((src, sp, dst, dp, sni))
}

pub fn build_ipv6_tcp_rst_ack_packet(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 60 || (orig_pkt[0] >> 4) != 6 || orig_pkt[6] != 6 {
        return None;
    }
    let thl = (((orig_pkt[40 + 12] >> 4) & 0x0F) as usize) * 4;
    if thl < 20 || orig_pkt.len() < 40 + thl {
        return None;
    }
    let payload_len = (orig_pkt.len() - (40 + thl)) as u32;
    let sp = u16::from_be_bytes([orig_pkt[40], orig_pkt[41]]);
    let dp = u16::from_be_bytes([orig_pkt[42], orig_pkt[43]]);
    let seq = u32::from_be_bytes(orig_pkt[44..48].try_into().ok()?);
    let ack = u32::from_be_bytes(orig_pkt[48..52].try_into().ok()?);
    let mut pkt = Vec::with_capacity(60);
    pkt.extend_from_slice(&0x6000_0000u32.to_be_bytes());
    pkt.extend_from_slice(&20u16.to_be_bytes());
    pkt.push(6);
    pkt.push(64);
    pkt.extend_from_slice(&orig_pkt[24..40]);
    pkt.extend_from_slice(&orig_pkt[8..24]);
    pkt.extend_from_slice(&dp.to_be_bytes());
    pkt.extend_from_slice(&sp.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.extend_from_slice(&seq.wrapping_add(payload_len.max(1)).to_be_bytes());
    pkt.push(5 << 4);
    pkt.push(0x14);
    pkt.extend_from_slice(&[0u8; 6]);
    Some(pkt)
}

// --- 6 Raw Length-Preserving Local TCP Strategies + Conntrack ---

pub const BADACK_FUTURE_DELTA: u32 = 66000;

pub const LOCAL_TCP_STRATEGIES: &[&str] = &[
    "PAWS_FAKE_SNI",
    "MULTIDISORDER_3",
    "BADSEQ_FAKE_SNI",
    "BADSUM_FAKE_SNI",
    "BADACK_FAKE_SNI",
    "TTL_AUTO_FAKE_DISORDER",
];

static FAKE_TLS_CACHE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();

pub fn get_fake_tls_record(fake_sni: &str) -> Vec<u8> {
    let cache = FAKE_TLS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = cache.lock().unwrap();
    if let Some(v) = g.get(fake_sni) {
        return v.clone();
    }
    let mut rng = rand::thread_rng();
    let sni_b = fake_sni.as_bytes();
    let mut exts = Vec::new();
    // SNI
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni_b.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sni_b.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_b);
    // supported_versions
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // supported_groups
    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D]);
    // sig_algs
    exts.extend_from_slice(&[0x00, 0x0D, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01]);
    // ALPN
    let alpn = b"\x02h2\x08http/1.1";
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&((alpn.len() + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    exts.extend_from_slice(alpn);
    // key_share (pure TCP TLS 1.3, NO QUIC 0x0039)
    let mut pub_k = [0u8; 32];
    rng.fill_bytes(&mut pub_k);
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 38, 0x00, 36, 0x00, 0x1D, 0x00, 32]);
    exts.extend_from_slice(&pub_k);

    let mut cr = [0u8; 32];
    let mut sid = [0u8; 32];
    rng.fill_bytes(&mut cr);
    rng.fill_bytes(&mut sid);

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&cr);
    body.push(0x20);
    body.extend_from_slice(&sid);
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len3 = (body.len() as u32).to_be_bytes();
    let mut rec = Vec::with_capacity(5 + 4 + body.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    rec.push(0x01);
    rec.extend_from_slice(&len3[1..4]);
    rec.extend_from_slice(&body);
    g.insert(fake_sni.to_string(), rec.clone());
    rec
}

fn shift_tcp_timestamp_opt(tcp_opts: &[u8], delta: i32) -> (Vec<u8>, bool) {
    let mut buf = tcp_opts.to_vec();
    let mut pos = 0usize;
    let n = buf.len();
    let mut found = false;
    while pos < n {
        let kind = buf[pos];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            pos += 1;
            continue;
        }
        if pos + 1 >= n {
            break;
        }
        let opt_len = buf[pos + 1] as usize;
        if opt_len < 2 || pos + opt_len > n {
            break;
        }
        if kind == 8 && opt_len == 10 {
            let tsval = u32::from_be_bytes(buf[pos + 2..pos + 6].try_into().unwrap());
            let shifted = tsval.wrapping_add(delta as u32);
            buf[pos + 2..pos + 6].copy_from_slice(&shifted.to_be_bytes());
            found = true;
            break;
        }
        pos += opt_len;
    }
    (buf, found)
}

#[allow(clippy::too_many_arguments)]
fn build_ipv4_tcp_segment(
    orig_pkt: &[u8],
    ihl: usize,
    thl: usize,
    new_payload: &[u8],
    seq: u32,
    ip_id: u16,
    flags: Option<u8>,
    ttl: Option<u8>,
    tcp_opts: Option<&[u8]>,
    ack: Option<u32>,
) -> Vec<u8> {
    let mut ip_hdr = orig_pkt[..ihl].to_vec();
    let mut tcp_hdr = orig_pkt[ihl..ihl + thl].to_vec();
    if let Some(opts) = tcp_opts {
        if opts.len() == thl - 20 {
            tcp_hdr[20..thl].copy_from_slice(opts);
        }
    }
    let total_len = (ihl + thl + new_payload.len()) as u16;
    ip_hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip_hdr[4..6].copy_from_slice(&ip_id.to_be_bytes());
    if let Some(t) = ttl {
        ip_hdr[8] = t;
    }
    ip_hdr[10..12].copy_from_slice(&[0, 0]);
    tcp_hdr[4..8].copy_from_slice(&seq.to_be_bytes());
    if let Some(a) = ack {
        tcp_hdr[8..12].copy_from_slice(&a.to_be_bytes());
    }
    if let Some(f) = flags {
        tcp_hdr[13] = f;
    }
    tcp_hdr[16..18].copy_from_slice(&[0, 0]);
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&ip_hdr);
    out.extend_from_slice(&tcp_hdr);
    out.extend_from_slice(new_payload);
    out
}

#[allow(clippy::too_many_arguments)]
pub fn build_local_tcp_strategy_packets<F>(
    strategy: &str,
    orig_pkt: &[u8],
    ihl: usize,
    thl: usize,
    payload: &[u8],
    sni: &str,
    sni_mid: usize,
    mut next_ip_id: F,
    auto_ttl: u8,
) -> Vec<(Vec<u8>, bool)>
where
    F: FnMut() -> u16,
{
    let orig_seq = u32::from_be_bytes(orig_pkt[ihl + 4..ihl + 8].try_into().unwrap());
    let orig_ack = u32::from_be_bytes(orig_pkt[ihl + 8..ihl + 12].try_into().unwrap());
    let orig_flags = orig_pkt[ihl + 13];
    let is_google_like = domain_matches(
        sni,
        &[
            "youtube.com",
            "youtu.be",
            "ytimg.com",
            "ggpht.com",
            "googlevideo.com",
            "discord.media",
        ],
    );
    let fake_sni = if is_google_like {
        "www.google.com"
    } else {
        "ya.ru"
    };
    let fake_rec = get_fake_tls_record(fake_sni);

    if strategy == "PAWS_FAKE_SNI" || !LOCAL_TCP_STRATEGIES.contains(&strategy) {
        let orig_opts = &orig_pkt[ihl + 20..ihl + thl];
        let (fake_opts, has_ts) = shift_tcp_timestamp_opt(orig_opts, -600_000);
        let fake_seq = if has_ts {
            orig_seq
        } else {
            orig_seq.wrapping_sub(10_000)
        };
        let pkt_fake_full = build_ipv4_tcp_segment(
            orig_pkt,
            ihl,
            thl,
            &fake_rec,
            fake_seq,
            if is_google_like { 0 } else { next_ip_id() },
            Some(orig_flags),
            None,
            Some(&fake_opts),
            None,
        );
        let mid = sni_mid.clamp(1, payload.len().saturating_sub(1));
        let seg1 = &payload[..mid];
        let seg2 = &payload[mid..];
        let pkt_real_1 = build_ipv4_tcp_segment(
            orig_pkt,
            ihl,
            thl,
            seg1,
            orig_seq,
            if is_google_like { 0 } else { next_ip_id() },
            Some((orig_flags & !0x08) | 0x10),
            None,
            None,
            None,
        );
        let decoy_len = seg2.len().min(48);
        let mut decoy_tail = Vec::with_capacity(decoy_len);
        while decoy_tail.len() < decoy_len {
            let take = (decoy_len - decoy_tail.len()).min(fake_sni.len());
            decoy_tail.extend_from_slice(&fake_sni.as_bytes()[..take]);
        }
        let pkt_fake_tail = build_ipv4_tcp_segment(
            orig_pkt,
            ihl,
            thl,
            &decoy_tail,
            fake_seq.wrapping_add(mid as u32),
            next_ip_id(),
            Some(orig_flags),
            None,
            Some(&fake_opts),
            None,
        );
        let pkt_real_2 = build_ipv4_tcp_segment(
            orig_pkt,
            ihl,
            thl,
            seg2,
            orig_seq.wrapping_add(mid as u32),
            if is_google_like { 0 } else { next_ip_id() },
            Some(orig_flags | 0x18),
            None,
            None,
            None,
        );
        return vec![
            (pkt_fake_full, false),
            (pkt_real_1, false),
            (pkt_fake_tail, false),
            (pkt_real_2, false),
        ];
    }

    let mut cut_points = if sni_mid <= 3 && payload.len() > 64 {
        vec![2usize, payload.len() / 2]
    } else if payload.len() > 12 {
        if let Some((_, rel, _)) = parse_sni_with_offset(&payload[5..]) {
            let smart = compute_sni_cut_offsets(sni, 5 + rel, payload.len());
            let mut v = vec![if sni_mid > 3 { 2 } else { (sni_mid / 2).max(1) }];
            v.extend(smart);
            v
        } else {
            vec![2, sni_mid]
        }
    } else {
        vec![sni_mid]
    };
    cut_points.retain(|&p| p > 0 && p < payload.len());
    cut_points.sort_unstable();
    cut_points.dedup();

    let slice_parts = |reverse: bool| -> Vec<(usize, &[u8], u8)> {
        let mut bounds = Vec::with_capacity(cut_points.len() + 2);
        bounds.push(0);
        bounds.extend_from_slice(&cut_points);
        bounds.push(payload.len());
        let last_i = bounds.len() - 2;
        let mut raw = Vec::new();
        for idx_b in 0..bounds.len() - 1 {
            let (a, b) = (bounds[idx_b], bounds[idx_b + 1]);
            if b > a {
                let flg = if idx_b == last_i {
                    orig_flags | 0x18
                } else {
                    (orig_flags & !0x08) | 0x10
                };
                raw.push((a, &payload[a..b], flg));
            }
        }
        if reverse {
            raw.reverse();
        }
        raw
    };

    match strategy {
        "BADACK_FAKE_SNI" => {
            let pkt_fake = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &fake_rec,
                orig_seq,
                next_ip_id(),
                Some(orig_flags),
                None,
                None,
                Some(orig_ack.wrapping_add(BADACK_FUTURE_DELTA)),
            );
            let mut out = vec![(pkt_fake, false)];
            for (off, seg, flg) in slice_parts(false) {
                out.push((
                    build_ipv4_tcp_segment(
                        orig_pkt,
                        ihl,
                        thl,
                        seg,
                        orig_seq.wrapping_add(off as u32),
                        next_ip_id(),
                        Some(flg),
                        None,
                        None,
                        None,
                    ),
                    false,
                ));
            }
            out
        }
        "MULTIDISORDER_3" => slice_parts(true)
            .into_iter()
            .map(|(off, seg, flg)| {
                (
                    build_ipv4_tcp_segment(
                        orig_pkt,
                        ihl,
                        thl,
                        seg,
                        orig_seq.wrapping_add(off as u32),
                        next_ip_id(),
                        Some(flg),
                        None,
                        None,
                        None,
                    ),
                    false,
                )
            })
            .collect(),
        "BADSEQ_FAKE_SNI" => {
            let pkt_fake = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &fake_rec,
                orig_seq.wrapping_sub(10_000),
                next_ip_id(),
                Some(orig_flags),
                None,
                None,
                Some(orig_ack),
            );
            let mut out = vec![(pkt_fake, false)];
            for (off, seg, flg) in slice_parts(false) {
                out.push((
                    build_ipv4_tcp_segment(
                        orig_pkt,
                        ihl,
                        thl,
                        seg,
                        orig_seq.wrapping_add(off as u32),
                        next_ip_id(),
                        Some(flg),
                        None,
                        None,
                        None,
                    ),
                    false,
                ));
            }
            out
        }
        "BADSUM_FAKE_SNI" => {
            let mid = sni_mid.clamp(1, payload.len().saturating_sub(1));
            let pkt_fake = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &fake_rec,
                orig_seq,
                next_ip_id(),
                Some(orig_flags),
                None,
                None,
                None,
            );
            let p1 = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &payload[..mid],
                orig_seq,
                next_ip_id(),
                Some((orig_flags & !0x08) | 0x10),
                None,
                None,
                None,
            );
            let p2 = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &payload[mid..],
                orig_seq.wrapping_add(mid as u32),
                next_ip_id(),
                Some(orig_flags | 0x18),
                None,
                None,
                None,
            );
            vec![(pkt_fake, true), (p1, false), (p2, false)]
        }
        _ => {
            // TTL_AUTO_FAKE_DISORDER
            let mid = sni_mid.clamp(1, payload.len().saturating_sub(1));
            let p2 = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &payload[mid..],
                orig_seq.wrapping_add(mid as u32),
                next_ip_id(),
                Some(orig_flags | 0x18),
                None,
                None,
                None,
            );
            let p1 = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &payload[..mid],
                orig_seq,
                next_ip_id(),
                Some((orig_flags & !0x08) | 0x10),
                None,
                None,
                None,
            );
            if auto_ttl < 3 {
                return vec![(p2, false), (p1, false)];
            }
            let clamped_ttl = auto_ttl.clamp(3, 10);
            let pkt_fake = build_ipv4_tcp_segment(
                orig_pkt,
                ihl,
                thl,
                &fake_rec,
                orig_seq,
                next_ip_id(),
                Some(orig_flags),
                Some(clamped_ttl),
                None,
                None,
            );
            vec![(pkt_fake, false), (p2, false), (p1, false)]
        }
    }
}

fn estimate_hops_from_ttl(ttl: u8) -> Option<u8> {
    if ttl == 0 {
        return None;
    }
    let hops = if ttl <= 64 {
        64 - ttl
    } else if ttl <= 128 {
        128 - ttl
    } else {
        255 - ttl
    };
    if (1..=32).contains(&hops) {
        Some(hops)
    } else {
        None
    }
}

fn strategy_domain_key(sni: &str) -> String {
    let h = sni.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() >= 3 {
        let tail2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if MULTI_PART_PUBLIC_SUFFIXES.contains(&tail2.as_str()) {
            return parts[parts.len() - 3..].join(".");
        }
    }
    if parts.len() >= 2 {
        return parts[parts.len() - 2..].join(".");
    }
    h.to_string()
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct Flow4Tuple {
    src_ip: String,
    src_port: u16,
    dst_ip: String,
    dst_port: u16,
}

#[derive(Clone)]
struct TcpFlowTrack {
    sni: String,
    dkey: String,
    seq: u32,
    idx: usize,
    sent_at: Instant,
    confirmed: bool,
    rst_seen: bool,
    fail_counted: bool,
}

#[derive(Default)]
struct DomainStrategyState {
    idx: usize,
    confirmed: bool,
    confirmed_at: Option<Instant>,
    fails: usize,
    est_hops: Option<u8>,
}

pub struct LocalTcpStrategyManager {
    flows: HashMap<Flow4Tuple, TcpFlowTrack>,
    domains: HashMap<String, DomainStrategyState>,
    pub last_est_hops: Option<u8>,
    pub total_switches: u64,
    pub total_confirmed: u64,
}

impl Default for LocalTcpStrategyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalTcpStrategyManager {
    pub const FLOW_TTL_S: f64 = 20.0;
    pub const RETRANSMIT_WINDOW_S: f64 = 12.0;
    pub const RST_FAIL_WINDOW_S: f64 = 3.0;
    pub const CONFIRM_TTL_S: f64 = 1800.0;
    pub const MAX_FLOWS: usize = 2048;
    pub const MAX_DOMAINS: usize = 512;

    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
            domains: HashMap::new(),
            last_est_hops: None,
            total_switches: 0,
            total_confirmed: 0,
        }
    }

    fn auto_ttl_for(st: &DomainStrategyState, last_hops: Option<u8>) -> u8 {
        let hops = st.est_hops.or(last_hops);
        match hops {
            Some(h) if h >= 5 => (h - 2).clamp(3, 10),
            Some(h) if (2..=4).contains(&h) => (h - 1).max(1),
            _ => 6,
        }
    }

    pub fn rotate_domain(&mut self, sni: &str) -> &'static str {
        let dkey = strategy_domain_key(sni);
        if self.domains.len() >= Self::MAX_DOMAINS && !self.domains.contains_key(&dkey) {
            if let Some(k) = self.domains.keys().next().cloned() {
                self.domains.remove(&k);
            }
        }
        let st = self.domains.entry(dkey).or_default();
        st.idx = (st.idx + 1) % LOCAL_TCP_STRATEGIES.len();
        st.confirmed = false;
        st.fails = 0;
        self.total_switches += 1;
        LOCAL_TCP_STRATEGIES[st.idx]
    }

    pub fn on_outbound_client_hello(
        &mut self,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        seq: u32,
        sni: &str,
        now: Instant,
    ) -> (&'static str, u8, bool) {
        let dkey = strategy_domain_key(sni);
        let fkey = Flow4Tuple {
            src_ip: src_ip.to_string(),
            src_port,
            dst_ip: dst_ip.to_string(),
            dst_port,
        };
        if self.domains.len() >= Self::MAX_DOMAINS && !self.domains.contains_key(&dkey) {
            if let Some(k) = self.domains.keys().next().cloned() {
                self.domains.remove(&k);
            }
        }
        let prev = self.flows.get(&fkey).cloned();
        let st = self.domains.entry(dkey.clone()).or_default();
        if st.confirmed {
            if let Some(ca) = st.confirmed_at {
                if now.duration_since(ca).as_secs_f64() > Self::CONFIRM_TTL_S {
                    st.confirmed = false;
                }
            }
        }
        let mut flow_idx = st.idx % LOCAL_TCP_STRATEGIES.len();
        let mut fail_counted = false;
        let mut switched = false;

        if let Some(prev) = prev {
            if !prev.confirmed
                && prev.seq == seq
                && now.duration_since(prev.sent_at).as_secs_f64() <= Self::RETRANSMIT_WINDOW_S
            {
                fail_counted = prev.fail_counted;
                if !st.confirmed {
                    if st.idx == prev.idx {
                        st.idx = (prev.idx + 1) % LOCAL_TCP_STRATEGIES.len();
                        st.confirmed = false;
                        st.fails = 0;
                        switched = true;
                        self.total_switches += 1;
                    }
                    flow_idx = st.idx % LOCAL_TCP_STRATEGIES.len();
                } else {
                    flow_idx = (prev.idx + 1) % LOCAL_TCP_STRATEGIES.len();
                    if !fail_counted && st.idx == prev.idx {
                        fail_counted = true;
                        st.fails += 1;
                        if st.fails >= 2 {
                            st.idx = (st.idx + 1) % LOCAL_TCP_STRATEGIES.len();
                            st.confirmed = false;
                            st.fails = 0;
                            switched = true;
                            self.total_switches += 1;
                            flow_idx = st.idx % LOCAL_TCP_STRATEGIES.len();
                        }
                    }
                }
            }
        }

        let ttl = Self::auto_ttl_for(st, self.last_est_hops);
        if self.flows.len() >= Self::MAX_FLOWS && !self.flows.contains_key(&fkey) {
            self.cleanup(now);
            if self.flows.len() >= Self::MAX_FLOWS {
                if let Some(k) = self.flows.keys().next().cloned() {
                    self.flows.remove(&k);
                }
            }
        }
        self.flows.insert(
            fkey,
            TcpFlowTrack {
                sni: sni.to_string(),
                dkey,
                seq,
                idx: flow_idx,
                sent_at: now,
                confirmed: false,
                rst_seen: false,
                fail_counted,
            },
        );
        (LOCAL_TCP_STRATEGIES[flow_idx], ttl, switched)
    }

    pub fn on_inbound_tcp(
        &mut self,
        pkt_bytes: &[u8],
        now: Instant,
    ) -> Option<(&'static str, String, String)> {
        if pkt_bytes.len() < 40 || (pkt_bytes[0] >> 4) != 4 || pkt_bytes[9] != 6 {
            return None;
        }
        let ihl = ((pkt_bytes[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt_bytes.len() < ihl + 20 {
            return None;
        }
        let thl = (((pkt_bytes[ihl + 12] >> 4) & 0x0F) as usize) * 4;
        if thl < 20 || pkt_bytes.len() < ihl + thl {
            return None;
        }
        let srv_port = u16::from_be_bytes([pkt_bytes[ihl], pkt_bytes[ihl + 1]]);
        let cli_port = u16::from_be_bytes([pkt_bytes[ihl + 2], pkt_bytes[ihl + 3]]);
        let flags = pkt_bytes[ihl + 13];
        let srv_ip = Ipv4Addr::new(pkt_bytes[12], pkt_bytes[13], pkt_bytes[14], pkt_bytes[15]).to_string();
        let cli_ip = Ipv4Addr::new(pkt_bytes[16], pkt_bytes[17], pkt_bytes[18], pkt_bytes[19]).to_string();
        let fkey = Flow4Tuple {
            src_ip: cli_ip,
            src_port: cli_port,
            dst_ip: srv_ip,
            dst_port: srv_port,
        };

        let flow = self.flows.get_mut(&fkey)?;
        if flow.confirmed {
            return None;
        }
        let total_len = u16::from_be_bytes([pkt_bytes[2], pkt_bytes[3]]) as usize;
        let end_pos = pkt_bytes.len().min(total_len);
        let payload = &pkt_bytes[ihl + thl..end_pos];
        let is_rst = (flags & 0x04) != 0;
        let is_tls_alert = payload.len() >= 7 && payload[0] == 0x15;

        let st = self.domains.entry(flow.dkey.clone()).or_default();

        if is_rst || is_tls_alert {
            if flow.rst_seen || now.duration_since(flow.sent_at).as_secs_f64() > Self::RST_FAIL_WINDOW_S {
                return None;
            }
            flow.rst_seen = true;
            if st.idx == flow.idx {
                if !flow.fail_counted {
                    flow.fail_counted = true;
                    st.fails += 1;
                }
                if !st.confirmed || st.fails >= 2 {
                    st.idx = (st.idx + 1) % LOCAL_TCP_STRATEGIES.len();
                    st.confirmed = false;
                    st.fails = 0;
                    self.total_switches += 1;
                    let ev_name = if is_tls_alert && !is_rst {
                        "alert_switch"
                    } else {
                        "rst_switch"
                    };
                    return Some((
                        ev_name,
                        flow.sni.clone(),
                        LOCAL_TCP_STRATEGIES[st.idx].to_string(),
                    ));
                }
            }
            return None;
        }

        if payload.len() >= 6 && payload[0] == 0x16 && payload[5] == 0x02 {
            flow.confirmed = true;
            let was_confirmed = st.confirmed;
            st.idx = flow.idx;
            st.confirmed = true;
            st.confirmed_at = Some(now);
            st.fails = 0;
            let hops = estimate_hops_from_ttl(pkt_bytes[8]);
            if let Some(h) = hops {
                st.est_hops = Some(h);
                self.last_est_hops = Some(h);
            }
            self.total_confirmed += 1;
            if !was_confirmed && flow.idx > 0 {
                let hop_txt = hops.map(|h| format!(", ~{} хопов", h)).unwrap_or_default();
                return Some((
                    "confirmed",
                    flow.sni.clone(),
                    format!("{}{}", LOCAL_TCP_STRATEGIES[flow.idx], hop_txt),
                ));
            }
        }
        None
    }

    pub fn cleanup(&mut self, now: Instant) {
        self.flows
            .retain(|_, v| now.duration_since(v.sent_at).as_secs_f64() <= Self::FLOW_TTL_S);
    }
}

// --- DNS Wire Helpers for WinDivert UDP:53 ---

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

pub fn parse_dns_a_answers(payload: &[u8]) -> Option<(String, Vec<String>)> {
    if payload.len() < 28 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 || qdcount != 1 || ancount == 0 {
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
    if labels.is_empty() || pos + 4 > payload.len() {
        return None;
    }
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
                return if ips.is_empty() { None } else { Some((qname, ips)) };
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
            let oct = payload[pos];
            if oct != 0 && oct != 127 {
                ips.push(Ipv4Addr::new(payload[pos], payload[pos + 1], payload[pos + 2], payload[pos + 3]).to_string());
            }
        }
        pos += rdlen;
    }
    if ips.is_empty() {
        None
    } else {
        Some((qname, ips))
    }
}

/// Parse DNS response metadata + ALL A-record IPv4 answers (including spoofed 127.0.0.1/0.0.0.0/private IPs)
/// so ISP DNS poisoning (NXDOMAIN, SERVFAIL, empty NOERROR, stub IPs) can be detected reliably.
pub fn parse_dns_response_info(payload: &[u8]) -> Option<([u8; 2], u8, String, u16, Vec<String>)> {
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
                Ipv4Addr::new(payload[pos], payload[pos + 1], payload[pos + 2], payload[pos + 3])
                    .to_string(),
            );
        }
        pos += rdlen;
    }
    Some((txid, rcode, qname, qtype, ips))
}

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

pub fn build_dns_https_h3_response(query_payload: &[u8], q_end: usize, has_edns: bool) -> Vec<u8> {
    let rd = query_payload[2] & 0x01;
    let flags = 0x8080u16 | ((rd as u16) << 8);
    let ar: u16 = if has_edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(12 + (q_end - 12) + 28 + if has_edns { 11 } else { 0 });
    out.extend_from_slice(&query_payload[0..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out.extend_from_slice(&query_payload[12..q_end]);
    let alpn_val = b"\x02h3";
    let mut rdata = Vec::with_capacity(3 + 4 + alpn_val.len());
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.push(0x00);
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.extend_from_slice(&(alpn_val.len() as u16).to_be_bytes());
    rdata.extend_from_slice(alpn_val);
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&65u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    if has_edns {
        out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }
    out
}

pub fn build_dns_a_response(
    query_payload: &[u8],
    q_end: usize,
    ipv4_str: &str,
    ttl: u32,
    has_edns: bool,
) -> Option<Vec<u8>> {
    build_dns_a_multi_response(query_payload, q_end, &[ipv4_str.to_string()], ttl, has_edns)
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
    let mut out = Vec::with_capacity(12 + (q_end - 12) + parsed.len() * 16 + if has_edns { 11 } else { 0 });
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
        out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }
    Some(out)
}

pub fn build_dns_empty_noerror(query_payload: &[u8], q_end: usize, has_edns: bool) -> Vec<u8> {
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
        out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }
    out
}

pub const TG_DIVERT_CLAUSE: &str = "(ip and tcp and (tcp.SrcPort == 34433 or ((tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 5222) and ip.DstAddr != 149.154.164.13 and ip.DstAddr != 149.154.167.99 and ((ip.DstAddr >= 149.154.160.0 and ip.DstAddr <= 149.154.175.255) or (ip.DstAddr >= 91.108.4.0 and ip.DstAddr <= 91.108.23.255) or (ip.DstAddr >= 91.108.56.0 and ip.DstAddr <= 91.108.59.255) or (ip.DstAddr >= 95.161.64.0 and ip.DstAddr <= 95.161.79.255)))))";

pub const INBOUND_TCP_TRACK_CLAUSE: &str = "(inbound and !loopback and ip and (tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443) and (tcp.Rst or (tcp.PayloadLength >= 7 and tcp.PayloadLength <= 40 and tcp.Payload[0] == 21 and tcp.Payload[1] == 3) or (tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 2)))";

pub const INBOUND_DNS_TRACK_CLAUSE: &str = "(inbound and !loopback and ip and udp.SrcPort == 53 and udp.PayloadLength >= 17)";

pub const STUN_VOICE_OUTBOUND_CLAUSE: &str = "(ip and (udp.DstPort == 3478 or udp.DstPort == 3482 or (udp.DstPort >= 596 and udp.DstPort <= 599) or udp.DstPort == 1400 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 49152 and udp.DstPort <= 65535)) and ((udp.PayloadLength == 74 and udp.Payload[0] == 0 and udp.Payload[1] == 1 and udp.Payload[2] == 0 and udp.Payload[3] == 70) or (udp.PayloadLength >= 20 and udp.Payload[0] < 64 and udp.Payload[4] == 33 and udp.Payload[5] == 18 and udp.Payload[6] == 164 and udp.Payload[7] == 66)))";

pub const DISCORD_VOICE_PING_OUTBOUND_CLAUSE: &str = "(ip and ((udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 49152 and udp.DstPort <= 65535)) and udp.PayloadLength == 8 and udp.Payload[0] == 19 and udp.Payload[1] == 55 and udp.Payload[2] == 202 and udp.Payload[3] == 254)";

pub const INBOUND_DISCORD_PONG_TRACK_CLAUSE: &str = "(inbound and !loopback and ip and ((udp.SrcPort >= 19294 and udp.SrcPort <= 19344) or (udp.SrcPort >= 49152 and udp.SrcPort <= 65535)) and udp.PayloadLength == 8)";

pub const EXTRA_APP_TCP_SYN_CLAUSE: &str = "(ip and tcp and tcp.Syn and !tcp.Ack and (tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443))";

pub fn main_divert_filter() -> String {
    main_divert_filter_ex(false)
}

pub fn main_divert_filter_ex(capture_extra_app_syn: bool) -> String {
    let syn_part = if capture_extra_app_syn {
        format!(" or {}", EXTRA_APP_TCP_SYN_CLAUSE)
    } else {
        String::new()
    };
    format!(
        "(outbound and !loopback and (udp.DstPort == 53 or udp.DstPort == 443 or {} or {} or {}{} or (ip and (tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[5] == 1) or (ipv6 and tcp.DstPort == 443 and tcp.PayloadLength >= 40 and tcp.Payload[0] == 22 and tcp.Payload[5] == 1))) or {} or {} or {}",
        STUN_VOICE_OUTBOUND_CLAUSE,
        DISCORD_VOICE_PING_OUTBOUND_CLAUSE,
        TG_DIVERT_CLAUSE,
        syn_part,
        INBOUND_TCP_TRACK_CLAUSE,
        INBOUND_DNS_TRACK_CLAUSE,
        INBOUND_DISCORD_PONG_TRACK_CLAUSE
    )
}

/// Build the dedicated outbound WinDivert filter for transparent per-app EU-bridge reflection (0.0.0.0:34435).
pub fn build_app_bridge_filter(proxy_port: u16, tracked_ips: &[String]) -> Option<String> {
    if tracked_ips.is_empty() {
        return None;
    }
    let ip_list = tracked_ips
        .iter()
        .take(128)
        .map(|ip| format!("ip.DstAddr == {}", ip))
        .collect::<Vec<_>>()
        .join(" or ");
    Some(format!(
        "(outbound and !loopback and ip and tcp and (tcp.SrcPort == {} or ((tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and ({}))))",
        proxy_port, ip_list
    ))
}

/// Build the dedicated outbound WinDivert filter for LocalTlsProxy (0.0.0.0:34434).
/// Kept separate from StallWatch so ephemeral StallWatch churn never interrupts LocalTlsProxy traffic.
pub fn build_tls_proxy_filter(proxy_port: u16, tracked_ips: &[String]) -> Option<String> {
    if tracked_ips.is_empty() {
        return None;
    }
    let ip_list = tracked_ips
        .iter()
        .take(128)
        .map(|ip| format!("ip.DstAddr == {}", ip))
        .collect::<Vec<_>>()
        .join(" or ");
    Some(format!(
        "(outbound and !loopback and ip and tcp and (tcp.SrcPort == {} or ((tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and ({}))))",
        proxy_port, ip_list
    ))
}

/// Build the dedicated inbound WinDivert filter for bounded StallWatch (<= 16 active handshakes).
pub fn build_stall_watch_filter(stall_watches: &[(String, u16)]) -> Option<String> {
    if stall_watches.is_empty() {
        return None;
    }
    let watch_list = stall_watches
        .iter()
        .take(16)
        .map(|(ip, cli_port)| format!("(ip.SrcAddr == {} and tcp.DstPort == {})", ip, cli_port))
        .collect::<Vec<_>>()
        .join(" or ");
    Some(format!(
        "(inbound and !loopback and ip and tcp and tcp.SrcPort == 443 and ({}))",
        watch_list
    ))
}

/// Build the high-priority dynamic WinDivert filter for LocalTlsProxy (0.0.0.0:34434)
/// and bounded StallWatch (<= 16 active handshakes). Returns None when both sets are empty.
pub fn build_dynamic_proxy_and_stall_filter(
    proxy_port: u16,
    tracked_ips: &[String],
    stall_watches: &[(String, u16)],
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(p) = build_tls_proxy_filter(proxy_port, tracked_ips) {
        parts.push(p);
    }
    if let Some(s) = build_stall_watch_filter(stall_watches) {
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" or "))
    }
}

pub fn ensure_tg_firewall_rule(port: u16) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let rule_name = "QuicBraslet-Telegram-Bridge";
        let remote_ips = "149.154.160.0/20,91.108.4.0/22,91.108.8.0/21,91.108.16.0/21,91.108.56.0/22,95.161.64.0/20";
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
                    &format!("remoteip={}", remote_ips),
                    "profile=any",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (port, TG_PROXY_PORT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::quic_core::build_tls13_client_hello;

    #[test]
    fn test_windivert_address_size_and_filters() {
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
        let main_flt = main_divert_filter();
        assert!(main_flt.contains("udp.DstPort == 3478"));
        assert!(main_flt.contains("udp.Payload[4] == 33"));
        assert!(main_flt.contains("udp.Payload[0] == 19 and udp.Payload[1] == 55"));
        assert!(main_flt.contains("tcp.SrcPort == 34433"));
        assert!(!main_flt.contains("tcp.Syn and !tcp.Ack"));

        let syn_flt = main_divert_filter_ex(true);
        assert!(syn_flt.contains("tcp.Syn and !tcp.Ack"));
        let app_flt = build_app_bridge_filter(34435, &["150.171.73.16".to_string()]).unwrap();
        assert!(app_flt.contains("tcp.SrcPort == 34435"));
        assert!(app_flt.contains("ip.DstAddr == 150.171.73.16"));
        if let Ok(dll) = WinDivertDll::load(None) {
            assert!(dll.compile_filter(&main_flt).is_ok(), "main_flt failed");
            assert!(dll.compile_filter(&syn_flt).is_ok(), "syn_flt failed");
            assert!(dll.compile_filter(&app_flt).is_ok(), "app_flt failed");
        }

        assert!(build_dynamic_proxy_and_stall_filter(34434, &[], &[]).is_none());
        let dyn_flt = build_dynamic_proxy_and_stall_filter(
            34434,
            &["104.21.32.39".to_string()],
            &[("142.251.155.4".to_string(), 51234)],
        )
        .unwrap();
        assert!(dyn_flt.contains("tcp.SrcPort == 34434"));
        assert!(dyn_flt.contains("ip.DstAddr == 104.21.32.39"));
        assert!(dyn_flt.contains("ip.SrcAddr == 142.251.155.4 and tcp.DstPort == 51234"));

        let proxy_flt = build_tls_proxy_filter(34434, &["104.21.32.39".to_string()]).unwrap();
        assert!(proxy_flt.contains("outbound"));
        assert!(!proxy_flt.contains("inbound"));
        let stall_flt =
            build_stall_watch_filter(&[("142.251.155.4".to_string(), 51234)]).unwrap();
        assert!(stall_flt.contains("inbound"));
        assert!(!stall_flt.contains("outbound"));
    }

    #[test]
    fn test_all_6_local_tcp_strategies_preserve_payload_and_conntrack() {
        let (ch, _, _) = build_tls13_client_hello("youtubei.googleapis.com", false, b"", false);
        let mut tls_rec = vec![0x16, 0x03, 0x01];
        tls_rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&ch);
        let tcp_opts = [0x01, 0x01, 0x08, 0x0A, 0, 0x12, 0x4F, 0x80, 0, 0, 1, 0xF4];
        let thl = 20 + tcp_opts.len();
        let orig_seq: u32 = 50000;
        let orig_ack: u32 = 90000;

        let mut orig_pkt = Vec::new();
        orig_pkt.extend_from_slice(&[0x45, 0x00]);
        orig_pkt.extend_from_slice(&((20 + thl + tls_rec.len()) as u16).to_be_bytes());
        orig_pkt.extend_from_slice(&[0x11, 0x11, 0x40, 0x00, 128, 6, 0, 0]);
        orig_pkt.extend_from_slice(&[192, 0, 2, 10, 198, 51, 100, 20]);
        orig_pkt.extend_from_slice(&54321u16.to_be_bytes());
        orig_pkt.extend_from_slice(&443u16.to_be_bytes());
        orig_pkt.extend_from_slice(&orig_seq.to_be_bytes());
        orig_pkt.extend_from_slice(&orig_ack.to_be_bytes());
        orig_pkt.push(((thl / 4) as u8) << 4);
        orig_pkt.push(0x18);
        orig_pkt.extend_from_slice(&64240u16.to_be_bytes());
        orig_pkt.extend_from_slice(&[0, 0, 0, 0]);
        orig_pkt.extend_from_slice(&tcp_opts);
        orig_pkt.extend_from_slice(&tls_rec);

        let parsed = parse_ipv4_tcp_tls(&orig_pkt).unwrap();
        let mut ip_id: u16 = 1;
        let mut next_id = || {
            ip_id = ip_id.wrapping_add(1);
            ip_id
        };

        for &strat in LOCAL_TCP_STRATEGIES {
            let built = build_local_tcp_strategy_packets(
                strat,
                &orig_pkt,
                parsed.ihl,
                parsed.thl,
                parsed.payload,
                &parsed.sni,
                parsed.sni_mid,
                &mut next_id,
                7,
            );
            assert!(built.len() >= 3, "strategy {} too short", strat);
            let mut real_map = std::collections::BTreeMap::new();
            for (pkt, is_badsum) in &built {
                if *is_badsum {
                    continue;
                }
                let p_seq = u32::from_be_bytes(pkt[parsed.ihl + 4..parsed.ihl + 8].try_into().unwrap());
                let p_ack = u32::from_be_bytes(pkt[parsed.ihl + 8..parsed.ihl + 12].try_into().unwrap());
                let p_ttl = pkt[8];
                let p_body = &pkt[parsed.ihl + parsed.thl..];
                if strat == "PAWS_FAKE_SNI" && &pkt[parsed.ihl + 20..parsed.ihl + parsed.thl] != tcp_opts {
                    continue;
                }
                if strat == "BADACK_FAKE_SNI"
                    && p_seq == orig_seq
                    && p_ack == orig_ack.wrapping_add(BADACK_FUTURE_DELTA)
                {
                    continue;
                }
                if strat == "BADSEQ_FAKE_SNI"
                    && p_seq == orig_seq.wrapping_sub(10_000)
                    && p_ack == orig_ack
                {
                    continue;
                }
                if strat == "TTL_AUTO_FAKE_DISORDER" && p_ttl == 7 {
                    continue;
                }
                let off = p_seq.wrapping_sub(orig_seq);
                real_map.insert(off, p_body.to_vec());
            }
            let rebuilt: Vec<u8> = real_map.values().flatten().copied().collect();
            assert_eq!(rebuilt, parsed.payload, "mismatch for {}", strat);
        }

        // Exact StallBreak RST+ACK check
        let rst = build_tcp_rst_ack_exact(
            Ipv4Addr::new(198, 51, 100, 20),
            443,
            Ipv4Addr::new(192, 0, 2, 10),
            54321,
            123456,
            50001,
            0x2222,
        );
        assert_eq!(rst.len(), 40);
        assert_eq!(rst[33], 0x14);
        assert_eq!(u32::from_be_bytes(rst[24..28].try_into().unwrap()), 123456);
        assert_eq!(u32::from_be_bytes(rst[28..32].try_into().unwrap()), 50001);
    }

    #[test]
    fn test_local_tcp_strategy_manager_circular_failover_and_ipv6() {
        let mut mgr = LocalTcpStrategyManager::new();
        let t0 = Instant::now();
        let sip = "192.0.2.10";
        let dip = "198.51.100.20";
        let sp = 54321u16;
        let dp = 443u16;
        let seq = 50000u32;

        let (s0, ttl0, sw0) = mgr.on_outbound_client_hello(sip, sp, dip, dp, seq, "www.youtube.com", t0);
        assert_eq!((s0, ttl0, sw0), ("PAWS_FAKE_SNI", 6, false));

        // Outbound retransmit -> MULTIDISORDER_3
        let (s1, _, sw1) = mgr.on_outbound_client_hello(
            sip,
            sp,
            dip,
            dp,
            seq,
            "www.youtube.com",
            t0 + std::time::Duration::from_millis(500),
        );
        assert_eq!((s1, sw1), ("MULTIDISORDER_3", true));

        // Inbound RST -> BADSEQ_FAKE_SNI
        let mut rst_pkt = vec![0x45, 0, 0, 40, 0, 1, 0x40, 0, 54, 6, 0, 0, 198, 51, 100, 20, 192, 0, 2, 10];
        rst_pkt.extend_from_slice(&dp.to_be_bytes());
        rst_pkt.extend_from_slice(&sp.to_be_bytes());
        rst_pkt.extend_from_slice(&100u32.to_be_bytes());
        rst_pkt.extend_from_slice(&(seq + 1).to_be_bytes());
        rst_pkt.extend_from_slice(&[5 << 4, 0x14, 0, 0, 0, 0, 0, 0]);
        let ev_rst = mgr.on_inbound_tcp(&rst_pkt, t0 + std::time::Duration::from_millis(700));
        assert_eq!(
            ev_rst,
            Some(("rst_switch", "www.youtube.com".to_string(), "BADSEQ_FAKE_SNI".to_string()))
        );

        // Inbound TLS Alert -> BADSUM_FAKE_SNI
        let (s_bad, _, _) = mgr.on_outbound_client_hello(
            sip,
            sp + 5,
            dip,
            dp,
            65000,
            "www.youtube.com",
            t0 + std::time::Duration::from_millis(800),
        );
        assert_eq!(s_bad, "BADSEQ_FAKE_SNI");
        let alert_body = [0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x6E];
        let mut alert_pkt = vec![0x45, 0, 0, (40 + alert_body.len()) as u8, 0, 9, 0x40, 0, 54, 6, 0, 0, 198, 51, 100, 20, 192, 0, 2, 10];
        alert_pkt.extend_from_slice(&dp.to_be_bytes());
        alert_pkt.extend_from_slice(&(sp + 5).to_be_bytes());
        alert_pkt.extend_from_slice(&150u32.to_be_bytes());
        alert_pkt.extend_from_slice(&65001u32.to_be_bytes());
        alert_pkt.extend_from_slice(&[5 << 4, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
        alert_pkt.extend_from_slice(&alert_body);
        let ev_alert = mgr.on_inbound_tcp(&alert_pkt, t0 + std::time::Duration::from_millis(850));
        assert_eq!(
            ev_alert,
            Some(("alert_switch", "www.youtube.com".to_string(), "BADSUM_FAKE_SNI".to_string()))
        );

        // ServerHello (TTL=52 -> 12 hops -> auto_ttl=10) confirms BADSUM_FAKE_SNI
        let (s2, _, _) = mgr.on_outbound_client_hello(
            sip,
            sp + 1,
            dip,
            dp,
            70000,
            "m.youtube.com",
            t0 + std::time::Duration::from_millis(900),
        );
        assert_eq!(s2, "BADSUM_FAKE_SNI");
        let mut sh_body = vec![0x16u8, 0x03, 0x03, 0x00, 0x30, 0x02];
        sh_body.resize(53, 0);
        let mut sh_pkt = vec![0x45, 0, 0, (40 + sh_body.len()) as u8, 0, 2, 0x40, 0, 52, 6, 0, 0, 198, 51, 100, 20, 192, 0, 2, 10];
        sh_pkt.extend_from_slice(&dp.to_be_bytes());
        sh_pkt.extend_from_slice(&(sp + 1).to_be_bytes());
        sh_pkt.extend_from_slice(&200u32.to_be_bytes());
        sh_pkt.extend_from_slice(&70001u32.to_be_bytes());
        sh_pkt.extend_from_slice(&[5 << 4, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
        sh_pkt.extend_from_slice(&sh_body);
        let ev_ok = mgr.on_inbound_tcp(&sh_pkt, t0 + std::time::Duration::from_millis(1000)).unwrap();
        assert_eq!(ev_ok.0, "confirmed");
        assert!(ev_ok.2.contains("BADSUM_FAKE_SNI"));
        assert_eq!(mgr.last_est_hops, Some(12));

        // Unrelated domain inherits learned auto_ttl=10 without strategy poisoning
        let (sd, ttl_d, sw_d) = mgr.on_outbound_client_hello(
            sip,
            sp + 2,
            "162.159.135.232",
            443,
            80000,
            "discord.com",
            t0 + std::time::Duration::from_millis(1100),
        );
        assert_eq!((sd, ttl_d, sw_d), ("PAWS_FAKE_SNI", 10, false));

        // IPv6 TCP TLS SNI + RST+ACK synthesis
        let (ch, _, _) = build_tls13_client_hello("www.youtube.com", false, b"", false);
        let mut tls_rec = vec![0x16, 0x03, 0x01];
        tls_rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&ch);
        let mut tcp6 = Vec::new();
        tcp6.extend_from_slice(&51234u16.to_be_bytes());
        tcp6.extend_from_slice(&443u16.to_be_bytes());
        tcp6.extend_from_slice(&1000u32.to_be_bytes());
        tcp6.extend_from_slice(&2000u32.to_be_bytes());
        tcp6.extend_from_slice(&[5 << 4, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
        let mut pkt6 = Vec::new();
        pkt6.extend_from_slice(&0x6000_0000u32.to_be_bytes());
        pkt6.extend_from_slice(&((tcp6.len() + tls_rec.len()) as u16).to_be_bytes());
        pkt6.push(6);
        pkt6.push(64);
        pkt6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        pkt6.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        pkt6.extend_from_slice(&tcp6);
        pkt6.extend_from_slice(&tls_rec);
        let p6 = parse_ipv6_tcp_tls(&pkt6).unwrap();
        assert_eq!(p6.4, "www.youtube.com");
        let rst6 = build_ipv6_tcp_rst_ack_packet(&pkt6).unwrap();
        assert_eq!(rst6.len(), 60);
        assert_eq!(rst6[6], 6);
        assert_eq!(rst6[53], 0x14);
    }
}
