use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct RunningApp {
    pub exe: String,
    pub path: String,
    pub pid: u32,
    pub icon: String,
}

#[cfg(windows)]
mod imp {
    use super::RunningApp;
    use std::collections::HashMap;
    use std::ffi::c_void;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const INVALID_HANDLE_VALUE: isize = -1;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
    const UDP_TABLE_BASIC: u32 = 0;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    struct MibUdpRow {
        dw_local_addr: u32,
        dw_local_port: u32,
    }

    #[repr(C)]
    struct MibUdpRowOwnerPid {
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    struct MibUdp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: isize,
        h_instance: isize,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: isize,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn QueryFullProcessImageNameW(
            h_process: isize,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }

    #[repr(C)]
    struct IconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: isize,
        hbm_color: isize,
    }

    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ExtractIconExW(
            lpsz_file: *const u16,
            n_icon_index: i32,
            phicon_large: *mut isize,
            phicon_small: *mut isize,
            n_icons: u32,
        ) -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(hicon: isize, piconinfo: *mut IconInfo) -> i32;
        fn DestroyIcon(hicon: isize) -> i32;
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(h: isize, c: i32, pv: *mut c_void) -> i32;
        fn GetDIBits(
            hdc: isize,
            hbm: isize,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut c_void,
            lpbmi: *mut BitmapInfoHeader,
            usage: u32,
        ) -> i32;
        fn DeleteObject(ho: isize) -> i32;
    }

    pub fn extract_exe_icon_data_url(path: &str) -> String {
        use base64::Engine as _;
        if path.trim().is_empty() {
            return String::new();
        }
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut h_small: isize = 0;
            let mut h_large: isize = 0;
            let n = ExtractIconExW(wide.as_ptr(), 0, &mut h_large, &mut h_small, 1);
            if n == 0 || (h_small == 0 && h_large == 0) {
                return String::new();
            }
            let hicon = if h_small != 0 {
                if h_large != 0 {
                    DestroyIcon(h_large);
                }
                h_small
            } else {
                h_large
            };

            let mut info: IconInfo = std::mem::zeroed();
            if GetIconInfo(hicon, &mut info) == 0 {
                DestroyIcon(hicon);
                return String::new();
            }
            let mut out = String::new();
            if info.hbm_color != 0 {
                let mut bm: Bitmap = std::mem::zeroed();
                if GetObjectW(
                    info.hbm_color,
                    std::mem::size_of::<Bitmap>() as i32,
                    &mut bm as *mut _ as *mut c_void,
                ) > 0
                    && bm.bm_width > 0
                    && bm.bm_height > 0
                    && bm.bm_width <= 64
                    && bm.bm_height <= 64
                {
                    let w = bm.bm_width as usize;
                    let h = bm.bm_height as usize;
                    let mut bih: BitmapInfoHeader = std::mem::zeroed();
                    bih.bi_size = std::mem::size_of::<BitmapInfoHeader>() as u32;
                    bih.bi_width = bm.bm_width;
                    bih.bi_height = bm.bm_height; // bottom-up BMP
                    bih.bi_planes = 1;
                    bih.bi_bit_count = 32;
                    bih.bi_compression = 0; // BI_RGB

                    let mut pixels = vec![0u8; w * h * 4];
                    let hdc = GetDC(0);
                    if hdc != 0 {
                        let got = GetDIBits(
                            hdc,
                            info.hbm_color,
                            0,
                            h as u32,
                            pixels.as_mut_ptr() as *mut c_void,
                            &mut bih,
                            0,
                        );
                        ReleaseDC(0, hdc);
                        if got > 0 {
                            // If icon has zero alpha everywhere (legacy 24-bit icon), set alpha=255
                            let has_alpha = pixels.chunks_exact(4).any(|px| px[3] != 0);
                            if !has_alpha {
                                for px in pixels.chunks_exact_mut(4) {
                                    px[3] = 255;
                                }
                            }
                            let pixel_bytes = pixels.len() as u32;
                            let file_size = 14u32 + 40u32 + pixel_bytes;
                            let mut bmp = Vec::with_capacity(file_size as usize);
                            // BITMAPFILEHEADER (14 bytes)
                            bmp.extend_from_slice(b"BM");
                            bmp.extend_from_slice(&file_size.to_le_bytes());
                            bmp.extend_from_slice(&0u32.to_le_bytes());
                            bmp.extend_from_slice(&54u32.to_le_bytes());
                            // BITMAPINFOHEADER (40 bytes)
                            bmp.extend_from_slice(&40u32.to_le_bytes());
                            bmp.extend_from_slice(&(bm.bm_width).to_le_bytes());
                            bmp.extend_from_slice(&(bm.bm_height).to_le_bytes());
                            bmp.extend_from_slice(&1u16.to_le_bytes());
                            bmp.extend_from_slice(&32u16.to_le_bytes());
                            bmp.extend_from_slice(&0u32.to_le_bytes());
                            bmp.extend_from_slice(&pixel_bytes.to_le_bytes());
                            bmp.extend_from_slice(&0u32.to_le_bytes());
                            bmp.extend_from_slice(&0u32.to_le_bytes());
                            bmp.extend_from_slice(&0u32.to_le_bytes());
                            bmp.extend_from_slice(&0u32.to_le_bytes());
                            bmp.extend_from_slice(&pixels);
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&bmp);
                            out = format!("data:image/bmp;base64,{}", b64);
                        }
                    }
                }
            }
            if info.hbm_color != 0 {
                DeleteObject(info.hbm_color);
            }
            if info.hbm_mask != 0 {
                DeleteObject(info.hbm_mask);
            }
            DestroyIcon(hicon);
            out
        }
    }

    fn utf16_slice_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub fn query_process_image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 || h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
            CloseHandle(h);
            if ok != 0 && size > 0 {
                Some(String::from_utf16_lossy(&buf[..size as usize]))
            } else {
                None
            }
        }
    }

    fn is_system_noise_exe(exe_lower: &str) -> bool {
        matches!(
            exe_lower,
            "" | "system"
                | "[system process]"
                | "registry"
                | "memory compression"
                | "smss.exe"
                | "csrss.exe"
                | "wininit.exe"
                | "services.exe"
                | "lsass.exe"
                | "lsaiso.exe"
                | "svchost.exe"
                | "winlogon.exe"
                | "fontdrvhost.exe"
                | "dwm.exe"
                | "conhost.exe"
                | "sihost.exe"
                | "taskhostw.exe"
                | "ctfmon.exe"
                | "runtimebroker.exe"
                | "searchindexer.exe"
                | "searchprotocolhost.exe"
                | "searchfilterhost.exe"
                | "spoolsv.exe"
                | "wmiprvse.exe"
                | "dllhost.exe"
                | "audiodg.exe"
                | "dashost.exe"
                | "securityhealthservice.exe"
                | "msmpeng.exe"
                | "nissrv.exe"
                | "quicbraslet.exe"
        )
    }

    pub fn list_running_apps() -> Vec<RunningApp> {
        let mut by_exe: HashMap<String, RunningApp> = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == 0 || snap == INVALID_HANDLE_VALUE {
                return Vec::new();
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let exe_raw = utf16_slice_to_string(&entry.sz_exe_file);
                    let exe_lower = exe_raw.trim().to_ascii_lowercase();
                    if !is_system_noise_exe(&exe_lower) && exe_lower.ends_with(".exe") {
                        let path = query_process_image_path(entry.th32_process_id)
                            .unwrap_or_default();
                        let replace = match by_exe.get(&exe_lower) {
                            None => true,
                            Some(prev) => prev.path.is_empty() && !path.is_empty(),
                        };
                        if replace {
                            by_exe.insert(
                                exe_lower,
                                RunningApp {
                                    exe: exe_raw.trim().to_string(),
                                    path,
                                    pid: entry.th32_process_id,
                                    icon: String::new(),
                                },
                            );
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        let mut out: Vec<RunningApp> = by_exe.into_values().collect();
        out.sort_by(|a, b| {
            let a_sys = a.path.to_ascii_lowercase().starts_with("c:\\windows\\");
            let b_sys = b.path.to_ascii_lowercase().starts_with("c:\\windows\\");
            let a_empty = a.path.is_empty();
            let b_empty = b.path.is_empty();
            a_empty
                .cmp(&b_empty)
                .then(a_sys.cmp(&b_sys))
                .then_with(|| a.exe.to_ascii_lowercase().cmp(&b.exe.to_ascii_lowercase()))
        });
        for app in &mut out {
            if !app.path.is_empty() {
                app.icon = extract_exe_icon_data_url(&app.path);
            }
        }
        out
    }

    pub fn pick_exe_file() -> Option<(String, String, String)> {
        let filter: Vec<u16> = "Приложения (*.exe)\0*.exe\0Все файлы (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "Выберите приложение (.exe)\0".encode_utf16().collect();
        let mut file_buf = vec![0u16; 2048];
        unsafe {
            let mut ofn: OpenFileNameW = std::mem::zeroed();
            ofn.l_struct_size = std::mem::size_of::<OpenFileNameW>() as u32;
            ofn.lpstr_filter = filter.as_ptr();
            ofn.n_filter_index = 1;
            ofn.lpstr_file = file_buf.as_mut_ptr();
            ofn.n_max_file = file_buf.len() as u32;
            ofn.lpstr_title = title.as_ptr();
            ofn.flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
            if GetOpenFileNameW(&mut ofn) == 0 {
                return None;
            }
        }
        let path = utf16_slice_to_string(&file_buf);
        let path = path.trim().to_string();
        if path.is_empty() {
            return None;
        }
        let exe = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&path)
            .trim()
            .to_ascii_lowercase();
        if exe.is_empty() {
            None
        } else {
            let icon = extract_exe_icon_data_url(&path);
            Some((exe, path, icon))
        }
    }

    pub fn resolve_tcp_port_owner_pid(local_port: u16) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        let mut size: u32 = 0;
        unsafe {
            let r = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if r != ERROR_INSUFFICIENT_BUFFER || size < 4 {
                return None;
            }
            let mut buf = vec![0u8; (size as usize) + 4096];
            let mut cap = buf.len() as u32;
            let r2 = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if r2 != 0 || cap < 4 {
                return None;
            }
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
            let max_rows = (buf.len().saturating_sub(4)) / row_size;
            let n = count.min(max_rows);
            let rows_ptr = buf.as_ptr().add(4) as *const MibTcpRowOwnerPid;
            for i in 0..n {
                let row = &*rows_ptr.add(i);
                let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                if port == local_port {
                    return Some(row.dw_owning_pid);
                }
            }
        }
        None
    }

    pub fn resolve_tcp6_port_owner_pid(local_port: u16) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        let mut size: u32 = 0;
        unsafe {
            let r = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if r != ERROR_INSUFFICIENT_BUFFER || size < 4 {
                return None;
            }
            let mut buf = vec![0u8; (size as usize) + 4096];
            let mut cap = buf.len() as u32;
            let r2 = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if r2 != 0 || cap < 4 {
                return None;
            }
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
            let max_rows = (buf.len().saturating_sub(4)) / row_size;
            let n = count.min(max_rows);
            let rows_ptr = buf.as_ptr().add(4) as *const MibTcp6RowOwnerPid;
            for i in 0..n {
                let row = &*rows_ptr.add(i);
                let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                if port == local_port {
                    return Some(row.dw_owning_pid);
                }
            }
        }
        None
    }

    pub fn resolve_udp_port_owner_pid(local_port: u16) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        let mut size: u32 = 0;
        unsafe {
            let r = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if r != ERROR_INSUFFICIENT_BUFFER || size < 4 {
                return None;
            }
            let mut buf = vec![0u8; (size as usize) + 2048];
            let mut cap = buf.len() as u32;
            let r2 = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if r2 != 0 || cap < 4 {
                return None;
            }
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
            let max_rows = (buf.len().saturating_sub(4)) / row_size;
            let n = count.min(max_rows);
            let rows_ptr = buf.as_ptr().add(4) as *const MibUdpRowOwnerPid;
            for i in 0..n {
                let row = &*rows_ptr.add(i);
                let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                if port == local_port {
                    return Some(row.dw_owning_pid);
                }
            }
        }
        None
    }

    pub fn resolve_udp6_port_owner_pid(local_port: u16) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        let mut size: u32 = 0;
        unsafe {
            let r = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if r != ERROR_INSUFFICIENT_BUFFER || size < 4 {
                return None;
            }
            let mut buf = vec![0u8; (size as usize) + 2048];
            let mut cap = buf.len() as u32;
            let r2 = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if r2 != 0 || cap < 4 {
                return None;
            }
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MibUdp6RowOwnerPid>();
            let max_rows = (buf.len().saturating_sub(4)) / row_size;
            let n = count.min(max_rows);
            let rows_ptr = buf.as_ptr().add(4) as *const MibUdp6RowOwnerPid;
            for i in 0..n {
                let row = &*rows_ptr.add(i);
                let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                if port == local_port {
                    return Some(row.dw_owning_pid);
                }
            }
        }
        None
    }

    pub fn is_local_udp_port_bound(local_port: u16) -> bool {
        if local_port == 0 {
            return false;
        }
        let mut size: u32 = 0;
        unsafe {
            let r = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                UDP_TABLE_BASIC,
                0,
            );
            if r != ERROR_INSUFFICIENT_BUFFER || size < 4 {
                return false;
            }
            let mut buf = vec![0u8; (size as usize) + 2048];
            let mut cap = buf.len() as u32;
            let r2 = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut cap,
                0,
                AF_INET,
                UDP_TABLE_BASIC,
                0,
            );
            if r2 != 0 || cap < 4 {
                return false;
            }
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MibUdpRow>();
            let max_rows = (buf.len().saturating_sub(4)) / row_size;
            let n = count.min(max_rows);
            let rows_ptr = buf.as_ptr().add(4) as *const MibUdpRow;
            for i in 0..n {
                let row = &*rows_ptr.add(i);
                let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                if port == local_port {
                    return true;
                }
            }
        }
        false
    }

    fn query_process_exe_from_snapshot(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == 0 || snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut found = None;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32_process_id == pid {
                        let exe = utf16_slice_to_string(&entry.sz_exe_file)
                            .trim()
                            .to_ascii_lowercase();
                        if !exe.is_empty() {
                            found = Some(exe);
                        }
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }

    pub fn query_process_exe_lower(pid: u32) -> Option<String> {
        if let Some(path) = query_process_image_path(pid) {
            if let Some(exe) = path.rsplit(['\\', '/']).next() {
                let exe = exe.trim().to_ascii_lowercase();
                if !exe.is_empty() {
                    return Some(exe);
                }
            }
        }
        query_process_exe_from_snapshot(pid)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::RunningApp;
    pub fn list_running_apps() -> Vec<RunningApp> {
        Vec::new()
    }
    pub fn pick_exe_file() -> Option<(String, String, String)> {
        None
    }
    pub fn resolve_tcp_port_owner_pid(_local_port: u16) -> Option<u32> {
        None
    }
    pub fn resolve_tcp6_port_owner_pid(_local_port: u16) -> Option<u32> {
        None
    }
    pub fn resolve_udp_port_owner_pid(_local_port: u16) -> Option<u32> {
        None
    }
    pub fn resolve_udp6_port_owner_pid(_local_port: u16) -> Option<u32> {
        None
    }
    pub fn is_local_udp_port_bound(_local_port: u16) -> bool {
        false
    }
    pub fn query_process_exe_lower(_pid: u32) -> Option<String> {
        None
    }
}

pub use imp::{
    is_local_udp_port_bound, list_running_apps, pick_exe_file, query_process_exe_lower,
    resolve_tcp6_port_owner_pid, resolve_tcp_port_owner_pid, resolve_udp6_port_owner_pid,
    resolve_udp_port_owner_pid,
};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn test_windows_port_owner_pid_and_exe_lookup() {
        let my_pid = std::process::id();

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        assert_eq!(resolve_udp_port_owner_pid(udp_port), Some(my_pid));

        let udp6 = UdpSocket::bind("[::1]:0").unwrap();
        let udp6_port = udp6.local_addr().unwrap().port();
        assert_eq!(resolve_udp6_port_owner_pid(udp6_port), Some(my_pid));

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_addr = l.local_addr().unwrap();
        let c = TcpStream::connect(l_addr).unwrap();
        let _s = l.accept().unwrap();
        let c_port = c.local_addr().unwrap().port();
        assert_eq!(resolve_tcp_port_owner_pid(c_port), Some(my_pid));

        let l6 = TcpListener::bind("[::1]:0").unwrap();
        let l6_addr = l6.local_addr().unwrap();
        let c6 = TcpStream::connect(l6_addr).unwrap();
        let _s6 = l6.accept().unwrap();
        let c6_port = c6.local_addr().unwrap().port();
        assert_eq!(resolve_tcp6_port_owner_pid(c6_port), Some(my_pid));

        let exe = query_process_exe_lower(my_pid).unwrap();
        assert!(exe.ends_with(".exe"), "unexpected exe name: {}", exe);
    }
}
