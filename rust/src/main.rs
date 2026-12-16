#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

const MUTEX_NAME: &str = "Global\\QuicBrasletOpenSourceSingleInstance";

#[cfg(windows)]
fn acquire_single_instance_mutex() -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide: Vec<u16> = MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(handle)
    }
}

#[cfg(windows)]
fn release_single_instance_mutex(handle: windows_sys::Win32::Foundation::HANDLE) {
    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(handle);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let autostart_launch = args
        .iter()
        .any(|a| a == app::autostart::AUTOSTART_ARG || a == "--minimized");

    #[cfg(windows)]
    let _mutex_handle = match acquire_single_instance_mutex() {
        Some(h) => h,
        None => return,
    };

    quic_braslet::ensure_crypto_provider();
    let code = app::webview_ui::run(autostart_launch);

    #[cfg(windows)]
    release_single_instance_mutex(_mutex_handle);

    if code != 0 {
        std::process::exit(code);
    }
}
