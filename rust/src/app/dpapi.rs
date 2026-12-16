use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use quic_braslet::net::PUBLIC_QUIC_TOKEN;

#[cfg(windows)]
pub fn dpapi_protect(plaintext: &str) -> Result<String, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if plaintext.is_empty() {
        return Err("Пустая строка для DPAPI".to_string());
    }
    let raw = plaintext.as_bytes();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let descr: Vec<u16> = "QuicBraslet\0".encode_utf16().collect();

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            descr.as_ptr(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("Не удалось зашифровать токен через Windows DPAPI.".to_string());
    }
    let enc = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let b64 = B64_STD.encode(slice);
        LocalFree(out_blob.pbData as _);
        b64
    };
    Ok(format!("dpapi:{}", enc))
}

#[cfg(not(windows))]
pub fn dpapi_protect(_plaintext: &str) -> Result<String, String> {
    Err("Windows DPAPI недоступен на этой платформе.".to_string())
}

#[cfg(windows)]
pub fn dpapi_unprotect(encoded: &str) -> Result<String, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let b64 = encoded
        .strip_prefix("dpapi:")
        .ok_or_else(|| "Отсутствует префикс dpapi:".to_string())?;
    let raw = B64_STD
        .decode(b64.as_bytes())
        .map_err(|_| "Некорректный формат dpapi base64.".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("Не удалось расшифровать сохраненный токен через Windows DPAPI.".to_string());
    }
    let res = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let s = std::str::from_utf8(slice)
            .map(|v| v.to_string())
            .map_err(|_| "Токен DPAPI не является корректной строкой UTF-8.".to_string());
        LocalFree(out_blob.pbData as _);
        s
    };
    res
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(_encoded: &str) -> Result<String, String> {
    Err("Windows DPAPI недоступен на этой платформе.".to_string())
}

pub fn decrypt_token(raw_tok: &str) -> Result<String, String> {
    let s = raw_tok.trim();
    if s.starts_with("dpapi:") {
        Ok(dpapi_unprotect(s)?.trim().to_string())
    } else {
        Ok(s.to_string())
    }
}

pub fn encrypt_token(tok: &str) -> Result<String, String> {
    let s = tok.trim();
    if s.is_empty() || s == PUBLIC_QUIC_TOKEN {
        return Ok(s.to_string());
    }
    #[cfg(windows)]
    {
        dpapi_protect(s)
    }
    #[cfg(not(windows))]
    {
        Ok(s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_token_not_encrypted() {
        assert_eq!(encrypt_token(PUBLIC_QUIC_TOKEN).unwrap(), PUBLIC_QUIC_TOKEN);
        assert_eq!(encrypt_token("  ").unwrap(), "");
    }

    #[cfg(windows)]
    #[test]
    fn test_dpapi_roundtrip_windows() {
        let secret = "super_secret_token_2026_!@#";
        let enc = encrypt_token(secret).expect("dpapi encrypt");
        assert!(enc.starts_with("dpapi:"));
        assert!(!enc.contains(secret));

        let dec = decrypt_token(&enc).expect("dpapi decrypt");
        assert_eq!(dec, secret);

        assert!(decrypt_token("dpapi:not_valid_cipher_blob").is_err());
    }
}
