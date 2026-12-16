use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};

pub fn encode_qr_svg(text: &str, size_px: u32) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Пустая строка для QR-кода.".to_string());
    }
    let code = QrCode::with_error_correction_level(trimmed.as_bytes(), EcLevel::M)
        .map_err(|e| format!("Ошибка генерации QR-кода: {}", e))?;
    let dim = size_px.max(120);
    let svg_str = code
        .render::<svg::Color>()
        .min_dimensions(dim, dim)
        .quiet_zone(true)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#FFFFFF"))
        .build();
    Ok(svg_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qr_svg_generation_iso18004() {
        let uri = "quicbraslet://v1?eu=198.51.100.10:8443&token=secret_tok_987654&name=EU";
        let svg_out = encode_qr_svg(uri, 236).unwrap();
        assert!(svg_out.contains("<svg"));
        assert!(svg_out.contains("viewBox="));
        assert!(svg_out.contains("<path"));
        assert!(svg_out.contains("#000000"));
        assert!(svg_out.contains("#FFFFFF"));
        assert!(encode_qr_svg("", 236).is_err());
    }
}
