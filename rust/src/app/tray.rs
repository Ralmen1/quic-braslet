use tray_icon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon as TrayIconImg, TrayIcon, TrayIconBuilder};

pub const MENU_ID_OPEN: &str = "open";
pub const MENU_ID_TOGGLE: &str = "toggle";
pub const MENU_ID_LOCAL: &str = "mode_local";
pub const MENU_ID_ONLINE: &str = "mode_online";
pub const MENU_ID_UPDATES: &str = "updates";
pub const MENU_ID_QUIT: &str = "quit";

fn state_colors(state: &str) -> ([u8; 3], [u8; 3], [u8; 3]) {
    match state {
        "connecting" | "reconnecting" => ([0x9E, 0x6A, 0x03], [0xD2, 0x99, 0x22], [0xF2, 0xCC, 0x60]),
        "online" => ([0x0E, 0x74, 0x90], [0x22, 0xD3, 0xEE], [0xA5, 0xF3, 0xFC]),
        "local" => ([0x1F, 0x6F, 0x3F], [0x3F, 0xB9, 0x50], [0xA7, 0xF3, 0xD0]),
        _ => ([0x30, 0x36, 0x3D], [0x48, 0x4F, 0x58], [0x8B, 0x94, 0x9E]),
    }
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let c1 = vx * wx + vy * wy;
    if c1 <= 0.0 {
        return ((px - ax).powi(2) + (py - ay).powi(2)).sqrt();
    }
    let c2 = vx * vx + vy * vy;
    if c2 <= c1 {
        return ((px - bx).powi(2) + (py - by).powi(2)).sqrt();
    }
    let b = c1 / c2;
    let projx = ax + b * vx;
    let projy = ay + b * vy;
    ((px - projx).powi(2) + (py - projy).powi(2)).sqrt()
}

fn lerp_rgb(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        (a[0] as f32 + (b[0] as f32 - a[0] as f32) * t).round() as u8,
        (a[1] as f32 + (b[1] as f32 - a[1] as f32) * t).round() as u8,
        (a[2] as f32 + (b[2] as f32 - a[2] as f32) * t).round() as u8,
    ]
}

fn blend_pixel(dst: &mut [u8], rgb: [u8; 3], alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    if a <= 0.001 {
        return;
    }
    let da = dst[3] as f32 / 255.0;
    let out_a = a + da * (1.0 - a);
    if out_a <= 0.001 {
        return;
    }
    for c in 0..3 {
        let sc = rgb[c] as f32;
        let dc = dst[c] as f32;
        dst[c] = ((sc * a + dc * da * (1.0 - a)) / out_a)
            .round()
            .clamp(0.0, 255.0) as u8;
    }
    dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Render crisp antialiased RGBA icon matching `src/app_icon.py` (rounded badge + open ring + direct bolt).
pub fn render_icon_rgba(size: u32, state: &str) -> Vec<u8> {
    let (c_dark, c_main, c_hi) = state_colors(state);
    let s = size as f32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    let pad = s * 0.08;
    let half = s * 0.5 - pad;
    let corner = s * 0.24;
    let border_w = (s * 0.045).max(1.6);

    let ring_r = s * 0.26;
    let ring_w = (s * 0.095).max(2.0) * 0.5;

    let cx = s * 0.52;
    let cy = s * 0.50;
    let bs = s * 0.14;
    let bolt_w = (s * 0.075).max(1.6) * 0.5;
    let b0 = (cx - bs * 0.55, cy - bs * 0.95);
    let b1 = (cx + bs * 0.75, cy);
    let b2 = (cx - bs * 0.55, cy + bs * 0.95);

    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            let idx = ((y * size + x) * 4) as usize;

            // Signed distance to rounded rectangle centered at (s/2, s/2)
            let dx = (px - s * 0.5).abs() - (half - corner);
            let dy = (py - s * 0.5).abs() - (half - corner);
            let outside = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt();
            let inside = dx.max(dy).min(0.0);
            let sdf_box = outside + inside - corner;

            if sdf_box < 1.0 {
                let cov = (0.5 - sdf_box).clamp(0.0, 1.0);
                let g = ((px + py) / (2.0 * s)).clamp(0.0, 1.0);
                let bg = lerp_rgb([0x16, 0x1B, 0x22], [0x0B, 0x0F, 0x14], g);
                blend_pixel(&mut rgba[idx..idx + 4], bg, cov);

                // Border stroke
                let border_dist = sdf_box.abs();
                if border_dist < border_w + 0.8 {
                    let bcov = (border_w + 0.5 - border_dist).clamp(0.0, 1.0) * cov;
                    blend_pixel(&mut rgba[idx..idx + 4], c_main, bcov);
                }
            }

            // Open bracelet ring arc (45..330 deg CCW from +X, rounded caps)
            let rx = px - s * 0.5;
            let ry = py - s * 0.5;
            let rdist = (rx * rx + ry * ry).sqrt();
            let ang = (-ry).atan2(rx).to_degrees().rem_euclid(360.0);
            let cap_dist = if (45.0..=330.0).contains(&ang) {
                (rdist - ring_r).abs()
            } else {
                let (a1, a2) = (45.0_f32.to_radians(), 330.0_f32.to_radians());
                let d1 = ((rx - ring_r * a1.cos()).powi(2) + (ry + ring_r * a1.sin()).powi(2)).sqrt();
                let d2 = ((rx - ring_r * a2.cos()).powi(2) + (ry + ring_r * a2.sin()).powi(2)).sqrt();
                d1.min(d2)
            };
            if cap_dist < ring_w + 0.9 {
                let rcov = (ring_w + 0.5 - cap_dist).clamp(0.0, 1.0);
                let gt = ((px + py) / (2.0 * s)).clamp(0.0, 1.0);
                let rcol = if gt < 0.55 {
                    lerp_rgb(c_hi, c_main, gt / 0.55)
                } else {
                    lerp_rgb(c_main, c_dark, (gt - 0.55) / 0.45)
                };
                blend_pixel(&mut rgba[idx..idx + 4], rcol, rcov);
            }

            // Center chevron bolt
            let d1 = dist_to_segment(px, py, b0.0, b0.1, b1.0, b1.1);
            let d2 = dist_to_segment(px, py, b1.0, b1.1, b2.0, b2.1);
            let bd = d1.min(d2);
            if bd < bolt_w + 0.9 {
                let bcov = (bolt_w + 0.5 - bd).clamp(0.0, 1.0);
                blend_pixel(&mut rgba[idx..idx + 4], c_hi, bcov);
            }
        }
    }

    rgba
}

pub fn make_tray_icon(state: &str) -> Result<TrayIconImg, String> {
    let rgba = render_icon_rgba(32, state);
    TrayIconImg::from_rgba(rgba, 32, 32).map_err(|e| e.to_string())
}

pub fn make_window_icon(state: &str) -> Result<tao::window::Icon, String> {
    let rgba = render_icon_rgba(48, state);
    tao::window::Icon::from_rgba(rgba, 48, 48).map_err(|e| e.to_string())
}

pub struct TrayController {
    pub tray: TrayIcon,
    pub item_toggle: MenuItem,
    pub item_local: CheckMenuItem,
    pub item_online: CheckMenuItem,
    last_icon_state: String,
}

impl TrayController {
    pub fn new(initial_mode: &str) -> Result<Self, String> {
        let menu = Menu::new();
        let item_open = MenuItem::with_id(MENU_ID_OPEN, "Открыть окно", true, None);
        let item_toggle = MenuItem::with_id(MENU_ID_TOGGLE, "Подключить", true, None);
        let item_local = CheckMenuItem::with_id(
            MENU_ID_LOCAL,
            "Режим: Локальный",
            true,
            initial_mode != "online",
            None,
        );
        let item_online = CheckMenuItem::with_id(
            MENU_ID_ONLINE,
            "Режим: Онлайн",
            true,
            initial_mode == "online",
            None,
        );
        let item_updates =
            MenuItem::with_id(MENU_ID_UPDATES, "Проверить обновления", true, None);
        let item_quit = MenuItem::with_id(MENU_ID_QUIT, "Выход", true, None);

        menu.append(&item_open).map_err(|e| e.to_string())?;
        menu.append(&item_toggle).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&item_local).map_err(|e| e.to_string())?;
        menu.append(&item_online).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&item_updates).map_err(|e| e.to_string())?;
        menu.append(&item_quit).map_err(|e| e.to_string())?;

        let icon = make_tray_icon("off")?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(format!("QUIC-Браслет v{}", env!("CARGO_PKG_VERSION")))
            .with_icon(icon)
            .build()
            .map_err(|e| e.to_string())?;

        Ok(Self {
            tray,
            item_toggle,
            item_local,
            item_online,
            last_icon_state: "off".to_string(),
        })
    }

    pub fn update_state(&mut self, state: &str, active_mode: &str, cfg_mode: &str, tooltip_detail: &str) {
        let icon_state = match state {
            "connected" if active_mode == "local" => "local",
            "connected" => "online",
            "connecting" | "reconnecting" => "connecting",
            _ => "off",
        };
        if icon_state != self.last_icon_state {
            if let Ok(ic) = make_tray_icon(icon_state) {
                let _ = self.tray.set_icon(Some(ic));
                self.last_icon_state = icon_state.to_string();
            }
        }
        let _ = self
            .tray
            .set_tooltip(Some(format!("QUIC-Браслет: {}", tooltip_detail)));

        let is_active = matches!(state, "connected" | "connecting" | "reconnecting");
        self.item_toggle
            .set_text(if is_active { "Отключить" } else { "Подключить" });
        self.item_local.set_checked(cfg_mode != "online");
        self.item_online.set_checked(cfg_mode == "online");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tray_icon_rgba_renders_non_empty_for_all_states() {
        for st in ["off", "connecting", "online", "local"] {
            let rgba = render_icon_rgba(32, st);
            assert_eq!(rgba.len(), 32 * 32 * 4);
            assert!(rgba.iter().skip(3).step_by(4).any(|&a| a > 0));
        }
    }
}
