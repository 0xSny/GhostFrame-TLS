use windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F;

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: D2D1_COLOR_F,
    pub sidebar: D2D1_COLOR_F,
    pub surface: D2D1_COLOR_F,
    pub surface_sub: D2D1_COLOR_F,
    pub surface_hover: D2D1_COLOR_F,
    pub border: D2D1_COLOR_F,
    pub border_soft: D2D1_COLOR_F,
    pub border_hi: D2D1_COLOR_F,
    pub shadow: D2D1_COLOR_F,
    pub shadow_soft: D2D1_COLOR_F,
    pub brand: D2D1_COLOR_F,
    pub brand_hi: D2D1_COLOR_F,
    pub brand_tint: D2D1_COLOR_F,
    pub brand_border: D2D1_COLOR_F,
    pub green: D2D1_COLOR_F,
    pub green_tint: D2D1_COLOR_F,
    pub amber: D2D1_COLOR_F,
    pub amber_tint: D2D1_COLOR_F,
    pub red: D2D1_COLOR_F,
    pub red_tint: D2D1_COLOR_F,
    pub purple: D2D1_COLOR_F,
    pub purple_tint: D2D1_COLOR_F,
    pub switch_off: D2D1_COLOR_F,
    pub text: D2D1_COLOR_F,
    pub text_sub: D2D1_COLOR_F,
    pub text_muted: D2D1_COLOR_F,
    pub white: D2D1_COLOR_F,
}

const fn rgba(r: u8, g: u8, b: u8, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: (r as f32) / 255.0,
        g: (g as f32) / 255.0,
        b: (b as f32) / 255.0,
        a,
    }
}

const fn rgb(r: u8, g: u8, b: u8) -> D2D1_COLOR_F {
    rgba(r, g, b, 1.0)
}

impl Palette {
    pub fn pure_white() -> Self {
        Self {
            bg: rgb(255, 255, 255),
            sidebar: rgb(250, 250, 252),
            surface: rgb(255, 255, 255),
            surface_sub: rgb(250, 250, 252),
            surface_hover: rgb(241, 245, 249),
            border: rgba(15, 23, 42, 0.085),
            border_soft: rgba(15, 23, 42, 0.05),
            border_hi: rgba(15, 23, 42, 0.16),
            shadow: rgba(15, 23, 42, 0.032),
            shadow_soft: rgba(15, 23, 42, 0.016),
            brand: rgb(2, 132, 199),
            brand_hi: rgb(14, 165, 233),
            brand_tint: rgba(2, 132, 199, 0.08),
            brand_border: rgba(2, 132, 199, 0.45),
            green: rgb(5, 150, 105),
            green_tint: rgba(5, 150, 105, 0.09),
            amber: rgb(217, 119, 6),
            amber_tint: rgba(217, 119, 6, 0.10),
            red: rgb(225, 29, 72),
            red_tint: rgba(225, 29, 72, 0.09),
            purple: rgb(124, 58, 237),
            purple_tint: rgba(124, 58, 237, 0.10),
            switch_off: rgb(203, 213, 225),
            text: rgb(15, 23, 42),
            text_sub: rgb(71, 85, 105),
            text_muted: rgb(133, 148, 168),
            white: rgb(255, 255, 255),
        }
    }
}

pub fn fmt_bytes(n: u64) -> String {
    fmt_bytes_f64(n as f64)
}

pub fn fmt_bytes_f32(n: f32) -> String {
    fmt_bytes_f64(n as f64)
}

pub fn fmt_bytes_f64(n: f64) -> String {
    if n < 1024.0 {
        format!("{:.0} B", n)
    } else if n < 1_048_576.0 {
        format!("{:.1} KB", n / 1024.0)
    } else if n < 1_073_741_824.0 {
        format!("{:.2} MB", n / 1_048_576.0)
    } else if n < 1_099_511_627_776.0 {
        format!("{:.2} GB", n / 1_073_741_824.0)
    } else {
        format!("{:.2} TB", n / 1_099_511_627_776.0)
    }
}
