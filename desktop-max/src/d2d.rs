use crate::theme::{fmt_bytes_f32, Palette};
use std::collections::VecDeque;
use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_BEZIER_SEGMENT, D2D1_COLOR_F, D2D1_FIGURE_BEGIN_FILLED,
    D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_CLOSED, D2D1_FIGURE_END_OPEN, D2D1_GRADIENT_STOP,
    D2D1_PIXEL_FORMAT, D2D_POINT_2F, D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1RenderTarget,
    ID2D1SolidColorBrush, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_DRAW_TEXT_OPTIONS_CLIP,
    D2D1_ELLIPSE, D2D1_EXTEND_MODE_CLAMP, D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_GAMMA_2_2,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES,
    D2D1_PRESENT_OPTIONS_NONE, D2D1_RENDER_TARGET_PROPERTIES, D2D1_ROUNDED_RECT,
    D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_BOLD,
    DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_GDI_CLASSIC,
    DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_PIXEL_GEOMETRY_RGB,
    DWRITE_RENDERING_MODE_CLEARTYPE_GDI_CLASSIC, DWRITE_RENDERING_MODE_CLEARTYPE_NATURAL_SYMMETRIC,
    DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TEXT_ALIGNMENT_TRAILING,
    DWRITE_TEXT_METRICS, DWRITE_TRIMMING, DWRITE_TRIMMING_GRANULARITY_CHARACTER,
    DWRITE_WORD_WRAPPING_NO_WRAP, DWRITE_WORD_WRAPPING_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;

#[derive(Clone, Copy)]
pub struct FRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl FRect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
    pub fn to_d2d(&self) -> D2D_RECT_F {
        D2D_RECT_F {
            left: self.x,
            top: self.y,
            right: self.x + self.w,
            bottom: self.y + self.h,
        }
    }
    pub fn to_rounded(&self, r: f32) -> D2D1_ROUNDED_RECT {
        D2D1_ROUNDED_RECT {
            rect: self.to_d2d(),
            radiusX: r,
            radiusY: r,
        }
    }
}

#[derive(Clone, Copy)]
pub enum TextKind {
    H1,
    H2,
    CardTitle,
    Body,
    BodyBold,
    Small,
    SmallBold,
    Mono,
    MonoBold,
}

#[derive(Clone, Copy)]
pub enum AlignH {
    Left,
    Center,
    Right,
}

#[derive(Clone, Copy)]
pub enum NavIcon {
    Dashboard,
    Nodes,
    Routes,
    Settings,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

const fn rgba_alpha(c: D2D1_COLOR_F, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F { r: c.r, g: c.g, b: c.b, a }
}

fn make_format(
    dw: &IDWriteFactory,
    family: &str,
    size: f32,
    bold: bool,
    semi: bool,
    wrap: bool,
) -> windows::core::Result<IDWriteTextFormat> {
    let fam_w = wide(family);
    let loc_w = wide("zh-cn");
    let weight = if bold {
        DWRITE_FONT_WEIGHT_BOLD
    } else if semi {
        DWRITE_FONT_WEIGHT_SEMI_BOLD
    } else {
        DWRITE_FONT_WEIGHT_NORMAL
    };
    unsafe {
        let fmt = dw.CreateTextFormat(
            PCWSTR(fam_w.as_ptr()),
            None,
            weight,
            DWRITE_FONT_STYLE_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL,
            size,
            PCWSTR(loc_w.as_ptr()),
        )?;
        fmt.SetWordWrapping(if wrap {
            DWRITE_WORD_WRAPPING_WRAP
        } else {
            DWRITE_WORD_WRAPPING_NO_WRAP
        })?;
        let trimming = DWRITE_TRIMMING {
            granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
            delimiter: 0,
            delimiterCount: 0,
        };
        if let Ok(ellipsis) = dw.CreateEllipsisTrimmingSign(&fmt) {
            let _ = fmt.SetTrimming(&trimming, &ellipsis);
        }
        Ok(fmt)
    }
}

pub struct D2DRenderer {
    factory: ID2D1Factory,
    dwrite: IDWriteFactory,
    rt: Option<ID2D1HwndRenderTarget>,
    solid_brush: Option<ID2D1SolidColorBrush>,
    hwnd: HWND,
    dpi: f32,

    fmt_h1: IDWriteTextFormat,
    fmt_h2: IDWriteTextFormat,
    fmt_card: IDWriteTextFormat,
    fmt_body: IDWriteTextFormat,
    fmt_body_bold: IDWriteTextFormat,
    fmt_small: IDWriteTextFormat,
    fmt_small_bold: IDWriteTextFormat,
    fmt_mono: IDWriteTextFormat,
    fmt_mono_bold: IDWriteTextFormat,
}

impl D2DRenderer {
    pub fn new(hwnd: HWND, px_w: u32, px_h: u32, dpi: f32) -> windows::core::Result<Self> {
        let factory: ID2D1Factory = unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)? };
        let dwrite: IDWriteFactory = unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)? };

        let ui_font = "Microsoft YaHei UI";
        let mono_font = "Consolas";

        let fmt_h1 = make_format(&dwrite, ui_font, 22.0, true, false, false)?;
        let fmt_h2 = make_format(&dwrite, ui_font, 18.0, true, false, false)?;
        let fmt_card = make_format(&dwrite, ui_font, 15.0, false, true, false)?;
        let fmt_body = make_format(&dwrite, ui_font, 14.0, false, false, true)?;
        let fmt_body_bold = make_format(&dwrite, ui_font, 14.0, false, true, false)?;
        let fmt_small = make_format(&dwrite, ui_font, 12.0, false, false, true)?;
        let fmt_small_bold = make_format(&dwrite, ui_font, 12.0, false, true, false)?;
        let fmt_mono = make_format(&dwrite, mono_font, 13.0, false, false, false)?;
        let fmt_mono_bold = make_format(&dwrite, mono_font, 14.0, true, false, false)?;

        let mut r = Self {
            factory,
            dwrite,
            rt: None,
            solid_brush: None,
            hwnd,
            dpi: dpi.max(96.0),
            fmt_h1,
            fmt_h2,
            fmt_card,
            fmt_body,
            fmt_body_bold,
            fmt_small,
            fmt_small_bold,
            fmt_mono,
            fmt_mono_bold,
        };
        r.ensure_target(px_w.max(1), px_h.max(1))?;
        Ok(r)
    }

    fn snap_px(&self, v: f32) -> f32 {
        let s = (self.dpi / 96.0).max(1.0);
        (v * s).round() / s
    }

    fn snap_half(&self, v: f32) -> f32 {
        let s = (self.dpi / 96.0).max(1.0);
        ((v * s).floor() + 0.5) / s
    }

    fn apply_text_rendering_params(&self) {
        if let Some(rt) = &self.rt {
            let (contrast, mode) = if self.dpi <= 108.0 {
                (0.85_f32, DWRITE_RENDERING_MODE_CLEARTYPE_GDI_CLASSIC)
            } else {
                (0.5_f32, DWRITE_RENDERING_MODE_CLEARTYPE_NATURAL_SYMMETRIC)
            };
            unsafe {
                if let Ok(params) = self.dwrite.CreateCustomRenderingParams(
                    1.8,
                    contrast,
                    1.0,
                    DWRITE_PIXEL_GEOMETRY_RGB,
                    mode,
                ) {
                    rt.SetTextRenderingParams(&params);
                }
            }
        }
    }

    pub fn set_dpi(&mut self, dpi: f32) {
        self.dpi = dpi.max(96.0);
        if let Some(rt) = &self.rt {
            unsafe {
                rt.SetDpi(self.dpi, self.dpi);
            }
            self.apply_text_rendering_params();
        }
    }

    pub fn resize(&mut self, px_w: u32, px_h: u32) {
        if px_w == 0 || px_h == 0 {
            return;
        }
        if let Some(rt) = &self.rt {
            let size = D2D_SIZE_U { width: px_w, height: px_h };
            if unsafe { rt.Resize(&size) }.is_err() {
                self.solid_brush = None;
                self.rt = None;
            }
        }
    }

    pub fn ensure_target(&mut self, px_w: u32, px_h: u32) -> windows::core::Result<()> {
        if self.rt.is_some() {
            return Ok(());
        }
        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: self.dpi,
            dpiY: self.dpi,
            ..Default::default()
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd: self.hwnd,
            pixelSize: D2D_SIZE_U {
                width: px_w.max(1),
                height: px_h.max(1),
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        unsafe {
            let rt = self.factory.CreateHwndRenderTarget(&rt_props, &hwnd_props)?;
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
            let rt_base: ID2D1RenderTarget = rt.cast()?;
            let init_col = D2D1_COLOR_F { r: 0.0, g: 0.0, b: 0.0, a: 1.0 };
            let br = rt_base.CreateSolidColorBrush(&init_col, None)?;
            self.solid_brush = Some(br);
            self.rt = Some(rt);
        }
        self.apply_text_rendering_params();
        Ok(())
    }

    pub fn begin(&mut self, px_w: u32, px_h: u32, bg: D2D1_COLOR_F) -> bool {
        let pw = px_w.max(1);
        let ph = px_h.max(1);
        if let Some(rt) = &self.rt {
            let cur = unsafe { rt.GetPixelSize() };
            if cur.width != pw || cur.height != ph {
                self.resize(pw, ph);
            }
        }
        if self.ensure_target(pw, ph).is_err() {
            return false;
        }
        if let Some(rt) = &self.rt {
            unsafe {
                rt.BeginDraw();
                rt.Clear(Some(&bg));
            }
            return true;
        }
        false
    }

    pub fn end(&mut self) {
        if let Some(rt) = &self.rt {
            let hr = unsafe { rt.EndDraw(None, None) };
            if hr.is_err() {
                // D2DERR_RECREATE_TARGET -> drop render target so next paint recreates it
                self.solid_brush = None;
                self.rt = None;
            }
        }
    }

    pub fn push_clip(&self, r: FRect) {
        if let Some(rt) = &self.rt {
            unsafe {
                rt.PushAxisAlignedClip(&r.to_d2d(), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            }
        }
    }

    pub fn pop_clip(&self) {
        if let Some(rt) = &self.rt {
            unsafe {
                rt.PopAxisAlignedClip();
            }
        }
    }

    fn rt(&self) -> &ID2D1HwndRenderTarget {
        self.rt.as_ref().unwrap()
    }

    fn rt_base(&self) -> ID2D1RenderTarget {
        self.rt.as_ref().unwrap().cast().unwrap()
    }

    fn brush(&self, col: D2D1_COLOR_F) -> &ID2D1SolidColorBrush {
        let b = self.solid_brush.as_ref().unwrap();
        unsafe {
            b.SetColor(&col);
        }
        b
    }

    fn fmt(&self, kind: TextKind) -> &IDWriteTextFormat {
        match kind {
            TextKind::H1 => &self.fmt_h1,
            TextKind::H2 => &self.fmt_h2,
            TextKind::CardTitle => &self.fmt_card,
            TextKind::Body => &self.fmt_body,
            TextKind::BodyBold => &self.fmt_body_bold,
            TextKind::Small => &self.fmt_small,
            TextKind::SmallBold => &self.fmt_small_bold,
            TextKind::Mono => &self.fmt_mono,
            TextKind::MonoBold => &self.fmt_mono_bold,
        }
    }

    pub fn measure_text(&self, text: &str, kind: TextKind, max_w: f32) -> (f32, f32) {
        let u16s: Vec<u16> = text.encode_utf16().collect();
        let fmt = self.fmt(kind);
        unsafe {
            if let Ok(layout) = self.dwrite.CreateTextLayout(&u16s, fmt, max_w.max(10.0), 400.0) {
                let mut m = DWRITE_TEXT_METRICS::default();
                if layout.GetMetrics(&mut m).is_ok() {
                    return (m.widthIncludingTrailingWhitespace, m.height);
                }
            }
        }
        (text.len() as f32 * 8.0, 18.0)
    }

    pub fn fill_rect(&self, r: FRect, col: D2D1_COLOR_F) {
        let b = self.brush(col);
        unsafe {
            self.rt().FillRectangle(&r.to_d2d(), b);
        }
    }

    pub fn fill_rounded(&self, r: FRect, radius: f32, col: D2D1_COLOR_F) {
        let b = self.brush(col);
        unsafe {
            self.rt().FillRoundedRectangle(&r.to_rounded(radius), b);
        }
    }

    pub fn stroke_rounded(&self, r: FRect, radius: f32, width: f32, col: D2D1_COLOR_F) {
        let b = self.brush(col);
        let sr = if width <= 1.25 {
            FRect::new(
                self.snap_half(r.x),
                self.snap_half(r.y),
                self.snap_px(r.w),
                self.snap_px(r.h),
            )
        } else {
            r
        };
        unsafe {
            self.rt().DrawRoundedRectangle(&sr.to_rounded(radius), b, width, None);
        }
    }

    pub fn draw_line(&self, x1: f32, y1: f32, x2: f32, y2: f32, width: f32, col: D2D1_COLOR_F) {
        let b = self.brush(col);
        let (sx1, sy1, sx2, sy2) = if width <= 1.25 && (y1 - y2).abs() < 0.01 {
            let hy = self.snap_half(y1);
            (self.snap_px(x1), hy, self.snap_px(x2), hy)
        } else if width <= 1.25 && (x1 - x2).abs() < 0.01 {
            let hx = self.snap_half(x1);
            (hx, self.snap_px(y1), hx, self.snap_px(y2))
        } else {
            (x1, y1, x2, y2)
        };
        unsafe {
            self.rt()
                .DrawLine(D2D_POINT_2F { x: sx1, y: sy1 }, D2D_POINT_2F { x: sx2, y: sy2 }, b, width, None);
        }
    }

    pub fn measure_segmented_width(&self, labels: &[&str]) -> f32 {
        let mut total_w = 6.0_f32;
        for (i, label) in labels.iter().enumerate() {
            let (tw, _) = self.measure_text(label, TextKind::SmallBold, 140.0);
            total_w += tw + 18.0;
            if i + 1 < labels.len() {
                total_w += 2.0;
            }
        }
        total_w
    }

    pub fn draw_card(&self, r: FRect, p: &Palette, highlight: bool) {
        self.draw_card_accent(r, p, if highlight { Some(p.brand_border) } else { None });
    }

    pub fn draw_card_accent(&self, r: FRect, p: &Palette, accent: Option<D2D1_COLOR_F>) {
        self.fill_rounded(FRect::new(r.x, r.y + 1.5, r.w, r.h), 12.0, p.shadow);
        self.fill_rounded(r, 12.0, p.surface);
        let (border, bw) = match accent {
            Some(c) => (c, 1.35),
            None => (p.border, 1.0),
        };
        self.stroke_rounded(r, 12.0, bw, border);
    }

    pub fn draw_gradient_rounded(
        &self,
        r: FRect,
        radius: f32,
        c0: D2D1_COLOR_F,
        c1: D2D1_COLOR_F,
    ) {
        let stops = [
            D2D1_GRADIENT_STOP { position: 0.0, color: c0 },
            D2D1_GRADIENT_STOP { position: 1.0, color: c1 },
        ];
        unsafe {
            if let Ok(coll) =
                self.rt()
                    .CreateGradientStopCollection(&stops, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP)
            {
                let props = D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
                    startPoint: D2D_POINT_2F { x: r.x, y: r.y },
                    endPoint: D2D_POINT_2F {
                        x: r.x + r.w,
                        y: r.y + r.h,
                    },
                };
                if let Ok(gb) = self.rt_base().CreateLinearGradientBrush(&props, None, &coll) {
                    self.rt().FillRoundedRectangle(&r.to_rounded(radius), &gb);
                    return;
                }
            }
        }
        self.fill_rounded(r, radius, c0);
    }

    pub fn draw_text(
        &self,
        text: &str,
        r: FRect,
        kind: TextKind,
        col: D2D1_COLOR_F,
        align: AlignH,
        v_center: bool,
    ) {
        let u16s: Vec<u16> = text.encode_utf16().collect();
        let fmt = self.fmt(kind);
        let b = self.brush(col);
        let sr = FRect::new(self.snap_px(r.x), self.snap_px(r.y), r.w, r.h);
        let meas_mode = if self.dpi <= 108.0 {
            DWRITE_MEASURING_MODE_GDI_CLASSIC
        } else {
            DWRITE_MEASURING_MODE_NATURAL
        };
        unsafe {
            let _ = fmt.SetTextAlignment(match align {
                AlignH::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
                AlignH::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
                AlignH::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
            });
            let _ = fmt.SetParagraphAlignment(if v_center {
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER
            } else {
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR
            });
            self.rt().DrawText(
                &u16s,
                fmt,
                &sr.to_d2d(),
                b,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                meas_mode,
            );
        }
    }

    pub fn draw_pill(
        &self,
        x: f32,
        y: f32,
        text: &str,
        fg: D2D1_COLOR_F,
        bg: D2D1_COLOR_F,
        border: Option<D2D1_COLOR_F>,
    ) -> f32 {
        let (tw, _) = self.measure_text(text, TextKind::SmallBold, 300.0);
        let w = tw + 18.0;
        let h = 22.0;
        let r = FRect::new(x, y, w, h);
        self.fill_rounded(r, 11.0, bg);
        if let Some(bc) = border {
            self.stroke_rounded(r, 11.0, 1.0, bc);
        }
        self.draw_text(text, r, TextKind::SmallBold, fg, AlignH::Center, true);
        w
    }

    pub fn draw_button_ex(
        &self,
        r: FRect,
        text: &str,
        primary: bool,
        danger: bool,
        hovered: bool,
        pressed: bool,
        p: &Palette,
    ) {
        let btn_r = if pressed {
            FRect::new(r.x, r.y + 0.8, r.w, r.h)
        } else {
            r
        };
        if primary {
            let (c0, c1) = if pressed {
                (p.brand, p.brand)
            } else if hovered {
                (p.brand, p.brand_hi)
            } else {
                (p.brand_hi, p.brand)
            };
            self.draw_gradient_rounded(btn_r, 8.0, c0, c1);
            self.draw_text(text, btn_r, TextKind::BodyBold, p.white, AlignH::Center, true);
        } else if danger {
            let bg = if pressed || hovered { p.red } else { p.red_tint };
            let fg = if pressed || hovered { p.white } else { p.red };
            self.fill_rounded(btn_r, 8.0, bg);
            self.stroke_rounded(btn_r, 8.0, 1.0, if pressed || hovered { p.red } else { rgba_alpha(p.red, 0.35) });
            self.draw_text(text, btn_r, TextKind::SmallBold, fg, AlignH::Center, true);
        } else {
            let bg = if pressed {
                rgba_alpha(p.text, 0.08)
            } else if hovered {
                p.surface_hover
            } else {
                p.surface
            };
            let bc = if pressed || hovered { p.border_hi } else { p.border };
            if !pressed {
                self.fill_rounded(FRect::new(r.x, r.y + 1.0, r.w, r.h), 8.0, p.shadow_soft);
            }
            self.fill_rounded(btn_r, 8.0, bg);
            self.stroke_rounded(btn_r, 8.0, 1.0, bc);
            self.draw_text(text, btn_r, TextKind::SmallBold, p.text, AlignH::Center, true);
        }
    }

    pub fn draw_nav_icon(&self, icon: NavIcon, cx: f32, cy: f32, col: D2D1_COLOR_F) {
        let b = self.brush(col);
        unsafe {
            match icon {
                NavIcon::Dashboard => {
                    if let Ok(geo) = self.factory.CreatePathGeometry() {
                        if let Ok(sink) = geo.Open() {
                            let rad = 6.5_f32;
                            let start = 145.0_f32;
                            let end = 395.0_f32;
                            let s0 = start.to_radians();
                            sink.BeginFigure(
                                D2D_POINT_2F { x: cx + rad * s0.cos(), y: cy + 1.0 + rad * s0.sin() },
                                D2D1_FIGURE_BEGIN_HOLLOW,
                            );
                            for i in 1..=14 {
                                let a = (start + (end - start) * (i as f32 / 14.0)).to_radians();
                                sink.AddLine(D2D_POINT_2F { x: cx + rad * a.cos(), y: cy + 1.0 + rad * a.sin() });
                            }
                            sink.EndFigure(D2D1_FIGURE_END_OPEN);
                            let _ = sink.Close();
                            self.rt().DrawGeometry(&geo, b, 1.5, None);
                        }
                    }
                    self.rt().DrawLine(
                        D2D_POINT_2F { x: cx, y: cy + 1.5 },
                        D2D_POINT_2F { x: cx + 3.6, y: cy - 2.4 },
                        b,
                        1.6,
                        None,
                    );
                }
                NavIcon::Nodes => {
                    let sz = 5.0_f32;
                    let gap = 2.4_f32;
                    for r in 0..2 {
                        for c in 0..2 {
                            let x = cx - 6.2 + (c as f32) * (sz + gap);
                            let y = cy - 6.2 + (r as f32) * (sz + gap);
                            self.rt().DrawRoundedRectangle(
                                &FRect::new(x, y, sz, sz).to_rounded(1.2),
                                b,
                                1.4,
                                None,
                            );
                        }
                    }
                }
                NavIcon::Routes => {
                    self.rt().DrawLine(D2D_POINT_2F { x: cx - 6.0, y: cy - 3.0 }, D2D_POINT_2F { x: cx + 6.0, y: cy - 3.0 }, b, 1.5, None);
                    self.rt().DrawLine(D2D_POINT_2F { x: cx + 3.0, y: cy - 5.6 }, D2D_POINT_2F { x: cx + 6.0, y: cy - 3.0 }, b, 1.5, None);
                    self.rt().DrawLine(D2D_POINT_2F { x: cx + 3.0, y: cy - 0.4 }, D2D_POINT_2F { x: cx + 6.0, y: cy - 3.0 }, b, 1.5, None);

                    self.rt().DrawLine(D2D_POINT_2F { x: cx + 6.0, y: cy + 3.2 }, D2D_POINT_2F { x: cx - 6.0, y: cy + 3.2 }, b, 1.5, None);
                    self.rt().DrawLine(D2D_POINT_2F { x: cx - 3.0, y: cy + 0.6 }, D2D_POINT_2F { x: cx - 6.0, y: cy + 3.2 }, b, 1.5, None);
                    self.rt().DrawLine(D2D_POINT_2F { x: cx - 3.0, y: cy + 5.8 }, D2D_POINT_2F { x: cx - 6.0, y: cy + 3.2 }, b, 1.5, None);
                }
                NavIcon::Settings => {
                    self.rt().DrawEllipse(
                        &D2D1_ELLIPSE {
                            point: D2D_POINT_2F { x: cx, y: cy },
                            radiusX: 3.8,
                            radiusY: 3.8,
                        },
                        b,
                        1.5,
                        None,
                    );
                    for i in 0..6 {
                        let a = ((i as f32) * 60.0).to_radians();
                        self.rt().DrawLine(
                            D2D_POINT_2F { x: cx + 4.3 * a.cos(), y: cy + 4.3 * a.sin() },
                            D2D_POINT_2F { x: cx + 6.8 * a.cos(), y: cy + 6.8 * a.sin() },
                            b,
                            1.6,
                            None,
                        );
                    }
                }
            }
        }
    }

    pub fn draw_scrollbar(
        &self,
        track: FRect,
        scroll_y: f32,
        max_scroll: f32,
        view_h: f32,
        hovered: bool,
        dragging: bool,
        p: &Palette,
    ) -> Option<FRect> {
        if max_scroll <= 0.5 || track.h <= 20.0 {
            return None;
        }
        let total_h = (view_h + max_scroll).max(view_h);
        let thumb_h = ((view_h / total_h) * track.h).clamp(28.0, track.h);
        let travel = (track.h - thumb_h).max(1.0);
        let ratio = (scroll_y / max_scroll).clamp(0.0, 1.0);
        let thumb_y = track.y + ratio * travel;
        let thumb = FRect::new(track.x, thumb_y, track.w, thumb_h);

        let col = if dragging {
            p.brand
        } else if hovered {
            p.border_hi
        } else {
            rgba_alpha(p.text, 0.16)
        };
        self.fill_rounded(track, track.w * 0.5, rgba_alpha(p.text, 0.03));
        self.fill_rounded(thumb, thumb.w * 0.5, col);
        Some(thumb)
    }

    pub fn draw_toggle_switch(&self, x: f32, y: f32, on: bool, hovered: bool, p: &Palette) -> FRect {
        let r = FRect::new(x, y, 44.0, 24.0);
        let track_col = if on {
            p.green
        } else if hovered {
            p.border_hi
        } else {
            p.switch_off
        };
        self.fill_rounded(r, 12.0, track_col);
        if !on {
            self.stroke_rounded(r, 12.0, 1.0, p.border_hi);
        }
        let cx = if on { r.x + r.w - 12.0 } else { r.x + 12.0 };
        let cy = r.y + 12.0;
        let knob_b = self.brush(p.white);
        unsafe {
            self.rt().FillEllipse(
                &D2D1_ELLIPSE {
                    point: D2D_POINT_2F { x: cx, y: cy },
                    radiusX: 9.0,
                    radiusY: 9.0,
                },
                knob_b,
            );
        }
        r
    }

    pub fn draw_power_button(&self, cx: f32, cy: f32, state: &str, hovered: bool, p: &Palette) {
        let (ring_col, halo_col) = match state {
            "connected" => (p.green, p.green_tint),
            "connecting" => (p.amber, p.amber_tint),
            "error" => (p.red, p.red_tint),
            _ => (if hovered { p.brand } else { p.border_hi }, p.brand_tint),
        };
        unsafe {
            if state == "connected" || state == "connecting" || hovered {
                let hb = self.brush(halo_col);
                self.rt().FillEllipse(
                    &D2D1_ELLIPSE {
                        point: D2D_POINT_2F { x: cx, y: cy },
                        radiusX: 33.0,
                        radiusY: 33.0,
                    },
                    hb,
                );
            }
            {
                let bg_b = self.brush(p.surface_sub);
                self.rt().FillEllipse(
                    &D2D1_ELLIPSE {
                        point: D2D_POINT_2F { x: cx, y: cy },
                        radiusX: 26.0,
                        radiusY: 26.0,
                    },
                    bg_b,
                );
            }
            let ring_b = self.brush(ring_col);
            self.rt().DrawEllipse(
                &D2D1_ELLIPSE {
                    point: D2D_POINT_2F { x: cx, y: cy },
                    radiusX: 26.0,
                    radiusY: 26.0,
                },
                ring_b,
                2.2,
                None,
            );

            // Vector power arc + top bar
            if let Ok(geo) = self.factory.CreatePathGeometry() {
                if let Ok(sink) = geo.Open() {
                    let rad = 10.5_f32;
                    let start_deg = -50.0_f32;
                    let end_deg = 230.0_f32;
                    let steps = 28;
                    let s0 = start_deg.to_radians();
                    sink.BeginFigure(
                        D2D_POINT_2F {
                            x: cx + rad * s0.cos(),
                            y: cy + rad * s0.sin(),
                        },
                        D2D1_FIGURE_BEGIN_HOLLOW,
                    );
                    for i in 1..=steps {
                        let deg = start_deg + (end_deg - start_deg) * (i as f32 / steps as f32);
                        let a = deg.to_radians();
                        sink.AddLine(D2D_POINT_2F {
                            x: cx + rad * a.cos(),
                            y: cy + rad * a.sin(),
                        });
                    }
                    sink.EndFigure(D2D1_FIGURE_END_OPEN);
                    let _ = sink.Close();
                    self.rt().DrawGeometry(&geo, ring_b, 2.4, None);
                }
            }
            self.rt().DrawLine(
                D2D_POINT_2F { x: cx, y: cy - 12.0 },
                D2D_POINT_2F { x: cx, y: cy - 2.0 },
                ring_b,
                2.4,
                None,
            );
        }
    }

    pub fn draw_circle_dot(&self, cx: f32, cy: f32, r: f32, col: D2D1_COLOR_F) {
        let b = self.brush(col);
        unsafe {
            self.rt().FillEllipse(
                &D2D1_ELLIPSE {
                    point: D2D_POINT_2F { x: cx, y: cy },
                    radiusX: r,
                    radiusY: r,
                },
                b,
            );
        }
    }

    pub fn draw_traffic_chart(
        &self,
        r: FRect,
        up_hist: &VecDeque<f32>,
        down_hist: &VecDeque<f32>,
        p: &Palette,
    ) {
        self.fill_rounded(r, 10.0, p.surface_sub);
        self.stroke_rounded(r, 10.0, 1.0, p.border);

        for i in 1..=3 {
            let y = r.y + r.h * (i as f32 / 4.0);
            self.draw_line(r.x + 10.0, y, r.x + r.w - 10.0, y, 1.0, p.border_soft);
        }

        let mut peak_bps = 0.0_f32;
        for &v in up_hist {
            if v > peak_bps {
                peak_bps = v;
            }
        }
        for &v in down_hist {
            if v > peak_bps {
                peak_bps = v;
            }
        }
        let scale_max = peak_bps.max(64.0 * 1024.0) * 1.15;

        let inner = FRect::new(r.x + 8.0, r.y + 24.0, (r.w - 16.0).max(10.0), (r.h - 30.0).max(10.0));
        self.draw_series(inner, down_hist, scale_max, p.brand);
        self.draw_series(inner, up_hist, scale_max, p.green);

        self.draw_text(
            &format!("峰值 {}/s", fmt_bytes_f32(peak_bps)),
            FRect::new(r.x + 10.0, r.y + 5.0, 150.0, 18.0),
            TextKind::Small,
            p.text_muted,
            AlignH::Left,
            false,
        );
        self.draw_circle_dot(r.x + r.w - 118.0, r.y + 13.0, 3.2, p.brand);
        self.draw_text(
            "下行",
            FRect::new(r.x + r.w - 112.0, r.y + 5.0, 36.0, 18.0),
            TextKind::Small,
            p.text_sub,
            AlignH::Left,
            false,
        );
        self.draw_circle_dot(r.x + r.w - 64.0, r.y + 13.0, 3.2, p.green);
        self.draw_text(
            "上行",
            FRect::new(r.x + r.w - 58.0, r.y + 5.0, 44.0, 18.0),
            TextKind::Small,
            p.text_sub,
            AlignH::Left,
            false,
        );
    }

    fn draw_series(&self, inner: FRect, hist: &VecDeque<f32>, max_val: f32, col: D2D1_COLOR_F) {
        let len = hist.len();
        if len < 2 {
            return;
        }
        let mut pts = Vec::with_capacity(len);
        for (i, &val) in hist.iter().enumerate() {
            let t = i as f32 / (len - 1) as f32;
            let x = inner.x + t * inner.w;
            let norm = (val / max_val).clamp(0.0, 1.0);
            let y = inner.y + inner.h - norm * inner.h;
            pts.push(D2D_POINT_2F { x, y });
        }

        let fill_top = D2D1_COLOR_F {
            r: col.r,
            g: col.g,
            b: col.b,
            a: 0.24,
        };
        let fill_bot = D2D1_COLOR_F {
            r: col.r,
            g: col.g,
            b: col.b,
            a: 0.02,
        };

        unsafe {
            // Area fill
            if let Ok(area_geo) = self.factory.CreatePathGeometry() {
                if let Ok(sink) = area_geo.Open() {
                    sink.BeginFigure(
                        D2D_POINT_2F {
                            x: pts[0].x,
                            y: inner.y + inner.h,
                        },
                        D2D1_FIGURE_BEGIN_FILLED,
                    );
                    sink.AddLine(pts[0]);
                    for i in 0..(pts.len() - 1) {
                        let p0 = pts[i];
                        let p1 = pts[i + 1];
                        let mx = (p0.x + p1.x) * 0.5;
                        sink.AddBezier(&D2D1_BEZIER_SEGMENT {
                            point1: D2D_POINT_2F { x: mx, y: p0.y },
                            point2: D2D_POINT_2F { x: mx, y: p1.y },
                            point3: p1,
                        });
                    }
                    sink.AddLine(D2D_POINT_2F {
                        x: pts[len - 1].x,
                        y: inner.y + inner.h,
                    });
                    sink.EndFigure(D2D1_FIGURE_END_CLOSED);
                    let _ = sink.Close();

                    let stops = [
                        D2D1_GRADIENT_STOP { position: 0.0, color: fill_top },
                        D2D1_GRADIENT_STOP { position: 1.0, color: fill_bot },
                    ];
                    if let Ok(coll) = self.rt().CreateGradientStopCollection(
                        &stops,
                        D2D1_GAMMA_2_2,
                        D2D1_EXTEND_MODE_CLAMP,
                    ) {
                        let props = D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
                            startPoint: D2D_POINT_2F { x: 0.0, y: inner.y },
                            endPoint: D2D_POINT_2F {
                                x: 0.0,
                                y: inner.y + inner.h,
                            },
                        };
                        if let Ok(gb) = self.rt_base().CreateLinearGradientBrush(&props, None, &coll) {
                            self.rt().FillGeometry(&area_geo, &gb, None);
                        }
                    }
                }
            }

            // Smooth stroke
            if let Ok(line_geo) = self.factory.CreatePathGeometry() {
                if let Ok(sink) = line_geo.Open() {
                    sink.BeginFigure(pts[0], D2D1_FIGURE_BEGIN_HOLLOW);
                    for i in 0..(pts.len() - 1) {
                        let p0 = pts[i];
                        let p1 = pts[i + 1];
                        let mx = (p0.x + p1.x) * 0.5;
                        sink.AddBezier(&D2D1_BEZIER_SEGMENT {
                            point1: D2D_POINT_2F { x: mx, y: p0.y },
                            point2: D2D_POINT_2F { x: mx, y: p1.y },
                            point3: p1,
                        });
                    }
                    sink.EndFigure(D2D1_FIGURE_END_OPEN);
                    let _ = sink.Close();
                    let lb = self.brush(col);
                    self.rt().DrawGeometry(&line_geo, lb, 2.0, None);
                }
            }
        }
    }

    pub fn draw_traffic_bars(
        &self,
        r: FRect,
        items: &[(String, u64, u64)],
        p: &Palette,
    ) {
        self.fill_rounded(r, 10.0, p.surface_sub);
        self.stroke_rounded(r, 10.0, 1.0, p.border);

        let plot_top = r.y + 26.0;
        let plot_bot = r.y + r.h - 22.0;
        let plot_h = (plot_bot - plot_top).max(16.0);

        for i in 1..=3 {
            let y = plot_top + plot_h * (i as f32 / 4.0);
            self.draw_line(r.x + 12.0, y, r.x + r.w - 12.0, y, 1.0, p.border_soft);
        }

        let mut peak: u64 = 0;
        for &(_, up, down) in items {
            let tot = up.saturating_add(down);
            if tot > peak {
                peak = tot;
            }
        }
        self.draw_text(
            &format!("峰值 {}", crate::theme::fmt_bytes(peak)),
            FRect::new(r.x + 12.0, r.y + 5.0, 180.0, 18.0),
            TextKind::Small,
            p.text_muted,
            AlignH::Left,
            false,
        );
        self.draw_circle_dot(r.x + r.w - 118.0, r.y + 13.0, 3.2, p.brand);
        self.draw_text(
            "下行",
            FRect::new(r.x + r.w - 112.0, r.y + 5.0, 36.0, 18.0),
            TextKind::Small,
            p.text_sub,
            AlignH::Left,
            false,
        );
        self.draw_circle_dot(r.x + r.w - 64.0, r.y + 13.0, 3.2, p.green);
        self.draw_text(
            "上行",
            FRect::new(r.x + r.w - 58.0, r.y + 5.0, 44.0, 18.0),
            TextKind::Small,
            p.text_sub,
            AlignH::Left,
            false,
        );

        if items.is_empty() {
            return;
        }
        let n = items.len() as f32;
        let inner_x = r.x + 14.0;
        let inner_w = (r.w - 28.0).max(20.0);
        let slot_w = inner_w / n;
        let bar_w = (slot_w * 0.52).clamp(6.0, 28.0);
        let scale_max = (peak as f64).max(1024.0) * 1.1;

        for (idx, (lbl, up, down)) in items.iter().enumerate() {
            let cx = inner_x + (idx as f32 + 0.5) * slot_w;
            let bx = cx - bar_w * 0.5;
            let tot = up.saturating_add(*down);

            if tot == 0 {
                self.fill_rounded(FRect::new(bx, plot_bot - 2.0, bar_w, 2.0), 1.0, p.border);
            } else {
                let total_h = ((tot as f64 / scale_max) * plot_h as f64) as f32;
                let total_h = total_h.clamp(3.0, plot_h);
                let down_h = if *down > 0 {
                    (total_h * (*down as f64 / tot as f64) as f32).max(if *up > 0 { 2.0 } else { total_h })
                } else {
                    0.0
                };
                let up_h = (total_h - down_h).max(if *up > 0 { 2.0 } else { 0.0 });
                let down_h = (total_h - up_h).max(0.0);

                if down_h > 0.5 {
                    self.fill_rounded(
                        FRect::new(bx, plot_bot - down_h, bar_w, down_h),
                        2.5,
                        p.brand,
                    );
                }
                if up_h > 0.5 {
                    self.fill_rounded(
                        FRect::new(bx, plot_bot - down_h - up_h, bar_w, up_h),
                        2.5,
                        p.green,
                    );
                }
            }

            let lw = slot_w.max(36.0);
            self.draw_text(
                lbl,
                FRect::new(cx - lw * 0.5, plot_bot + 2.0, lw, 16.0),
                TextKind::Small,
                p.text_muted,
                AlignH::Center,
                true,
            );
        }
    }
}
