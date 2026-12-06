use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_POINT_2F, D2D_RECT_F,
    D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1RenderTarget,
    ID2D1SolidColorBrush, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_DRAW_TEXT_OPTIONS_CLIP,
    D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_HWND_RENDER_TARGET_PROPERTIES,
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
    DWRITE_TRIMMING, DWRITE_TRIMMING_GRANULARITY_CHARACTER, DWRITE_WORD_WRAPPING_NO_WRAP,
    DWRITE_WORD_WRAPPING_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;

pub fn rgb(hex: u32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a: 1.0,
    }
}

pub fn rgba(hex: u32, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a,
    }
}

pub struct D2dCtx {
    pub _factory: ID2D1Factory,
    pub dw_factory: IDWriteFactory,
    pub rt: ID2D1HwndRenderTarget,
    pub brush: ID2D1SolidColorBrush,
    pub dpi: f32,
    pub fmt_title: IDWriteTextFormat,
    pub fmt_h2: IDWriteTextFormat,
    pub fmt_body: IDWriteTextFormat,
    pub fmt_small: IDWriteTextFormat,
    pub fmt_btn: IDWriteTextFormat,
    pub fmt_center: IDWriteTextFormat,
    pub fmt_emblem: IDWriteTextFormat,
    pub fmt_path: IDWriteTextFormat,
    pub fmt_right_small: IDWriteTextFormat,
}

fn make_text_format_ex(
    dw: &IDWriteFactory,
    size: f32,
    bold: bool,
    semi: bool,
    h_align: windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_ALIGNMENT,
    v_center: bool,
    no_wrap_ellipsis: bool,
) -> IDWriteTextFormat {
    unsafe {
        let weight = if bold {
            DWRITE_FONT_WEIGHT_BOLD
        } else if semi {
            DWRITE_FONT_WEIGHT_SEMI_BOLD
        } else {
            DWRITE_FONT_WEIGHT_NORMAL
        };
        let font_name: Vec<u16> = "Microsoft YaHei UI\0".encode_utf16().collect();
        let locale: Vec<u16> = "zh-CN\0".encode_utf16().collect();
        let fmt = dw
            .CreateTextFormat(
                PCWSTR(font_name.as_ptr()),
                None,
                weight,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                size,
                PCWSTR(locale.as_ptr()),
            )
            .expect("CreateTextFormat");
        let _ = fmt.SetTextAlignment(h_align);
        let _ = fmt.SetParagraphAlignment(if v_center {
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER
        } else {
            DWRITE_PARAGRAPH_ALIGNMENT_NEAR
        });
        let _ = fmt.SetWordWrapping(if no_wrap_ellipsis {
            DWRITE_WORD_WRAPPING_NO_WRAP
        } else {
            DWRITE_WORD_WRAPPING_WRAP
        });
        if no_wrap_ellipsis {
            let trimming = DWRITE_TRIMMING {
                granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
                delimiter: 0,
                delimiterCount: 0,
            };
            if let Ok(ellipsis) = dw.CreateEllipsisTrimmingSign(&fmt) {
                let _ = fmt.SetTrimming(&trimming, &ellipsis);
            }
        }
        fmt
    }
}

fn make_text_format(
    dw: &IDWriteFactory,
    size: f32,
    bold: bool,
    semi: bool,
    align_center: bool,
    v_center: bool,
) -> IDWriteTextFormat {
    make_text_format_ex(
        dw,
        size,
        bold,
        semi,
        if align_center {
            DWRITE_TEXT_ALIGNMENT_CENTER
        } else {
            DWRITE_TEXT_ALIGNMENT_LEADING
        },
        v_center,
        false,
    )
}

impl D2dCtx {
    pub fn new(hwnd: HWND, px_w: u32, px_h: u32, dpi: f32) -> Self {
        unsafe {
            let factory: ID2D1Factory =
                D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)
                    .expect("D2D1CreateFactory");
            let dw_factory: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)
                .expect("DWriteCreateFactory");

            let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: dpi,
                dpiY: dpi,
                ..Default::default()
            };
            let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
                hwnd,
                pixelSize: D2D_SIZE_U {
                    width: px_w.max(1),
                    height: px_h.max(1),
                },
                presentOptions: D2D1_PRESENT_OPTIONS_NONE,
            };
            let rt = factory
                .CreateHwndRenderTarget(&rt_props, &hwnd_props)
                .expect("CreateHwndRenderTarget");
            rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);

            let base_rt: ID2D1RenderTarget = rt.cast().expect("cast ID2D1RenderTarget");
            let brush = base_rt
                .CreateSolidColorBrush(&rgb(0x0F172A), None)
                .expect("CreateSolidColorBrush");

            let ctx = Self {
                fmt_title: make_text_format(&dw_factory, 20.0, true, false, false, false),
                fmt_h2: make_text_format(&dw_factory, 15.0, false, true, false, false),
                fmt_body: make_text_format(&dw_factory, 14.0, false, false, false, true),
                fmt_small: make_text_format(&dw_factory, 12.0, false, false, false, false),
                fmt_btn: make_text_format(&dw_factory, 14.0, false, true, true, true),
                fmt_center: make_text_format(&dw_factory, 13.0, false, false, true, true),
                fmt_emblem: make_text_format(&dw_factory, 22.0, true, false, true, true),
                fmt_path: make_text_format_ex(
                    &dw_factory,
                    13.0,
                    false,
                    false,
                    DWRITE_TEXT_ALIGNMENT_LEADING,
                    true,
                    true,
                ),
                fmt_right_small: make_text_format_ex(
                    &dw_factory,
                    12.0,
                    false,
                    false,
                    DWRITE_TEXT_ALIGNMENT_TRAILING,
                    false,
                    true,
                ),
                _factory: factory,
                dw_factory,
                rt,
                brush,
                dpi: dpi.max(96.0),
            };
            ctx.apply_text_rendering_params();
            ctx
        }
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
        let (contrast, mode) = if self.dpi <= 108.0 {
            (0.85_f32, DWRITE_RENDERING_MODE_CLEARTYPE_GDI_CLASSIC)
        } else {
            (0.5_f32, DWRITE_RENDERING_MODE_CLEARTYPE_NATURAL_SYMMETRIC)
        };
        unsafe {
            if let Ok(params) = self.dw_factory.CreateCustomRenderingParams(
                1.8,
                contrast,
                1.0,
                DWRITE_PIXEL_GEOMETRY_RGB,
                mode,
            ) {
                self.rt.SetTextRenderingParams(&params);
            }
        }
    }

    pub fn resize(&mut self, px_w: u32, px_h: u32, dpi: f32) {
        self.dpi = dpi.max(96.0);
        unsafe {
            self.rt.SetDpi(self.dpi, self.dpi);
            let _ = self.rt.Resize(&D2D_SIZE_U {
                width: px_w.max(1),
                height: px_h.max(1),
            });
        }
        self.apply_text_rendering_params();
    }

    pub fn begin_draw(&mut self, px_w: u32, px_h: u32, bg: D2D1_COLOR_F) {
        let pw = px_w.max(1);
        let ph = px_h.max(1);
        let cur = unsafe { self.rt.GetPixelSize() };
        if cur.width != pw || cur.height != ph {
            self.resize(pw, ph, self.dpi);
        }
        unsafe {
            self.rt.BeginDraw();
            self.rt.Clear(Some(&bg));
        }
    }

    pub fn end_draw(&self) -> bool {
        unsafe { self.rt.EndDraw(None, None).is_ok() }
    }

    pub fn fill_round_rect(&self, x: f32, y: f32, w: f32, h: f32, r: f32, color: D2D1_COLOR_F) {
        unsafe {
            self.brush.SetColor(&color);
            let rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                },
                radiusX: r,
                radiusY: r,
            };
            self.rt.FillRoundedRectangle(&rr, &self.brush);
        }
    }

    pub fn stroke_round_rect(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        stroke: f32,
        color: D2D1_COLOR_F,
    ) {
        let (sx, sy, sw, sh) = if stroke <= 1.25 {
            (
                self.snap_half(x),
                self.snap_half(y),
                self.snap_px(w),
                self.snap_px(h),
            )
        } else {
            (x, y, w, h)
        };
        unsafe {
            self.brush.SetColor(&color);
            let rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: sx,
                    top: sy,
                    right: sx + sw,
                    bottom: sy + sh,
                },
                radiusX: r,
                radiusY: r,
            };
            self.rt.DrawRoundedRectangle(&rr, &self.brush, stroke, None);
        }
    }

    pub fn draw_line(
        &self,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        stroke: f32,
        color: D2D1_COLOR_F,
    ) {
        let (sx1, sy1, sx2, sy2) = if stroke <= 1.25 && (y1 - y2).abs() < 0.01 {
            let hy = self.snap_half(y1);
            (self.snap_px(x1), hy, self.snap_px(x2), hy)
        } else if stroke <= 1.25 && (x1 - x2).abs() < 0.01 {
            let hx = self.snap_half(x1);
            (hx, self.snap_px(y1), hx, self.snap_px(y2))
        } else {
            (x1, y1, x2, y2)
        };
        unsafe {
            self.brush.SetColor(&color);
            self.rt.DrawLine(
                D2D_POINT_2F { x: sx1, y: sy1 },
                D2D_POINT_2F { x: sx2, y: sy2 },
                &self.brush,
                stroke,
                None,
            );
        }
    }

    pub fn draw_text(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        fmt: &IDWriteTextFormat,
        color: D2D1_COLOR_F,
    ) {
        let wide: Vec<u16> = text.encode_utf16().collect();
        let sx = self.snap_px(x);
        let sy = self.snap_px(y);
        let meas_mode = if self.dpi <= 108.0 {
            DWRITE_MEASURING_MODE_GDI_CLASSIC
        } else {
            DWRITE_MEASURING_MODE_NATURAL
        };
        unsafe {
            self.brush.SetColor(&color);
            let rect = D2D_RECT_F {
                left: sx,
                top: sy,
                right: sx + w,
                bottom: sy + h,
            };
            self.rt.DrawText(
                &wide,
                fmt,
                &rect,
                &self.brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                meas_mode,
            );
        }
    }

    pub fn draw_check_mark(&self, cx: f32, cy: f32, size: f32, color: D2D1_COLOR_F) {
        let p1x = cx - size * 0.34;
        let p1y = cy + size * 0.02;
        let p2x = cx - size * 0.06;
        let p2y = cy + size * 0.30;
        let p3x = cx + size * 0.38;
        let p3y = cy - size * 0.26;
        self.draw_line(p1x, p1y, p2x, p2y, 2.0, color);
        self.draw_line(p2x, p2y, p3x, p3y, 2.0, color);
    }
}

pub fn dip_to_px(dip: f32, dpi: f32) -> i32 {
    (dip * dpi / 96.0).round() as i32
}

pub fn px_to_dip(px: i32, dpi: f32) -> f32 {
    (px as f32) * 96.0 / dpi
}

#[allow(dead_code)]
pub fn client_rect_px(hwnd: HWND) -> (u32, u32) {
    let mut rc = RECT::default();
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut rc);
    }
    ((rc.right - rc.left).max(1) as u32, (rc.bottom - rc.top).max(1) as u32)
}
