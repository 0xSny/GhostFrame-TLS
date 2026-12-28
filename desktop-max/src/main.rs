#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core_bridge;
mod d2d;
mod theme;
mod ui;

use core_bridge::{CoreClient, CoreCmd, CoreProcess, WM_APP_QUIT, WM_APP_REFRESH};
use d2d::D2DRenderer;
use std::cell::RefCell;
use std::time::Instant;
use ui::{dispatch_action, render_ui, Tab, UIState};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWINDOWATTRIBUTE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, PAINTSTRUCT};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    VK_CONTROL, VK_ESCAPE, VK_F5,
};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, FindWindowW, GetClientRect, GetCursorPos, GetMessageW, GetSystemMetrics,
    GetWindowLongPtrW, LoadCursorW, LoadIconW, MessageBoxW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, TrackPopupMenuEx, TranslateMessage, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HICON,
    IDC_ARROW, IDC_HAND, MB_ICONERROR, MB_OK, MF_CHECKED, MF_SEPARATOR, MF_STRING, MINMAXINFO,
    MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, SIZE_MINIMIZED, SM_CXSCREEN, SM_CYSCREEN,
    SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_GETMINMAXINFO,
    WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_PAINT, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SHOWWINDOW, WM_SIZE,
    WM_TIMER, WNDCLASSEXW, WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
};

const WM_APP_TRAY: u32 = 0x8002;
const WM_MOUSELEAVE: u32 = 0x02A3;
const PBT_APMSUSPEND: u32 = 0x0004;
const TIMER_REPAINT: usize = 1;

const CMD_OPEN: u32 = 1001;
const CMD_TOGGLE_CONN: u32 = 1002;
const CMD_TOGGLE_TUN: u32 = 1003;
const CMD_MODE_RULE: u32 = 1101;
const CMD_MODE_GLOBAL: u32 = 1102;
const CMD_MODE_CORE: u32 = 1103;
const CMD_QUIT: u32 = 1099;

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn acquire_single_instance() -> bool {
    let mutex_name = wide_z("Local\\KestrelMax_NativeUI");
    unsafe {
        let h = CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())).unwrap_or_default();
        if !h.is_invalid() && GetLastError() == windows::Win32::Foundation::ERROR_ALREADY_EXISTS {
            let cls = wide_z("KestrelMaxD2DWnd");
            let hwnd = FindWindowW(PCWSTR(cls.as_ptr()), None).unwrap_or_default();
            if !hwnd.is_invalid() {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
            return false;
        }
    }
    true
}

fn show_error_dialog(msg: &str) {
    let title = wide_z("Kestrel Max 启动失败");
    let body = wide_z(msg);
    unsafe {
        MessageBoxW(None, PCWSTR(body.as_ptr()), PCWSTR(title.as_ptr()), MB_OK | MB_ICONERROR);
    }
}

fn apply_light_dwm_chrome(hwnd: HWND) {
    unsafe {
        let dark: u32 = 0;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let round: u32 = DWMWCP_ROUND.0 as u32;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &round as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        // Pure White Studio caption & text colors (COLORREF BGR: #FFFFFF -> 0x00FFFFFF, #0F172A -> 0x002A170F)
        let cap_col: u32 = 0x00FF_FFFF;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(35),
            &cap_col as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let txt_col: u32 = 0x002A_170F;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(36),
            &txt_col as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
    }
}

struct AppWindow {
    _core_proc: CoreProcess,
    client: CoreClient,
    d2d: D2DRenderer,
    ui: UIState,
    hwnd: HWND,
    dpi: f32,
    px_w: u32,
    px_h: u32,
    last_hover_idx: Option<usize>,
    mouse_tracked: bool,
    last_tray_tip: String,
    force_quit: bool,
    tray_added: bool,
}

impl AppWindow {
    fn update_tray_tooltip(&mut self) {
        if !self.tray_added {
            return;
        }
        let tip = {
            let g = self.client.shared.lock().unwrap();
            let st = &g.status;
            let tun_on = st.tun.as_ref().map(|t| t.tun_active).unwrap_or(false);
            let mode = if tun_on { "TUN" } else { "代理" };
            match st.state.as_str() {
                "connected" if !st.node_name.is_empty() => {
                    format!("Kestrel Max · 已连接 ({}) [{}]", st.node_name, mode)
                }
                "connected" => format!("Kestrel Max · 已连接 [{}]", mode),
                "connecting" => "Kestrel Max · 正在连接...".to_string(),
                "error" => "Kestrel Max · 连接异常".to_string(),
                _ => "Kestrel Max · 待机中".to_string(),
            }
        };
        if tip == self.last_tray_tip {
            return;
        }
        self.last_tray_tip = tip.clone();
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_TIP,
            ..Default::default()
        };
        for (i, u) in tip.encode_utf16().take(127).enumerate() {
            nid.szTip[i] = u;
        }
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
    fn add_tray(&mut self, hicon: HICON) {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_APP_TRAY,
            hIcon: hicon,
            ..Default::default()
        };
        let tip = "Kestrel Max";
        for (i, u) in tip.encode_utf16().take(127).enumerate() {
            nid.szTip[i] = u;
        }
        unsafe {
            if Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
                self.tray_added = true;
            }
        }
    }

    fn remove_tray(&mut self) {
        if !self.tray_added {
            return;
        }
        let nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        self.tray_added = false;
    }

    fn show_tray_menu(&mut self) {
        let st = {
            self.client
                .shared
                .lock()
                .map(|g| g.status.clone())
                .unwrap_or_default()
        };
        unsafe {
            let Ok(hmenu) = CreatePopupMenu() else {
                return;
            };
            let append = |id: u32, text: &str, checked: bool| {
                let w = wide_z(text);
                let mut flags = MF_STRING;
                if checked {
                    flags |= MF_CHECKED;
                }
                let _ = AppendMenuW(hmenu, flags, id as usize, PCWSTR(w.as_ptr()));
            };
            append(CMD_OPEN, "打开 Kestrel Max 控制台", false);
            let busy = st.state == "connected" || st.state == "connecting";
            append(CMD_TOGGLE_CONN, if busy { "断开安全隧道" } else { "连接安全隧道" }, false);
            append(CMD_TOGGLE_TUN, "TUN 全局虚拟网卡模式", st.tun_enabled);
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, None);
            append(CMD_MODE_RULE, "智能分流 (Rule)", st.route_mode == "rule");
            append(CMD_MODE_GLOBAL, "全局代理 (Global)", st.route_mode == "global");
            append(CMD_MODE_CORE, "仅本地端口 (Core)", st.route_mode == "core");
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, None);
            append(CMD_QUIT, "彻底退出 Kestrel Max", false);

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(self.hwnd);
            let cmd = TrackPopupMenuEx(
                hmenu,
                (TPM_LEFTALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY).0,
                pt.x,
                pt.y,
                self.hwnd,
                None,
            )
            .0 as u32;
            let _ = PostMessageW(self.hwnd, 0, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(hmenu);

            match cmd {
                CMD_OPEN => {
                    self.client.set_visible(true);
                    let _ = ShowWindow(self.hwnd, SW_SHOW);
                    let _ = ShowWindow(self.hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(self.hwnd);
                }
                CMD_TOGGLE_CONN => {
                    if busy && !ui::confirm_if_guard_locked(self.hwnd.0 as isize, &st, "断开安全隧道") {
                        return;
                    }
                    self.client.post_empty(if busy { "/api/disconnect" } else { "/api/connect" });
                }
                CMD_TOGGLE_TUN => {
                    if st.tun_enabled && !ui::confirm_if_guard_locked(self.hwnd.0 as isize, &st, "关闭 TUN 虚拟网卡") {
                        return;
                    }
                    self.client.post_json("/api/tun/toggle", serde_json::json!({ "enabled": !st.tun_enabled }));
                }
                CMD_MODE_RULE => {
                    if !ui::confirm_if_guard_locked(self.hwnd.0 as isize, &st, "切换为智能分流 (Rule)") {
                        return;
                    }
                    self.client.post_json("/api/mode/route", serde_json::json!({ "mode": "rule" }));
                }
                CMD_MODE_GLOBAL => self.client.post_json("/api/mode/route", serde_json::json!({ "mode": "global" })),
                CMD_MODE_CORE => {
                    if !ui::confirm_if_guard_locked(self.hwnd.0 as isize, &st, "切换为仅本地端口 (Core)") {
                        return;
                    }
                    self.client.post_json("/api/mode/route", serde_json::json!({ "mode": "core" }));
                }
                CMD_QUIT => {
                    self.force_quit = true;
                    let _ = DestroyWindow(self.hwnd);
                }
                _ => {}
            }
        }
    }

    fn paint(&mut self) {
        let (st, up_hist, down_hist, lat_map, res_lat_map, res_check_map, toast) = {
            let mut g = self.client.shared.lock().unwrap();
            let toast = if let Some((m, e, until)) = &g.local_toast {
                if Instant::now() < *until {
                    Some((m.clone(), *e))
                } else {
                    g.local_toast = None;
                    None
                }
            } else {
                None
            };
            (
                g.status.clone(),
                g.up_history.clone(),
                g.down_history.clone(),
                g.node_latencies.clone(),
                g.res_latencies.clone(),
                g.res_checks.clone(),
                toast,
            )
        };
        self.update_tray_tooltip();
        render_ui(
            &mut self.d2d,
            &mut self.ui,
            self.px_w,
            self.px_h,
            self.dpi,
            &st,
            &up_hist,
            &down_hist,
            &lat_map,
            &res_lat_map,
            &res_check_map,
            toast.as_ref(),
        );
    }

    fn on_lbutton_down(&mut self, px: i16, py: i16) {
        let scale = self.dpi / 96.0;
        let dx = (px as f32) / scale;
        let dy = (py as f32) / scale;
        self.ui.hover_pos = Some((dx, dy));

        if let Some(track) = self.ui.scrollbar_track {
            if track.contains(dx, dy) {
                if let Some(thumb) = self.ui.scrollbar_thumb {
                    if thumb.contains(dx, dy) {
                        self.ui.scrollbar_drag = Some((dy - thumb.y, self.ui.scroll_y));
                    } else {
                        let ratio = ((dy - track.y - thumb.h * 0.5) / (track.h - thumb.h).max(1.0)).clamp(0.0, 1.0);
                        self.ui.scroll_y = ratio * self.ui.max_scroll;
                        self.ui.scrollbar_drag = Some((thumb.h * 0.5, self.ui.scroll_y));
                    }
                    unsafe {
                        let _ = SetCapture(self.hwnd);
                        let _ = windows::Win32::Graphics::Gdi::InvalidateRect(self.hwnd, None, false);
                    }
                    return;
                }
            }
        }

        self.ui.pressed_hit = self.ui.hit_index(dx, dy);
        if self.ui.pressed_hit.is_some() {
            unsafe {
                let _ = SetCapture(self.hwnd);
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(self.hwnd, None, false);
            }
        }
    }

    fn on_lbutton_up(&mut self, px: i16, py: i16) {
        unsafe {
            let _ = ReleaseCapture();
        }
        if self.ui.scrollbar_drag.is_some() {
            self.ui.scrollbar_drag = None;
            unsafe {
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(self.hwnd, None, false);
            }
            return;
        }
        let scale = self.dpi / 96.0;
        let dx = (px as f32) / scale;
        let dy = (py as f32) / scale;
        let pressed = self.ui.pressed_hit.take();
        let released = self.ui.hit_index(dx, dy);

        if pressed.is_some() && pressed == released {
            if let Some(act) = self.ui.hit_test(dx, dy) {
                let st = self
                    .client
                    .shared
                    .lock()
                    .map(|g| g.status.clone())
                    .unwrap_or_default();
                let hwnd = self.hwnd;
                dispatch_action(act, &mut self.ui, &self.client, &st, hwnd.0 as isize);
            }
        }
        unsafe {
            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(self.hwnd, None, false);
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<AppWindow>;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    match msg {
        WM_SIZE => {
            let pw = (lparam.0 & 0xFFFF) as u32;
            let ph = ((lparam.0 >> 16) & 0xFFFF) as u32;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                if wparam.0 as u32 == SIZE_MINIMIZED {
                    app.client.set_visible(false);
                } else {
                    app.client.set_visible(true);
                    app.px_w = pw;
                    app.px_h = ph;
                    app.d2d.resize(pw, ph);
                }
            }
            return LRESULT(0);
        }
        WM_SHOWWINDOW => {
            let shown = wparam.0 != 0;
            if let Ok(app) = (*ptr).try_borrow() {
                app.client.set_visible(shown);
            }
            if shown {
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
            }
            return LRESULT(0);
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam.0 & 0xFFFF) as f32;
            let rc = &*(lparam.0 as *const RECT);
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                let d = new_dpi.max(96.0);
                app.dpi = d;
                app.d2d.set_dpi(d);
            }
            let _ = SetWindowPos(
                hwnd,
                None,
                rc.left,
                rc.top,
                rc.right - rc.left,
                rc.bottom - rc.top,
                SWP_NOZORDER,
            );
            let mut crc = RECT::default();
            let _ = GetClientRect(hwnd, &mut crc);
            let pw = (crc.right - crc.left).max(1) as u32;
            let ph = (crc.bottom - crc.top).max(1) as u32;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.px_w = pw;
                app.px_h = ph;
                app.d2d.resize(pw, ph);
            }
            return LRESULT(0);
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let _ = BeginPaint(hwnd, &mut ps);
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.paint();
            }
            let _ = EndPaint(hwnd, &ps);
            return LRESULT(0);
        }
        WM_GETMINMAXINFO => {
            if let Ok(app) = (*ptr).try_borrow() {
                let scale = app.dpi / 96.0;
                let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
                mmi.ptMinTrackSize.x = (920.0 * scale) as i32;
                mmi.ptMinTrackSize.y = (620.0 * scale) as i32;
            }
            return LRESULT(0);
        }
        WM_MOUSEMOVE => {
            let px = (lparam.0 & 0xFFFF) as i16;
            let py = ((lparam.0 >> 16) & 0xFFFF) as i16;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                let scale = app.dpi / 96.0;
                let dx = (px as f32) / scale;
                let dy = (py as f32) / scale;
                app.ui.hover_pos = Some((dx, dy));

                if let Some((grab_off, _)) = app.ui.scrollbar_drag {
                    if let (Some(track), Some(thumb)) = (app.ui.scrollbar_track, app.ui.scrollbar_thumb) {
                        let travel = (track.h - thumb.h).max(1.0);
                        let new_thumb_y = (dy - grab_off - track.y).clamp(0.0, travel);
                        app.ui.scroll_y = (new_thumb_y / travel) * app.ui.max_scroll;
                        let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                    }
                    return LRESULT(0);
                }

                let hit_idx = app.ui.hit_index(dx, dy);
                if let Ok(cur) = LoadCursorW(None, if hit_idx.is_some() { IDC_HAND } else { IDC_ARROW }) {
                    SetCursor(cur);
                }
                if !app.mouse_tracked {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    if TrackMouseEvent(&mut tme).is_ok() {
                        app.mouse_tracked = true;
                    }
                }
                if hit_idx != app.last_hover_idx {
                    app.last_hover_idx = hit_idx;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            return LRESULT(0);
        }
        WM_MOUSELEAVE => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.mouse_tracked = false;
                if app.ui.hover_pos.is_some() || app.last_hover_idx.is_some() {
                    app.ui.hover_pos = None;
                    app.last_hover_idx = None;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            return LRESULT(0);
        }
        WM_KEYDOWN => {
            let vk = wparam.0 as u16;
            let ctrl = (GetKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                if vk == VK_ESCAPE.0 && app.ui.res_check_modal.is_some() {
                    app.ui.res_check_modal = None;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                    return LRESULT(0);
                }
                if vk == VK_F5.0 {
                    app.client.send(CoreCmd::Refresh);
                    return LRESULT(0);
                }
                if ctrl {
                    let next_tab = match vk {
                        0x31 => Some(Tab::Overview),
                        0x32 => Some(Tab::Nodes),
                        0x33 => Some(Tab::Routes),
                        0x34 => Some(Tab::Settings),
                        _ => None,
                    };
                    if let Some(t) = next_tab {
                        app.ui.tab = t;
                        app.ui.scroll_y = 0.0;
                        let name = match t {
                            Tab::Overview => "overview",
                            Tab::Nodes => "nodes",
                            Tab::Routes => "routes",
                            Tab::Settings => "settings",
                        };
                        if let Ok(mut g) = app.client.shared.lock() {
                            g.active_tab = name.to_string();
                        }
                        app.client.send(CoreCmd::Refresh);
                        let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                        return LRESULT(0);
                    }
                }
            }
            return LRESULT(0);
        }
        WM_LBUTTONDOWN => {
            let px = (lparam.0 & 0xFFFF) as i16;
            let py = ((lparam.0 >> 16) & 0xFFFF) as i16;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.on_lbutton_down(px, py);
            }
            return LRESULT(0);
        }
        WM_LBUTTONUP => {
            let px = (lparam.0 & 0xFFFF) as i16;
            let py = ((lparam.0 >> 16) & 0xFFFF) as i16;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.on_lbutton_up(px, py);
            }
            return LRESULT(0);
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) as i16) as f32;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                if app.ui.max_scroll > 0.0 {
                    app.ui.scroll_y = (app.ui.scroll_y - delta * 0.45).clamp(0.0, app.ui.max_scroll);
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            return LRESULT(0);
        }
        WM_APP_REFRESH | WM_TIMER => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.update_tray_tooltip();
                if app.client.is_visible() {
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            return LRESULT(0);
        }
        WM_APP_QUIT => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.force_quit = true;
            }
            let _ = DestroyWindow(hwnd);
            return LRESULT(0);
        }
        WM_POWERBROADCAST => {
            let ev = wparam.0 as u32;
            if ev == PBT_APMSUSPEND {
                if let Ok(app) = (*ptr).try_borrow() {
                    app.client.flush_traffic_sync();
                }
            } else if ev == PBT_APMRESUMEAUTOMATIC || ev == PBT_APMRESUMESUSPEND {
                if let Ok(app) = (*ptr).try_borrow() {
                    app.client.post_empty("/api/power/wake");
                }
            }
            return LRESULT(1);
        }
        WM_QUERYENDSESSION => {
            if let Ok(app) = (*ptr).try_borrow() {
                app.client.flush_traffic_sync();
            }
            return LRESULT(1);
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                if let Ok(mut app) = (*ptr).try_borrow_mut() {
                    app.client.flush_traffic_sync();
                    app.force_quit = true;
                }
                let _ = DestroyWindow(hwnd);
            }
            return LRESULT(0);
        }
        WM_APP_TRAY => {
            let ev = (lparam.0 & 0xFFFF) as u32;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                if let Ok(app) = (*ptr).try_borrow() {
                    app.client.set_visible(true);
                }
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            } else if ev == WM_RBUTTONUP {
                if let Ok(mut app) = (*ptr).try_borrow_mut() {
                    app.show_tray_menu();
                }
            }
            return LRESULT(0);
        }
        WM_CLOSE => {
            let close_to_tray = if let Ok(app) = (*ptr).try_borrow() {
                !app.force_quit
                    && app
                        .client
                        .shared
                        .lock()
                        .map(|g| g.status.close_to_tray)
                        .unwrap_or(false)
            } else {
                false
            };
            if close_to_tray {
                if let Ok(app) = (*ptr).try_borrow() {
                    app.client.set_visible(false);
                }
                let _ = ShowWindow(hwnd, SW_HIDE);
                return LRESULT(0);
            }
            let _ = DestroyWindow(hwnd);
            return LRESULT(0);
        }
        WM_DESTROY => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.remove_tray();
            }
            PostQuitMessage(0);
            return LRESULT(0);
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn main() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }
    if !acquire_single_instance() {
        unsafe { CoUninitialize() };
        return;
    }

    let core_proc = match CoreProcess::spawn() {
        Ok(c) => c,
        Err(e) => {
            show_error_dialog(&e);
            unsafe { CoUninitialize() };
            return;
        }
    };

    unsafe {
        let h_inst = HINSTANCE(GetModuleHandleW(None).unwrap().0);
        let h_icon = LoadIconW(h_inst, PCWSTR(1 as *const u16)).unwrap_or_default();
        let h_cursor = LoadCursorW(None, IDC_ARROW).unwrap_or_default();
        let cls_w = wide_z("KestrelMaxD2DWnd");

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: h_inst,
            hIcon: h_icon,
            hIconSm: h_icon,
            hCursor: h_cursor,
            lpszClassName: PCWSTR(cls_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let sw = GetSystemMetrics(SM_CXSCREEN);
        let sh = GetSystemMetrics(SM_CYSCREEN);
        let sys_dpi = (GetDpiForSystem() as f32).max(96.0);
        let scale = sys_dpi / 96.0;
        let (client_dip_w, client_dip_h) = if sw >= 2000 && sh >= 1100 {
            (1280, 820)
        } else {
            (1120, 740)
        };
        let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
        let mut adj = RECT {
            left: 0,
            top: 0,
            right: ((client_dip_w as f32) * scale).round() as i32,
            bottom: ((client_dip_h as f32) * scale).round() as i32,
        };
        let _ = AdjustWindowRectExForDpi(&mut adj, style, false, Default::default(), sys_dpi as u32);
        let win_w = adj.right - adj.left;
        let win_h = adj.bottom - adj.top;
        let px = ((sw - win_w) / 2).max(20);
        let py = ((sh - win_h) / 2).max(20);
        let title_w = wide_z("Kestrel Max");

        let hwnd = CreateWindowExW(
            Default::default(),
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            style,
            px,
            py,
            win_w,
            win_h,
            None,
            None,
            h_inst,
            None,
        )
        .unwrap();

        let dpi = (GetDpiForWindow(hwnd) as f32).max(96.0);
        if (dpi - sys_dpi).abs() > 1.0 {
            let s2 = dpi / 96.0;
            let mut adj2 = RECT {
                left: 0,
                top: 0,
                right: ((client_dip_w as f32) * s2).round() as i32,
                bottom: ((client_dip_h as f32) * s2).round() as i32,
            };
            let _ = AdjustWindowRectExForDpi(&mut adj2, style, false, Default::default(), dpi as u32);
            let sw2 = adj2.right - adj2.left;
            let sh2 = adj2.bottom - adj2.top;
            let sx = ((sw - sw2) / 2).max(20);
            let sy = ((sh - sh2) / 2).max(20);
            let _ = SetWindowPos(hwnd, None, sx, sy, sw2, sh2, SWP_NOZORDER);
        }

        apply_light_dwm_chrome(hwnd);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let px_w = (rc.right - rc.left).max(1) as u32;
        let px_h = (rc.bottom - rc.top).max(1) as u32;

        let d2d = match D2DRenderer::new(hwnd, px_w, px_h, dpi) {
            Ok(d) => d,
            Err(e) => {
                show_error_dialog(&format!("初始化 Direct2D 失败: {:?}", e));
                CoUninitialize();
                return;
            }
        };

        let client = CoreClient::start(core_proc.addr.clone(), core_proc.token.clone(), hwnd.0 as isize);
        let app = Box::new(RefCell::new(AppWindow {
            _core_proc: core_proc,
            client,
            d2d,
            ui: UIState::new(),
            hwnd,
            dpi,
            px_w,
            px_h,
            last_hover_idx: None,
            mouse_tracked: false,
            last_tray_tip: String::new(),
            force_quit: false,
            tray_added: false,
        }));

        let start_in_tray = std::env::args().any(|a| a == "-tray" || a == "--tray");
        let raw_ptr = Box::into_raw(app);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);
        (*raw_ptr).borrow_mut().add_tray(h_icon);

        if start_in_tray {
            (*raw_ptr).borrow().client.set_visible(false);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = SetTimer(hwnd, TIMER_REPAINT, 1000, None);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(raw_ptr));
        CoUninitialize();
    }
}
