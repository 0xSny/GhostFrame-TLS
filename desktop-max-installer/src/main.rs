#![windows_subsystem = "windows"]

mod d2d;
mod ui;

use d2d::{dip_to_px, px_to_dip, D2dCtx};
use kestrel_max_installer::cli::{parse_args, RunMode};
use kestrel_max_installer::payload::inspect_trailer;
use kestrel_max_installer::sys::{
    default_install_dir, detect_existing_install, launch_client_de_elevated, pick_folder_dialog,
    run_install, run_uninstall, schedule_self_delete, to_wide, InstallConfig, WorkerEvent, GUI_EXE,
};
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use ui::{HitAction, UiState, View, WIN_H_DIP, WIN_W_DIP};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND,
};
use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, PAINTSTRUCT};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE, VK_RETURN,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, LoadIconW, PostMessageW,
    PostQuitMessage, RegisterClassExW, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TranslateMessage, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, IDC_ARROW, IDC_HAND, MSG,
    SM_CXSCREEN, SM_CYSCREEN, SWP_NOMOVE, SWP_NOZORDER, SW_SHOW, WM_CLOSE, WM_CREATE,
    WM_DESTROY, WM_DPICHANGED, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_PAINT,
    WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
};

const WM_APP_WORKER: u32 = 0x8010;
const WM_MOUSELEAVE: u32 = 0x02A3;
const TIMER_ANIM: usize = 1;

struct AppCtx {
    hwnd: HWND,
    dpi: f32,
    setup_exe: PathBuf,
    d2d: D2dCtx,
    ui: UiState,
    rx: Option<Receiver<WorkerEvent>>,
    uninstall_completed: bool,
    mouse_tracked: bool,
}

impl AppCtx {
    fn start_install(&mut self) {
        let cfg = self.ui.install_config();
        let setup_exe = self.setup_exe.clone();
        self.ui.view = View::Progress;
        self.ui.target_pct = 0.05;
        self.ui.display_pct = 0.02;
        self.ui.error_msg = None;
        self.ui.step_text = "正在准备安装任务...".into();

        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let hwnd_raw = self.hwnd.0 as isize;
        unsafe {
            let _ = SetTimer(self.hwnd, TIMER_ANIM, 16, None);
        }

        thread::spawn(move || {
            let res = run_install(&setup_exe, &cfg, Some(&tx));
            match res {
                Ok(ver) => {
                    let _ = tx.send(WorkerEvent::Done {
                        message: format!(
                            "Kestrel Max v{} 已部署至\n{}",
                            ver,
                            cfg.install_dir.display()
                        ),
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::Failed { error: err });
                }
            }
            unsafe {
                let _ = PostMessageW(
                    HWND(hwnd_raw as *mut _),
                    WM_APP_WORKER,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        });
    }

    fn start_uninstall(&mut self) {
        let dir = self.ui.install_dir.clone();
        let purge = self.ui.purge_data;
        self.ui.view = View::Progress;
        self.ui.target_pct = 0.05;
        self.ui.display_pct = 0.02;
        self.ui.error_msg = None;
        self.ui.step_text = "正在准备卸载任务...".into();

        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let hwnd_raw = self.hwnd.0 as isize;
        unsafe {
            let _ = SetTimer(self.hwnd, TIMER_ANIM, 16, None);
        }

        thread::spawn(move || {
            let res = run_uninstall(&dir, purge, Some(&tx));
            match res {
                Ok(_) => {
                    let _ = tx.send(WorkerEvent::Done {
                        message: "所有程序组件、服务与系统注册表项已清理完毕。".into(),
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::Failed { error: err });
                }
            }
            unsafe {
                let _ = PostMessageW(
                    HWND(hwnd_raw as *mut _),
                    WM_APP_WORKER,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        });
    }

    fn drain_worker(&mut self) {
        let mut finished = false;
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    WorkerEvent::Progress { pct, step } => {
                        self.ui.target_pct = pct;
                        self.ui.step_text = step;
                    }
                    WorkerEvent::Done { message } => {
                        self.ui.target_pct = 1.0;
                        self.ui.display_pct = 1.0;
                        self.ui.complete_msg = message;
                        self.ui.view = View::Complete;
                        if self.ui.is_uninstall_mode {
                            self.uninstall_completed = true;
                        }
                        finished = true;
                    }
                    WorkerEvent::Failed { error } => {
                        self.ui.error_msg = Some(error);
                        finished = true;
                    }
                }
            }
        }
        if finished {
            self.rx = None;
            unsafe {
                let _ = KillTimer(self.hwnd, TIMER_ANIM);
            }
        }
    }

    fn handle_action(&mut self, action: HitAction) {
        match action {
            HitAction::BrowseDir => {
                if let Some(chosen) = pick_folder_dialog(self.hwnd, &self.ui.install_dir) {
                    self.ui.install_dir = chosen;
                    self.ui.refresh_free_space();
                }
            }
            HitAction::ToggleTunSvc => self.ui.install_tun_svc = !self.ui.install_tun_svc,
            HitAction::ToggleDesktop => self.ui.create_desktop = !self.ui.create_desktop,
            HitAction::ToggleAutostart => self.ui.auto_start = !self.ui.auto_start,
            HitAction::TogglePurgeData => self.ui.purge_data = !self.ui.purge_data,
            HitAction::StartInstall => self.start_install(),
            HitAction::StartUninstall => self.start_uninstall(),
            HitAction::RetryAction => {
                if self.ui.is_uninstall_mode {
                    self.start_uninstall();
                } else {
                    self.start_install();
                }
            }
            HitAction::FinishAndLaunch => {
                let exe = self.ui.install_dir.join(GUI_EXE);
                let _ = launch_client_de_elevated(&exe);
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
            HitAction::CloseWindow => unsafe {
                let _ = DestroyWindow(self.hwnd);
            },
        }
    }
}

fn apply_dwm_light_chrome(hwnd: HWND) {
    unsafe {
        let cap = COLORREF(0x00FFFFFF);
        let txt = COLORREF(0x002A170F); // RGB(0x0F, 0x17, 0x2A) -> 0x00BBGGRR
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&cap as *const COLORREF) as *const _,
            std::mem::size_of::<COLORREF>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            (&txt as *const COLORREF) as *const _,
            std::mem::size_of::<COLORREF>() as u32,
        );
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner as *const _) as *const _,
            std::mem::size_of_val(&corner) as u32,
        );
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<AppCtx>;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    match msg {
        WM_CREATE => LRESULT(0),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let _ = BeginPaint(hwnd, &mut ps);
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.drain_worker();
                let (px_w, px_h) = d2d::client_rect_px(hwnd);
                let ok = {
                    let AppCtx { d2d, ui, .. } = &mut *app;
                    ui.render(d2d, px_w, px_h)
                };
                if !ok {
                    app.d2d = D2dCtx::new(hwnd, px_w, px_h, app.dpi);
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_SIZE => {
            let w = (lparam.0 & 0xFFFF) as u32;
            let h = ((lparam.0 >> 16) & 0xFFFF) as u32;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                let dpi = app.dpi;
                app.d2d.resize(w.max(1), h.max(1), dpi);
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam.0 & 0xFFFF) as f32;
            let suggested = *(lparam.0 as *const windows::Win32::Foundation::RECT);
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.dpi = new_dpi.max(96.0);
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    suggested.left,
                    suggested.top,
                    suggested.right - suggested.left,
                    suggested.bottom - suggested.top,
                    SWP_NOZORDER,
                );
                let (px_w, px_h) = d2d::client_rect_px(hwnd);
                let dpi = app.dpi;
                app.d2d.resize(px_w, px_h, dpi);
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                let dx = px_to_dip(x, app.dpi);
                let dy = px_to_dip(y, app.dpi);
                let next_hover = app.ui.hit_test(dx, dy);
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
                if next_hover != app.ui.hover {
                    app.ui.hover = next_hover;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
                let cursor_id = if next_hover.is_some() {
                    IDC_HAND
                } else {
                    IDC_ARROW
                };
                if let Ok(c) = LoadCursorW(None, cursor_id) {
                    windows::Win32::UI::WindowsAndMessaging::SetCursor(c);
                }
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.mouse_tracked = false;
                if app.ui.hover.is_some() || app.ui.pressed.is_some() {
                    app.ui.hover = None;
                    app.ui.pressed = None;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            let vk = wparam.0 as u16;
            let mut act = None;
            if let Ok(app) = (*ptr).try_borrow() {
                if vk == VK_ESCAPE.0 {
                    if !(app.ui.view == View::Progress && app.ui.error_msg.is_none()) {
                        act = Some(HitAction::CloseWindow);
                    }
                } else if vk == VK_RETURN.0 && app.ui.view == View::Complete {
                    act = Some(if app.ui.is_uninstall_mode {
                        HitAction::CloseWindow
                    } else {
                        HitAction::FinishAndLaunch
                    });
                }
            }
            if let Some(a) = act {
                if let Ok(mut app) = (*ptr).try_borrow_mut() {
                    app.handle_action(a);
                }
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                let dx = px_to_dip(x, app.dpi);
                let dy = px_to_dip(y, app.dpi);
                app.ui.pressed = app.ui.hit_test(dx, dy);
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let mut to_fire = None;
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                let dx = px_to_dip(x, app.dpi);
                let dy = px_to_dip(y, app.dpi);
                let hit = app.ui.hit_test(dx, dy);
                if hit.is_some() && hit == app.ui.pressed {
                    to_fire = hit;
                }
                app.ui.pressed = None;
            }
            if let Some(act) = to_fire {
                if let Ok(mut app) = (*ptr).try_borrow_mut() {
                    app.handle_action(act);
                }
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.drain_worker();
                let changed = app.ui.tick_anim();
                if changed || app.ui.view != View::Progress {
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_APP_WORKER => {
            if let Ok(mut app) = (*ptr).try_borrow_mut() {
                app.drain_worker();
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let block_close = if let Ok(app) = (*ptr).try_borrow() {
                app.ui.view == View::Progress && app.ui.error_msg.is_none()
            } else {
                false
            };
            if block_close {
                return LRESULT(0);
            }
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            if let Ok(app) = (*ptr).try_borrow() {
                if app.uninstall_completed {
                    schedule_self_delete(&app.ui.install_dir);
                }
            }
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    let opts = parse_args(std::env::args());
    let setup_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("Kestrel-Max-Setup.exe"));
    let trailer = inspect_trailer(&setup_exe).unwrap_or(None);
    let existing = detect_existing_install();

    let is_uninstall = opts.mode == RunMode::Uninstall || trailer.is_none();
    let version = trailer
        .as_ref()
        .map(|t| t.version.clone())
        .or_else(|| existing.as_ref().map(|e| e.version.clone()))
        .unwrap_or_default();

    let install_dir = opts.install_dir.clone().unwrap_or_else(|| {
        if is_uninstall {
            existing
                .as_ref()
                .map(|e| e.install_dir.clone())
                .or_else(|| setup_exe.parent().map(|p| p.to_path_buf()))
                .unwrap_or_else(default_install_dir)
        } else {
            existing
                .as_ref()
                .map(|e| e.install_dir.clone())
                .unwrap_or_else(default_install_dir)
        }
    });

    if opts.silent {
        if is_uninstall {
            if run_uninstall(&install_dir, opts.purge_data, None).is_err() {
                std::process::exit(1);
            }
            schedule_self_delete(&install_dir);
            return;
        } else {
            let cfg = InstallConfig {
                install_dir: install_dir.clone(),
                install_tun_svc: opts.install_tun_svc,
                create_desktop: opts.create_desktop,
                auto_start: opts.auto_start,
            };
            if run_install(&setup_exe, &cfg, None).is_err() {
                std::process::exit(1);
            }
            if opts.launch_after {
                let _ = launch_client_de_elevated(&install_dir.join(GUI_EXE));
            }
            return;
        }
    }

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let hinst: HINSTANCE = GetModuleHandleW(None).unwrap().into();
        let class_w = to_wide("KestrelMaxInstallerWnd");
        let h_icon = LoadIconW(hinst, PCWSTR(1usize as *const u16)).unwrap_or_default();
        let h_cursor = LoadCursorW(None, IDC_ARROW).unwrap_or_default();

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst,
            hIcon: h_icon,
            hCursor: h_cursor,
            lpszClassName: PCWSTR(class_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let title_str = if is_uninstall {
            "Kestrel Max 卸载向导"
        } else {
            "Kestrel Max 安装向导"
        };
        let title_w = to_wide(title_str);

        let init_dpi = 96u32;
        let mut rc = windows::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: WIN_W_DIP as i32,
            bottom: WIN_H_DIP as i32,
        };
        let _ = AdjustWindowRectExForDpi(&mut rc, style, false, Default::default(), init_dpi);
        let win_w = rc.right - rc.left;
        let win_h = rc.bottom - rc.top;
        let sx = (GetSystemMetrics(SM_CXSCREEN) - win_w) / 2;
        let sy = (GetSystemMetrics(SM_CYSCREEN) - win_h) / 2;

        let hwnd = CreateWindowExW(
            Default::default(),
            PCWSTR(class_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            style,
            sx.max(0),
            sy.max(0),
            win_w,
            win_h,
            None,
            None,
            hinst,
            None,
        )
        .expect("CreateWindowExW");

        let real_dpi = (GetDpiForWindow(hwnd) as f32).max(96.0);
        let mut real_rc = windows::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: dip_to_px(WIN_W_DIP, real_dpi),
            bottom: dip_to_px(WIN_H_DIP, real_dpi),
        };
        let _ = AdjustWindowRectExForDpi(
            &mut real_rc,
            style,
            false,
            Default::default(),
            real_dpi as u32,
        );
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            real_rc.right - real_rc.left,
            real_rc.bottom - real_rc.top,
            SWP_NOMOVE | SWP_NOZORDER,
        );

        apply_dwm_light_chrome(hwnd);

        let (px_w, px_h) = d2d::client_rect_px(hwnd);
        let d2d = D2dCtx::new(hwnd, px_w, px_h, real_dpi);
        let ui = UiState::new(is_uninstall, version, existing, install_dir);

        let app = Box::new(RefCell::new(AppCtx {
            hwnd,
            dpi: real_dpi,
            setup_exe,
            d2d,
            ui,
            rx: None,
            uninstall_completed: false,
            mouse_tracked: false,
        }));
        let raw_ptr = Box::into_raw(app);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);

        let _ = ShowWindow(hwnd, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(raw_ptr));
    }
}
