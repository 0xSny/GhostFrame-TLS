use crate::payload::{
    extract_clean_uninstaller, load_package_from_file, write_component_atomic,
};
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, WPARAM};
use windows::Win32::Networking::WinInet::{
    InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION,
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_OPTION_LISTW,
    INTERNET_PER_CONN_PROXY_SERVER, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile, CLSCTX_ALL,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOPPED,
};
use windows::Win32::System::Threading::{
    CreateProcessWithTokenW, OpenProcess, OpenProcessToken, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW, LOGON_WITH_PROFILE, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, STARTUPINFOW,
};
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, IShellItem, IShellLinkW, SHChangeNotify,
    SHCreateItemFromParsingName, ShellLink, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS,
    SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetShellWindow, GetWindowThreadProcessId, PostMessageW,
};

pub const APP_NAME: &str = "Kestrel Max";
pub const GUI_EXE: &str = "Kestrel-Max.exe";
pub const CORE_EXE: &str = "kestrel-max-core.exe";
pub const SVC_EXE: &str = "kestrel-max-svc.exe";
pub const UNINSTALL_EXE: &str = "Uninstall.exe";
pub const UNINSTALL_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\KestrelMax";
pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "KestrelMax";
pub const SVC_NAME: &str = "KestrelMaxService";
pub const WND_CLASS: &str = "KestrelMaxD2DWnd";
pub const WM_APP_QUIT: u32 = 0x8005;
const DELETE: u32 = 0x0001_0000;

#[derive(Debug, Clone)]
pub struct ExistingInstall {
    pub install_dir: PathBuf,
    pub version: String,
}

#[derive(Debug, Clone)]
pub struct InstallConfig {
    pub install_dir: PathBuf,
    pub install_tun_svc: bool,
    pub create_desktop: bool,
    pub auto_start: bool,
}

#[derive(Debug, Clone)]
pub enum WorkerEvent {
    Progress { pct: f32, step: String },
    Done { message: String },
    Failed { error: String },
}

pub fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn from_wide_buf(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .to_string()
}

pub fn default_install_dir() -> PathBuf {
    let base = std::env::var("ProgramFiles")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Program Files".to_string());
    PathBuf::from(base).join(APP_NAME)
}

fn reg_read_string(root: HKEY, subkey: &str, name: &str) -> Option<String> {
    unsafe {
        let mut hkey = HKEY::default();
        let sub_w = to_wide(subkey);
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let name_w = to_wide(name);
        let mut bytes = 0u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            None,
            None,
            Some(&mut bytes),
        )
        .is_ok();
        if !ok || bytes < 2 {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (bytes as usize + 1) / 2];
        let ok2 = RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut bytes),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if !ok2 {
            return None;
        }
        let s = from_wide_buf(&buf);
        if s.trim().is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

pub fn detect_existing_install() -> Option<ExistingInstall> {
    let loc = reg_read_string(HKEY_LOCAL_MACHINE, UNINSTALL_SUBKEY, "InstallLocation")?;
    let ver = reg_read_string(HKEY_LOCAL_MACHINE, UNINSTALL_SUBKEY, "DisplayVersion")
        .unwrap_or_default();
    Some(ExistingInstall {
        install_dir: PathBuf::from(loc),
        version: ver,
    })
}

pub fn get_free_disk_bytes(dir: &Path) -> Option<u64> {
    let mut probe = dir.to_path_buf();
    while !probe.exists() {
        if let Some(p) = probe.parent() {
            probe = p.to_path_buf();
        } else {
            break;
        }
    }
    let probe_w = to_wide(&probe.to_string_lossy());
    let mut free_avail = 0u64;
    unsafe {
        if GetDiskFreeSpaceExW(
            PCWSTR(probe_w.as_ptr()),
            Some(&mut free_avail),
            None,
            None,
        )
        .is_ok()
        {
            Some(free_avail)
        } else {
            None
        }
    }
}

pub fn normalize_picked_install_dir(chosen: PathBuf) -> PathBuf {
    let is_kestrel_leaf = chosen
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.eq_ignore_ascii_case(APP_NAME))
        .unwrap_or(false);
    if is_kestrel_leaf {
        return chosen;
    }
    let is_root = chosen.parent().is_none();
    let is_non_empty_existing = chosen.is_dir()
        && fs::read_dir(&chosen)
            .map(|mut it| it.next().is_some())
            .unwrap_or(false);
    if is_root || is_non_empty_existing {
        chosen.join(APP_NAME)
    } else {
        chosen
    }
}

pub fn pick_folder_dialog(owner: HWND, initial: &Path) -> Option<PathBuf> {
    unsafe {
        let com_ok = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let dlg: IFileOpenDialog =
            match CoCreateInstance(&FileOpenDialog, None, CLSCTX_ALL) {
                Ok(d) => d,
                Err(_) => {
                    if com_ok {
                        CoUninitialize();
                    }
                    return None;
                }
            };
        if let Ok(opts) = dlg.GetOptions() {
            let _ = dlg.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        }
        let title_w = to_wide("选择 Kestrel Max 安装目录");
        let _ = dlg.SetTitle(PCWSTR(title_w.as_ptr()));
        let mut init_probe = initial.to_path_buf();
        while !init_probe.exists() {
            if let Some(p) = init_probe.parent() {
                init_probe = p.to_path_buf();
            } else {
                break;
            }
        }
        if init_probe.exists() {
            let init_w = to_wide(&init_probe.to_string_lossy());
            if let Ok(folder_item) =
                SHCreateItemFromParsingName::<_, _, IShellItem>(PCWSTR(init_w.as_ptr()), None)
            {
                let _ = dlg.SetFolder(&folder_item);
            }
        }
        let res = if dlg.Show(owner).is_ok() {
            dlg.GetResult().ok().and_then(|item| {
                item.GetDisplayName(SIGDN_FILESYSPATH).ok().map(|pw| {
                    let s = pw.to_string().unwrap_or_default();
                    CoTaskMemFree(Some(pw.0 as *const _));
                    normalize_picked_install_dir(PathBuf::from(s))
                })
            })
        } else {
            None
        };
        if com_ok {
            CoUninitialize();
        }
        res
    }
}

pub fn stop_running_processes() {
    let class_w = to_wide(WND_CLASS);
    for _ in 0..5 {
        let hwnd = unsafe { FindWindowW(PCWSTR(class_w.as_ptr()), PCWSTR::null()) };
        let Ok(h) = hwnd else {
            break;
        };
        if h.0.is_null() {
            break;
        }
        unsafe {
            let _ = PostMessageW(h, WM_APP_QUIT, WPARAM(0), LPARAM(0));
        }
        thread::sleep(Duration::from_millis(300));
    }

    let self_pid = std::process::id();
    let targets = [
        GUI_EXE.to_ascii_lowercase(),
        CORE_EXE.to_ascii_lowercase(),
        SVC_EXE.to_ascii_lowercase(),
    ];

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return;
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                if pe.th32ProcessID != 0 && pe.th32ProcessID != self_pid {
                    let exe = from_wide_buf(&pe.szExeFile).to_ascii_lowercase();
                    if targets.iter().any(|t| t == &exe) {
                        if let Ok(proc_h) = OpenProcess(
                            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                            false,
                            pe.th32ProcessID,
                        ) {
                            let _ = TerminateProcess(proc_h, 1);
                            let _ = WaitForSingleObject(proc_h, 3000);
                            let _ = CloseHandle(proc_h);
                        }
                    }
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
}

pub fn stop_tun_service_if_running() {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return;
        };
        let svc_w = to_wide(SVC_NAME);
        if let Ok(svc) = OpenServiceW(
            scm,
            PCWSTR(svc_w.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_STOP,
        ) {
            let mut ssp = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            if QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                Some(std::slice::from_raw_parts_mut(
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS) as *mut u8,
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                )),
                &mut needed,
            )
            .is_ok()
                && ssp.dwCurrentState != SERVICE_STOPPED
            {
                let mut ss = SERVICE_STATUS::default();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut ss);
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(250));
                    if QueryServiceStatusEx(
                        svc,
                        SC_STATUS_PROCESS_INFO,
                        Some(std::slice::from_raw_parts_mut(
                            (&mut ssp as *mut SERVICE_STATUS_PROCESS) as *mut u8,
                            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                        )),
                        &mut needed,
                    )
                    .is_ok()
                        && ssp.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                }
            }
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
    }
}

pub fn install_and_start_tun_service(svc_path: &Path) -> Result<(), String> {
    let out = Command::new(svc_path)
        .arg("-install")
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()
        .map_err(|e| format!("调用 TUN 服务安装失败: {e}"))?;
    if !out.status.success() {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        return Err(format!("TUN 服务注册失败: {}", err_txt.trim()));
    }

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("打开服务管理器失败: {e}"))?;
        let svc_w = to_wide(SVC_NAME);
        let svc = OpenServiceW(scm, PCWSTR(svc_w.as_ptr()), SERVICE_QUERY_STATUS);
        let Ok(svc_h) = svc else {
            let _ = CloseServiceHandle(scm);
            return Err("服务已安装但无法查询其运行状态".into());
        };
        let mut running = false;
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        for _ in 0..60 {
            if QueryServiceStatusEx(
                svc_h,
                SC_STATUS_PROCESS_INFO,
                Some(std::slice::from_raw_parts_mut(
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS) as *mut u8,
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                )),
                &mut needed,
            )
            .is_ok()
                && ssp.dwCurrentState == SERVICE_RUNNING
            {
                running = true;
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        let _ = CloseServiceHandle(svc_h);
        let _ = CloseServiceHandle(scm);
        if !running {
            return Err("TUN 守护服务未能在 15 秒内进入运行状态".into());
        }
    }
    Ok(())
}

pub fn uninstall_tun_service(install_dir: &Path) {
    let svc_exe = install_dir.join(SVC_EXE);
    if svc_exe.exists() {
        let _ = Command::new(&svc_exe)
            .arg("-uninstall")
            .creation_flags(CREATE_NO_WINDOW.0)
            .output();
    }
    stop_tun_service_if_running();
    unsafe {
        if let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
            let svc_w = to_wide(SVC_NAME);
            if let Ok(svc) = OpenServiceW(scm, PCWSTR(svc_w.as_ptr()), DELETE) {
                let _ = DeleteService(svc);
                let _ = CloseServiceHandle(svc);
            }
            let _ = CloseServiceHandle(scm);
        }
    }
}

pub fn migrate_legacy_config(install_dir: &Path) {
    let legacy = install_dir.join("client.json");
    if !legacy.exists() {
        return;
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let target_dir = PathBuf::from(profile).join(".kestrel");
        let target_cfg = target_dir.join("client.json");
        if fs::create_dir_all(&target_dir).is_ok() && !target_cfg.exists() {
            let _ = fs::copy(&legacy, &target_cfg);
        }
    }
    let _ = fs::remove_file(&legacy);
}

fn reg_set_sz(hkey: HKEY, name: &str, val: &str) {
    let name_w = to_wide(name);
    let val_w = to_wide(val);
    unsafe {
        let _ = RegSetValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            0,
            REG_SZ,
            Some(std::slice::from_raw_parts(
                val_w.as_ptr() as *const u8,
                val_w.len() * 2,
            )),
        );
    }
}

fn reg_set_dword(hkey: HKEY, name: &str, val: u32) {
    let name_w = to_wide(name);
    unsafe {
        let _ = RegSetValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            0,
            REG_DWORD,
            Some(&val.to_le_bytes()),
        );
    }
}

pub fn write_uninstall_registry(install_dir: &Path, version: &str, estimated_kb: u32) -> Result<(), String> {
    let sub_w = to_wide(UNINSTALL_SUBKEY);
    let mut hkey = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| format!("写入卸载注册表失败: {e}"))?;
    }
    let gui_path = install_dir.join(GUI_EXE);
    let uninst_path = install_dir.join(UNINSTALL_EXE);
    let uninst_cmd = format!("\"{}\"", uninst_path.display());
    let quiet_cmd = format!("\"{}\" --silent", uninst_path.display());

    reg_set_sz(hkey, "DisplayName", APP_NAME);
    reg_set_sz(hkey, "DisplayVersion", version);
    reg_set_sz(hkey, "Publisher", "Kestrel Project");
    reg_set_sz(hkey, "InstallLocation", &install_dir.to_string_lossy());
    reg_set_sz(hkey, "DisplayIcon", &gui_path.to_string_lossy());
    reg_set_sz(hkey, "UninstallString", &uninst_cmd);
    reg_set_sz(hkey, "QuietUninstallString", &quiet_cmd);
    reg_set_dword(hkey, "EstimatedSize", estimated_kb);
    reg_set_dword(hkey, "NoModify", 1);
    reg_set_dword(hkey, "NoRepair", 1);
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    Ok(())
}

pub fn set_autostart(gui_exe: &Path, enabled: bool) {
    let sub_w = to_wide(RUN_SUBKEY);
    let val_w = to_wide(RUN_VALUE);
    unsafe {
        let mut hkey = HKEY::default();
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
        .is_err()
        {
            return;
        }
        if enabled {
            let cmd = format!("\"{}\" -tray", gui_exe.display());
            reg_set_sz(hkey, RUN_VALUE, &cmd);
        } else {
            let _ = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
        }
        let _ = RegCloseKey(hkey);
    }
}

pub fn create_shortcut(lnk_path: &Path, target: &Path, work_dir: &Path, desc: &str) -> Result<(), String> {
    if let Some(parent) = lnk_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建快捷方式目录失败: {e}"))?;
    }
    unsafe {
        let com_ok = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_ALL)
            .map_err(|e| format!("创建 IShellLinkW 失败: {e}"))?;
        let target_w = to_wide(&target.to_string_lossy());
        let dir_w = to_wide(&work_dir.to_string_lossy());
        let desc_w = to_wide(desc);
        let _ = link.SetPath(PCWSTR(target_w.as_ptr()));
        let _ = link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()));
        let _ = link.SetIconLocation(PCWSTR(target_w.as_ptr()), 0);
        let _ = link.SetDescription(PCWSTR(desc_w.as_ptr()));

        let persist: IPersistFile = windows::core::Interface::cast(&link)
            .map_err(|e| format!("获取 IPersistFile 失败: {e}"))?;
        let lnk_w = to_wide(&lnk_path.to_string_lossy());
        let save_res = persist.Save(PCWSTR(lnk_w.as_ptr()), true);
        if com_ok {
            CoUninitialize();
        }
        save_res.map_err(|e| format!("保存快捷方式 {} 失败: {e}", lnk_path.display()))
    }
}

fn common_start_menu_link() -> PathBuf {
    let base = std::env::var("ProgramData")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    PathBuf::from(base)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Kestrel Max.lnk")
}

fn user_desktop_link() -> Option<PathBuf> {
    std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|p| PathBuf::from(p).join("Desktop").join("Kestrel Max.lnk"))
}

pub fn launch_client_de_elevated(gui_exe: &Path) -> Result<(), String> {
    unsafe {
        let shell_hwnd = GetShellWindow();
        if !shell_hwnd.0.is_null() {
            let mut shell_pid = 0u32;
            let _ = GetWindowThreadProcessId(shell_hwnd, Some(&mut shell_pid));
            if shell_pid != 0 {
                if let Ok(shell_proc) = OpenProcess(PROCESS_QUERY_INFORMATION, false, shell_pid) {
                    let mut shell_tok = HANDLE::default();
                    if OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &mut shell_tok).is_ok() {
                        let mut dup_tok = HANDLE::default();
                        if DuplicateTokenEx(
                            shell_tok,
                            TOKEN_QUERY
                                | TOKEN_ASSIGN_PRIMARY
                                | TOKEN_DUPLICATE
                                | TOKEN_ADJUST_DEFAULT,
                            None,
                            SecurityImpersonation,
                            TokenPrimary,
                            &mut dup_tok,
                        )
                        .is_ok()
                        {
                            let mut si = STARTUPINFOW {
                                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                                ..Default::default()
                            };
                            let mut pi = PROCESS_INFORMATION::default();
                            let exe_w = to_wide(&gui_exe.to_string_lossy());
                            let mut cmd_w = to_wide(&format!("\"{}\"", gui_exe.display()));
                            let dir_w = gui_exe
                                .parent()
                                .map(|p| to_wide(&p.to_string_lossy()))
                                .unwrap_or_else(|| to_wide("."));
                            let launched = CreateProcessWithTokenW(
                                dup_tok,
                                LOGON_WITH_PROFILE,
                                PCWSTR(exe_w.as_ptr()),
                                PWSTR(cmd_w.as_mut_ptr()),
                                Default::default(),
                                None,
                                PCWSTR(dir_w.as_ptr()),
                                &mut si,
                                &mut pi,
                            )
                            .is_ok();
                            if launched {
                                let _ = CloseHandle(pi.hProcess);
                                let _ = CloseHandle(pi.hThread);
                                let _ = CloseHandle(dup_tok);
                                let _ = CloseHandle(shell_tok);
                                let _ = CloseHandle(shell_proc);
                                return Ok(());
                            }
                            let _ = CloseHandle(dup_tok);
                        }
                        let _ = CloseHandle(shell_tok);
                    }
                    let _ = CloseHandle(shell_proc);
                }
            }
        }
    }
    let mut cmd = Command::new(gui_exe);
    if let Some(dir) = gui_exe.parent() {
        cmd.current_dir(dir);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("启动 Kestrel Max 失败: {e}"))
}

pub fn clear_kestrel_wininet_proxy_if_needed() {
    unsafe {
        let mut opts = [
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0::default(),
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_SERVER,
                Value: INTERNET_PER_CONN_OPTIONW_0::default(),
            },
        ];
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: PWSTR::null(),
            dwOptionCount: opts.len() as u32,
            dwOptionError: 0,
            pOptions: opts.as_mut_ptr(),
        };
        let mut list_size = list.dwSize;
        if InternetQueryOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            Some((&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW) as *mut _),
            &mut list_size,
        )
        .is_err()
        {
            return;
        }
        let flags = opts[0].Value.dwValue;
        let server_ptr = opts[1].Value.pszValue;
        let mut is_local_proxy = false;
        if (flags & PROXY_TYPE_PROXY) != 0 && !server_ptr.is_null() {
            if let Ok(s) = server_ptr.to_string() {
                let lower = s.to_ascii_lowercase();
                if lower.contains("127.0.0.1:") || lower.contains("localhost:") {
                    is_local_proxy = true;
                }
            }
        }
        if !server_ptr.is_null() {
            windows::Win32::System::Com::CoTaskMemFree(Some(server_ptr.0 as *const _));
        }
        if is_local_proxy {
            let mut reset_opt = INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    dwValue: PROXY_TYPE_DIRECT,
                },
            };
            let mut reset_list = INTERNET_PER_CONN_OPTION_LISTW {
                dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
                pszConnection: PWSTR::null(),
                dwOptionCount: 1,
                dwOptionError: 0,
                pOptions: &mut reset_opt,
            };
            let _ = InternetSetOptionW(
                None,
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                Some((&mut reset_list as *mut INTERNET_PER_CONN_OPTION_LISTW) as *const _),
                reset_list.dwSize,
            );
            let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
            let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
        }
    }
}

pub fn is_safe_uninstall_dir(dir: &Path) -> bool {
    let raw = dir.to_string_lossy().trim().trim_end_matches(['\\', '/']).to_string();
    if raw.is_empty() {
        return false;
    }
    let norm = raw.to_ascii_lowercase();
    // Reject drive roots (e.g. "C:" or "C:\") or UNC roots.
    if norm.len() <= 3 && norm.ends_with(':') {
        return false;
    }
    if dir.components().count() < 3 {
        // e.g. Prefix("C:") + RootDir("\") = 2 components; require at least 1 subfolder under drive root.
        return false;
    }
    for env_key in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let v = val.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase();
            if !v.is_empty() && norm == v {
                return false;
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = profile.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase();
        if norm == format!("{}\\desktop", p)
            || norm == format!("{}\\downloads", p)
            || norm == format!("{}\\documents", p)
        {
            return false;
        }
    }
    true
}

pub fn schedule_self_delete(install_dir: &Path) {
    let files = [
        GUI_EXE,
        CORE_EXE,
        SVC_EXE,
        "wintun.dll",
        UNINSTALL_EXE,
        "Kestrel-Max.exe.tmp",
        "kestrel-max-core.exe.tmp",
        "kestrel-max-svc.exe.tmp",
        "wintun.dll.tmp",
        "Uninstall.exe.tmp",
        "Kestrel-Max.exe.old",
        "kestrel-max-core.exe.old",
        "kestrel-max-svc.exe.old",
        "wintun.dll.old",
        "Uninstall.exe.old",
    ];
    let mut cmds = Vec::with_capacity(files.len() + 2);
    cmds.push("ping 127.0.0.1 -n 3 > nul".to_string());
    for f in files {
        let p = install_dir.join(f);
        cmds.push(format!("del /f /q \"{}\"", p.display()));
    }
    if is_safe_uninstall_dir(install_dir) {
        let dir_str = install_dir.to_string_lossy().trim_end_matches(['\\', '/']).to_string();
        cmds.push(format!("rmdir \"{}\"", dir_str));
    }
    let script = cmds.join(" & ");
    let _ = Command::new("cmd.exe")
        .args(["/c", &script])
        .current_dir(std::env::temp_dir())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn();
}

pub fn run_install(setup_exe: &Path, cfg: &InstallConfig, tx: Option<&Sender<WorkerEvent>>) -> Result<String, String> {
    let emit = |pct: f32, step: &str| {
        if let Some(s) = tx {
            let _ = s.send(WorkerEvent::Progress {
                pct,
                step: step.to_string(),
            });
        }
    };

    emit(0.08, "正在校验安装包完整性和可用空间...");
    let pkg = load_package_from_file(setup_exe)?;
    let raw_bytes: usize = pkg.entries.iter().map(|e| e.data.len()).sum();
    if let Some(free) = get_free_disk_bytes(&cfg.install_dir) {
        if free < (raw_bytes as u64 + 64 * 1024 * 1024) {
            return Err("目标磁盘可用空间不足（至少需要 64 MB 额外空间）".into());
        }
    }

    emit(0.18, "正在安全停止 TUN 守护服务...");
    stop_tun_service_if_running();

    emit(0.30, "正在安全关闭旧版本进程与内核...");
    stop_running_processes();

    emit(0.38, "正在迁移旧版配置文件到用户目录...");
    migrate_legacy_config(&cfg.install_dir);

    let total_entries = pkg.entries.len().max(1);
    for (idx, ent) in pkg.entries.iter().enumerate() {
        let frac = 0.42 + 0.34 * ((idx as f32) / (total_entries as f32));
        emit(frac, &format!("正在原子释放并校验 {}...", ent.name));
        let dst = cfg.install_dir.join(&ent.name);
        write_component_atomic(&dst, &ent.data, &ent.sha256)?;
    }

    emit(0.78, "正在生成轻量纯卸载器 Uninstall.exe...");
    let uninst_path = cfg.install_dir.join(UNINSTALL_EXE);
    extract_clean_uninstaller(setup_exe, &uninst_path, pkg.trailer.stub_len)?;

    if cfg.install_tun_svc {
        emit(0.86, "正在注册并启动 TUN 全局守护服务...");
        let svc_path = cfg.install_dir.join(SVC_EXE);
        install_and_start_tun_service(&svc_path)?;
    }

    emit(0.93, "正在创建快捷方式与系统卸载信息...");
    let gui_path = cfg.install_dir.join(GUI_EXE);
    let _ = create_shortcut(
        &common_start_menu_link(),
        &gui_path,
        &cfg.install_dir,
        "Kestrel Max 原生加密代理客户端",
    );
    if cfg.create_desktop {
        if let Some(desk) = user_desktop_link() {
            let _ = create_shortcut(&desk, &gui_path, &cfg.install_dir, "Kestrel Max");
        }
    }
    set_autostart(&gui_path, cfg.auto_start);
    let est_kb = ((raw_bytes + 512 * 1024) / 1024) as u32;
    write_uninstall_registry(&cfg.install_dir, &pkg.trailer.version, est_kb)?;

    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }

    emit(1.0, "安装完成，系统已就绪");
    Ok(pkg.trailer.version)
}

pub fn run_uninstall(
    install_dir: &Path,
    purge_data: bool,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<(), String> {
    let emit = |pct: f32, step: &str| {
        if let Some(s) = tx {
            let _ = s.send(WorkerEvent::Progress {
                pct,
                step: step.to_string(),
            });
        }
    };

    emit(0.15, "正在清理残留系统代理，防止断网...");
    clear_kestrel_wininet_proxy_if_needed();

    emit(0.28, "正在优雅停止 TUN 守护服务...");
    stop_tun_service_if_running();

    emit(0.40, "正在停止 Kestrel Max 主程序与核心...");
    stop_running_processes();

    emit(0.55, "正在注销 TUN 守护服务与驱动状态...");
    uninstall_tun_service(install_dir);
    if let Ok(pd) = std::env::var("ProgramData") {
        let svc_data = PathBuf::from(pd).join("KestrelMax");
        if svc_data.exists() {
            let _ = fs::remove_dir_all(svc_data);
        }
    }

    emit(0.70, "正在删除快捷方式与开机自启项...");
    set_autostart(&install_dir.join(GUI_EXE), false);
    let _ = fs::remove_file(common_start_menu_link());
    if let Some(desk) = user_desktop_link() {
        let _ = fs::remove_file(desk);
    }

    emit(0.82, "正在移除 Windows 卸载注册表项...");
    unsafe {
        let sub_w = to_wide(UNINSTALL_SUBKEY);
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(sub_w.as_ptr()));
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }

    if purge_data {
        emit(0.92, "正在彻底清理用户配置与节点缓存...");
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let _ = fs::remove_dir_all(PathBuf::from(profile).join(".kestrel"));
        }
    }

    emit(1.0, "卸载已完成，退出后自动清理安装目录");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_uninstall_dirs() {
        assert!(!is_safe_uninstall_dir(Path::new(r"C:\")));
        assert!(!is_safe_uninstall_dir(Path::new(r"D:")));
        assert!(!is_safe_uninstall_dir(Path::new(r"C:\Windows")));
        assert!(!is_safe_uninstall_dir(Path::new(r"C:\Program Files")));
        assert!(is_safe_uninstall_dir(Path::new(r"C:\Program Files\Kestrel Max")));
        assert!(is_safe_uninstall_dir(Path::new(r"D:\Apps\Kestrel Max")));
    }

    #[test]
    fn normalizes_picked_folder_leaf() {
        assert_eq!(
            normalize_picked_install_dir(PathBuf::from(r"C:\")),
            PathBuf::from(r"C:\Kestrel Max")
        );
        assert_eq!(
            normalize_picked_install_dir(PathBuf::from(r"D:\Custom\Kestrel Max")),
            PathBuf::from(r"D:\Custom\Kestrel Max")
        );
    }
}
