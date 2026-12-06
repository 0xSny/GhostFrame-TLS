use crate::d2d::{rgb, rgba, D2dCtx};
use kestrel_max_installer::sys::{get_free_disk_bytes, ExistingInstall, InstallConfig};
use std::path::PathBuf;

pub const WIN_W_DIP: f32 = 620.0;
pub const WIN_H_DIP: f32 = 430.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Prepare,
    Progress,
    Complete,
    Uninstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitAction {
    BrowseDir,
    ToggleTunSvc,
    ToggleDesktop,
    ToggleAutostart,
    TogglePurgeData,
    StartInstall,
    StartUninstall,
    RetryAction,
    FinishAndLaunch,
    CloseWindow,
}

#[derive(Debug, Clone)]
pub struct HitRegion {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub action: HitAction,
}

pub struct UiState {
    pub view: View,
    pub is_uninstall_mode: bool,
    pub version: String,
    pub existing: Option<ExistingInstall>,
    pub install_dir: PathBuf,
    pub free_disk_bytes: Option<u64>,
    pub install_tun_svc: bool,
    pub create_desktop: bool,
    pub auto_start: bool,
    pub purge_data: bool,

    pub target_pct: f32,
    pub display_pct: f32,
    pub step_text: String,
    pub error_msg: Option<String>,
    pub complete_msg: String,

    pub hover: Option<HitAction>,
    pub pressed: Option<HitAction>,
    pub hits: Vec<HitRegion>,
}

impl UiState {
    pub fn new(
        is_uninstall_mode: bool,
        version: String,
        existing: Option<ExistingInstall>,
        install_dir: PathBuf,
    ) -> Self {
        let free_disk_bytes = get_free_disk_bytes(&install_dir);
        Self {
            view: if is_uninstall_mode {
                View::Uninstall
            } else {
                View::Prepare
            },
            is_uninstall_mode,
            version,
            existing,
            install_dir,
            free_disk_bytes,
            install_tun_svc: true,
            create_desktop: true,
            auto_start: true,
            purge_data: false,
            target_pct: 0.0,
            display_pct: 0.0,
            step_text: if is_uninstall_mode {
                "准备卸载 Kestrel Max...".to_string()
            } else {
                "准备安装 Kestrel Max...".to_string()
            },
            error_msg: None,
            complete_msg: String::new(),
            hover: None,
            pressed: None,
            hits: Vec::with_capacity(12),
        }
    }

    pub fn refresh_free_space(&mut self) {
        self.free_disk_bytes = get_free_disk_bytes(&self.install_dir);
    }

    pub fn install_config(&self) -> InstallConfig {
        InstallConfig {
            install_dir: self.install_dir.clone(),
            install_tun_svc: self.install_tun_svc,
            create_desktop: self.create_desktop,
            auto_start: self.auto_start,
        }
    }

    pub fn hit_test(&self, dx: f32, dy: f32) -> Option<HitAction> {
        for r in self.hits.iter().rev() {
            if dx >= r.x && dx <= r.x + r.w && dy >= r.y && dy <= r.y + r.h {
                return Some(r.action);
            }
        }
        None
    }

    pub fn tick_anim(&mut self) -> bool {
        if self.view != View::Progress || self.error_msg.is_some() {
            return false;
        }
        let diff = self.target_pct - self.display_pct;
        if diff.abs() < 0.003 {
            self.display_pct = self.target_pct;
            return false;
        }
        self.display_pct += diff * 0.22;
        true
    }

    pub fn render(&mut self, d: &mut D2dCtx, px_w: u32, px_h: u32) -> bool {
        self.hits.clear();
        d.begin_draw(px_w, px_h, rgb(0xFFFFFF));

        // Top header area
        self.draw_header(d);
        d.draw_line(28.0, 88.0, WIN_W_DIP - 28.0, 88.0, 1.0, rgb(0xE2E8F0));

        match self.view {
            View::Prepare => self.draw_prepare(d),
            View::Progress => self.draw_progress(d),
            View::Complete => self.draw_complete(d),
            View::Uninstall => self.draw_uninstall(d),
        }

        d.end_draw()
    }

    fn draw_header(&self, d: &D2dCtx) {
        // Brand emblem square
        let emblem_color = if self.is_uninstall_mode {
            rgb(0xDC2626)
        } else {
            rgb(0x0284C7)
        };
        d.fill_round_rect(28.0, 24.0, 44.0, 44.0, 11.0, emblem_color);
        d.draw_text("K", 28.0, 24.0, 44.0, 44.0, &d.fmt_emblem, rgb(0xFFFFFF));
        let title = if self.is_uninstall_mode {
            "卸载 Kestrel Max"
        } else if self.existing.is_some() {
            "升级 Kestrel Max"
        } else {
            "安装 Kestrel Max"
        };
        d.draw_text(title, 84.0, 22.0, 320.0, 28.0, &d.fmt_title, rgb(0x0F172A));

        if !self.version.is_empty() {
            let ver_label = format!("v{}", self.version.trim_start_matches('v'));
            d.fill_round_rect(510.0, 26.0, 82.0, 24.0, 12.0, rgb(0xF1F5F9));
            d.stroke_round_rect(510.0, 26.0, 82.0, 24.0, 12.0, 1.0, rgb(0xE2E8F0));
            d.draw_text(&ver_label, 510.0, 26.0, 82.0, 24.0, &d.fmt_center, rgb(0x0284C7));
        }

        let sub = if self.is_uninstall_mode {
            "安全清理主程序、TUN 守护服务与系统残留配置"
        } else {
            "Pure White Studio · 原生高性能双栈代理与 TUN 全局客户端"
        };
        d.draw_text(sub, 84.0, 52.0, 480.0, 20.0, &d.fmt_small, rgb(0x64748B));
    }

    fn draw_checkbox(
        &mut self,
        d: &D2dCtx,
        x: f32,
        y: f32,
        w: f32,
        checked: bool,
        label: &str,
        action: HitAction,
        danger: bool,
    ) {
        let hovered = self.hover == Some(action);
        let box_bg = if checked {
            if danger {
                rgb(0xDC2626)
            } else {
                rgb(0x0284C7)
            }
        } else if hovered {
            rgb(0xF1F5F9)
        } else {
            rgb(0xFFFFFF)
        };
        let box_border = if checked {
            box_bg
        } else if hovered {
            rgb(0x94A3B8)
        } else {
            rgb(0xCBD5E1)
        };
        d.fill_round_rect(x, y + 4.0, 18.0, 18.0, 5.0, box_bg);
        d.stroke_round_rect(x, y + 4.0, 18.0, 18.0, 5.0, 1.2, box_border);
        if checked {
            d.draw_check_mark(x + 9.0, y + 13.0, 12.0, rgb(0xFFFFFF));
        }
        d.draw_text(label, x + 28.0, y, w - 28.0, 26.0, &d.fmt_body, rgb(0x0F172A));
        self.hits.push(HitRegion {
            x,
            y,
            w,
            h: 28.0,
            action,
        });
    }

    fn draw_button(
        &mut self,
        d: &D2dCtx,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        label: &str,
        primary: bool,
        danger: bool,
        action: HitAction,
    ) {
        let hovered = self.hover == Some(action);
        let pressed = self.pressed == Some(action);
        let (bg, border, fg) = if primary {
            let base = if danger {
                if pressed {
                    rgb(0x991B1B)
                } else if hovered {
                    rgb(0xB91C1C)
                } else {
                    rgb(0xDC2626)
                }
            } else if pressed {
                rgb(0x075985)
            } else if hovered {
                rgb(0x0369A1)
            } else {
                rgb(0x0284C7)
            };
            (base, base, rgb(0xFFFFFF))
        } else {
            let base = if pressed {
                rgb(0xE2E8F0)
            } else if hovered {
                rgb(0xF1F5F9)
            } else {
                rgb(0xFFFFFF)
            };
            (base, rgb(0xCBD5E1), rgb(0x334155))
        };
        d.fill_round_rect(x, y, w, h, 8.0, bg);
        if !primary {
            d.stroke_round_rect(x, y, w, h, 8.0, 1.0, border);
        }
        d.draw_text(label, x, y, w, h, &d.fmt_btn, fg);
        self.hits.push(HitRegion { x, y, w, h, action });
    }

    fn draw_prepare(&mut self, d: &D2dCtx) {
        d.draw_text("安装位置", 28.0, 106.0, 120.0, 20.0, &d.fmt_h2, rgb(0x0F172A));
        if let Some(free) = self.free_disk_bytes {
            let gb = free as f64 / (1024.0 * 1024.0 * 1024.0);
            let space_txt = if gb >= 1.0 {
                format!("所需空间约 25 MB · 可用 {:.1} GB", gb)
            } else {
                let mb = free as f64 / (1024.0 * 1024.0);
                format!("所需空间约 25 MB · 可用 {:.0} MB", mb)
            };
            let col = if free < 100 * 1024 * 1024 {
                rgb(0xDC2626)
            } else {
                rgb(0x64748B)
            };
            d.draw_text(&space_txt, 250.0, 108.0, 342.0, 18.0, &d.fmt_right_small, col);
        }

        // Directory box
        d.fill_round_rect(28.0, 134.0, 464.0, 38.0, 8.0, rgb(0xF8FAFC));
        d.stroke_round_rect(28.0, 134.0, 464.0, 38.0, 8.0, 1.0, rgb(0xE2E8F0));
        let dir_txt = self.install_dir.to_string_lossy().to_string();
        d.draw_text(&dir_txt, 40.0, 134.0, 440.0, 38.0, &d.fmt_path, rgb(0x0F172A));
        self.draw_button(
            d,
            502.0,
            134.0,
            90.0,
            38.0,
            "浏览...",
            false,
            false,
            HitAction::BrowseDir,
        );

        // Options card
        d.fill_round_rect(28.0, 188.0, WIN_W_DIP - 56.0, 138.0, 10.0, rgb(0xF8FAFC));
        d.stroke_round_rect(28.0, 188.0, WIN_W_DIP - 56.0, 138.0, 10.0, 1.0, rgb(0xE2E8F0));
        d.draw_text("安装选项", 44.0, 200.0, 120.0, 20.0, &d.fmt_h2, rgb(0x0F172A));

        let tun = self.install_tun_svc;
        let desk = self.create_desktop;
        let auto = self.auto_start;
        self.draw_checkbox(
            d,
            44.0,
            228.0,
            520.0,
            tun,
            "安装并启动 TUN 全局守护服务（接管命令行与游戏流量）",
            HitAction::ToggleTunSvc,
            false,
        );
        self.draw_checkbox(
            d,
            44.0,
            258.0,
            520.0,
            desk,
            "创建桌面快捷方式",
            HitAction::ToggleDesktop,
            false,
        );
        self.draw_checkbox(
            d,
            44.0,
            288.0,
            520.0,
            auto,
            "开机自动静默启动并最小化到系统托盘",
            HitAction::ToggleAutostart,
            false,
        );

        // Footer
        d.draw_line(28.0, 352.0, WIN_W_DIP - 28.0, 352.0, 1.0, rgb(0xE2E8F0));
        if let Some(ex) = &self.existing {
            let note = if ex.version.is_empty() {
                "检测到已安装旧版，将平滑保留用户配置".to_string()
            } else {
                format!("检测到已安装 v{}，将平滑覆盖升级", ex.version)
            };
            d.draw_text(&note, 28.0, 372.0, 320.0, 24.0, &d.fmt_small, rgb(0x64748B));
        } else {
            d.draw_text(
                "需管理员权限以写入 Program Files 与注册系统服务",
                28.0,
                372.0,
                320.0,
                24.0,
                &d.fmt_small,
                rgb(0x64748B),
            );
        }

        self.draw_button(
            d,
            372.0,
            366.0,
            96.0,
            38.0,
            "取消",
            false,
            false,
            HitAction::CloseWindow,
        );
        let primary_label = if self.existing.is_some() {
            "立即升级"
        } else {
            "立即安装"
        };
        self.draw_button(
            d,
            480.0,
            366.0,
            112.0,
            38.0,
            primary_label,
            true,
            false,
            HitAction::StartInstall,
        );
    }

    fn draw_progress(&mut self, d: &D2dCtx) {
        let title = if self.is_uninstall_mode {
            "正在卸载 Kestrel Max..."
        } else {
            "正在部署 Kestrel Max..."
        };
        d.draw_text(title, 28.0, 120.0, 420.0, 24.0, &d.fmt_h2, rgb(0x0F172A));

        let pct_val = (self.display_pct.clamp(0.0, 1.0) * 100.0).round() as u32;
        let pct_str = format!("{}%", pct_val);
        d.draw_text(&pct_str, 510.0, 120.0, 82.0, 24.0, &d.fmt_center, rgb(0x0284C7));

        // Progress track
        let bar_w = WIN_W_DIP - 56.0;
        d.fill_round_rect(28.0, 158.0, bar_w, 12.0, 6.0, rgb(0xE2E8F0));
        let fill_w = (bar_w * self.display_pct.clamp(0.0, 1.0)).max(if self.display_pct > 0.01 { 12.0 } else { 0.0 });
        if fill_w > 0.0 {
            let fill_col = if self.error_msg.is_some() {
                rgb(0xDC2626)
            } else if self.is_uninstall_mode {
                rgb(0xDC2626)
            } else {
                rgb(0x0284C7)
            };
            d.fill_round_rect(28.0, 158.0, fill_w, 12.0, 6.0, fill_col);
        }

        d.draw_text(
            &self.step_text,
            28.0,
            184.0,
            bar_w,
            24.0,
            &d.fmt_body,
            rgb(0x475569),
        );

        if let Some(err) = self.error_msg.clone() {
            d.fill_round_rect(28.0, 224.0, bar_w, 96.0, 10.0, rgb(0xFEF2F2));
            d.stroke_round_rect(28.0, 224.0, bar_w, 96.0, 10.0, 1.0, rgba(0xDC2626, 0.35));
            d.draw_text("操作未能完成", 44.0, 236.0, 200.0, 22.0, &d.fmt_h2, rgb(0xDC2626));
            d.draw_text(&err, 44.0, 262.0, bar_w - 32.0, 50.0, &d.fmt_small, rgb(0x991B1B));

            d.draw_line(28.0, 352.0, WIN_W_DIP - 28.0, 352.0, 1.0, rgb(0xE2E8F0));
            self.draw_button(
                d,
                372.0,
                366.0,
                96.0,
                38.0,
                "关闭",
                false,
                false,
                HitAction::CloseWindow,
            );
            self.draw_button(
                d,
                480.0,
                366.0,
                112.0,
                38.0,
                "重试",
                true,
                self.is_uninstall_mode,
                HitAction::RetryAction,
            );
        } else {
            d.fill_round_rect(28.0, 224.0, bar_w, 96.0, 10.0, rgb(0xF8FAFC));
            d.stroke_round_rect(28.0, 224.0, bar_w, 96.0, 10.0, 1.0, rgb(0xE2E8F0));
            d.draw_text(
                "正在执行原子文件校验与系统配置，请勿强制关闭此窗口。",
                44.0,
                258.0,
                bar_w - 32.0,
                32.0,
                &d.fmt_body,
                rgb(0x64748B),
            );
        }
    }

    fn draw_complete(&mut self, d: &D2dCtx) {
        let bar_w = WIN_W_DIP - 56.0;
        d.fill_round_rect(28.0, 114.0, bar_w, 206.0, 12.0, rgb(0xF8FAFC));
        d.stroke_round_rect(28.0, 114.0, bar_w, 206.0, 12.0, 1.0, rgb(0xE2E8F0));

        // Emerald circle check badge
        d.fill_round_rect(WIN_W_DIP * 0.5 - 26.0, 138.0, 52.0, 52.0, 26.0, rgb(0x16A34A));
        d.draw_check_mark(WIN_W_DIP * 0.5, 164.0, 26.0, rgb(0xFFFFFF));

        let heading = if self.is_uninstall_mode {
            "Kestrel Max 已卸载"
        } else {
            "Kestrel Max 安装完成"
        };
        d.draw_text(heading, 48.0, 206.0, bar_w - 40.0, 28.0, &d.fmt_center, rgb(0x0F172A));
        d.draw_text(
            &self.complete_msg.clone(),
            48.0,
            242.0,
            bar_w - 40.0,
            48.0,
            &d.fmt_center,
            rgb(0x64748B),
        );

        d.draw_line(28.0, 352.0, WIN_W_DIP - 28.0, 352.0, 1.0, rgb(0xE2E8F0));
        if self.is_uninstall_mode {
            self.draw_button(
                d,
                468.0,
                366.0,
                124.0,
                38.0,
                "完成并退出",
                true,
                false,
                HitAction::CloseWindow,
            );
        } else {
            self.draw_button(
                d,
                332.0,
                366.0,
                96.0,
                38.0,
                "完成",
                false,
                false,
                HitAction::CloseWindow,
            );
            self.draw_button(
                d,
                440.0,
                366.0,
                152.0,
                38.0,
                "立即启动客户端",
                true,
                false,
                HitAction::FinishAndLaunch,
            );
        }
    }

    fn draw_uninstall(&mut self, d: &D2dCtx) {
        let bar_w = WIN_W_DIP - 56.0;
        d.fill_round_rect(28.0, 108.0, bar_w, 138.0, 10.0, rgb(0xF8FAFC));
        d.stroke_round_rect(28.0, 108.0, bar_w, 138.0, 10.0, 1.0, rgb(0xE2E8F0));

        d.draw_text("即将移除以下组件与配置", 44.0, 122.0, 300.0, 22.0, &d.fmt_h2, rgb(0x0F172A));
        let dir_line = format!("安装目录：{}", self.install_dir.display());
        d.draw_text(&dir_line, 44.0, 152.0, bar_w - 32.0, 22.0, &d.fmt_body, rgb(0x334155));
        d.draw_text(
            "• 停止主程序、核心代理进程与 TUN 全局守护服务",
            44.0,
            180.0,
            bar_w - 32.0,
            20.0,
            &d.fmt_small,
            rgb(0x64748B),
        );
        d.draw_text(
            "• 自动检测并恢复 WinINET 本地代理，防止卸载后断网",
            44.0,
            204.0,
            bar_w - 32.0,
            20.0,
            &d.fmt_small,
            rgb(0x64748B),
        );

        let purge = self.purge_data;
        self.draw_checkbox(
            d,
            28.0,
            270.0,
            bar_w,
            purge,
            "同时彻底清理用户配置与节点缓存（%USERPROFILE%\\.kestrel）",
            HitAction::TogglePurgeData,
            true,
        );

        d.draw_line(28.0, 352.0, WIN_W_DIP - 28.0, 352.0, 1.0, rgb(0xE2E8F0));
        self.draw_button(
            d,
            372.0,
            366.0,
            96.0,
            38.0,
            "取消",
            false,
            false,
            HitAction::CloseWindow,
        );
        self.draw_button(
            d,
            480.0,
            366.0,
            112.0,
            38.0,
            "确认卸载",
            true,
            true,
            HitAction::StartUninstall,
        );
    }
}
