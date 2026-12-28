use crate::core_bridge::{CoreClient, CoreCmd, NodePingResult, ResidentialCheckResult, ResidentialNode, ResidentialPingResult, StatusSnapshot};
use crate::d2d::{AlignH, D2DRenderer, FRect, NavIcon, TextKind};
use crate::theme::{fmt_bytes, Palette};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Nodes,
    Routes,
    Settings,
}

impl Tab {
    pub fn api_name(self) -> &'static str {
        match self {
            Tab::Overview => "overview",
            Tab::Nodes => "nodes",
            Tab::Routes => "routes",
            Tab::Settings => "settings",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SubRoute {
    Streams,
    Stats,
    Top,
    Rules,
    Logs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrafficViewMode {
    Daily,
    Weekly,
    Monthly,
    Nodes,
    Apps,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrafficNodeScope {
    Today,
    Week,
    Month,
    All,
}

#[derive(Clone, PartialEq, Eq)]
pub enum NodeGroupFilter {
    All,
    Residential,
    Custom(String),
}

#[derive(Clone)]
pub enum Action {
    SwitchTab(Tab),
    ToggleConnect,
    PingNow,
    RotateSNI,
    CopyTerminalProxy,
    SwitchPrevNode,
    SwitchNextNode,
    SetRoute(&'static str),
    SetTransport(&'static str),
    ToggleIPv6,
    ToggleTun,
    InstallTunSvc(bool),
    UninstallTunSvc,
    SetTunMTU(i32),
    SetTunStack(&'static str),
    ToggleTunStrict,
    ToggleBlockStun,
    EditBypassDomains,
    EditExcludeCIDRs,
    ToggleSysProxy,
    RebindSysProxy,
    ImportClip,
    ImportModal,
    PingAll,
    DisconnectDraining,
    SelectNode(usize),
    PingNode(usize),
    CopyNode(usize),
    RenameNode(usize, String),
    DeleteNode(usize),
    SelectNodeGroup(NodeGroupFilter),
    AddGroupModal,
    DeleteGroup(String),
    AssignNodeGroup(usize),
    SetNodeQuota(usize, f64),
    ImportResidentialClip,
    AddResidentialModal,
    ActivateResidential(String),
    SelectResidentialFront(String),
    CheckResidential(String),
    OpenResCheckModal(String),
    CloseResCheckModal,
    CopyResCheckReport(String),
    Noop,
    EditResidentialModal(String),
    CopyResidential(String),
    DeleteResidential(String),
    SetSubRoute(SubRoute),
    SetTrafficView(TrafficViewMode),
    SetTrafficNodeScope(TrafficNodeScope),
    FlushTrafficStats,
    ResetTrafficStats,
    OpenTrafficStats,
    UpdateRules,
    EditRulesModal,
    AppendRuleClip,
    ClearLogs,
    CopyDiag,
    EditPortsModal,
    MigrateSafePorts,
    ToggleListeners,
    EditParamsModal,
    ToggleFailover,
    ToggleAutostart,
    SetCloseToTray(bool),
    CheckUpdate,
    ApplyUpdate,
}

pub struct HitRegion {
    pub rect: FRect,
    pub action: Action,
}

pub struct UIState {
    pub palette: Palette,
    pub tab: Tab,
    pub sub_route: SubRoute,
    pub scroll_y: f32,
    pub max_scroll: f32,
    pub hover_pos: Option<(f32, f32)>,
    pub pressed_hit: Option<usize>,
    pub hits: Vec<HitRegion>,
    pub clip_rect: Option<FRect>,
    pub scrollbar_track: Option<FRect>,
    pub scrollbar_thumb: Option<FRect>,
    pub scrollbar_drag: Option<(f32, f32)>,
    pub scrollbar_view_h: f32,
    pub confirm_delete: Option<(usize, Instant)>,
    pub node_filter: NodeGroupFilter,
    pub confirm_delete_group: Option<(String, Instant)>,
    pub confirm_delete_res: Option<(String, Instant)>,
    pub res_check_modal: Option<String>,
    pub traffic_view: TrafficViewMode,
    pub traffic_node_scope: TrafficNodeScope,
    pub confirm_reset_traffic: Option<Instant>,
}

impl UIState {
    pub fn new() -> Self {
        Self {
            palette: Palette::pure_white(),
            tab: Tab::Overview,
            sub_route: SubRoute::Streams,
            scroll_y: 0.0,
            max_scroll: 0.0,
            hover_pos: None,
            pressed_hit: None,
            hits: Vec::with_capacity(96),
            clip_rect: None,
            scrollbar_track: None,
            scrollbar_thumb: None,
            scrollbar_drag: None,
            scrollbar_view_h: 300.0,
            confirm_delete: None,
            node_filter: NodeGroupFilter::All,
            confirm_delete_group: None,
            confirm_delete_res: None,
            res_check_modal: None,
            traffic_view: TrafficViewMode::Daily,
            traffic_node_scope: TrafficNodeScope::Month,
            confirm_reset_traffic: None,
        }
    }

    pub fn is_hovered(&self, r: FRect) -> bool {
        if let Some((mx, my)) = self.hover_pos {
            if let Some(cr) = self.clip_rect {
                if !cr.contains(mx, my) {
                    return false;
                }
            }
            r.contains(mx, my)
        } else {
            false
        }
    }

    pub fn is_pressed(&self, r: FRect) -> bool {
        if let Some(idx) = self.pressed_hit {
            if let Some(h) = self.hits.get(idx) {
                return (h.rect.x - r.x).abs() < 0.5
                    && (h.rect.y - r.y).abs() < 0.5
                    && (h.rect.w - r.w).abs() < 0.5;
            }
        }
        false
    }

    pub fn add_hit(&mut self, rect: FRect, action: Action) {
        if let Some(cr) = self.clip_rect {
            let cy = rect.y + rect.h * 0.5;
            if cy < cr.y || cy > cr.y + cr.h {
                return;
            }
        }
        self.hits.push(HitRegion { rect, action });
    }

    pub fn hit_index(&self, x: f32, y: f32) -> Option<usize> {
        for (i, h) in self.hits.iter().enumerate().rev() {
            if h.rect.contains(x, y) {
                return Some(i);
            }
        }
        None
    }

    pub fn hit_test(&self, x: f32, y: f32) -> Option<Action> {
        self.hit_index(x, y).map(|i| self.hits[i].action.clone())
    }

    pub fn draw_btn(&mut self, d2d: &D2DRenderer, r: FRect, text: &str, primary: bool, danger: bool, action: Action) {
        let hov = self.is_hovered(r);
        let prs = hov && self.is_pressed(r);
        d2d.draw_button_ex(r, text, primary, danger, hov, prs, &self.palette);
        self.add_hit(r, action);
    }
}

pub fn render_ui(
    d2d: &mut D2DRenderer,
    ui: &mut UIState,
    px_w: u32,
    px_h: u32,
    dpi: f32,
    st: &StatusSnapshot,
    up_hist: &VecDeque<f32>,
    down_hist: &VecDeque<f32>,
    lat_map: &HashMap<usize, NodePingResult>,
    res_lat_map: &HashMap<String, ResidentialPingResult>,
    res_check_map: &HashMap<String, ResidentialCheckResult>,
    toast: Option<&(String, bool)>,
) {
    let scale = dpi / 96.0;
    let dip_w = (px_w as f32) / scale;
    let dip_h = (px_h as f32) / scale;
    let p = ui.palette;

    if !d2d.begin(px_w, px_h, p.bg) {
        return;
    }

    if let Some((_, until)) = ui.confirm_delete {
        if Instant::now() >= until {
            ui.confirm_delete = None;
        }
    }
    if let Some((_, until)) = &ui.confirm_delete_group {
        if Instant::now() >= *until {
            ui.confirm_delete_group = None;
        }
    }
    if let Some((_, until)) = &ui.confirm_delete_res {
        if Instant::now() >= *until {
            ui.confirm_delete_res = None;
        }
    }
    if let Some(until) = ui.confirm_reset_traffic {
        if Instant::now() >= until {
            ui.confirm_reset_traffic = None;
        }
    }

    ui.hits.clear();
    ui.scrollbar_track = None;
    ui.scrollbar_thumb = None;

    // Sidebar (196 DIP)
    let side_w = 196.0_f32;
    d2d.fill_rect(FRect::new(0.0, 0.0, side_w, dip_h), p.sidebar);
    d2d.draw_line(side_w, 0.0, side_w, dip_h, 1.0, p.border);

    // Brand
    let logo_r = FRect::new(16.0, 16.0, 32.0, 32.0);
    d2d.draw_gradient_rounded(logo_r, 9.0, p.brand_hi, p.green);
    d2d.draw_text("K", logo_r, TextKind::H2, p.white, AlignH::Center, true);
    d2d.draw_text(
        "Kestrel",
        FRect::new(56.0, 14.0, 62.0, 20.0),
        TextKind::CardTitle,
        p.text,
        AlignH::Left,
        false,
    );
    d2d.draw_pill(114.0, 14.0, "MAX", p.brand, p.brand_tint, None);

    let dot_col = match st.state.as_str() {
        "connected" => p.green,
        "connecting" => p.amber,
        "error" => p.red,
        _ => p.text_muted,
    };
    d2d.draw_circle_dot(60.0, 41.0, 3.5, dot_col);
    let ver_str = if st.version.is_empty() { "v4.2.18" } else { &st.version };
    d2d.draw_text(
        ver_str,
        FRect::new(69.0, 33.0, 110.0, 18.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        false,
    );

    d2d.draw_line(14.0, 62.0, side_w - 14.0, 62.0, 1.0, p.border_soft);

    // Nav items with Direct2D vector icons
    let navs = [
        (Tab::Overview, "控制台", NavIcon::Dashboard),
        (Tab::Nodes, "节点矩阵", NavIcon::Nodes),
        (Tab::Routes, "流量与分流", NavIcon::Routes),
        (Tab::Settings, "系统设置", NavIcon::Settings),
    ];
    for (idx, (tab, label, icon)) in navs.iter().enumerate() {
        let ny = 76.0 + (idx as f32) * 42.0;
        let nr = FRect::new(12.0, ny, side_w - 24.0, 36.0);
        let active = ui.tab == *tab;
        let hov = ui.is_hovered(nr);
        if active {
            d2d.fill_rounded(nr, 9.0, p.brand_tint);
            d2d.fill_rounded(FRect::new(nr.x + 3.0, nr.y + 8.0, 3.2, 20.0), 1.6, p.brand);
        } else if hov {
            d2d.fill_rounded(nr, 9.0, p.surface_hover);
        }
        let tc = if active { p.brand } else { p.text_sub };
        d2d.draw_nav_icon(*icon, nr.x + 19.0, nr.y + nr.h * 0.5, tc);
        d2d.draw_text(
            label,
            FRect::new(nr.x + 34.0, nr.y, nr.w - 40.0, nr.h),
            if active { TextKind::BodyBold } else { TextKind::Body },
            tc,
            AlignH::Left,
            true,
        );
        ui.add_hit(nr, Action::SwitchTab(*tab));
    }

    // Sidebar Bottom: Compact Live Status Dock ( Pure White Studio )
    let status_dock = FRect::new(12.0, dip_h - 114.0, side_w - 24.0, 100.0);
    d2d.fill_rounded(status_dock, 11.0, p.surface);
    d2d.stroke_rounded(status_dock, 11.0, 1.0, p.border);

    let active_res_name = if st.chain_proxy.enabled && !st.active_residential.is_empty() {
        st.residential_nodes
            .iter()
            .find(|r| r.id == st.active_residential)
            .map(|r| r.name.as_str())
    } else {
        None
    };
    let dock_node = if st.state == "connected" && !st.node_name.is_empty() {
        if let Some(rn) = active_res_name {
            format!("{} → {}", st.node_name, rn)
        } else {
            format!("已连接 · {}", st.node_name)
        }
    } else if st.state == "connecting" {
        "正在握手连接...".to_string()
    } else if !st.node_name.is_empty() {
        format!("已选 · {}", st.node_name)
    } else {
        "待机中 · 未选节点".to_string()
    };
    d2d.draw_circle_dot(status_dock.x + 13.0, status_dock.y + 19.0, 3.8, dot_col);
    d2d.draw_text(
        &dock_node,
        FRect::new(status_dock.x + 22.0, status_dock.y + 9.0, status_dock.w - 30.0, 20.0),
        TextKind::SmallBold,
        p.text,
        AlignH::Left,
        true,
    );

    let spd_txt = format!("↓ {}/s · ↑ {}/s", fmt_bytes(st.down_bps), fmt_bytes(st.up_bps));
    d2d.draw_text(
        &spd_txt,
        FRect::new(status_dock.x + 12.0, status_dock.y + 32.0, status_dock.w - 24.0, 18.0),
        TextKind::Mono,
        p.text_sub,
        AlignH::Left,
        true,
    );

    d2d.draw_line(
        status_dock.x + 10.0,
        status_dock.y + 56.0,
        status_dock.x + status_dock.w - 10.0,
        status_dock.y + 56.0,
        1.0,
        p.border_soft,
    );

    let svc_box = FRect::new(status_dock.x + 2.0, status_dock.y + 58.0, status_dock.w - 4.0, 40.0);
    if ui.is_hovered(svc_box) {
        d2d.fill_rounded(
            FRect::new(svc_box.x + 3.0, svc_box.y + 3.0, svc_box.w - 6.0, svc_box.h - 6.0),
            7.0,
            p.surface_hover,
        );
    }
    d2d.draw_text(
        "TUN 服务",
        FRect::new(svc_box.x + 10.0, svc_box.y, 68.0, svc_box.h),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let tun = st.tun.as_ref();
    let svc_state = tun.map(|t| t.service_state.as_str()).unwrap_or("not_installed");
    let tun_active = tun.map(|t| t.tun_active).unwrap_or(false);
    let (stag, sfg, sbg) = if svc_state == "running" {
        if tun_active {
            ("运行中", p.green, p.green_tint)
        } else {
            ("就绪", p.green, p.green_tint)
        }
    } else if svc_state == "stopped" || svc_state == "start_pending" {
        ("未启动", p.amber, p.amber_tint)
    } else {
        ("未安装", p.text_muted, p.surface_sub)
    };
    d2d.draw_pill(svc_box.x + svc_box.w - 66.0, svc_box.y + 9.0, stag, sfg, sbg, None);
    ui.add_hit(svc_box, Action::SwitchTab(Tab::Settings));

    // Main Content Area
    let cx = side_w + 22.0;
    let cw = (dip_w - side_w - 44.0).max(400.0);

    match ui.tab {
        Tab::Overview => {
            ui.max_scroll = 0.0;
            ui.scroll_y = 0.0;
            render_overview(d2d, ui, cx, cw, dip_h, st, up_hist, down_hist);
        }
        Tab::Nodes => {
            render_nodes(d2d, ui, cx, cw, dip_h, st, lat_map, res_lat_map, res_check_map);
        }
        Tab::Routes => {
            render_routes(d2d, ui, cx, cw, dip_h, st);
        }
        Tab::Settings => {
            render_settings(d2d, ui, cx, cw, dip_h, st);
        }
    }

    // Top Guard lock / warning banner (rendered over top header right area, never overlaps bottom toast)
    if let Some(gs) = &st.guard_session {
        if gs.active && (gs.ui_locked || !gs.warning.is_empty()) {
            let has_warn = !gs.warning.is_empty();
            let banner = FRect::new(cx + 150.0, 12.0, (cw - 150.0).max(260.0), 30.0);
            let (fg, bg) = if has_warn {
                (p.red, p.red_tint)
            } else {
                (p.amber, p.amber_tint)
            };
            d2d.fill_rounded(banner, 8.0, bg);
            d2d.stroke_rounded(banner, 8.0, 1.0, fg);
            let lbl = if has_warn {
                gs.warning.clone()
            } else {
                let base = if gs.ui_lock_label.is_empty() {
                    "Claude Guard 守护中"
                } else {
                    gs.ui_lock_label.as_str()
                };
                format!("{} · 已锁定节点 / Global / TUN", base)
            };
            d2d.draw_text(
                &lbl,
                FRect::new(banner.x + 12.0, banner.y, banner.w - 24.0, banner.h),
                TextKind::SmallBold,
                fg,
                AlignH::Left,
                true,
            );
        }
    }

    if let Some(modal_id) = ui.res_check_modal.clone() {
        ui.hits.clear();
        render_res_check_modal(d2d, ui, dip_w, dip_h, st, res_check_map, &modal_id);
    }

    // Toast overlay
    if let Some((msg, is_err)) = toast {
        let (tw, _) = d2d.measure_text(msg, TextKind::BodyBold, 440.0);
        let box_w = (tw + 32.0).clamp(160.0, 480.0);
        let tr = FRect::new(dip_w - box_w - 22.0, dip_h - 52.0, box_w, 34.0);
        let fg = if *is_err { p.red } else { p.green };
        d2d.fill_rounded(FRect::new(tr.x, tr.y + 2.0, tr.w, tr.h), 9.0, p.shadow);
        d2d.fill_rounded(tr, 9.0, p.surface);
        d2d.stroke_rounded(tr, 9.0, 1.35, fg);
        d2d.draw_text(msg, tr, TextKind::BodyBold, fg, AlignH::Center, true);
    }

    d2d.end();
}

fn render_res_check_modal(
    d2d: &mut D2DRenderer,
    ui: &mut UIState,
    dip_w: f32,
    dip_h: f32,
    st: &StatusSnapshot,
    res_check_map: &HashMap<String, ResidentialCheckResult>,
    modal_id: &str,
) {
    use windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F;
    let p = ui.palette;

    let backdrop = FRect::new(0.0, 0.0, dip_w, dip_h);
    d2d.fill_rect(
        backdrop,
        D2D1_COLOR_F {
            r: 0.06,
            g: 0.09,
            b: 0.16,
            a: 0.36,
        },
    );
    ui.add_hit(backdrop, Action::CloseResCheckModal);

    let mw = (dip_w - 64.0).clamp(560.0, 740.0);
    let mh = (dip_h - 48.0).clamp(440.0, 540.0);
    let mx = (dip_w - mw) * 0.5;
    let my = (dip_h - mh) * 0.5;
    let modal_r = FRect::new(mx, my, mw, mh);

    d2d.fill_rounded(FRect::new(mx, my + 4.0, mw, mh), 14.0, p.shadow);
    d2d.fill_rounded(modal_r, 14.0, p.surface);
    d2d.stroke_rounded(modal_r, 14.0, 1.0, p.border_hi);
    ui.add_hit(modal_r, Action::Noop);

    let res_node = st.residential_nodes.iter().find(|r| r.id == modal_id);
    let node_title = res_node
        .map(|r| {
            if r.name.is_empty() {
                format!("{}:{}", r.host, r.port)
            } else {
                format!("{} ({}://{}:{})", r.name, r.protocol, r.host, r.port)
            }
        })
        .unwrap_or_else(|| modal_id.to_string());

    // Header
    d2d.draw_text(
        "家宽 IP 深度体检报告",
        FRect::new(mx + 20.0, my + 14.0, 260.0, 24.0),
        TextKind::H2,
        p.text,
        AlignH::Left,
        false,
    );
    d2d.draw_text(
        &node_title,
        FRect::new(mx + 20.0, my + 38.0, mw - 120.0, 18.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let close_top = FRect::new(mx + mw - 76.0, my + 16.0, 56.0, 26.0);
    ui.draw_btn(d2d, close_top, "关闭", false, false, Action::CloseResCheckModal);
    d2d.draw_line(mx + 16.0, my + 62.0, mx + mw - 16.0, my + 62.0, 1.0, p.border_soft);

    let chk = res_check_map.get(modal_id);
    match chk {
        None => {
            d2d.draw_text(
                "暂无体检数据，请点击下方「开始体检」",
                FRect::new(mx + 24.0, my + 180.0, mw - 48.0, 24.0),
                TextKind::Body,
                p.text_sub,
                AlignH::Center,
                true,
            );
            let b_go = FRect::new(mx + mw * 0.5 - 50.0, my + 224.0, 100.0, 30.0);
            ui.draw_btn(d2d, b_go, "开始体检", true, false, Action::CheckResidential(modal_id.to_string()));
        }
        Some(c) if c.checking => {
            d2d.draw_text(
                "正在经 Kestrel 隧道并发请求 5 大 IP 情报库...",
                FRect::new(mx + 24.0, my + 168.0, mw - 48.0, 26.0),
                TextKind::CardTitle,
                p.brand,
                AlignH::Center,
                true,
            );
            d2d.draw_text(
                "Scamalytics  ·  ip-api  ·  ipquery  ·  proxycheck  ·  ipinfo",
                FRect::new(mx + 24.0, my + 202.0, mw - 48.0, 22.0),
                TextKind::Mono,
                p.text_sub,
                AlignH::Center,
                true,
            );
            d2d.draw_text(
                "将同时检测实时出口 IP、ISP/机房/代理归属、rDNS 住宅特征、共享设备与黑名单",
                FRect::new(mx + 24.0, my + 234.0, mw - 48.0, 20.0),
                TextKind::Small,
                p.text_muted,
                AlignH::Center,
                true,
            );
            let b_can = FRect::new(mx + mw - 104.0, my + mh - 42.0, 84.0, 28.0);
            ui.draw_btn(d2d, b_can, "后台运行", false, false, Action::CloseResCheckModal);
        }
        Some(c) if !c.ok => {
            d2d.draw_text(
                "体检失败",
                FRect::new(mx + 24.0, my + 150.0, mw - 48.0, 24.0),
                TextKind::CardTitle,
                p.red,
                AlignH::Center,
                true,
            );
            d2d.draw_text(
                if c.error.is_empty() { "未知错误" } else { &c.error },
                FRect::new(mx + 32.0, my + 186.0, mw - 64.0, 48.0),
                TextKind::Body,
                p.text_sub,
                AlignH::Center,
                true,
            );
            let b_retry = FRect::new(mx + mw * 0.5 - 96.0, my + 248.0, 90.0, 28.0);
            ui.draw_btn(d2d, b_retry, "重试体检", true, false, Action::CheckResidential(modal_id.to_string()));
            let b_cls = FRect::new(mx + mw * 0.5 + 6.0, my + 248.0, 90.0, 28.0);
            ui.draw_btn(d2d, b_cls, "关闭", false, false, Action::CloseResCheckModal);
        }
        Some(c) => {
            let disp_score = if c.composite_score >= 0 { c.composite_score } else { c.fraud_score.max(0) };
            let (sc_fg, sc_bg) = if c.hosting || disp_score > 50 || c.public_proxy == "Yes" {
                (p.red, p.red_tint)
            } else if c.proxy || c.vpn || c.tor || disp_score > 15 {
                (p.amber, p.amber_tint)
            } else {
                (p.green, p.green_tint)
            };

            // 1. Hero Score Banner
            let hero = FRect::new(mx + 18.0, my + 72.0, mw - 36.0, 74.0);
            d2d.fill_rounded(hero, 10.0, p.surface_sub);
            d2d.stroke_rounded(hero, 10.0, 1.0, p.border);

            let sc_box = FRect::new(hero.x + 12.0, hero.y + 10.0, 78.0, 54.0);
            d2d.fill_rounded(sc_box, 9.0, sc_bg);
            let sc_lbl = if c.composite_score >= 0 {
                format!("{}", c.composite_score)
            } else if c.fraud_score >= 0 {
                format!("{}", c.fraud_score)
            } else {
                "--".to_string()
            };
            d2d.draw_text(&sc_lbl, FRect::new(sc_box.x, sc_box.y + 4.0, sc_box.w, 30.0), TextKind::H1, sc_fg, AlignH::Center, true);
            d2d.draw_text("综合风险分", FRect::new(sc_box.x, sc_box.y + 34.0, sc_box.w, 16.0), TextKind::Small, sc_fg, AlignH::Center, true);

            let v_str = if !c.verdict.is_empty() {
                c.verdict.as_str()
            } else if !c.ip_type.is_empty() {
                c.ip_type.as_str()
            } else {
                "体检完成"
            };
            d2d.draw_text(v_str, FRect::new(hero.x + 102.0, hero.y + 10.0, 220.0, 22.0), TextKind::CardTitle, sc_fg, AlignH::Left, true);

            // Risk progress bar (0..100)
            let bar_x = hero.x + 102.0;
            let bar_y = hero.y + 38.0;
            let bar_w = 180.0_f32;
            d2d.fill_rounded(FRect::new(bar_x, bar_y, bar_w, 6.0), 3.0, p.border);
            let fill_ratio = (disp_score as f32 / 100.0).clamp(0.05, 1.0);
            d2d.fill_rounded(FRect::new(bar_x, bar_y, bar_w * fill_ratio, 6.0), 3.0, sc_fg);
            d2d.draw_text(
                &format!("0 (极净) ── {} / 100 ── 100 (高危)", disp_score),
                FRect::new(bar_x, bar_y + 9.0, 220.0, 16.0),
                TextKind::Small,
                p.text_muted,
                AlignH::Left,
                true,
            );

            // Right side of Hero: Exit IP, RTT, Consensus, Geo consistency
            let rx = hero.x + 318.0;
            let rw = (hero.x + hero.w - rx - 12.0).max(160.0);
            d2d.draw_text(
                &format!("出口 IP: {}   ({} ms)", c.exit_ip, c.rtt_ms),
                FRect::new(rx, hero.y + 11.0, rw, 20.0),
                TextKind::MonoBold,
                p.text,
                AlignH::Right,
                true,
            );
            let geo_lbl = if c.geo_consistent {
                format!("原生一致 ({})", if c.geo_countries.is_empty() { &c.country_code } else { &c.geo_countries[0] })
            } else {
                format!("存在漂移 ({})", c.geo_countries.join("/"))
            };
            d2d.draw_text(
                &format!("多源共识: {}/{} 源纯净 · 地理: {}", c.clean_source_count, c.total_risk_sources, geo_lbl),
                FRect::new(rx, hero.y + 34.0, rw, 18.0),
                TextKind::Small,
                p.text_sub,
                AlignH::Right,
                true,
            );
            d2d.draw_text(
                &format!("检测时间: {}", if c.checked_at.is_empty() { "-" } else { &c.checked_at }),
                FRect::new(rx, hero.y + 52.0, rw, 16.0),
                TextKind::Small,
                p.text_muted,
                AlignH::Right,
                true,
            );

            // 2. Two-column Info Cards
            let col_gap = 12.0_f32;
            let col_w = (mw - 36.0 - col_gap) * 0.5;
            let card_y = hero.y + hero.h + 10.0;
            let card_h = 112.0_f32;

            // Left Card: Geo, ISP, ASN, rDNS
            let lc = FRect::new(mx + 18.0, card_y, col_w, card_h);
            d2d.fill_rounded(lc, 10.0, p.surface);
            d2d.stroke_rounded(lc, 10.0, 1.0, p.border);
            d2d.draw_text("归属与网络画像", FRect::new(lc.x + 12.0, lc.y + 8.0, 160.0, 18.0), TextKind::SmallBold, p.text, AlignH::Left, false);
            if !c.rdns_type.is_empty() {
                let (rfg, rbg) = if c.rdns_type == "住宅 rDNS" {
                    (p.green, p.green_tint)
                } else if c.rdns_type == "静态/机房 rDNS" {
                    (p.red, p.red_tint)
                } else {
                    (p.text_sub, p.surface_sub)
                };
                let (rw2, _) = d2d.measure_text(&c.rdns_type, TextKind::SmallBold, 110.0);
                d2d.draw_pill(lc.x + lc.w - rw2 - 28.0, lc.y + 6.0, &c.rdns_type, rfg, rbg, None);
            }
            let loc_line = format!(
                "地区: {} / {} / {} ({})",
                if c.country_code.is_empty() { "-" } else { &c.country_code },
                if c.region.is_empty() { "-" } else { &c.region },
                if c.city.is_empty() { "-" } else { &c.city },
                if c.timezone.is_empty() { "-" } else { &c.timezone }
            );
            let isp_line = format!(
                "运营商: {} · 组织: {}",
                if c.isp.is_empty() { "-" } else { &c.isp },
                if c.org.is_empty() { "-" } else { &c.org }
            );
            let asn_line = if c.ip_range.is_empty() {
                format!("ASN: {}", if c.as_info.is_empty() { "-" } else { &c.as_info })
            } else {
                format!("ASN: {} · 网段 {}", if c.as_info.is_empty() { "-" } else { &c.as_info }, c.ip_range)
            };
            let rdns_line = format!("rDNS: {}", if c.hostname.is_empty() { "(无)" } else { &c.hostname });
            d2d.draw_text(&loc_line, FRect::new(lc.x + 12.0, lc.y + 30.0, lc.w - 24.0, 18.0), TextKind::Small, p.text_sub, AlignH::Left, true);
            d2d.draw_text(&isp_line, FRect::new(lc.x + 12.0, lc.y + 49.0, lc.w - 24.0, 18.0), TextKind::Small, p.text_sub, AlignH::Left, true);
            d2d.draw_text(&asn_line, FRect::new(lc.x + 12.0, lc.y + 68.0, lc.w - 24.0, 18.0), TextKind::Small, p.text_sub, AlignH::Left, true);
            d2d.draw_text(&rdns_line, FRect::new(lc.x + 12.0, lc.y + 87.0, lc.w - 24.0, 18.0), TextKind::Mono, p.text, AlignH::Left, true);

            // Right Card: Risk Flags, Shared Devices, Blacklists
            let rc = FRect::new(lc.x + col_w + col_gap, card_y, col_w, card_h);
            d2d.fill_rounded(rc, 10.0, p.surface);
            d2d.stroke_rounded(rc, 10.0, 1.0, p.border);
            d2d.draw_text("风险因子与黑名单", FRect::new(rc.x + 12.0, rc.y + 8.0, 180.0, 18.0), TextKind::SmallBold, p.text, AlignH::Left, false);

            let flags = [
                ("机房", c.hosting, true),
                ("代理", c.proxy, true),
                ("VPN", c.vpn, true),
                ("Tor", c.tor, true),
                ("移动", c.mobile, false),
                ("漂移", !c.geo_consistent, true),
            ];
            let mut fx = rc.x + 12.0;
            let fy = rc.y + 32.0;
            for (lbl, active, bad_if_true) in flags {
                let txt = if active { format!("{}:是", lbl) } else { format!("{}:否", lbl) };
                let (fg, bg) = if active {
                    if bad_if_true { (p.red, p.red_tint) } else { (p.brand, p.brand_tint) }
                } else {
                    (p.green, p.green_tint)
                };
                let (fw, _) = d2d.measure_text(&txt, TextKind::SmallBold, 70.0);
                let pw = fw + 12.0;
                if fx + pw <= rc.x + rc.w - 10.0 {
                    d2d.draw_pill(fx, fy, &txt, fg, bg, None);
                    fx += pw + 5.0;
                }
            }

            let dev_txt = if c.shared_devices_ip >= 0 {
                format!("共享设备 (proxycheck): 同 IP {} 台 · 同 C 段 {} 台", c.shared_devices_ip, c.shared_devices_subnet.max(0))
            } else {
                "共享设备: 暂无数据".to_string()
            };
            d2d.draw_text(&dev_txt, FRect::new(rc.x + 12.0, rc.y + 64.0, rc.w - 24.0, 18.0), TextKind::Small, p.text_sub, AlignH::Left, true);

            let (bl_txt, bl_col) = if c.blacklists_checked == 0 {
                ("黑名单库: 未获取到结果".to_string(), p.text_muted)
            } else if c.blacklists_hit.is_empty() {
                (format!("黑名单库: {}/{} 全部通过 (0 命中)", c.blacklists_checked, c.blacklists_checked), p.green)
            } else {
                (format!("黑名单命中 ({}/{}): {}", c.blacklists_hit.len(), c.blacklists_checked, c.blacklists_hit.join(", ")), p.red)
            };
            d2d.draw_text(&bl_txt, FRect::new(rc.x + 12.0, rc.y + 85.0, rc.w - 24.0, 18.0), TextKind::SmallBold, bl_col, AlignH::Left, true);

            // 3. 5-API Parallel Breakdown Table
            let tbl_y = card_y + card_h + 10.0;
            let tbl_h = (my + mh - 50.0 - tbl_y).max(130.0);
            let tbl = FRect::new(mx + 18.0, tbl_y, mw - 36.0, tbl_h);
            d2d.fill_rounded(tbl, 10.0, p.surface);
            d2d.stroke_rounded(tbl, 10.0, 1.0, p.border);

            let th = FRect::new(tbl.x + 8.0, tbl.y + 6.0, tbl.w - 16.0, 22.0);
            d2d.fill_rounded(th, 6.0, p.surface_sub);
            d2d.draw_text("情报源", FRect::new(th.x + 8.0, th.y, 90.0, 22.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
            d2d.draw_text("耗时", FRect::new(th.x + 100.0, th.y, 58.0, 22.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
            d2d.draw_text("风险分", FRect::new(th.x + 166.0, th.y, 56.0, 22.0), TextKind::SmallBold, p.text_sub, AlignH::Center, true);
            d2d.draw_text("判定", FRect::new(th.x + 228.0, th.y, 68.0, 22.0), TextKind::SmallBold, p.text_sub, AlignH::Center, true);
            d2d.draw_text("详情摘要", FRect::new(th.x + 304.0, th.y, th.w - 312.0, 22.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);

            let row_h = 24.0_f32;
            for (idx, src) in c.sources.iter().take(5).enumerate() {
                let ry = tbl.y + 32.0 + (idx as f32) * row_h;
                if ry + row_h > tbl.y + tbl.h - 4.0 {
                    break;
                }
                if idx % 2 == 1 {
                    d2d.fill_rounded(FRect::new(tbl.x + 8.0, ry, tbl.w - 16.0, row_h), 5.0, p.surface_sub);
                }
                d2d.draw_text(&src.source, FRect::new(th.x + 8.0, ry, 90.0, row_h), TextKind::BodyBold, p.text, AlignH::Left, true);
                let lat_s = if src.latency_ms > 0 { format!("{} ms", src.latency_ms) } else { "-".to_string() };
                d2d.draw_text(&lat_s, FRect::new(th.x + 100.0, ry, 58.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);

                let sc_s = if !src.ok {
                    "-".to_string()
                } else if src.risk_score >= 0 {
                    format!("{}", src.risk_score)
                } else {
                    "N/A".to_string()
                };
                d2d.draw_text(&sc_s, FRect::new(th.x + 166.0, ry, 56.0, row_h), TextKind::MonoBold, p.text, AlignH::Center, true);

                let is_bad = src.is_hosting.unwrap_or(false)
                    || src.is_proxy.unwrap_or(false)
                    || src.is_vpn.unwrap_or(false)
                    || src.is_tor.unwrap_or(false)
                    || src.risk_score > 50;
                let (st_txt, st_col) = if !src.ok {
                    ("失败", p.red)
                } else if is_bad {
                    ("高危", p.red)
                } else if src.risk_score > 15 {
                    ("注意", p.amber)
                } else {
                    ("纯净", p.green)
                };
                d2d.draw_text(st_txt, FRect::new(th.x + 228.0, ry, 68.0, row_h), TextKind::SmallBold, st_col, AlignH::Center, true);

                let sum_txt = if src.ok {
                    if src.summary.is_empty() {
                        format!("{} / {}", src.country_code, src.isp)
                    } else {
                        src.summary.clone()
                    }
                } else {
                    src.error.clone()
                };
                d2d.draw_text(&sum_txt, FRect::new(th.x + 304.0, ry, th.w - 312.0, row_h), TextKind::Small, p.text_sub, AlignH::Left, true);
            }

            // 4. Footer
            let fy_foot = my + mh - 40.0;
            d2d.draw_text(
                "以上 5 个 API 均经当前 Kestrel 安全隧道并发查询，不消耗家宽流量",
                FRect::new(mx + 20.0, fy_foot, mw - 290.0, 26.0),
                TextKind::Small,
                p.text_muted,
                AlignH::Left,
                true,
            );
            let b_cls = FRect::new(mx + mw - 76.0, fy_foot, 58.0, 26.0);
            ui.draw_btn(d2d, b_cls, "关闭", false, false, Action::CloseResCheckModal);

            let b_re = FRect::new(b_cls.x - 86.0, fy_foot, 78.0, 26.0);
            ui.draw_btn(d2d, b_re, "重新体检", true, false, Action::CheckResidential(modal_id.to_string()));

            let b_cp = FRect::new(b_re.x - 86.0, fy_foot, 78.0, 26.0);
            ui.draw_btn(d2d, b_cp, "复制报告", false, false, Action::CopyResCheckReport(modal_id.to_string()));
        }
    }
}

fn draw_segmented_left_to_right(
    d2d: &mut D2DRenderer,
    ui: &mut UIState,
    x: f32,
    y: f32,
    items: &[(&'static str, &'static str, Action)],
    current: &str,
) -> f32 {
    let p = ui.palette;
    let pad = 3.0_f32;
    let mut widths = Vec::with_capacity(items.len());
    let mut total_w = pad * 2.0;
    for (_, label, _) in items {
        let (tw, _) = d2d.measure_text(label, TextKind::SmallBold, 140.0);
        let bw = tw + 16.0;
        widths.push(bw);
        total_w += bw + 2.0;
    }
    total_w -= 2.0;

    let bar_r = FRect::new(x, y, total_w, 28.0);
    d2d.fill_rounded(bar_r, 8.0, p.surface_sub);
    d2d.stroke_rounded(bar_r, 8.0, 1.0, p.border);

    let mut cur_x = x + pad;
    for (i, (val, label, act)) in items.iter().enumerate() {
        let bw = widths[i];
        let br = FRect::new(cur_x, y + pad, bw, 22.0);
        let active = *val == current;
        let hov = ui.is_hovered(br);
        if active {
            d2d.fill_rounded(br, 6.0, p.brand);
        } else if hov {
            d2d.fill_rounded(br, 6.0, p.surface_hover);
        }
        d2d.draw_text(
            label,
            br,
            TextKind::SmallBold,
            if active { p.white } else { p.text_sub },
            AlignH::Center,
            true,
        );
        ui.add_hit(br, act.clone());
        cur_x += bw + 2.0;
    }
    total_w
}

fn render_overview(
    d2d: &mut D2DRenderer,
    ui: &mut UIState,
    cx: f32,
    cw: f32,
    dip_h: f32,
    st: &StatusSnapshot,
    up_hist: &VecDeque<f32>,
    down_hist: &VecDeque<f32>,
) {
    let p = ui.palette;
    // Header
    d2d.draw_text("控制台", FRect::new(cx, 16.0, 200.0, 26.0), TextKind::H1, p.text, AlignH::Left, false);
    d2d.draw_text(
        "Kestrel-RTC 双栈加密核心 · Pure White Studio",
        FRect::new(cx, 44.0, 380.0, 18.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        false,
    );

    let ping_r = FRect::new(cx + cw - 76.0, 22.0, 76.0, 28.0);
    ui.draw_btn(d2d, ping_r, "立即测速", false, false, Action::PingNow);

    let copy_term_r = FRect::new(ping_r.x - 102.0, 22.0, 94.0, 28.0);
    ui.draw_btn(d2d, copy_term_r, "复制终端代理", false, false, Action::CopyTerminalProxy);

    let s5 = if st.socks_addr.is_empty() { ":10808".to_string() } else { st.socks_addr.replace("127.0.0.1", "") };
    let hp = if st.http_addr.is_empty() { ":10809".to_string() } else { st.http_addr.replace("127.0.0.1", "") };
    let port_txt = format!("SOCKS5 {} | HTTP {}", s5, hp);
    let (pw, _) = d2d.measure_text(&port_txt, TextKind::SmallBold, 260.0);
    d2d.draw_pill(copy_term_r.x - pw - 26.0, 25.0, &port_txt, p.text_sub, p.surface_sub, Some(p.border));

    // Hero Card
    let hero_r = FRect::new(cx, 72.0, cw, 88.0);
    let hero_accent = if st.state == "connected" { Some(p.green) } else { None };
    d2d.draw_card_accent(hero_r, &p, hero_accent);

    let pwr_cx = hero_r.x + 48.0;
    let pwr_cy = hero_r.y + 44.0;
    let pwr_hit = FRect::new(pwr_cx - 30.0, pwr_cy - 30.0, 60.0, 60.0);
    d2d.draw_power_button(pwr_cx, pwr_cy, &st.state, ui.is_hovered(pwr_hit), &p);
    ui.add_hit(pwr_hit, Action::ToggleConnect);

    let st_label = match st.state.as_str() {
        "connected" => "安全隧道已连接",
        "connecting" => "正在建立安全隧道...",
        "error" => "连接异常",
        _ => "待机中",
    };
    d2d.draw_text(
        st_label,
        FRect::new(hero_r.x + 92.0, hero_r.y + 16.0, 220.0, 24.0),
        TextKind::H2,
        p.text,
        AlignH::Left,
        false,
    );

    // Right controls on Hero (dynamically measured, zero overlap)
    let ipv6_w = 72.0_f32;
    let ipv6_r = FRect::new(hero_r.x + hero_r.w - ipv6_w - 14.0, hero_r.y + 30.0, ipv6_w, 28.0);
    ui.draw_btn(
        d2d,
        ipv6_r,
        if st.enable_ipv6 { "IPv6: 开" } else { "IPv6: 关" },
        false,
        false,
        Action::ToggleIPv6,
    );

    let norm_t = if st.transport_pref == "tcp" || st.transport_pref == "tcp_first" { "tcp" } else { "rtc" };
    let trans_w = d2d.measure_segmented_width(&["UDP", "TCP"]);
    let trans_x = ipv6_r.x - trans_w - 8.0;
    draw_segmented_left_to_right(
        d2d,
        ui,
        trans_x,
        hero_r.y + 30.0,
        &[
            ("rtc", "UDP", Action::SetTransport("rtc")),
            ("tcp", "TCP", Action::SetTransport("tcp")),
        ],
        norm_t,
    );

    let route_w = d2d.measure_segmented_width(&["智能分流", "全局代理", "仅端口"]);
    let route_x = trans_x - route_w - 8.0;
    draw_segmented_left_to_right(
        d2d,
        ui,
        route_x,
        hero_r.y + 30.0,
        &[
            ("rule", "智能分流", Action::SetRoute("rule")),
            ("global", "全局代理", Action::SetRoute("global")),
            ("core", "仅端口", Action::SetRoute("core")),
        ],
        &st.route_mode,
    );

    if st.state == "error" && !st.last_err.is_empty() {
        let err_max_w = (route_x - (hero_r.x + 190.0) - 16.0).max(120.0);
        d2d.draw_text(
            &st.last_err,
            FRect::new(hero_r.x + 190.0, hero_r.y + 18.0, err_max_w, 20.0),
            TextKind::Small,
            p.red,
            AlignH::Left,
            true,
        );
    } else if !st.sni.is_empty() || (st.state == "connected" && st.verify_mode == "spki") {
        let (st_w, _) = d2d.measure_text(st_label, TextKind::H2, 220.0);
        let sni_x = hero_r.x + 92.0 + st_w + 10.0;
        let avail = route_x - sni_x - 10.0;
        let can_rotate = st.state == "connected" && st.verify_mode == "spki";
        let rotate_lbl = if st.sni_rotating { "切换中..." } else { "换SNI" };
        let (rw, _) = d2d.measure_text(rotate_lbl, TextKind::SmallBold, 90.0);
        let rotate_w = (rw + 16.0).max(52.0);
        let mut pill_drawn_end = sni_x;

        if !st.sni.is_empty() {
            let (fg, bg, brd) = if st.sni_rtt_ms <= 0 {
                (p.text_sub, p.surface_sub, Some(p.border))
            } else if st.sni_rtt_ms <= 20 {
                (p.green, p.green_tint, None)
            } else if st.sni_rtt_ms <= 50 {
                (p.amber, p.amber_tint, None)
            } else {
                (p.red, p.red_tint, None)
            };
            let full_lbl = if st.sni_rtt_ms > 0 {
                format!("SNI {} ({}ms)", st.sni, st.sni_rtt_ms)
            } else {
                format!("SNI {}", st.sni)
            };
            let reserve = if can_rotate { rotate_w + 6.0 } else { 0.0 };
            let (fw, _) = d2d.measure_text(&full_lbl, TextKind::SmallBold, 260.0);
            if fw + 18.0 + reserve <= avail {
                d2d.draw_pill(sni_x, hero_r.y + 17.0, &full_lbl, fg, bg, brd);
                pill_drawn_end = sni_x + fw + 18.0 + 6.0;
            } else if st.sni_rtt_ms > 0 {
                let short_lbl = format!("SNI {}ms", st.sni_rtt_ms);
                let (sw, _) = d2d.measure_text(&short_lbl, TextKind::SmallBold, 120.0);
                if sw + 18.0 + reserve <= avail {
                    d2d.draw_pill(sni_x, hero_r.y + 17.0, &short_lbl, fg, bg, brd);
                    pill_drawn_end = sni_x + sw + 18.0 + 6.0;
                }
            }
        }
        if can_rotate && pill_drawn_end + rotate_w <= route_x - 8.0 {
            ui.draw_btn(
                d2d,
                FRect::new(pill_drawn_end, hero_r.y + 17.0, rotate_w, 22.0),
                rotate_lbl,
                false,
                false,
                Action::RotateSNI,
            );
        }
    }

    // Inline Quick Node Switcher in Hero Card
    let meta_max_w = (route_x - (hero_r.x + 92.0) - 16.0).max(160.0);
    if !st.nodes.is_empty() {
        let btn_prev = FRect::new(hero_r.x + 92.0, hero_r.y + 48.0, 22.0, 22.0);
        let btn_next = FRect::new(btn_prev.x + 26.0, hero_r.y + 48.0, 22.0, 22.0);
        ui.draw_btn(d2d, btn_prev, "<", false, false, Action::SwitchPrevNode);
        ui.draw_btn(d2d, btn_next, ">", false, false, Action::SwitchNextNode);

        let eng = if st.active_transport.is_empty() { &st.transport_pref } else { &st.active_transport };
        let node_lbl = if !st.node_name.is_empty() {
            format!("{} ({}:{}) · {}", st.node_name, st.node_host, st.node_port, eng.to_uppercase())
        } else {
            format!("已加载 {} 个节点 · 点击切换", st.nodes.len())
        };
        let pill_r = FRect::new(btn_next.x + 28.0, hero_r.y + 48.0, (meta_max_w - 58.0).max(80.0), 22.0);
        d2d.draw_text(&node_lbl, pill_r, TextKind::Small, p.text_sub, AlignH::Left, true);
        ui.add_hit(pill_r, Action::SwitchTab(Tab::Nodes));
    } else {
        let meta = if !st.last_err.is_empty() {
            st.last_err.clone()
        } else {
            "请先在「节点矩阵」导入或选择一个节点".to_string()
        };
        d2d.draw_text(
            &meta,
            FRect::new(hero_r.x + 92.0, hero_r.y + 48.0, meta_max_w, 22.0),
            TextKind::Small,
            p.text_sub,
            AlignH::Left,
            true,
        );
    }

    // Bottom 2 Columns
    let col_gap = 14.0_f32;
    let col_w = (cw - col_gap) * 0.5;
    let card_y = 174.0_f32;
    let card_h = (dip_h - card_y - 18.0).max(360.0);

    // Left: TUN Control Center (compact & rich, zero dead space)
    let tun_card = FRect::new(cx, card_y, col_w, card_h);
    let tun = st.tun.as_ref();
    let svc_state = tun.map(|t| t.service_state.as_str()).unwrap_or("not_installed");
    let tun_active = tun.map(|t| t.tun_active).unwrap_or(false);
    d2d.draw_card_accent(tun_card, &p, if tun_active { Some(p.green) } else { None });

    d2d.draw_text(
        "TUN 全局虚拟网卡",
        FRect::new(tun_card.x + 16.0, tun_card.y + 14.0, 145.0, 22.0),
        TextKind::CardTitle,
        p.text,
        AlignH::Left,
        false,
    );
    let (tb_txt, tb_fg, tb_bg) = if tun_active {
        ("Wintun 已接管", p.green, p.green_tint)
    } else if st.tun_enabled {
        (if st.state == "connected" { "等待拉起" } else { "待连接激活" }, p.amber, p.amber_tint)
    } else {
        ("未开启", p.text_muted, p.surface_sub)
    };
    d2d.draw_pill(tun_card.x + 158.0, tun_card.y + 13.0, tb_txt, tb_fg, tb_bg, None);

    let sw_r = FRect::new(tun_card.x + tun_card.w - 60.0, tun_card.y + 13.0, 44.0, 24.0);
    d2d.draw_toggle_switch(sw_r.x, sw_r.y, st.tun_enabled, ui.is_hovered(sw_r), &p);
    ui.add_hit(sw_r, Action::ToggleTun);

    let mut cur_y = tun_card.y + 46.0;
    if svc_state != "running" {
        let inst_r = FRect::new(tun_card.x + 16.0, cur_y, tun_card.w - 32.0, 32.0);
        ui.draw_btn(d2d, inst_r, "授权安装 TUN 守护服务 (仅需一次 UAC)", true, false, Action::InstallTunSvc(true));
        cur_y += 40.0;
    }

    // Inline Quick Params Row: Stack + MTU right inside Overview
    let stk_cur = match st.tun_stack.as_str() { "gvisor" => "gvisor", "system" => "system", _ => "mixed" };
    d2d.draw_text("协议栈", FRect::new(tun_card.x + 16.0, cur_y, 44.0, 28.0), TextKind::Small, p.text_sub, AlignH::Left, true);
    let sw_stk = draw_segmented_left_to_right(
        d2d,
        ui,
        tun_card.x + 62.0,
        cur_y,
        &[
            ("mixed", "Mixed", Action::SetTunStack("mixed")),
            ("gvisor", "gVisor", Action::SetTunStack("gvisor")),
            ("system", "System", Action::SetTunStack("system")),
        ],
        stk_cur,
    );
    let mtu_cur = match st.tun_mtu { 1400 => "1400", 1450 => "1450", _ => "1500" };
    let mtu_x = tun_card.x + 62.0 + sw_stk + 12.0;
    if mtu_x + 165.0 <= tun_card.x + tun_card.w - 16.0 {
        d2d.draw_text("MTU", FRect::new(mtu_x, cur_y, 30.0, 28.0), TextKind::Small, p.text_sub, AlignH::Left, true);
        draw_segmented_left_to_right(
            d2d,
            ui,
            mtu_x + 32.0,
            cur_y,
            &[
                ("1400", "1400", Action::SetTunMTU(1400)),
                ("1450", "1450", Action::SetTunMTU(1450)),
                ("1500", "1500", Action::SetTunMTU(1500)),
            ],
            mtu_cur,
        );
        cur_y += 38.0;
    } else {
        cur_y += 34.0;
        d2d.draw_text("MTU", FRect::new(tun_card.x + 16.0, cur_y, 44.0, 28.0), TextKind::Small, p.text_sub, AlignH::Left, true);
        draw_segmented_left_to_right(
            d2d,
            ui,
            tun_card.x + 62.0,
            cur_y,
            &[
                ("1400", "1400", Action::SetTunMTU(1400)),
                ("1450", "1450", Action::SetTunMTU(1450)),
                ("1500", "1500", Action::SetTunMTU(1500)),
            ],
            mtu_cur,
        );
        cur_y += 38.0;
    }

    // 2x2 Mini Stat Boxes
    let box_gap = 10.0_f32;
    let bw = (tun_card.w - 32.0 - box_gap) * 0.5;
    let bh = 54.0_f32;
    let ts = tun.and_then(|t| t.stats.as_ref());
    let boxes = [
        ("虚拟网卡 IP", tun.map(|t| t.adapter_ip.as_str()).filter(|s| !s.is_empty()).unwrap_or("198.18.0.2/15").to_string(), true),
        ("物理出口网卡", tun.map(|t| t.physical_iface.as_str()).filter(|s| !s.is_empty()).unwrap_or("--").to_string(), false),
        ("活跃 TCP / UDP", format!("{} / {}", ts.map(|x| x.active_tcp).unwrap_or(0), ts.map(|x| x.active_udp).unwrap_or(0)), true),
        ("Fake-IP / DNS 拦截", format!("{} / {}", ts.map(|x| x.fakeip_entries).unwrap_or(0), ts.map(|x| x.dns_queries).unwrap_or(0)), true),
    ];
    for (idx, (lbl, val, mono)) in boxes.iter().enumerate() {
        let row = (idx / 2) as f32;
        let col = (idx % 2) as f32;
        let br = FRect::new(
            tun_card.x + 16.0 + col * (bw + box_gap),
            cur_y + row * (bh + box_gap),
            bw,
            bh,
        );
        d2d.fill_rounded(br, 9.0, p.surface_sub);
        d2d.stroke_rounded(br, 9.0, 1.0, p.border);
        d2d.draw_text(lbl, FRect::new(br.x + 11.0, br.y + 7.0, br.w - 22.0, 16.0), TextKind::Small, p.text_sub, AlignH::Left, false);
        d2d.draw_text(
            val,
            FRect::new(br.x + 11.0, br.y + 25.0, br.w - 22.0, 22.0),
            if *mono { TextKind::MonoBold } else { TextKind::BodyBold },
            p.text,
            AlignH::Left,
            false,
        );
    }

    // Bypass / Diagnostic summary strip inside TUN card
    let info_y = cur_y + 2.0 * (bh + box_gap) + 4.0;
    if info_y + 28.0 < tun_card.y + tun_card.h - 44.0 {
        let tun_err = tun.map(|t| t.last_error.as_str()).unwrap_or("");
        let block_stun = effective_block_stun_bypass(st);
        let (msg, msg_col) = if st.tun_enabled && !tun_active && !tun_err.is_empty() {
            (format!("诊断: {}", tun_err), p.amber)
        } else {
            (overview_tun_policy_text(st.tun_strict_route, block_stun), p.text_muted)
        };
        d2d.draw_text(&msg, FRect::new(tun_card.x + 16.0, info_y, tun_card.w - 32.0, 20.0), TextKind::Small, msg_col, AlignH::Left, true);
    }

    // Bottom System Proxy bar inside TUN card
    let sp_y = tun_card.y + tun_card.h - 38.0;
    d2d.draw_line(tun_card.x + 16.0, sp_y - 8.0, tun_card.x + tun_card.w - 16.0, sp_y - 8.0, 1.0, p.border_soft);
    let sp_txt = if tun_active {
        "系统代理: 纯 TUN 接管中 (WinINET 已暂停防双重转发)".to_string()
    } else if st.sys_proxy {
        format!("系统代理: 已接管 ({})", st.http_addr)
    } else {
        "系统代理: 未启用（仅本地端口）".to_string()
    };
    d2d.draw_text(
        &sp_txt,
        FRect::new(tun_card.x + 16.0, sp_y, if tun_active { tun_card.w - 32.0 } else { tun_card.w - 134.0 }, 24.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    if !tun_active {
        let reb_r = FRect::new(tun_card.x + tun_card.w - 62.0, sp_y, 46.0, 24.0);
        ui.draw_btn(d2d, reb_r, "重绑", false, false, Action::RebindSysProxy);

        let tog_r = FRect::new(reb_r.x - 52.0, sp_y, 46.0, 24.0);
        ui.draw_btn(d2d, tog_r, "切换", false, false, Action::ToggleSysProxy);
    }

    // Right: Realtime Telemetry + Chart + Live Streams Preview
    let tel_card = FRect::new(cx + col_w + col_gap, card_y, col_w, card_h);
    d2d.draw_card(tel_card, &p, false);
    d2d.draw_text(
        "实时链路遥测",
        FRect::new(tel_card.x + 16.0, tel_card.y + 14.0, 140.0, 22.0),
        TextKind::CardTitle,
        p.text,
        AlignH::Left,
        false,
    );
    let rtt_txt = if st.ping_ms > 0 { format!("{} ms", st.ping_ms) } else { "-- ms".to_string() };
    let (rw, _) = d2d.measure_text(&rtt_txt, TextKind::SmallBold, 90.0);
    let rtt_pw = (rw + 18.0).max(58.0);
    let rtt_x = tel_card.x + tel_card.w - rtt_pw - 14.0;
    d2d.draw_pill(rtt_x, tel_card.y + 13.0, &rtt_txt, p.brand, p.brand_tint, None);
    if st.sni_rtt_ms > 0 {
        let sni_pill = format!("SNI {} ms", st.sni_rtt_ms);
        let (sw, _) = d2d.measure_text(&sni_pill, TextKind::SmallBold, 120.0);
        let sni_pw = sw + 18.0;
        let sni_px = rtt_x - sni_pw - 6.0;
        if sni_px >= tel_card.x + 124.0 {
            let (sfg, sbg) = if st.sni_rtt_ms <= 20 {
                (p.green, p.green_tint)
            } else if st.sni_rtt_ms <= 50 {
                (p.amber, p.amber_tint)
            } else {
                (p.red, p.red_tint)
            };
            d2d.draw_pill(sni_px, tel_card.y + 13.0, &sni_pill, sfg, sbg, None);
        }
    }

    // Compact 1x4 Metric Strip
    let m4_gap = 8.0_f32;
    let m4_w = (tel_card.w - 32.0 - 3.0 * m4_gap) * 0.25;
    let m4_h = 48.0_f32;
    let m4_y = tel_card.y + 44.0;
    let tboxes = [
        ("下行速率", format!("{}/s", fmt_bytes(st.down_bps)), p.brand),
        ("上行速率", format!("{}/s", fmt_bytes(st.up_bps)), p.green),
        ("累计下行", fmt_bytes(st.total_down), p.text),
        ("累计上行", fmt_bytes(st.total_up), p.text),
    ];
    for (idx, (lbl, val, col)) in tboxes.iter().enumerate() {
        let br = FRect::new(tel_card.x + 16.0 + (idx as f32) * (m4_w + m4_gap), m4_y, m4_w, m4_h);
        d2d.fill_rounded(br, 8.0, p.surface_sub);
        d2d.stroke_rounded(br, 8.0, 1.0, p.border);
        d2d.draw_text(lbl, FRect::new(br.x + 8.0, br.y + 6.0, br.w - 16.0, 14.0), TextKind::Small, p.text_sub, AlignH::Left, false);
        let val_kind = if m4_w < 96.0 { TextKind::SmallBold } else { TextKind::MonoBold };
        d2d.draw_text(val, FRect::new(br.x + 8.0, br.y + 22.0, br.w - 16.0, 20.0), val_kind, *col, AlignH::Left, false);
    }

    // Chart + Inline Active Streams Preview
    let chart_y = m4_y + m4_h + 10.0;
    let preview_h = 128.0_f32;
    let chart_h = (tel_card.y + tel_card.h - chart_y - preview_h - 18.0).clamp(96.0, 160.0);
    d2d.draw_traffic_chart(
        FRect::new(tel_card.x + 16.0, chart_y, tel_card.w - 32.0, chart_h),
        up_hist,
        down_hist,
        &p,
    );

    let pv_y = chart_y + chart_h + 10.0;
    d2d.draw_line(tel_card.x + 16.0, pv_y, tel_card.x + tel_card.w - 16.0, pv_y, 1.0, p.border_soft);
    d2d.draw_text(
        &format!("最新活跃分流 ({})", st.active_streams),
        FRect::new(tel_card.x + 16.0, pv_y + 7.0, 180.0, 20.0),
        TextKind::SmallBold,
        p.text,
        AlignH::Left,
        true,
    );
    let all_r = FRect::new(tel_card.x + tel_card.w - 92.0, pv_y + 5.0, 76.0, 22.0);
    ui.draw_btn(d2d, all_r, "查看全部 →", false, false, Action::SwitchTab(Tab::Routes));
    let month_lbl = format!("本月 {}", fmt_bytes(st.traffic_overview.month.total));
    let (mw, _) = d2d.measure_text(&month_lbl, TextKind::SmallBold, 140.0);
    let m_btn_w = (mw + 16.0).max(74.0);
    let m_btn_r = FRect::new(all_r.x - m_btn_w - 6.0, pv_y + 5.0, m_btn_w, 22.0);
    if m_btn_r.x >= tel_card.x + 150.0 {
        ui.draw_btn(d2d, m_btn_r, &month_lbl, false, false, Action::OpenTrafficStats);
    }

    let row_y0 = pv_y + 30.0;
    let row_h = 24.0_f32;
    if st.live_streams.is_empty() {
        d2d.draw_text(
            "当前无活跃连接，流量发生时将实时显示分流目标与策略",
            FRect::new(tel_card.x + 16.0, row_y0 + 18.0, tel_card.w - 32.0, 22.0),
            TextKind::Small,
            p.text_muted,
            AlignH::Center,
            true,
        );
    } else {
        for (i, s) in st.live_streams.iter().take(4).enumerate() {
            let ry = row_y0 + (i as f32) * row_h;
            if ry + row_h > tel_card.y + tel_card.h - 6.0 {
                break;
            }
            if i % 2 == 1 {
                d2d.fill_rounded(FRect::new(tel_card.x + 12.0, ry, tel_card.w - 24.0, row_h), 5.0, p.surface_sub);
            }
            let disp_target = if s.app.is_empty() {
                s.target.clone()
            } else {
                format!("[{}] {}", s.app, s.target)
            };
            d2d.draw_text(
                &disp_target,
                FRect::new(tel_card.x + 18.0, ry, (tel_card.w - 190.0).max(100.0), row_h),
                TextKind::Mono,
                p.text,
                AlignH::Left,
                true,
            );
            let (fg, bg, brd) = stream_action_pill_style(&s.action, &p);
            d2d.draw_pill(tel_card.x + tel_card.w - 166.0, ry + 1.0, &s.action, fg, bg, brd);
            d2d.draw_text(
                &fmt_bytes(s.up_bytes + s.down_bytes),
                FRect::new(tel_card.x + tel_card.w - 94.0, ry, 76.0, row_h),
                TextKind::Mono,
                p.text_sub,
                AlignH::Right,
                true,
            );
        }
    }
}

fn format_res_uri(r: &ResidentialNode) -> String {
    let proto = if r.protocol.is_empty() { "socks5" } else { r.protocol.as_str() };
    let auth = if !r.username.is_empty() || !r.password.is_empty() {
        format!("{}:{}@", r.username, r.password)
    } else {
        String::new()
    };
    let frag = if !r.name.is_empty() {
        format!("#{}", r.name)
    } else {
        String::new()
    };
    format!("{}://{}{}:{}{}", proto, auth, r.host, r.port, frag)
}

fn render_nodes(
    d2d: &mut D2DRenderer,
    ui: &mut UIState,
    cx: f32,
    cw: f32,
    dip_h: f32,
    st: &StatusSnapshot,
    lat_map: &HashMap<usize, NodePingResult>,
    res_lat_map: &HashMap<String, ResidentialPingResult>,
    res_check_map: &HashMap<String, ResidentialCheckResult>,
) {
    let p = ui.palette;

    if let NodeGroupFilter::Custom(ref g) = ui.node_filter {
        if !st.node_groups.contains(g) {
            ui.node_filter = NodeGroupFilter::All;
        }
    }

    let is_residential = matches!(ui.node_filter, NodeGroupFilter::Residential);
    let filtered_nodes: Vec<&crate::core_bridge::NodeSummary> = match &ui.node_filter {
        NodeGroupFilter::All => st.nodes.iter().collect(),
        NodeGroupFilter::Custom(g) => st.nodes.iter().filter(|n| &n.group == g).collect(),
        NodeGroupFilter::Residential => Vec::new(),
    };

    d2d.draw_text("节点矩阵", FRect::new(cx, 16.0, 200.0, 26.0), TextKind::H1, p.text, AlignH::Left, false);
    let sub_txt = match &ui.node_filter {
        NodeGroupFilter::Residential => format!(
            "已保存 {} 个家宽节点 · 经前置节点隧道出口 · 支持 socks5:// / http:// / https://",
            st.residential_nodes.len()
        ),
        NodeGroupFilter::Custom(g) => format!("分组「{}」共 {} 个节点 · 点击卡片直接切换", g, filtered_nodes.len()),
        NodeGroupFilter::All => format!("已加载 {} 个节点 · 点击卡片直接切换 · 支持 ksl4:// / gft3://", st.nodes.len()),
    };
    d2d.draw_text(&sub_txt, FRect::new(cx, 44.0, (cw - 310.0).max(200.0), 18.0), TextKind::Small, p.text_sub, AlignH::Left, true);

    if is_residential {
        let b_add = FRect::new(cx + cw - 86.0, 22.0, 86.0, 28.0);
        ui.draw_btn(d2d, b_add, "添加家宽", true, false, Action::AddResidentialModal);

        let b_clip = FRect::new(b_add.x - 98.0, 22.0, 90.0, 28.0);
        ui.draw_btn(d2d, b_clip, "剪贴板导入", false, false, Action::ImportResidentialClip);

        if !st.active_residential.is_empty() {
            let b_off = FRect::new(b_clip.x - 90.0, 22.0, 82.0, 28.0);
            ui.draw_btn(d2d, b_off, "停用家宽", false, true, Action::ActivateResidential(String::new()));
        }
    } else {
        let b_imp = FRect::new(cx + cw - 86.0, 22.0, 86.0, 28.0);
        ui.draw_btn(d2d, b_imp, "手动导入", true, false, Action::ImportModal);

        let b_clip = FRect::new(b_imp.x - 98.0, 22.0, 90.0, 28.0);
        ui.draw_btn(d2d, b_clip, "剪贴板导入", false, false, Action::ImportClip);

        let b_ping = FRect::new(b_clip.x - 90.0, 22.0, 82.0, 28.0);
        ui.draw_btn(d2d, b_ping, "全部测速", false, false, Action::PingAll);
    }

    // Group Tab Bar (All | 家宽 (fixed) | custom groups... | + 分组 | 删分组)
    let mut bar_x = cx;
    let mut bar_y = 70.0_f32;
    let pill_h = 26.0_f32;
    let pill_gap = 8.0_f32;
    let max_x = cx + cw;

    let mut draw_group_tab = |ui: &mut UIState, label: &str, active: bool, green_dot: bool, danger: bool, action: Action| {
        let (tw, _) = d2d.measure_text(label, TextKind::SmallBold, 220.0);
        let extra = if green_dot { 12.0 } else { 0.0 };
        let pw = (tw + 20.0 + extra).max(52.0);
        if bar_x + pw > max_x && bar_x > cx {
            bar_x = cx;
            bar_y += pill_h + 6.0;
        }
        let r = FRect::new(bar_x, bar_y, pw, pill_h);
        let hov = ui.is_hovered(r);
        let (bg, fg, brd) = if active {
            (p.brand, p.white, p.brand)
        } else if danger {
            (if hov { p.red_tint } else { p.surface }, p.red, p.border)
        } else if hov {
            (p.surface_hover, p.text, p.border_hi)
        } else {
            (p.surface, p.text_sub, p.border)
        };
        d2d.fill_rounded(r, 8.0, bg);
        d2d.stroke_rounded(r, 8.0, 1.0, brd);
        if green_dot {
            let dot_col = if active { p.white } else { p.green };
            d2d.draw_circle_dot(r.x + 11.0, r.y + r.h * 0.5, 3.2, dot_col);
            d2d.draw_text(
                label,
                FRect::new(r.x + 18.0, r.y, r.w - 22.0, r.h),
                TextKind::SmallBold,
                fg,
                AlignH::Left,
                true,
            );
        } else {
            d2d.draw_text(label, r, TextKind::SmallBold, fg, AlignH::Center, true);
        }
        ui.add_hit(r, action);
        bar_x += pw + pill_gap;
    };

    let all_lbl = format!("全部 ({})", st.nodes.len());
    draw_group_tab(
        ui,
        &all_lbl,
        matches!(ui.node_filter, NodeGroupFilter::All),
        false,
        false,
        Action::SelectNodeGroup(NodeGroupFilter::All),
    );

    let res_lbl = format!("家宽 ({})", st.residential_nodes.len());
    draw_group_tab(
        ui,
        &res_lbl,
        is_residential,
        !st.active_residential.is_empty(),
        false,
        Action::SelectNodeGroup(NodeGroupFilter::Residential),
    );

    for g in &st.node_groups {
        let cnt = st.nodes.iter().filter(|n| &n.group == g).count();
        let lbl = format!("{} ({})", g, cnt);
        let act = matches!(&ui.node_filter, NodeGroupFilter::Custom(cur) if cur == g);
        draw_group_tab(ui, &lbl, act, false, false, Action::SelectNodeGroup(NodeGroupFilter::Custom(g.clone())));
    }

    draw_group_tab(ui, "+ 分组", false, false, false, Action::AddGroupModal);

    if let NodeGroupFilter::Custom(ref cur_g) = ui.node_filter {
        let confirming_g = ui
            .confirm_delete_group
            .as_ref()
            .map(|(gn, until)| gn == cur_g && Instant::now() < *until)
            .unwrap_or(false);
        draw_group_tab(
            ui,
            if confirming_g { "确认删除?" } else { "删分组" },
            false,
            false,
            true,
            Action::DeleteGroup(cur_g.clone()),
        );
    }

    let mut top_y = bar_y + pill_h + 12.0;
    if !st.draining_nodes.is_empty() {
        let dr = FRect::new(cx, top_y, cw, 38.0);
        d2d.draw_card(dr, &p, false);
        let msg = st
            .draining_nodes
            .iter()
            .map(|d| format!("{}({}条)", d.node_name, d.active_streams))
            .collect::<Vec<_>>()
            .join("、");
        d2d.draw_text(&format!("旧节点排空中: {}", msg), FRect::new(dr.x + 14.0, dr.y, dr.w - 170.0, dr.h), TextKind::Small, p.amber, AlignH::Left, true);
        let db = FRect::new(dr.x + dr.w - 144.0, dr.y + 6.0, 130.0, 26.0);
        ui.draw_btn(d2d, db, "强制断开旧节点", false, true, Action::DisconnectDraining);
        top_y += 48.0;
    }

    if is_residential {
        if st.residential_nodes.is_empty() {
            let empty_r = FRect::new(cx, top_y, cw, 168.0);
            d2d.draw_card(empty_r, &p, false);
            d2d.draw_text(
                "暂无家宽节点，点击右上角「添加家宽」或「剪贴板导入」添加 socks5:// / http:// / https:// 代理",
                empty_r,
                TextKind::Body,
                p.text_sub,
                AlignH::Center,
                true,
            );
            ui.max_scroll = 0.0;
            return;
        }

        let sb_reserve = 12.0_f32;
        let gap = 14.0_f32;
        let grid_w = cw - sb_reserve;
        let card_w = (grid_w - gap) * 0.5;
        let card_h = 148.0_f32;
        let rows = (st.residential_nodes.len() + 1) / 2;
        let total_h = (rows as f32) * (card_h + gap) - gap;
        let view_h = (dip_h - top_y - 14.0).max(200.0);
        ui.max_scroll = (total_h - view_h).max(0.0);
        ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);
        ui.scrollbar_view_h = view_h;

        let clip = FRect::new(cx - 4.0, top_y - 2.0, grid_w + 8.0, view_h + 4.0);
        d2d.push_clip(clip);
        ui.clip_rect = Some(clip);

        for (i, res) in st.residential_nodes.iter().enumerate() {
            let r = i / 2;
            let c = i % 2;
            let x = cx + (c as f32) * (card_w + gap);
            let y = top_y + (r as f32) * (card_h + gap) - ui.scroll_y;
            if y + card_h < top_y - 10.0 || y > dip_h {
                continue;
            }
            let cr = FRect::new(x, y, card_w, card_h);
            let is_act = res.id == st.active_residential;
            d2d.draw_card(cr, &p, is_act);
            if is_act {
                d2d.fill_rounded(FRect::new(cr.x + 1.0, cr.y + 8.0, 3.5, cr.h - 16.0), 2.0, p.green);
            } else if ui.is_hovered(cr) {
                d2d.stroke_rounded(cr, 12.0, 1.0, p.border_hi);
            }

            let title = if res.name.is_empty() {
                format!("{}:{}", res.host, res.port)
            } else {
                res.name.clone()
            };

            let chk = res_check_map.get(&res.id);
            let mut right_x = cr.x + cr.w - 14.0;
            if let Some(lat) = res_lat_map.get(&res.id) {
                let (ltxt, lfg, lbg) = if lat.ok {
                    let (fg, bg) = if lat.rtt_ms < 250 {
                        (p.green, p.green_tint)
                    } else if lat.rtt_ms < 600 {
                        (p.amber, p.amber_tint)
                    } else {
                        (p.red, p.red_tint)
                    };
                    (format!("{} ms", lat.rtt_ms), fg, bg)
                } else {
                    ("超时".to_string(), p.red, p.red_tint)
                };
                let (lw, _) = d2d.measure_text(&ltxt, TextKind::SmallBold, 100.0);
                let pill_w = lw + 18.0;
                right_x -= pill_w;
                d2d.draw_pill(right_x, cr.y + 12.0, &ltxt, lfg, lbg, None);
                right_x -= 6.0;
            }

            if let Some(cinfo) = chk {
                if cinfo.ok {
                    let kind = if cinfo.ip_type.is_empty() { "ISP" } else { cinfo.ip_type.as_str() };
                    let disp_score = if cinfo.composite_score >= 0 { cinfo.composite_score } else { cinfo.fraud_score };
                    let badge_txt = if disp_score >= 0 {
                        format!("{} · {}分", kind, disp_score)
                    } else {
                        kind.to_string()
                    };
                    let (bfg, bbg) = if cinfo.hosting || disp_score > 50 || cinfo.public_proxy == "Yes" {
                        (p.red, p.red_tint)
                    } else if cinfo.proxy || disp_score > 15 {
                        (p.amber, p.amber_tint)
                    } else {
                        (p.green, p.green_tint)
                    };
                    let (bw, _) = d2d.measure_text(&badge_txt, TextKind::SmallBold, 140.0);
                    let bpill_w = bw + 16.0;
                    right_x -= bpill_w;
                    d2d.draw_pill(right_x, cr.y + 12.0, &badge_txt, bfg, bbg, None);
                    right_x -= 6.0;
                }
            }

            let proto = if res.protocol.is_empty() { "SOCKS5".to_string() } else { res.protocol.to_uppercase() };
            let (tw, _) = d2d.measure_text(&proto, TextKind::SmallBold, 90.0);
            let tpill_w = tw + 18.0;
            right_x -= tpill_w;
            d2d.draw_pill(right_x, cr.y + 12.0, &proto, p.text_sub, p.surface_sub, Some(p.border));

            d2d.draw_text(
                &title,
                FRect::new(cr.x + 16.0, cr.y + 12.0, (right_x - cr.x - 22.0).max(70.0), 22.0),
                TextKind::CardTitle,
                if is_act { p.green } else { p.text },
                AlignH::Left,
                true,
            );

            let addr_sub = if res.username.is_empty() {
                format!("{}://{}:{}", res.protocol, res.host, res.port)
            } else {
                format!("{}://{}:{} · 用户 {}", res.protocol, res.host, res.port, res.username)
            };
            d2d.draw_text(
                &addr_sub,
                FRect::new(cr.x + 16.0, cr.y + 38.0, cr.w - 32.0, 18.0),
                TextKind::Mono,
                p.text_sub,
                AlignH::Left,
                true,
            );

            let (front_txt, front_col) = if res.front_node_idx >= 0 {
                if let Some(fn_node) = st.nodes.iter().find(|n| n.index as i32 == res.front_node_idx) {
                    let fname = if fn_node.name.is_empty() {
                        format!("{}:{}", fn_node.host, fn_node.port)
                    } else {
                        fn_node.name.clone()
                    };
                    (format!("前置节点: {} ({}:{})", fname, fn_node.host, fn_node.port), p.brand)
                } else {
                    ("前置节点: 跟随当前节点 (自动)".to_string(), p.text_sub)
                }
            } else {
                let cur_nm = if st.node_name.is_empty() { "未选" } else { st.node_name.as_str() };
                (format!("前置节点: 跟随当前节点 ({})", cur_nm), p.text_sub)
            };
            d2d.draw_text(
                &front_txt,
                FRect::new(cr.x + 16.0, cr.y + 58.0, cr.w - 32.0, 18.0),
                TextKind::Small,
                front_col,
                AlignH::Left,
                true,
            );

            let (chk_txt, chk_col, can_open) = match chk {
                Some(cinfo) if cinfo.checking => ("正在经隧道并发体检 5 个情报源...".to_string(), p.brand, true),
                Some(cinfo) if cinfo.ok => {
                    let loc = if !cinfo.city.is_empty() {
                        format!("{}/{}", cinfo.country_code, cinfo.city)
                    } else if !cinfo.country_code.is_empty() {
                        cinfo.country_code.clone()
                    } else {
                        "--".to_string()
                    };
                    let isp_str = if cinfo.isp.is_empty() { "-" } else { cinfo.isp.as_str() };
                    let v_str = if !cinfo.verdict.is_empty() {
                        cinfo.verdict.as_str()
                    } else if !cinfo.ip_type.is_empty() {
                        cinfo.ip_type.as_str()
                    } else {
                        "未知"
                    };
                    let disp_score = if cinfo.composite_score >= 0 { cinfo.composite_score } else { cinfo.fraud_score };
                    let s = if disp_score >= 0 {
                        format!("出口 {} · {} · {} · {} ({}分) · 点击看详情", cinfo.exit_ip, loc, isp_str, v_str, disp_score)
                    } else {
                        format!("出口 {} · {} · {} · {} · 点击看详情", cinfo.exit_ip, loc, isp_str, v_str)
                    };
                    let col = if cinfo.hosting || disp_score > 50 || cinfo.public_proxy == "Yes" {
                        p.red
                    } else if cinfo.proxy || disp_score > 15 {
                        p.amber
                    } else {
                        p.green
                    };
                    (s, col, true)
                }
                Some(cinfo) if !cinfo.error.is_empty() => (format!("体检失败: {} · 点击重试", cinfo.error), p.red, true),
                _ => ("点击「体检」并发检测 5 大情报源与综合风险分".to_string(), p.text_muted, false),
            };
            let chk_rect = FRect::new(cr.x + 16.0, cr.y + 79.0, cr.w - 32.0, 18.0);
            d2d.draw_text(
                &chk_txt,
                chk_rect,
                TextKind::Small,
                chk_col,
                AlignH::Left,
                true,
            );
            if can_open {
                ui.add_hit(chk_rect, Action::OpenResCheckModal(res.id.clone()));
            }

            let by = cr.y + 108.0;
            let b_act = FRect::new(cr.x + 14.0, by, 42.0, 26.0);
            ui.draw_btn(
                d2d,
                b_act,
                if is_act { "停用" } else { "启用" },
                is_act,
                false,
                Action::ActivateResidential(if is_act { String::new() } else { res.id.clone() }),
            );

            let b_fr = FRect::new(b_act.x + 46.0, by, 60.0, 26.0);
            ui.draw_btn(d2d, b_fr, "选择前置", false, false, Action::SelectResidentialFront(res.id.clone()));

            let b_p = FRect::new(b_fr.x + 64.0, by, 40.0, 26.0);
            ui.draw_btn(d2d, b_p, "体检", false, false, Action::CheckResidential(res.id.clone()));

            let b_e = FRect::new(b_p.x + 44.0, by, 36.0, 26.0);
            ui.draw_btn(d2d, b_e, "编辑", false, false, Action::EditResidentialModal(res.id.clone()));

            let b_c = FRect::new(b_e.x + 40.0, by, 36.0, 26.0);
            ui.draw_btn(d2d, b_c, "复制", false, false, Action::CopyResidential(res.id.clone()));

            let confirming = ui
                .confirm_delete_res
                .as_ref()
                .map(|(di, until)| di == &res.id && Instant::now() < *until)
                .unwrap_or(false);
            let del_w = if confirming { 60.0 } else { 38.0 };
            let b_d = FRect::new(cr.x + cr.w - del_w - 14.0, by, del_w, 26.0);
            ui.draw_btn(d2d, b_d, if confirming { "确认?" } else { "删除" }, false, true, Action::DeleteResidential(res.id.clone()));
        }

        ui.clip_rect = None;
        d2d.pop_clip();

        if ui.max_scroll > 0.5 {
            let track = FRect::new(cx + cw - 6.0, top_y, 6.0, view_h);
            let hov = ui.hover_pos.map(|(mx, my)| track.contains(mx, my)).unwrap_or(false);
            let drag = ui.scrollbar_drag.is_some();
            ui.scrollbar_track = Some(track);
            ui.scrollbar_thumb = d2d.draw_scrollbar(track, ui.scroll_y, ui.max_scroll, view_h, hov, drag, &p);
        }
        return;
    }

    if filtered_nodes.is_empty() {
        let empty_r = FRect::new(cx, top_y, cw, 160.0);
        d2d.draw_card(empty_r, &p, false);
        let empty_msg = match &ui.node_filter {
            NodeGroupFilter::Custom(g) => format!("分组「{}」暂无节点，可在「全部」中点击节点卡片的「分组」按钮移入，或直接导入", g),
            _ => "暂无节点，点击右上角「剪贴板导入」或「手动导入」添加节点".to_string(),
        };
        d2d.draw_text(
            &empty_msg,
            empty_r,
            TextKind::Body,
            p.text_sub,
            AlignH::Center,
            true,
        );
        ui.max_scroll = 0.0;
        return;
    }

    let sb_reserve = 12.0_f32;
    let gap = 14.0_f32;
    let grid_w = cw - sb_reserve;
    let card_w = (grid_w - gap) * 0.5;
    let card_h = 140.0_f32;
    let rows = (filtered_nodes.len() + 1) / 2;
    let total_h = (rows as f32) * (card_h + gap) - gap;
    let view_h = (dip_h - top_y - 14.0).max(200.0);
    ui.max_scroll = (total_h - view_h).max(0.0);
    ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);
    ui.scrollbar_view_h = view_h;

    let clip = FRect::new(cx - 4.0, top_y - 2.0, grid_w + 8.0, view_h + 4.0);
    d2d.push_clip(clip);
    ui.clip_rect = Some(clip);

    for (i, node) in filtered_nodes.iter().enumerate() {
        let r = i / 2;
        let c = i % 2;
        let x = cx + (c as f32) * (card_w + gap);
        let y = top_y + (r as f32) * (card_h + gap) - ui.scroll_y;
        if y + card_h < top_y - 10.0 || y > dip_h {
            continue;
        }
        let cr = FRect::new(x, y, card_w, card_h);
        let is_act = (node.index as i32) == st.active_node;
        d2d.draw_card(cr, &p, is_act);
        if is_act {
            d2d.fill_rounded(FRect::new(cr.x + 1.0, cr.y + 8.0, 3.5, cr.h - 16.0), 2.0, p.brand);
        } else if ui.is_hovered(cr) {
            d2d.stroke_rounded(cr, 12.0, 1.0, p.border_hi);
        }
        if !is_act {
            ui.add_hit(cr, Action::SelectNode(node.index));
        }

        let title = if node.name.is_empty() {
            format!("{}:{}", node.host, node.port)
        } else {
            node.name.clone()
        };

        // Top-right: Latency badge, Protocol badge, and optional Group badge
        let mut right_x = cr.x + cr.w - 14.0;
        if let Some(lat) = lat_map.get(&node.index) {
            let (ltxt, lfg, lbg) = if lat.ok {
                let (fg, bg) = if lat.rtt_ms < 120 {
                    (p.green, p.green_tint)
                } else if lat.rtt_ms < 260 {
                    (p.amber, p.amber_tint)
                } else {
                    (p.red, p.red_tint)
                };
                (format!("{} ms", lat.rtt_ms), fg, bg)
            } else {
                ("超时".to_string(), p.red, p.red_tint)
            };
            let (lw, _) = d2d.measure_text(&ltxt, TextKind::SmallBold, 100.0);
            let pill_w = lw + 18.0;
            right_x -= pill_w;
            d2d.draw_pill(right_x, cr.y + 12.0, &ltxt, lfg, lbg, None);
            right_x -= 6.0;
        }
        let tr_base = if node.transport.is_empty() { "RTC".to_string() } else { node.transport.to_uppercase() };
        let tr = if !node.hop_range.is_empty() { format!("{}·跃迁", tr_base) } else { tr_base };
        let (tw, _) = d2d.measure_text(&tr, TextKind::SmallBold, 100.0);
        let tpill_w = tw + 18.0;
        right_x -= tpill_w;
        d2d.draw_pill(right_x, cr.y + 12.0, &tr, p.text_sub, p.surface_sub, Some(p.border));

        if matches!(ui.node_filter, NodeGroupFilter::All) && !node.group.is_empty() {
            right_x -= 6.0;
            let (gw, _) = d2d.measure_text(&node.group, TextKind::SmallBold, 90.0);
            let gpill_w = (gw + 16.0).min(90.0);
            right_x -= gpill_w;
            d2d.draw_pill(right_x, cr.y + 12.0, &node.group, p.brand, p.brand_tint, None);
        }

        d2d.draw_text(
            &title,
            FRect::new(cr.x + 16.0, cr.y + 12.0, (right_x - cr.x - 22.0).max(80.0), 22.0),
            TextKind::CardTitle,
            if is_act { p.brand } else { p.text },
            AlignH::Left,
            false,
        );

        let sub = format!("{}:{} · SNI {}", node.host, node.port, if node.sni.is_empty() { "-" } else { &node.sni });
        d2d.draw_text(
            &sub,
            FRect::new(cr.x + 16.0, cr.y + 39.0, cr.w - 32.0, 18.0),
            TextKind::Mono,
            p.text_sub,
            AlignH::Left,
            false,
        );

        let quota_row_r = FRect::new(cr.x + 14.0, cr.y + 59.0, cr.w - 28.0, 32.0);
        let quota_btn_w = 48.0_f32;
        let quota_btn_r = FRect::new(cr.x + cr.w - 14.0 - quota_btn_w, cr.y + 60.0, quota_btn_w, 18.0);
        let bar_r = FRect::new(cr.x + 16.0, cr.y + 82.0, cr.w - 32.0, 6.0);
        let row_hov = ui.is_hovered(quota_row_r);

        if node.monthly_quota_gb > 0.0 {
            let quota_bytes = node.monthly_quota_gb * 1_073_741_824.0;
            let raw_pct = if quota_bytes > 0.0 {
                (node.month_used_bytes as f64) * 100.0 / quota_bytes
            } else {
                0.0
            };
            let fill_ratio = (raw_pct / 100.0).clamp(0.0, 1.0) as f32;
            let (bar_col, txt_col) = if raw_pct >= 90.0 {
                (p.red, p.red)
            } else if raw_pct >= 70.0 {
                (p.amber, p.amber)
            } else {
                (p.brand, p.text_sub)
            };
            let quota_lbl = format!("本月 {} / {}", fmt_bytes(node.month_used_bytes), fmt_quota_gb(node.monthly_quota_gb));
            d2d.draw_text(
                &quota_lbl,
                FRect::new(cr.x + 16.0, cr.y + 60.0, (quota_btn_r.x - cr.x - 66.0).max(80.0), 18.0),
                TextKind::Small,
                txt_col,
                AlignH::Left,
                true,
            );
            let pct_txt = if raw_pct > 0.0 && raw_pct < 10.0 {
                format!("{:.1}%", raw_pct)
            } else {
                format!("{:.0}%", raw_pct)
            };
            d2d.draw_text(
                &pct_txt,
                FRect::new(quota_btn_r.x - 48.0, cr.y + 60.0, 44.0, 18.0),
                TextKind::Mono,
                txt_col,
                AlignH::Right,
                true,
            );
            d2d.fill_rounded(bar_r, 3.0, p.border);
            if node.month_used_bytes > 0 {
                let fw = (bar_r.w * fill_ratio).clamp(3.0, bar_r.w);
                d2d.fill_rounded(FRect::new(bar_r.x, bar_r.y, fw, bar_r.h), 3.0, bar_col);
            }
        } else {
            let quota_lbl = format!("本月已用 {} · 未设限额", fmt_bytes(node.month_used_bytes));
            d2d.draw_text(
                &quota_lbl,
                FRect::new(cr.x + 16.0, cr.y + 60.0, (quota_btn_r.x - cr.x - 22.0).max(80.0), 18.0),
                TextKind::Small,
                p.text_muted,
                AlignH::Left,
                true,
            );
            d2d.fill_rounded(bar_r, 3.0, p.surface_sub);
            d2d.stroke_rounded(bar_r, 3.0, 1.0, p.border);
        }

        let (qbg, qfg, qbrd) = if row_hov {
            (p.brand_tint, p.brand, p.brand_border)
        } else {
            (p.surface_sub, p.text_sub, p.border)
        };
        d2d.fill_rounded(quota_btn_r, 5.0, qbg);
        d2d.stroke_rounded(quota_btn_r, 5.0, 1.0, qbrd);
        d2d.draw_text(
            if node.monthly_quota_gb > 0.0 { "改配额" } else { "设配额" },
            quota_btn_r,
            TextKind::Small,
            qfg,
            AlignH::Center,
            true,
        );
        ui.add_hit(quota_row_r, Action::SetNodeQuota(node.index, node.monthly_quota_gb));

        let by = cr.y + 100.0;
        let b_sel = FRect::new(cr.x + 14.0, by, 66.0, 26.0);
        let sel_hov = ui.is_hovered(b_sel);
        let sel_prs = sel_hov && ui.is_pressed(b_sel);
        d2d.draw_button_ex(b_sel, if is_act { "当前节点" } else { "切换使用" }, is_act, false, sel_hov, sel_prs, &p);
        if !is_act {
            ui.add_hit(b_sel, Action::SelectNode(node.index));
        }

        let b_p = FRect::new(b_sel.x + 70.0, by, 38.0, 26.0);
        ui.draw_btn(d2d, b_p, "测速", false, false, Action::PingNode(node.index));

        let b_g = FRect::new(b_p.x + 42.0, by, 38.0, 26.0);
        ui.draw_btn(d2d, b_g, "分组", false, false, Action::AssignNodeGroup(node.index));

        let b_r = FRect::new(b_g.x + 42.0, by, 38.0, 26.0);
        ui.draw_btn(d2d, b_r, "改名", false, false, Action::RenameNode(node.index, title));

        let b_c = FRect::new(b_r.x + 42.0, by, 38.0, 26.0);
        ui.draw_btn(d2d, b_c, "复制", false, false, Action::CopyNode(node.index));

        let confirming = ui
            .confirm_delete
            .map(|(di, until)| di == node.index && Instant::now() < until)
            .unwrap_or(false);
        let del_w = if confirming { 64.0 } else { 38.0 };
        let b_d = FRect::new(cr.x + cr.w - del_w - 14.0, by, del_w, 26.0);
        ui.draw_btn(d2d, b_d, if confirming { "确认?" } else { "删除" }, false, true, Action::DeleteNode(node.index));
    }

    ui.clip_rect = None;
    d2d.pop_clip();

    if ui.max_scroll > 0.5 {
        let track = FRect::new(cx + cw - 6.0, top_y, 6.0, view_h);
        let hov = ui.hover_pos.map(|(mx, my)| track.contains(mx, my)).unwrap_or(false);
        let drag = ui.scrollbar_drag.is_some();
        ui.scrollbar_track = Some(track);
        ui.scrollbar_thumb = d2d.draw_scrollbar(track, ui.scroll_y, ui.max_scroll, view_h, hov, drag, &p);
    }
}

fn render_routes(d2d: &mut D2DRenderer, ui: &mut UIState, cx: f32, cw: f32, dip_h: f32, st: &StatusSnapshot) {
    let p = ui.palette;
    d2d.draw_text("流量与分流", FRect::new(cx, 16.0, 200.0, 26.0), TextKind::H1, p.text, AlignH::Left, false);
    d2d.draw_text(
        &format!("域名规则 {} 条 · 大陆 CIDR {} 段 · 自定义 {} 条", st.rule_stats.domain_rules, st.rule_stats.cn_cidrs, st.rule_stats.custom_rules),
        FRect::new(cx, 44.0, 460.0, 18.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        false,
    );

    let cur_sub = match ui.sub_route {
        SubRoute::Streams => "streams",
        SubRoute::Stats => "stats",
        SubRoute::Top => "top",
        SubRoute::Rules => "rules",
        SubRoute::Logs => "logs",
    };
    let seg_w = d2d.measure_segmented_width(&["实时连接", "流量统计", "流量排行", "分流规则", "运行日志"]);
    draw_segmented_left_to_right(
        d2d,
        ui,
        cx + cw - seg_w,
        22.0,
        &[
            ("streams", "实时连接", Action::SetSubRoute(SubRoute::Streams)),
            ("stats", "流量统计", Action::SetSubRoute(SubRoute::Stats)),
            ("top", "流量排行", Action::SetSubRoute(SubRoute::Top)),
            ("rules", "分流规则", Action::SetSubRoute(SubRoute::Rules)),
            ("logs", "运行日志", Action::SetSubRoute(SubRoute::Logs)),
        ],
        cur_sub,
    );

    let box_r = FRect::new(cx, 74.0, cw, (dip_h - 92.0).max(260.0));
    d2d.draw_card(box_r, &p, false);

    let row_h = 28.0_f32;
    let has_tbl_hdr = matches!(ui.sub_route, SubRoute::Streams | SubRoute::Top);
    let hdr_h = if has_tbl_hdr { 26.0 } else { 0.0 };
    let body_y = box_r.y + 46.0 + hdr_h;
    let raw_body_h = (box_r.y + box_r.h - body_y - 10.0).max(120.0);
    let body_h = (raw_body_h / row_h).floor() * row_h;
    let body_clip = FRect::new(box_r.x + 4.0, body_y, box_r.w - 18.0, body_h.max(row_h));
    ui.scrollbar_view_h = body_h;
    let mut scroll_top_y = body_y;

    match ui.sub_route {
        SubRoute::Streams => {
            d2d.draw_text(
                &format!("活跃连接 ({})", st.live_streams.len()),
                FRect::new(box_r.x + 16.0, box_r.y + 13.0, 200.0, 22.0),
                TextKind::CardTitle,
                p.text,
                AlignH::Left,
                false,
            );
            // Fixed table header
            let th_y = box_r.y + 44.0;
            d2d.fill_rounded(FRect::new(box_r.x + 12.0, th_y, box_r.w - 28.0, 24.0), 6.0, p.surface_sub);
            d2d.draw_text("目标地址", FRect::new(box_r.x + 20.0, th_y, (cw - 416.0).max(120.0), 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
            d2d.draw_text("软件", FRect::new(box_r.x + cw - 392.0, th_y, 100.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
            d2d.draw_text("策略", FRect::new(box_r.x + cw - 286.0, th_y, 64.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
            d2d.draw_text("时长", FRect::new(box_r.x + cw - 208.0, th_y, 54.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
            d2d.draw_text("上行", FRect::new(box_r.x + cw - 146.0, th_y, 60.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
            d2d.draw_text("下行", FRect::new(box_r.x + cw - 82.0, th_y, 60.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);

            let total_h = (st.live_streams.len() as f32) * row_h;
            ui.max_scroll = (total_h - body_h).max(0.0);
            ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

            d2d.push_clip(body_clip);
            for (i, s) in st.live_streams.iter().enumerate() {
                let y = body_y + (i as f32) * row_h - ui.scroll_y;
                if y + row_h < body_y || y > body_y + body_h {
                    continue;
                }
                if i % 2 == 1 {
                    d2d.fill_rounded(FRect::new(box_r.x + 12.0, y, box_r.w - 30.0, row_h), 5.0, p.surface_sub);
                }
                d2d.draw_text(&s.target, FRect::new(box_r.x + 20.0, y, (cw - 416.0).max(120.0), row_h), TextKind::Mono, p.text, AlignH::Left, true);
                let app_lbl = if s.app.is_empty() { "-" } else { &s.app };
                d2d.draw_text(app_lbl, FRect::new(box_r.x + cw - 392.0, y, 100.0, row_h), TextKind::Small, p.text_sub, AlignH::Left, true);
                let (fg, bg, brd) = stream_action_pill_style(&s.action, &p);
                d2d.draw_pill(box_r.x + cw - 286.0, y + 3.0, &s.action, fg, bg, brd);
                d2d.draw_text(&format!("{}s", s.duration_s), FRect::new(box_r.x + cw - 208.0, y, 54.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(s.up_bytes), FRect::new(box_r.x + cw - 146.0, y, 60.0, row_h), TextKind::Mono, p.green, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(s.down_bytes), FRect::new(box_r.x + cw - 82.0, y, 60.0, row_h), TextKind::Mono, p.brand, AlignH::Right, true);
            }
            d2d.pop_clip();
        }
        SubRoute::Stats => {
            scroll_top_y = render_traffic_stats(d2d, ui, box_r, st);
        }
        SubRoute::Top => {
            d2d.draw_text(
                &format!("目标流量排行 ({})", st.top_uploads.len()),
                FRect::new(box_r.x + 16.0, box_r.y + 13.0, 240.0, 22.0),
                TextKind::CardTitle,
                p.text,
                AlignH::Left,
                false,
            );
            let th_y = box_r.y + 44.0;
            d2d.fill_rounded(FRect::new(box_r.x + 12.0, th_y, box_r.w - 28.0, 24.0), 6.0, p.surface_sub);
            d2d.draw_text("目标域名 / IP", FRect::new(box_r.x + 20.0, th_y, 240.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
            d2d.draw_text("命中次数", FRect::new(box_r.x + cw - 220.0, th_y, 64.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
            d2d.draw_text("上行", FRect::new(box_r.x + cw - 148.0, th_y, 62.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
            d2d.draw_text("下行", FRect::new(box_r.x + cw - 82.0, th_y, 62.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);

            let total_h = (st.top_uploads.len() as f32) * row_h;
            ui.max_scroll = (total_h - body_h).max(0.0);
            ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

            d2d.push_clip(body_clip);
            for (i, t) in st.top_uploads.iter().enumerate() {
                let y = body_y + (i as f32) * row_h - ui.scroll_y;
                if y + row_h < body_y || y > body_y + body_h {
                    continue;
                }
                if i % 2 == 1 {
                    d2d.fill_rounded(FRect::new(box_r.x + 12.0, y, box_r.w - 30.0, row_h), 5.0, p.surface_sub);
                }
                d2d.draw_text(&t.target, FRect::new(box_r.x + 20.0, y, cw - 250.0, row_h), TextKind::Mono, p.text, AlignH::Left, true);
                d2d.draw_text(&format!("{} 次", t.hits), FRect::new(box_r.x + cw - 220.0, y, 64.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);
                let up_col = if t.high_upload { p.red } else { p.green };
                d2d.draw_text(&fmt_bytes(t.up_bytes), FRect::new(box_r.x + cw - 148.0, y, 62.0, row_h), TextKind::Mono, up_col, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(t.down_bytes), FRect::new(box_r.x + cw - 82.0, y, 62.0, row_h), TextKind::Mono, p.brand, AlignH::Right, true);
            }
            d2d.pop_clip();
        }
        SubRoute::Rules => {
            d2d.draw_text("自定义分流规则", FRect::new(box_r.x + 16.0, box_r.y + 13.0, 200.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);
            let b_upd = FRect::new(box_r.x + box_r.w - 132.0, box_r.y + 11.0, 116.0, 26.0);
            ui.draw_btn(d2d, b_upd, "更新内置规则库", false, false, Action::UpdateRules);

            let b_ed = FRect::new(b_upd.x - 102.0, box_r.y + 11.0, 94.0, 26.0);
            ui.draw_btn(d2d, b_ed, "编辑规则...", true, false, Action::EditRulesModal);

            let b_ap = FRect::new(b_ed.x - 110.0, box_r.y + 11.0, 102.0, 26.0);
            ui.draw_btn(d2d, b_ap, "从剪贴板追加", false, false, Action::AppendRuleClip);

            let total_h = (st.custom_rules.len() as f32) * row_h;
            ui.max_scroll = (total_h - body_h).max(0.0);
            ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

            d2d.push_clip(body_clip);
            for (i, line) in st.custom_rules.iter().enumerate() {
                let y = body_y + (i as f32) * row_h - ui.scroll_y;
                if y + row_h < body_y || y > body_y + body_h {
                    continue;
                }
                if i % 2 == 1 {
                    d2d.fill_rounded(FRect::new(box_r.x + 12.0, y, box_r.w - 30.0, row_h), 5.0, p.surface_sub);
                }
                d2d.draw_text(line, FRect::new(box_r.x + 20.0, y, cw - 48.0, row_h), TextKind::Mono, p.text, AlignH::Left, true);
            }
            d2d.pop_clip();
        }
        SubRoute::Logs => {
            d2d.draw_text("内核运行日志", FRect::new(box_r.x + 16.0, box_r.y + 13.0, 180.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);
            let b_clr = FRect::new(box_r.x + box_r.w - 72.0, box_r.y + 11.0, 56.0, 26.0);
            ui.draw_btn(d2d, b_clr, "清空", false, true, Action::ClearLogs);

            let b_diag = FRect::new(b_clr.x - 106.0, box_r.y + 11.0, 98.0, 26.0);
            ui.draw_btn(d2d, b_diag, "复制诊断报告", false, false, Action::CopyDiag);

            let lh = 22.0_f32;
            let exact_h = (raw_body_h / lh).floor() * lh;
            ui.scrollbar_view_h = exact_h;
            let max_show = st.logs.len().min(200);
            let slice = &st.logs[st.logs.len() - max_show..];
            let total_h = (slice.len() as f32) * lh;
            ui.max_scroll = (total_h - exact_h).max(0.0);
            ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

            let log_clip = FRect::new(box_r.x + 4.0, body_y, box_r.w - 18.0, exact_h.max(lh));
            d2d.push_clip(log_clip);
            for (i, l) in slice.iter().rev().enumerate() {
                let y = body_y + (i as f32) * lh - ui.scroll_y;
                if y + lh < body_y || y > body_y + exact_h {
                    continue;
                }
                d2d.draw_text(
                    &format!("[{}] {}", l.time, l.message),
                    FRect::new(box_r.x + 16.0, y, cw - 40.0, lh),
                    TextKind::Mono,
                    p.text_sub,
                    AlignH::Left,
                    true,
                );
            }
            d2d.pop_clip();
        }
    }

    if ui.max_scroll > 0.5 {
        let track = FRect::new(box_r.x + box_r.w - 10.0, scroll_top_y, 6.0, ui.scrollbar_view_h);
        let hov = ui.hover_pos.map(|(mx, my)| track.contains(mx, my)).unwrap_or(false);
        let drag = ui.scrollbar_drag.is_some();
        ui.scrollbar_track = Some(track);
        ui.scrollbar_thumb = d2d.draw_scrollbar(track, ui.scroll_y, ui.max_scroll, ui.scrollbar_view_h, hov, drag, &p);
    }
}

fn render_traffic_stats(d2d: &mut D2DRenderer, ui: &mut UIState, box_r: FRect, st: &StatusSnapshot) -> f32 {
    let p = ui.palette;
    let snap = st.traffic_stats.as_ref();
    let ov = &st.traffic_overview;

    let today = snap.map(|s| &s.today).unwrap_or(&ov.today);
    let week = snap.map(|s| &s.week).unwrap_or(&ov.week);
    let month = snap.map(|s| &s.month).unwrap_or(&ov.month);
    let all = snap.map(|s| &s.all_time).unwrap_or(&ov.all_time);

    // 1. Top 1x4 Summary Cards
    let gap = 10.0_f32;
    let card_w = (box_r.w - 32.0 - 3.0 * gap) * 0.25;
    let card_h = 62.0_f32;
    let card_y = box_r.y + 14.0;
    let cards = [
        ("今日流量", today, p.brand, Action::SetTrafficNodeScope(TrafficNodeScope::Today)),
        ("本周流量", week, p.green, Action::SetTrafficNodeScope(TrafficNodeScope::Week)),
        ("本月流量", month, p.brand_hi, Action::SetTrafficNodeScope(TrafficNodeScope::Month)),
        ("历史总计", all, p.text, Action::SetTrafficNodeScope(TrafficNodeScope::All)),
    ];
    for (idx, (lbl, tot, accent, act)) in cards.iter().enumerate() {
        let cr = FRect::new(box_r.x + 16.0 + (idx as f32) * (card_w + gap), card_y, card_w, card_h);
        let is_active_scope = matches!(ui.traffic_view, TrafficViewMode::Nodes | TrafficViewMode::Apps)
            && matches!(
                (&ui.traffic_node_scope, idx),
                (TrafficNodeScope::Today, 0)
                    | (TrafficNodeScope::Week, 1)
                    | (TrafficNodeScope::Month, 2)
                    | (TrafficNodeScope::All, 3)
            );
        d2d.fill_rounded(cr, 9.0, if is_active_scope { p.brand_tint } else { p.surface_sub });
        d2d.stroke_rounded(cr, 9.0, if is_active_scope { 1.3 } else { 1.0 }, if is_active_scope { p.brand_border } else { p.border });
        d2d.draw_text(lbl, FRect::new(cr.x + 10.0, cr.y + 6.0, cr.w - 20.0, 15.0), TextKind::Small, p.text_sub, AlignH::Left, false);
        d2d.draw_text(&fmt_bytes(tot.total), FRect::new(cr.x + 10.0, cr.y + 22.0, cr.w - 20.0, 20.0), TextKind::MonoBold, *accent, AlignH::Left, true);
        let sub = format!("↓ {} · ↑ {}", fmt_bytes(tot.down), fmt_bytes(tot.up));
        d2d.draw_text(&sub, FRect::new(cr.x + 10.0, cr.y + 42.0, cr.w - 20.0, 14.0), TextKind::Small, p.text_muted, AlignH::Left, true);
        ui.add_hit(cr, act.clone());
    }

    // 2. Toolbar: Mode Switcher + Node/App Scope + Flush/Reset
    let bar_y = card_y + card_h + 12.0;
    let cur_mode = match ui.traffic_view {
        TrafficViewMode::Daily => "daily",
        TrafficViewMode::Weekly => "weekly",
        TrafficViewMode::Monthly => "monthly",
        TrafficViewMode::Nodes => "nodes",
        TrafficViewMode::Apps => "apps",
    };
    let mode_w = draw_segmented_left_to_right(
        d2d,
        ui,
        box_r.x + 16.0,
        bar_y,
        &[
            ("daily", "按日", Action::SetTrafficView(TrafficViewMode::Daily)),
            ("weekly", "按周", Action::SetTrafficView(TrafficViewMode::Weekly)),
            ("monthly", "按月", Action::SetTrafficView(TrafficViewMode::Monthly)),
            ("nodes", "按节点", Action::SetTrafficView(TrafficViewMode::Nodes)),
            ("apps", "按软件", Action::SetTrafficView(TrafficViewMode::Apps)),
        ],
        cur_mode,
    );

    if matches!(ui.traffic_view, TrafficViewMode::Nodes | TrafficViewMode::Apps) {
        let cur_scope = match ui.traffic_node_scope {
            TrafficNodeScope::Today => "today",
            TrafficNodeScope::Week => "week",
            TrafficNodeScope::Month => "month",
            TrafficNodeScope::All => "all",
        };
        let scope_x = box_r.x + 16.0 + mode_w + 10.0;
        let scope_w = d2d.measure_segmented_width(&["今日", "本周", "本月", "全部"]);
        if scope_x + scope_w <= box_r.x + box_r.w - 172.0 {
            draw_segmented_left_to_right(
                d2d,
                ui,
                scope_x,
                bar_y,
                &[
                    ("today", "今日", Action::SetTrafficNodeScope(TrafficNodeScope::Today)),
                    ("week", "本周", Action::SetTrafficNodeScope(TrafficNodeScope::Week)),
                    ("month", "本月", Action::SetTrafficNodeScope(TrafficNodeScope::Month)),
                    ("all", "全部", Action::SetTrafficNodeScope(TrafficNodeScope::All)),
                ],
                cur_scope,
            );
        }
    }

    let confirming_reset = ui.confirm_reset_traffic.map(|u| Instant::now() < u).unwrap_or(false);
    let b_rst = FRect::new(box_r.x + box_r.w - 92.0, bar_y + 1.0, 76.0, 26.0);
    ui.draw_btn(d2d, b_rst, if confirming_reset { "确认清空" } else { "清空统计" }, false, true, Action::ResetTrafficStats);

    let b_fls = FRect::new(b_rst.x - 84.0, bar_y + 1.0, 76.0, 26.0);
    ui.draw_btn(d2d, b_fls, "立即存盘", false, false, Action::FlushTrafficStats);

    let footer_h = 24.0_f32;
    let footer_y = box_r.y + box_r.h - footer_h - 4.0;
    let mut cur_y = bar_y + 36.0;

    // 3. Optional Bar Chart for Period Modes
    let Some(s) = snap else {
        d2d.draw_text("正在加载持久化流量统计...", FRect::new(box_r.x + 16.0, cur_y + 40.0, box_r.w - 32.0, 24.0), TextKind::Body, p.text_muted, AlignH::Center, true);
        ui.max_scroll = 0.0;
        ui.scroll_y = 0.0;
        return cur_y;
    };

    if !matches!(ui.traffic_view, TrafficViewMode::Nodes | TrafficViewMode::Apps) {
        let chart_h = ((footer_y - cur_y) * 0.36).clamp(112.0, 152.0);
        let chart_r = FRect::new(box_r.x + 16.0, cur_y, box_r.w - 32.0, chart_h);
        let chart_items: Vec<(String, u64, u64)> = match ui.traffic_view {
            TrafficViewMode::Daily => s
                .daily
                .iter()
                .take(14)
                .rev()
                .map(|b| (b.key.get(5..).unwrap_or(&b.key).replace('-', "/"), b.up, b.down))
                .collect(),
            TrafficViewMode::Weekly => s
                .weekly
                .iter()
                .take(8)
                .rev()
                .map(|b| {
                    let short = b.key.split('-').nth(1).unwrap_or(&b.key).to_string();
                    (short, b.up, b.down)
                })
                .collect(),
            TrafficViewMode::Monthly => s
                .monthly
                .iter()
                .take(12)
                .rev()
                .map(|b| (b.key.clone(), b.up, b.down))
                .collect(),
            TrafficViewMode::Nodes | TrafficViewMode::Apps => Vec::new(),
        };
        d2d.draw_traffic_bars(chart_r, &chart_items, &p);
        cur_y += chart_h + 10.0;
    }

    // 4. Table Header
    let th_y = cur_y;
    let th_r = FRect::new(box_r.x + 12.0, th_y, box_r.w - 28.0, 24.0);
    d2d.fill_rounded(th_r, 6.0, p.surface_sub);
    let cw = box_r.w;
    let mid_w = cw - 562.0;
    if ui.traffic_view == TrafficViewMode::Nodes {
        d2d.draw_text("节点名称", FRect::new(box_r.x + 20.0, th_y, 180.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
        if mid_w >= 60.0 {
            d2d.draw_text("节点地址", FRect::new(box_r.x + 204.0, th_y, mid_w, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
        }
    } else if ui.traffic_view == TrafficViewMode::Apps {
        d2d.draw_text("软件进程", FRect::new(box_r.x + 20.0, th_y, 180.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
        if mid_w >= 60.0 {
            d2d.draw_text("占比分布", FRect::new(box_r.x + 204.0, th_y, mid_w, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
        }
    } else {
        let col_title = match ui.traffic_view {
            TrafficViewMode::Daily => "日期",
            TrafficViewMode::Weekly => "周期",
            TrafficViewMode::Monthly => "月份",
            TrafficViewMode::Nodes | TrafficViewMode::Apps => "名称",
        };
        d2d.draw_text(col_title, FRect::new(box_r.x + 20.0, th_y, 180.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
        if mid_w >= 60.0 {
            d2d.draw_text("分布", FRect::new(box_r.x + 204.0, th_y, mid_w, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
        }
    }
    d2d.draw_text("上行", FRect::new(box_r.x + cw - 344.0, th_y, 82.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
    d2d.draw_text("下行", FRect::new(box_r.x + cw - 254.0, th_y, 82.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
    d2d.draw_text("合计", FRect::new(box_r.x + cw - 164.0, th_y, 84.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);
    d2d.draw_text("占比", FRect::new(box_r.x + cw - 72.0, th_y, 50.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Right, true);

    let row_h = 28.0_f32;
    let tbl_body_y = th_y + 26.0;
    let raw_h = (footer_y - tbl_body_y - 4.0).max(row_h);
    let body_h = (raw_h / row_h).floor().max(1.0) * row_h;
    ui.scrollbar_view_h = body_h;
    let clip_r = FRect::new(box_r.x + 4.0, tbl_body_y, box_r.w - 18.0, body_h);

    if ui.traffic_view == TrafficViewMode::Nodes {
        let nodes = match ui.traffic_node_scope {
            TrafficNodeScope::Today => &s.nodes_today,
            TrafficNodeScope::Week => &s.nodes_week,
            TrafficNodeScope::Month => &s.nodes_month,
            TrafficNodeScope::All => &s.nodes_all,
        };
        let total_h = (nodes.len() as f32) * row_h;
        ui.max_scroll = (total_h - body_h).max(0.0);
        ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

        if nodes.is_empty() {
            d2d.draw_text("该时间范围内暂无节点流量记录", FRect::new(box_r.x + 16.0, tbl_body_y + 24.0, box_r.w - 32.0, 22.0), TextKind::Small, p.text_muted, AlignH::Center, true);
        } else {
            d2d.push_clip(clip_r);
            for (i, n) in nodes.iter().enumerate() {
                let y = tbl_body_y + (i as f32) * row_h - ui.scroll_y;
                if y + row_h < tbl_body_y || y > tbl_body_y + body_h {
                    continue;
                }
                if i % 2 == 1 {
                    d2d.fill_rounded(FRect::new(box_r.x + 12.0, y, box_r.w - 30.0, row_h), 5.0, p.surface_sub);
                }
                let addr_disp = if n.key == "_other" { "历史 <1MB 已归并".to_string() } else { n.key.clone() };
                d2d.draw_text(&n.name, FRect::new(box_r.x + 20.0, y, 178.0, row_h), TextKind::BodyBold, p.text, AlignH::Left, true);
                if mid_w >= 60.0 {
                    d2d.draw_text(&addr_disp, FRect::new(box_r.x + 204.0, y, mid_w, row_h), TextKind::Mono, p.text_muted, AlignH::Left, true);
                }
                d2d.draw_text(&fmt_bytes(n.up), FRect::new(box_r.x + cw - 344.0, y, 82.0, row_h), TextKind::Mono, p.green, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(n.down), FRect::new(box_r.x + cw - 254.0, y, 82.0, row_h), TextKind::Mono, p.brand, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(n.total), FRect::new(box_r.x + cw - 164.0, y, 84.0, row_h), TextKind::MonoBold, p.text, AlignH::Right, true);
                d2d.draw_text(&format!("{:.1}%", n.pct), FRect::new(box_r.x + cw - 72.0, y, 50.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);
            }
            d2d.pop_clip();
        }
    } else if ui.traffic_view == TrafficViewMode::Apps {
        let apps = match ui.traffic_node_scope {
            TrafficNodeScope::Today => &s.apps_today,
            TrafficNodeScope::Week => &s.apps_week,
            TrafficNodeScope::Month => &s.apps_month,
            TrafficNodeScope::All => &s.apps_all,
        };
        let total_h = (apps.len() as f32) * row_h;
        ui.max_scroll = (total_h - body_h).max(0.0);
        ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

        if apps.is_empty() {
            d2d.draw_text("该时间范围内暂无代理软件流量记录（仅统计走代理通道的进程）", FRect::new(box_r.x + 16.0, tbl_body_y + 24.0, box_r.w - 32.0, 22.0), TextKind::Small, p.text_muted, AlignH::Center, true);
        } else {
            d2d.push_clip(clip_r);
            for (i, a) in apps.iter().enumerate() {
                let y = tbl_body_y + (i as f32) * row_h - ui.scroll_y;
                if y + row_h < tbl_body_y || y > tbl_body_y + body_h {
                    continue;
                }
                if i % 2 == 1 {
                    d2d.fill_rounded(FRect::new(box_r.x + 12.0, y, box_r.w - 30.0, row_h), 5.0, p.surface_sub);
                }
                d2d.draw_text(&a.name, FRect::new(box_r.x + 20.0, y, 178.0, row_h), TextKind::BodyBold, p.text, AlignH::Left, true);
                if mid_w >= 60.0 {
                    let track_w = mid_w.clamp(60.0, 240.0);
                    draw_traffic_split_bar(d2d, box_r.x + 204.0, y + 10.5, track_w, a.pct / 100.0, a.up, a.down, &p);
                }
                d2d.draw_text(&fmt_bytes(a.up), FRect::new(box_r.x + cw - 344.0, y, 82.0, row_h), TextKind::Mono, p.green, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(a.down), FRect::new(box_r.x + cw - 254.0, y, 82.0, row_h), TextKind::Mono, p.brand, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(a.total), FRect::new(box_r.x + cw - 164.0, y, 84.0, row_h), TextKind::MonoBold, p.text, AlignH::Right, true);
                d2d.draw_text(&format!("{:.1}%", a.pct), FRect::new(box_r.x + cw - 72.0, y, 50.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);
            }
            d2d.pop_clip();
        }
    } else {
        let rows: &[crate::core_bridge::TrafficPeriodBucket] = match ui.traffic_view {
            TrafficViewMode::Daily => &s.daily,
            TrafficViewMode::Weekly => &s.weekly,
            TrafficViewMode::Monthly => &s.monthly,
            TrafficViewMode::Nodes | TrafficViewMode::Apps => &[],
        };
        let peak_row = rows.iter().map(|r| r.total).max().unwrap_or(0).max(1);
        let total_h = (rows.len() as f32) * row_h;
        ui.max_scroll = (total_h - body_h).max(0.0);
        ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);

        d2d.push_clip(clip_r);
        for (i, r) in rows.iter().enumerate() {
            let y = tbl_body_y + (i as f32) * row_h - ui.scroll_y;
            if y + row_h < tbl_body_y || y > tbl_body_y + body_h {
                continue;
            }
            if i % 2 == 1 {
                d2d.fill_rounded(FRect::new(box_r.x + 12.0, y, box_r.w - 30.0, row_h), 5.0, p.surface_sub);
            }
            d2d.draw_text(&r.label, FRect::new(box_r.x + 20.0, y, 180.0, row_h), TextKind::Mono, p.text, AlignH::Left, true);
            if mid_w >= 60.0 {
                let track_w = mid_w.clamp(60.0, 240.0);
                let ratio = if r.total > 0 { r.total as f64 / peak_row as f64 } else { 0.0 };
                draw_traffic_split_bar(d2d, box_r.x + 204.0, y + 10.5, track_w, ratio, r.up, r.down, &p);
            }
            let pct = if peak_row > 0 && r.total > 0 { (r.total as f64 / peak_row as f64) * 100.0 } else { 0.0 };
            d2d.draw_text(&fmt_bytes(r.up), FRect::new(box_r.x + cw - 344.0, y, 82.0, row_h), TextKind::Mono, p.green, AlignH::Right, true);
            d2d.draw_text(&fmt_bytes(r.down), FRect::new(box_r.x + cw - 254.0, y, 82.0, row_h), TextKind::Mono, p.brand, AlignH::Right, true);
            d2d.draw_text(&fmt_bytes(r.total), FRect::new(box_r.x + cw - 164.0, y, 84.0, row_h), TextKind::MonoBold, p.text, AlignH::Right, true);
            d2d.draw_text(&format!("{:.0}%", pct), FRect::new(box_r.x + cw - 72.0, y, 50.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);
        }
        d2d.pop_clip();
    }

    // 5. Footer Status Strip
    d2d.draw_line(box_r.x + 16.0, footer_y - 2.0, box_r.x + box_r.w - 16.0, footer_y - 2.0, 1.0, p.border_soft);
    let flush_txt = if s.last_flush_at.is_empty() {
        "尚未写盘".to_string()
    } else {
        format!("上次存盘 {}", s.last_flush_at)
    };
    let foot = format!(
        "按北京时间(UTC+8)聚合存盘 · 退出/关机自动保存 · 待存增量 {} · {}",
        fmt_bytes(s.pending_bytes),
        flush_txt
    );
    d2d.draw_text(&foot, FRect::new(box_r.x + 16.0, footer_y, box_r.w - 32.0, footer_h), TextKind::Small, p.text_muted, AlignH::Left, true);
    tbl_body_y
}

fn draw_traffic_split_bar(
    d2d: &D2DRenderer,
    x: f32,
    y: f32,
    track_w: f32,
    ratio: f64,
    up: u64,
    down: u64,
    p: &Palette,
) {
    let h = 7.0_f32;
    let rad = 3.5_f32;
    d2d.fill_rounded(FRect::new(x, y, track_w, h), rad, p.border);
    let tot = up.saturating_add(down);
    if tot == 0 || ratio <= 0.0 {
        return;
    }
    let fill_w = ((ratio.clamp(0.0, 1.0) as f32) * track_w).clamp(3.0, track_w);
    if up == 0 {
        d2d.fill_rounded(FRect::new(x, y, fill_w, h), rad, p.brand);
        return;
    }
    if down == 0 {
        d2d.fill_rounded(FRect::new(x, y, fill_w, h), rad, p.green);
        return;
    }
    let up_w = (fill_w * (up as f64 / tot as f64) as f32).clamp(0.0, fill_w);
    let down_w = (fill_w - up_w).max(0.0);
    if fill_w < 6.0 || up_w < 2.5 || down_w < 2.5 {
        let dom_col = if up >= down { p.green } else { p.brand };
        d2d.fill_rounded(FRect::new(x, y, fill_w, h), rad, dom_col);
        return;
    }
    let gap = 1.5_f32;
    let left_w = (up_w - gap * 0.5).max(2.0);
    let right_w = (down_w - gap * 0.5).max(2.0);
    d2d.fill_rounded(FRect::new(x, y, left_w, h), rad, p.green);
    d2d.fill_rounded(FRect::new(x + left_w + gap, y, right_w, h), rad, p.brand);
}

fn render_settings(d2d: &mut D2DRenderer, ui: &mut UIState, cx: f32, cw: f32, dip_h: f32, st: &StatusSnapshot) {
    let p = ui.palette;
    d2d.draw_text("系统设置", FRect::new(cx, 16.0, 200.0, 26.0), TextKind::H1, p.text, AlignH::Left, false);
    d2d.draw_text(
        "TUN 守护服务、网络端口、系统集成与程序更新",
        FRect::new(cx, 44.0, 420.0, 18.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        false,
    );

    let sb_reserve = 12.0_f32;
    let body_w = cw - sb_reserve;
    let top_y = 74.0_f32;
    let view_h = (dip_h - top_y - 14.0).max(280.0);
    let content_h = 546.0_f32;
    ui.max_scroll = (content_h - view_h).max(0.0);
    ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);
    ui.scrollbar_view_h = view_h;

    let clip = FRect::new(cx - 4.0, top_y - 2.0, body_w + 8.0, view_h + 4.0);
    d2d.push_clip(clip);
    ui.clip_rect = Some(clip);

    let y0 = top_y - ui.scroll_y;

    // Card 1: TUN Service & Config
    let c1 = FRect::new(cx, y0, body_w, 316.0);
    d2d.draw_card(c1, &p, false);
    d2d.draw_text("TUN 虚拟网卡与特权守护服务 (KestrelMaxService)", FRect::new(c1.x + 18.0, c1.y + 14.0, 380.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);

    let svc_state = st.tun.as_ref().map(|t| t.service_state.as_str()).unwrap_or("not_installed");
    let svc_running = svc_state == "running";
    let (slbl, sfg, sbg) = match svc_state {
        "running" => ("已安装并运行中 (无感可用)", p.green, p.green_tint),
        "stopped" => ("已安装但未启动", p.amber, p.amber_tint),
        "start_pending" => ("正在启动...", p.amber, p.amber_tint),
        _ => ("未安装 (需授权一次 UAC)", p.amber, p.amber_tint),
    };
    d2d.draw_pill(c1.x + c1.w - 196.0, c1.y + 13.0, slbl, sfg, sbg, None);

    let b_ins = FRect::new(c1.x + 18.0, c1.y + 46.0, 194.0, 28.0);
    let ins_lbl = if svc_running { "重装 / 修复服务 (UAC)" } else { "安装 / 启动服务 (仅一次 UAC)" };
    ui.draw_btn(d2d, b_ins, ins_lbl, !svc_running, false, Action::InstallTunSvc(false));

    let b_un = FRect::new(b_ins.x + 206.0, c1.y + 46.0, 90.0, 28.0);
    ui.draw_btn(d2d, b_un, "卸载服务", false, true, Action::UninstallTunSvc);

    d2d.draw_line(c1.x + 18.0, c1.y + 84.0, c1.x + c1.w - 18.0, c1.y + 84.0, 1.0, p.border_soft);

    d2d.draw_text("TUN 协议栈:", FRect::new(c1.x + 18.0, c1.y + 94.0, 100.0, 28.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let stk_cur = match st.tun_stack.as_str() { "gvisor" => "gvisor", "system" => "system", _ => "mixed" };
    draw_segmented_left_to_right(
        d2d,
        ui,
        c1.x + 132.0,
        c1.y + 94.0,
        &[
            ("mixed", "Mixed (推荐)", Action::SetTunStack("mixed")),
            ("gvisor", "gVisor", Action::SetTunStack("gvisor")),
            ("system", "System", Action::SetTunStack("system")),
        ],
        stk_cur,
    );
    d2d.draw_text(
        "Mixed: TCP 走系统原生栈高吞吐，UDP 走 gVisor 稳兼容",
        FRect::new(c1.x + 382.0, c1.y + 94.0, (c1.w - 400.0).max(160.0), 28.0),
        TextKind::Small,
        p.text_muted,
        AlignH::Left,
        true,
    );

    d2d.draw_text("虚拟网卡 MTU:", FRect::new(c1.x + 18.0, c1.y + 134.0, 110.0, 28.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let mtu_cur = match st.tun_mtu { 1400 => "1400", 1450 => "1450", _ => "1500" };
    draw_segmented_left_to_right(
        d2d,
        ui,
        c1.x + 132.0,
        c1.y + 134.0,
        &[
            ("1400", "1400", Action::SetTunMTU(1400)),
            ("1450", "1450", Action::SetTunMTU(1450)),
            ("1500", "1500", Action::SetTunMTU(1500)),
        ],
        mtu_cur,
    );

    d2d.draw_text("NRPT 严格防 DNS 泄露:", FRect::new(c1.x + 332.0, c1.y + 134.0, 160.0, 28.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let sr_sw = FRect::new(c1.x + 494.0, c1.y + 136.0, 44.0, 24.0);
    d2d.draw_toggle_switch(sr_sw.x, sr_sw.y, st.tun_strict_route, ui.is_hovered(sr_sw), &p);
    ui.add_hit(sr_sw, Action::ToggleTunStrict);

    let block_stun = effective_block_stun_bypass(st);
    d2d.draw_text("STUN / WebRTC 防泄露:", FRect::new(c1.x + 18.0, c1.y + 174.0, 162.0, 28.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let stun_sw = FRect::new(c1.x + 184.0, c1.y + 176.0, 44.0, 24.0);
    d2d.draw_toggle_switch(stun_sw.x, stun_sw.y, block_stun, ui.is_hovered(stun_sw), &p);
    ui.add_hit(stun_sw, Action::ToggleBlockStun);
    let (stun_desc, stun_col) = if block_stun {
        ("已开启（强制 STUN/TURN 走代理，防 WebRTC 泄露）", p.text_muted)
    } else {
        ("已关闭（STUN 允许绕过直连，可能暴露真实 IP）", p.amber)
    };
    d2d.draw_text(
        stun_desc,
        FRect::new(c1.x + 240.0, c1.y + 174.0, (c1.w - 258.0).max(160.0), 28.0),
        TextKind::Small,
        stun_col,
        AlignH::Left,
        true,
    );

    d2d.draw_line(c1.x + 18.0, c1.y + 212.0, c1.x + c1.w - 18.0, c1.y + 212.0, 1.0, p.border_soft);

    d2d.draw_text(
        &settings_bypass_domains_text(&st.tun_bypass_domains, block_stun),
        FRect::new(c1.x + 18.0, c1.y + 222.0, c1.w - 148.0, 28.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let b_byp = FRect::new(c1.x + c1.w - 120.0, c1.y + 222.0, 102.0, 28.0);
    ui.draw_btn(d2d, b_byp, "编辑过滤域名", false, false, Action::EditBypassDomains);

    d2d.draw_text(
        &format!("路由排除网段: {}", if st.tun_exclude_cidrs.is_empty() { "(默认绕过 10/8, 172.16/12, 192.168/16, 100.64/10)".to_string() } else { st.tun_exclude_cidrs.join(", ") }),
        FRect::new(c1.x + 18.0, c1.y + 264.0, c1.w - 148.0, 28.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let b_exc = FRect::new(c1.x + c1.w - 120.0, c1.y + 264.0, 102.0, 28.0);
    ui.draw_btn(d2d, b_exc, "编辑排除网段", false, false, Action::EditExcludeCIDRs);

    // Card 2: Ports, Failover, System Integration
    let gap = 14.0_f32;
    let hw = (body_w - gap) * 0.5;
    let c2 = FRect::new(cx, c1.y + c1.h + 14.0, hw, 200.0);
    d2d.draw_card(c2, &p, false);
    d2d.draw_text("本地端口与传输策略", FRect::new(c2.x + 18.0, c2.y + 14.0, 200.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);

    let s5_disp = if st.socks_addr.is_empty() { "127.0.0.1:23457".to_string() } else { st.socks_addr.clone() };
    let hp_disp = if st.http_addr.is_empty() { ":23456".to_string() } else { st.http_addr.replace("127.0.0.1", "") };
    let lp_active = st.local_proxy.as_ref().map(|lp| lp.listeners_active).unwrap_or(true);
    let lp_s5 = st.local_proxy.as_ref().map(|lp| lp.socks_port).unwrap_or_else(|| parse_port_from_addr(&st.socks_addr));
    let lp_hp = st.local_proxy.as_ref().map(|lp| lp.http_port).unwrap_or_else(|| parse_port_from_addr(&st.http_addr));
    let has_sensitive_port = is_sensitive_proxy_port(lp_s5) || is_sensitive_proxy_port(lp_hp);
    let lp_tag = if lp_active { "监听中" } else { "纯TUN静音" };
    d2d.draw_text(
        &format!("SOCKS5 {} · HTTP {} ({})", s5_disp, hp_disp, lp_tag),
        FRect::new(c2.x + 18.0, c2.y + 46.0, c2.w - 178.0, 26.0),
        TextKind::Mono,
        if has_sensitive_port { p.amber } else { p.text },
        AlignH::Left,
        true,
    );
    if has_sensitive_port {
        let b_mig = FRect::new(c2.x + c2.w - 186.0, c2.y + 46.0, 88.0, 26.0);
        ui.draw_btn(d2d, b_mig, "迁移高位端口", true, false, Action::MigrateSafePorts);
    } else {
        let b_sil = FRect::new(c2.x + c2.w - 166.0, c2.y + 46.0, 68.0, 26.0);
        ui.draw_btn(d2d, b_sil, if lp_active { "静音端口" } else { "恢复监听" }, false, false, Action::ToggleListeners);
    }
    let b_port = FRect::new(c2.x + c2.w - 92.0, c2.y + 46.0, 74.0, 26.0);
    ui.draw_btn(d2d, b_port, "修改端口", false, false, Action::EditPortsModal);

    let hop_disp = if st.hop_range.is_empty() { "单端口".to_string() } else { st.hop_range.clone() };
    d2d.draw_text(
        &format!("Smart-Brutal: 上{} / 下{} Mbps · 跃迁 {}", st.up_mbps, st.down_mbps, hop_disp),
        FRect::new(c2.x + 18.0, c2.y + 82.0, c2.w - 116.0, 26.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let b_prm = FRect::new(c2.x + c2.w - 92.0, c2.y + 82.0, 74.0, 26.0);
    ui.draw_btn(d2d, b_prm, "调优参数", false, false, Action::EditParamsModal);

    d2d.draw_text("节点自动故障转移:", FRect::new(c2.x + 18.0, c2.y + 120.0, 150.0, 24.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let fo_sw = FRect::new(c2.x + c2.w - 60.0, c2.y + 120.0, 44.0, 24.0);
    d2d.draw_toggle_switch(fo_sw.x, fo_sw.y, st.auto_failover, ui.is_hovered(fo_sw), &p);
    ui.add_hit(fo_sw, Action::ToggleFailover);

    d2d.draw_text("关闭窗口最小化到托盘:", FRect::new(c2.x + 18.0, c2.y + 158.0, 170.0, 24.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let ct_sw = FRect::new(c2.x + c2.w - 60.0, c2.y + 158.0, 44.0, 24.0);
    d2d.draw_toggle_switch(ct_sw.x, ct_sw.y, st.close_to_tray, ui.is_hovered(ct_sw), &p);
    ui.add_hit(ct_sw, Action::SetCloseToTray(!st.close_to_tray));

    let c3 = FRect::new(cx + hw + gap, c2.y, hw, 200.0);
    d2d.draw_card(c3, &p, false);
    d2d.draw_text("系统集成与版本更新", FRect::new(c3.x + 18.0, c3.y + 14.0, 200.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);

    let autostart = st.app_install.as_ref().map(|a| a.autostart).unwrap_or(false);
    d2d.draw_text("开机自启动 (最小化托盘):", FRect::new(c3.x + 18.0, c3.y + 48.0, 180.0, 24.0), TextKind::Body, p.text_sub, AlignH::Left, true);
    let as_sw = FRect::new(c3.x + c3.w - 60.0, c3.y + 48.0, 44.0, 24.0);
    d2d.draw_toggle_switch(as_sw.x, as_sw.y, autostart, ui.is_hovered(as_sw), &p);
    ui.add_hit(as_sw, Action::ToggleAutostart);

    let b_chk = FRect::new(c3.x + 18.0, c3.y + 98.0, 94.0, 28.0);
    ui.draw_btn(d2d, b_chk, "检查更新", false, false, Action::CheckUpdate);

    if st.update_available {
        let b_app = FRect::new(b_chk.x + 104.0, c3.y + 98.0, 124.0, 28.0);
        ui.draw_btn(d2d, b_app, &format!("更新 {}", st.latest_version), true, false, Action::ApplyUpdate);
    }

    if let Some(upd) = &st.update_state {
        match upd.status.as_str() {
            "downloading" => {
                let pct = upd.pct.clamp(0, 100) as f32 / 100.0;
                let bar_w = (c3.w - 36.0).max(80.0);
                d2d.fill_rounded(FRect::new(c3.x + 18.0, c3.y + 138.0, bar_w, 8.0), 4.0, p.surface_sub);
                if pct > 0.0 {
                    d2d.fill_rounded(FRect::new(c3.x + 18.0, c3.y + 138.0, (bar_w * pct).max(8.0), 8.0), 4.0, p.brand);
                }
                let dl_mb = (upd.downloaded as f32) / (1024.0 * 1024.0);
                let tot_mb = (upd.total as f32) / (1024.0 * 1024.0);
                let label = if upd.total > 0 {
                    format!("正在下载更新 {}% ({:.1} / {:.1} MB)", upd.pct, dl_mb, tot_mb)
                } else {
                    format!("正在下载更新 {}%...", upd.pct)
                };
                d2d.draw_text(&label, FRect::new(c3.x + 18.0, c3.y + 152.0, bar_w, 22.0), TextKind::Small, p.brand, AlignH::Left, true);
            }
            "applying" => {
                d2d.draw_text("校验通过，正在启动安装程序热升级...", FRect::new(c3.x + 18.0, c3.y + 142.0, c3.w - 36.0, 24.0), TextKind::Small, p.brand, AlignH::Left, true);
            }
            "error" if !upd.error.is_empty() => {
                d2d.draw_text(&format!("更新失败: {}", upd.error), FRect::new(c3.x + 18.0, c3.y + 142.0, c3.w - 36.0, 24.0), TextKind::Small, p.red, AlignH::Left, true);
            }
            "up_to_date" => {
                d2d.draw_text("当前已是最新版本", FRect::new(c3.x + 18.0, c3.y + 142.0, c3.w - 36.0, 24.0), TextKind::Small, p.green, AlignH::Left, true);
            }
            _ => {
                let inst_lbl = if let Some(a) = &st.app_install {
                    if a.installed && !a.install_dir.is_empty() {
                        format!("已安装: {}", a.install_dir)
                    } else if a.installed {
                        "安装状态: 已安装至系统".to_string()
                    } else {
                        "安装状态: 绿色便携运行中".to_string()
                    }
                } else {
                    "安装状态: 绿色便携运行中".to_string()
                };
                d2d.draw_text(&inst_lbl, FRect::new(c3.x + 18.0, c3.y + 142.0, c3.w - 36.0, 24.0), TextKind::Small, p.text_muted, AlignH::Left, true);
            }
        }
    } else {
        let inst_lbl = if let Some(a) = &st.app_install {
            if a.installed && !a.install_dir.is_empty() {
                format!("已安装: {}", a.install_dir)
            } else if a.installed {
                "安装状态: 已安装至系统".to_string()
            } else {
                "安装状态: 绿色便携运行中".to_string()
            }
        } else {
            "安装状态: 绿色便携运行中".to_string()
        };
        d2d.draw_text(&inst_lbl, FRect::new(c3.x + 18.0, c3.y + 142.0, c3.w - 36.0, 24.0), TextKind::Small, p.text_muted, AlignH::Left, true);
    }

    ui.clip_rect = None;
    d2d.pop_clip();

    if ui.max_scroll > 0.5 {
        let track = FRect::new(cx + cw - 6.0, top_y, 6.0, view_h);
        let hov = ui.hover_pos.map(|(mx, my)| track.contains(mx, my)).unwrap_or(false);
        let drag = ui.scrollbar_drag.is_some();
        ui.scrollbar_track = Some(track);
        ui.scrollbar_thumb = d2d.draw_scrollbar(track, ui.scroll_y, ui.max_scroll, view_h, hov, drag, &p);
    }
}

pub fn dispatch_action(
    act: Action,
    ui: &mut UIState,
    client: &CoreClient,
    st: &StatusSnapshot,
    hwnd_raw: isize,
) {
    match act {
        Action::SwitchTab(t) => {
            if ui.tab != t {
                ui.tab = t;
                ui.scroll_y = 0.0;
                ui.confirm_delete = None;
                if let Ok(mut g) = client.shared.lock() {
                    g.active_tab = t.api_name().to_string();
                }
                client.send(CoreCmd::Refresh);
            }
        }
        Action::ToggleConnect => {
            let busy = st.state == "connected" || st.state == "connecting";
            if busy && !confirm_if_guard_locked(hwnd_raw, st, "断开安全隧道") {
                return;
            }
            client.post_empty(if busy { "/api/disconnect" } else { "/api/connect" });
        }
        Action::PingNow => client.send(CoreCmd::PingNow),
        Action::RotateSNI => {
            if !st.sni_rotating {
                client.send(CoreCmd::RotateSNI);
            }
        }
        Action::CopyTerminalProxy => {
            let hp = if st.http_addr.is_empty() { "127.0.0.1:23456" } else { &st.http_addr };
            let s5 = if st.socks_addr.is_empty() { "127.0.0.1:23457" } else { &st.socks_addr };
            let cmd = format!(
                "$env:HTTP_PROXY=\"http://{}\"; $env:HTTPS_PROXY=\"http://{}\"; $env:ALL_PROXY=\"socks5://{}\"",
                hp, hp, s5
            );
            if let Ok(mut cb) = arboard::Clipboard::new() {
                let _ = cb.set_text(cmd);
            }
            if let Ok(mut g) = client.shared.lock() {
                g.push_toast("已复制 PowerShell 终端代理命令到剪贴板", false);
            }
        }
        Action::SwitchPrevNode | Action::SwitchNextNode => {
            if !confirm_if_guard_locked(hwnd_raw, st, "切换代理节点") {
                return;
            }
            if !st.nodes.is_empty() {
                let len = st.nodes.len();
                let cur_pos = st
                    .nodes
                    .iter()
                    .position(|n| n.index as i32 == st.active_node)
                    .unwrap_or(0);
                let next_pos = if matches!(act, Action::SwitchNextNode) {
                    (cur_pos + 1) % len
                } else {
                    (cur_pos + len - 1) % len
                };
                let target_idx = st.nodes[next_pos].index;
                client.post_json("/api/nodes/select", serde_json::json!({ "index": target_idx }));
            }
        }
        Action::SetRoute(m) => {
            if m != "global" && !confirm_if_guard_locked(hwnd_raw, st, "切换为非 Global 路由模式") {
                return;
            }
            client.post_json("/api/mode/route", serde_json::json!({ "mode": m }));
        }
        Action::SetTransport(t) => client.post_json("/api/mode/transport", serde_json::json!({ "transport": t })),
        Action::ToggleIPv6 => {
            if !st.enable_ipv6 && !confirm_if_guard_locked(hwnd_raw, st, "开启 IPv6 双栈") {
                return;
            }
            client.post_json("/api/mode/ipv6", serde_json::json!({ "enabled": !st.enable_ipv6 }));
        }
        Action::ToggleTun => {
            if st.tun_enabled && !confirm_if_guard_locked(hwnd_raw, st, "关闭 TUN 虚拟网卡") {
                return;
            }
            client.post_json("/api/tun/toggle", serde_json::json!({ "enabled": !st.tun_enabled }));
        }
        Action::InstallTunSvc(auto_en) => {
            client.send(CoreCmd::Post {
                path: "/api/tun/service/install".to_string(),
                body: Some(serde_json::json!({ "auto_enable": auto_en })),
                ok_msg: Some("正在请求 UAC 授权安装服务...".to_string()),
            });
        }
        Action::UninstallTunSvc => {
            if !confirm_if_guard_locked(hwnd_raw, st, "卸载 TUN 守护服务") {
                return;
            }
            client.post_empty("/api/tun/service/uninstall");
        }
        Action::SetTunMTU(mtu) => {
            client.post_json(
                "/api/tun/settings",
                serde_json::json!({
                    "mtu": mtu,
                    "strict_route": st.tun_strict_route,
                    "stack": if st.tun_stack.is_empty() { "mixed" } else { &st.tun_stack },
                    "bypass_domains": st.tun_bypass_domains,
                    "exclude_cidrs": st.tun_exclude_cidrs
                }),
            );
        }
        Action::SetTunStack(stk) => {
            let mtu = if st.tun_mtu > 0 { st.tun_mtu } else { 1500 };
            client.post_json(
                "/api/tun/settings",
                serde_json::json!({
                    "mtu": mtu,
                    "strict_route": st.tun_strict_route,
                    "stack": stk,
                    "bypass_domains": st.tun_bypass_domains,
                    "exclude_cidrs": st.tun_exclude_cidrs
                }),
            );
        }
        Action::ToggleTunStrict => {
            if st.tun_strict_route && !confirm_if_guard_locked(hwnd_raw, st, "关闭 TUN 严格路由") {
                return;
            }
            let mtu = if st.tun_mtu > 0 { st.tun_mtu } else { 1500 };
            client.post_json(
                "/api/tun/settings",
                serde_json::json!({
                    "mtu": mtu,
                    "strict_route": !st.tun_strict_route,
                    "stack": if st.tun_stack.is_empty() { "mixed" } else { &st.tun_stack },
                    "bypass_domains": st.tun_bypass_domains,
                    "exclude_cidrs": st.tun_exclude_cidrs
                }),
            );
        }
        Action::ToggleBlockStun => {
            if effective_block_stun_bypass(st) && !confirm_if_guard_locked(hwnd_raw, st, "关闭 STUN 防泄露") {
                return;
            }
            client.set_block_stun_bypass(!effective_block_stun_bypass(st));
        }
        Action::EditBypassDomains => {
            let init = st.tun_bypass_domains.join(", ");
            if let Some(val) = prompt_text_dialog(hwnd_raw, "编辑 Fake-IP 过滤域名", "请输入域名或通配符后缀（逗号分隔，如 *.msftncsi.com, nas.example.com；* 只匹配一级）:", &init, false) {
                let domains: Vec<String> = val.split(|c| c == ',' || c == '\n').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                let mtu = if st.tun_mtu > 0 { st.tun_mtu } else { 1500 };
                client.post_json(
                    "/api/tun/settings",
                    serde_json::json!({
                        "mtu": mtu,
                        "strict_route": st.tun_strict_route,
                        "stack": if st.tun_stack.is_empty() { "mixed" } else { &st.tun_stack },
                        "bypass_domains": domains,
                        "exclude_cidrs": st.tun_exclude_cidrs
                    }),
                );
            }
        }
        Action::EditExcludeCIDRs => {
            let init = st.tun_exclude_cidrs.join(", ");
            if let Some(val) = prompt_text_dialog(hwnd_raw, "编辑 TUN 路由排除网段", "请输入额外绕过 TUN 的 CIDR 或 IP（逗号分隔，如 192.168.50.0/24）:", &init, false) {
                let cidrs: Vec<String> = val.split(|c| c == ',' || c == '\n').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                let mtu = if st.tun_mtu > 0 { st.tun_mtu } else { 1500 };
                client.post_json(
                    "/api/tun/settings",
                    serde_json::json!({
                        "mtu": mtu,
                        "strict_route": st.tun_strict_route,
                        "stack": if st.tun_stack.is_empty() { "mixed" } else { &st.tun_stack },
                        "bypass_domains": st.tun_bypass_domains,
                        "exclude_cidrs": cidrs
                    }),
                );
            }
        }
        Action::ToggleSysProxy => client.post_json("/api/proxy/toggle", serde_json::json!({ "enabled": !st.sys_proxy })),
        Action::RebindSysProxy => client.post_empty("/api/proxy/rebind"),
        Action::ImportClip => {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(txt) = cb.get_text() {
                    let t = txt.trim().to_string();
                    if t.is_empty() {
                        if let Ok(mut g) = client.shared.lock() {
                            g.push_toast("剪贴板为空", true);
                        }
                    } else {
                        let grp = match &ui.node_filter {
                            NodeGroupFilter::Custom(g) => g.clone(),
                            _ => String::new(),
                        };
                        client.post_json("/api/nodes/import", serde_json::json!({ "text": t, "group": grp }));
                    }
                }
            }
        }
        Action::ImportModal => {
            if let Some(txt) = prompt_text_dialog(hwnd_raw, "手动导入节点链接", "粘贴一条或多条 ksl4:// / gft3:// 链接（每行一条）:", "", true) {
                if !txt.trim().is_empty() {
                    let grp = match &ui.node_filter {
                        NodeGroupFilter::Custom(g) => g.clone(),
                        _ => String::new(),
                    };
                    client.post_json("/api/nodes/import", serde_json::json!({ "text": txt.trim(), "group": grp }));
                }
            }
        }
        Action::PingAll => client.send(CoreCmd::PingAllNodes),
        Action::DisconnectDraining => client.post_empty("/api/nodes/disconnect-draining"),
        Action::SelectNode(idx) => {
            if !confirm_if_guard_locked(hwnd_raw, st, "切换代理节点") {
                return;
            }
            ui.confirm_delete = None;
            client.post_json("/api/nodes/select", serde_json::json!({ "index": idx }));
        }
        Action::PingNode(idx) => client.send(CoreCmd::PingNode(idx)),
        Action::CopyNode(idx) => client.send(CoreCmd::CopyNodeURI(idx)),
        Action::RenameNode(idx, cur) => {
            if let Some(remark) = prompt_text_dialog(hwnd_raw, "修改节点备注", "请输入新节点名称:", &cur, false) {
                if !remark.trim().is_empty() {
                    client.post_json("/api/nodes/rename", serde_json::json!({ "index": idx, "remark": remark.trim() }));
                }
            }
        }
        Action::DeleteNode(idx) => {
            let confirmed = ui
                .confirm_delete
                .map(|(di, until)| di == idx && Instant::now() < until)
                .unwrap_or(false);
            if confirmed {
                ui.confirm_delete = None;
                client.post_json("/api/nodes/delete", serde_json::json!({ "index": idx }));
            } else {
                ui.confirm_delete = Some((idx, Instant::now() + Duration::from_secs(3)));
            }
        }
        Action::SelectNodeGroup(filter) => {
            ui.node_filter = filter;
            ui.scroll_y = 0.0;
            ui.confirm_delete = None;
            ui.confirm_delete_group = None;
            ui.confirm_delete_res = None;
        }
        Action::AddGroupModal => {
            if let Some(name) = prompt_text_dialog(hwnd_raw, "新建节点分组", "请输入分组名称（如 美国、日本、游戏专用）:", "", false) {
                let clean = name.trim();
                if !clean.is_empty() {
                    client.post_json("/api/nodes/groups/add", serde_json::json!({ "name": clean }));
                    ui.node_filter = NodeGroupFilter::Custom(clean.to_string());
                    ui.scroll_y = 0.0;
                }
            }
        }
        Action::DeleteGroup(name) => {
            let confirmed = ui
                .confirm_delete_group
                .as_ref()
                .map(|(gn, until)| gn == &name && Instant::now() < *until)
                .unwrap_or(false);
            if confirmed {
                ui.confirm_delete_group = None;
                ui.node_filter = NodeGroupFilter::All;
                ui.scroll_y = 0.0;
                client.post_json("/api/nodes/groups/delete", serde_json::json!({ "name": name }));
            } else {
                ui.confirm_delete_group = Some((name, Instant::now() + Duration::from_secs(3)));
            }
        }
        Action::AssignNodeGroup(idx) => {
            if st.node_groups.is_empty() {
                if let Ok(mut g) = client.shared.lock() {
                    g.push_toast("请先点击上方「+ 分组」创建一个自定义分组", true);
                }
                return;
            }
            let cur_group = st
                .nodes
                .iter()
                .find(|n| n.index == idx)
                .map(|n| n.group.as_str())
                .unwrap_or("");
            let mut options = Vec::with_capacity(st.node_groups.len() + 1);
            options.push("未分组 (仅全部显示)".to_string());
            for g in &st.node_groups {
                options.push(g.clone());
            }
            let cur_sel = if cur_group.is_empty() {
                0
            } else {
                st.node_groups
                    .iter()
                    .position(|g| g == cur_group)
                    .map(|p| p + 1)
                    .unwrap_or(0)
            };
            if let Some(sel) = pick_option_dialog(hwnd_raw, "分配节点分组", "选择该节点所属的自定义分组:", &options, cur_sel) {
                let next_group = if sel == 0 {
                    String::new()
                } else {
                    st.node_groups.get(sel - 1).cloned().unwrap_or_default()
                };
                client.post_json("/api/nodes/group", serde_json::json!({ "index": idx, "group": next_group }));
            }
        }
        Action::SetNodeQuota(idx, cur_gb) => {
            let init = if cur_gb > 0.0 {
                fmt_quota_number(cur_gb)
            } else {
                String::new()
            };
            if let Some(val) = prompt_text_dialog(
                hwnd_raw,
                "设置节点月流量配额",
                "请输入每月流量上限（单位 GB，支持如 800、1T，输入 0 或留空取消限额）:",
                &init,
                false,
            ) {
                match parse_quota_gb_input(&val) {
                    Ok(gb) => {
                        client.post_json("/api/nodes/quota", serde_json::json!({ "index": idx, "monthly_quota_gb": gb }));
                    }
                    Err(msg) => {
                        if let Ok(mut g) = client.shared.lock() {
                            g.push_toast(msg, true);
                        }
                    }
                }
            }
        }
        Action::ImportResidentialClip => {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(txt) = cb.get_text() {
                    let t = txt.trim().to_string();
                    if t.is_empty() {
                        if let Ok(mut g) = client.shared.lock() {
                            g.push_toast("剪贴板为空", true);
                        }
                    } else {
                        client.post_json("/api/residential/import", serde_json::json!({ "text": t, "front_node_idx": -1 }));
                    }
                }
            }
        }
        Action::AddResidentialModal => {
            if let Some(txt) = prompt_text_dialog(
                hwnd_raw,
                "添加家宽节点",
                "支持 socks5://、http://、https:// 或 host:port:user:pass（可多行，#名称）:",
                "",
                true,
            ) {
                if !txt.trim().is_empty() {
                    client.post_json("/api/residential/import", serde_json::json!({ "text": txt.trim(), "front_node_idx": -1 }));
                }
            }
        }
        Action::ActivateResidential(id) => {
            client.post_json("/api/residential/activate", serde_json::json!({ "id": id }));
        }
        Action::SelectResidentialFront(id) => {
            let cur_front = st
                .residential_nodes
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.front_node_idx)
                .unwrap_or(-1);
            let mut options = Vec::with_capacity(st.nodes.len() + 1);
            options.push("跟随当前节点 (自动)".to_string());
            for n in &st.nodes {
                let nm = if n.name.is_empty() {
                    format!("{}:{}", n.host, n.port)
                } else {
                    n.name.clone()
                };
                options.push(format!("{} ({}:{})", nm, n.host, n.port));
            }
            let cur_sel = if cur_front < 0 {
                0
            } else {
                st.nodes
                    .iter()
                    .position(|n| n.index as i32 == cur_front)
                    .map(|p| p + 1)
                    .unwrap_or(0)
            };
            if let Some(sel) = pick_option_dialog(
                hwnd_raw,
                "选择前置节点",
                "流量路径: 本机 → 前置节点 → 家宽节点 → 目标网站",
                &options,
                cur_sel,
            ) {
                let next_idx = if sel == 0 {
                    -1
                } else {
                    st.nodes.get(sel - 1).map(|n| n.index as i32).unwrap_or(-1)
                };
                client.post_json("/api/residential/front", serde_json::json!({ "id": id, "front_node_idx": next_idx }));
            }
        }
        Action::CheckResidential(id) => {
            ui.res_check_modal = Some(id.clone());
            client.send(CoreCmd::CheckResidential(id));
        }
        Action::OpenResCheckModal(id) => {
            ui.res_check_modal = Some(id);
        }
        Action::CloseResCheckModal => {
            ui.res_check_modal = None;
        }
        Action::Noop => {}
        Action::CopyResCheckReport(id) => {
            let report_opt = {
                let res_name = st
                    .residential_nodes
                    .iter()
                    .find(|r| r.id == id)
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| id.clone());
                client.shared.lock().ok().and_then(|g| {
                    g.res_checks.get(&id).map(|c| {
                        let mut lines = Vec::new();
                        lines.push(format!("【Kestrel 家宽深度体检报告】{}", res_name));
                        lines.push(format!(
                            "出口 IP: {} | 延迟: {} ms | 综合分: {}/100 ({})",
                            c.exit_ip, c.rtt_ms, c.composite_score, c.verdict
                        ));
                        lines.push(format!(
                            "归属地: {}/{}/{} | 时区: {}",
                            c.country_code, c.region, c.city, c.timezone
                        ));
                        lines.push(format!("运营商: {} | 组织: {} | ASN: {} ({})", c.isp, c.org, c.as_info, c.ip_range));
                        lines.push(format!("rDNS: {} ({})", c.hostname, c.rdns_type));
                        lines.push(format!(
                            "风险标记: 机房={} 代理={} VPN={} Tor={} 移动={} 地理一致={} | 共享设备(IP/段): {}/{} | 黑名单: {}/{}",
                            c.hosting, c.proxy, c.vpn, c.tor, c.mobile, c.geo_consistent,
                            c.shared_devices_ip, c.shared_devices_subnet,
                            c.blacklists_hit.len(), c.blacklists_checked
                        ));
                        lines.push("--- 各情报源明细 ---".to_string());
                        for s in &c.sources {
                            if s.ok {
                                lines.push(format!("- {} ({}ms): {}", s.source, s.latency_ms, s.summary));
                            } else {
                                lines.push(format!("- {} ({}ms): 失败 ({})", s.source, s.latency_ms, s.error));
                            }
                        }
                        lines.join("\r\n")
                    })
                })
            };
            if let Some(txt) = report_opt {
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    let _ = cb.set_text(txt);
                }
                if let Ok(mut g) = client.shared.lock() {
                    g.push_toast("体检报告已复制到剪贴板", false);
                }
            }
        }
        Action::EditResidentialModal(id) => {
            if let Some(res) = st.residential_nodes.iter().find(|r| r.id == id) {
                let init = format_res_uri(res);
                if let Some(uri) = prompt_text_dialog(
                    hwnd_raw,
                    "编辑家宽节点",
                    "修改代理 URI（可通过 #名称 修改备注）:",
                    &init,
                    false,
                ) {
                    if !uri.trim().is_empty() {
                        client.post_json("/api/residential/update", serde_json::json!({ "id": id, "uri": uri.trim(), "name": "" }));
                    }
                }
            }
        }
        Action::CopyResidential(id) => {
            if let Some(res) = st.residential_nodes.iter().find(|r| r.id == id) {
                let uri = format_res_uri(res);
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    let _ = cb.set_text(uri);
                }
                if let Ok(mut g) = client.shared.lock() {
                    g.push_toast("家宽代理 URI 已复制到剪贴板", false);
                }
            }
        }
        Action::DeleteResidential(id) => {
            let confirmed = ui
                .confirm_delete_res
                .as_ref()
                .map(|(di, until)| di == &id && Instant::now() < *until)
                .unwrap_or(false);
            if confirmed {
                ui.confirm_delete_res = None;
                client.post_json("/api/residential/delete", serde_json::json!({ "id": id }));
            } else {
                ui.confirm_delete_res = Some((id, Instant::now() + Duration::from_secs(3)));
            }
        }
        Action::SetSubRoute(sr) => {
            ui.sub_route = sr;
            ui.scroll_y = 0.0;
            ui.confirm_reset_traffic = None;
        }
        Action::SetTrafficView(vm) => {
            ui.traffic_view = vm;
            ui.scroll_y = 0.0;
        }
        Action::SetTrafficNodeScope(sc) => {
            if !matches!(ui.traffic_view, TrafficViewMode::Nodes | TrafficViewMode::Apps) {
                ui.traffic_view = TrafficViewMode::Nodes;
            }
            ui.traffic_node_scope = sc;
            ui.scroll_y = 0.0;
        }
        Action::OpenTrafficStats => {
            ui.tab = Tab::Routes;
            ui.sub_route = SubRoute::Stats;
            ui.scroll_y = 0.0;
            if let Ok(mut g) = client.shared.lock() {
                g.active_tab = Tab::Routes.api_name().to_string();
            }
            client.send(CoreCmd::Refresh);
        }
        Action::FlushTrafficStats => {
            client.send(CoreCmd::Post {
                path: "/api/traffic/flush".to_string(),
                body: None,
                ok_msg: Some("流量统计已写入磁盘".to_string()),
            });
        }
        Action::ResetTrafficStats => {
            let confirmed = ui
                .confirm_reset_traffic
                .map(|until| Instant::now() < until)
                .unwrap_or(false);
            if confirmed {
                ui.confirm_reset_traffic = None;
                client.post_empty("/api/traffic/reset");
            } else {
                ui.confirm_reset_traffic = Some(Instant::now() + Duration::from_secs(3));
            }
        }
        Action::UpdateRules => client.post_empty("/api/rules/update"),
        Action::AppendRuleClip => {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(txt) = cb.get_text() {
                    if let Some(first) = txt.lines().map(|l| l.trim()).find(|l| !l.is_empty()) {
                        client.post_json("/api/rules/append", serde_json::json!({ "rule": first }));
                    }
                }
            }
        }
        Action::EditRulesModal => {
            let init = st.custom_rules.join("\r\n");
            if let Some(txt) = prompt_text_dialog(hwnd_raw, "编辑自定义分流规则", "每行一条规则（例如 DOMAIN-SUFFIX,openai.com,PROXY）:", &init, true) {
                let lines: Vec<String> = txt.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
                client.post_json("/api/rules/set", serde_json::json!({ "lines": lines }));
            }
        }
        Action::ClearLogs => client.post_empty("/api/logs/clear"),
        Action::CopyDiag => client.send(CoreCmd::CopyDiagnostic),
        Action::EditPortsModal => {
            let sp = st.socks_addr.rsplit(':').next().unwrap_or("23457");
            let hp = st.http_addr.rsplit(':').next().unwrap_or("23456");
            let init = format!("{},{}", sp, hp);
            if let Some(val) = prompt_text_dialog(hwnd_raw, "修改本地代理端口", "格式: SOCKS5端口,HTTP端口（推荐高位端口，如 23457,23456）:", &init, false) {
                let parts: Vec<&str> = val.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    if let (Ok(s), Ok(h)) = (parts[0].parse::<i32>(), parts[1].parse::<i32>()) {
                        client.post_json("/api/settings/ports", serde_json::json!({ "socks_port": s, "http_port": h }));
                    }
                }
            }
        }
        Action::MigrateSafePorts => {
            client.post_json("/api/settings/ports", serde_json::json!({ "socks_port": 23457, "http_port": 23456 }));
        }
        Action::ToggleListeners => {
            let lp_active = st.local_proxy.as_ref().map(|lp| lp.listeners_active).unwrap_or(true);
            if !lp_active && !confirm_if_guard_locked(hwnd_raw, st, "重新开启本地代理监听端口") {
                return;
            }
            client.post_json("/api/proxy/listeners", serde_json::json!({ "enabled": !lp_active }));
        }
        Action::EditParamsModal => {
            let init = format!("{},{},{}", st.up_mbps, st.down_mbps, st.hop_range);
            if let Some(val) = prompt_text_dialog(hwnd_raw, "Smart-Brutal 与端口跃迁参数", "格式: 上行Mbps,下行Mbps,跃迁范围（如 50,200,20000-40000）:", &init, false) {
                let parts: Vec<&str> = val.split(',').map(|s| s.trim()).collect();
                if parts.len() >= 2 {
                    if let (Ok(up), Ok(down)) = (parts[0].parse::<i32>(), parts[1].parse::<i32>()) {
                        let hop = parts.get(2).copied().unwrap_or("").trim();
                        client.post_json("/api/settings/params", serde_json::json!({ "up_mbps": up, "down_mbps": down, "hop_range": hop }));
                    }
                }
            }
        }
        Action::ToggleFailover => client.post_json("/api/settings/failover", serde_json::json!({ "enable": !st.auto_failover })),
        Action::ToggleAutostart => {
            let cur = st.app_install.as_ref().map(|a| a.autostart).unwrap_or(false);
            client.post_json("/api/settings/autostart", serde_json::json!({ "enabled": !cur }));
        }
        Action::SetCloseToTray(v) => client.post_json("/api/settings/close-behavior", serde_json::json!({ "close_to_tray": v })),
        Action::CheckUpdate => client.post_empty("/api/update/check"),
        Action::ApplyUpdate => client.send(CoreCmd::ApplyUpdate),
    }
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn parse_port_from_addr(addr: &str) -> i32 {
    addr.rsplit(':').next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(0)
}

pub fn is_sensitive_proxy_port(port: i32) -> bool {
    matches!(port, 7890 | 7891 | 7892 | 7897 | 9090 | 1080 | 10808 | 10809 | 2080)
}

pub fn is_guard_ui_locked(st: &StatusSnapshot) -> bool {
    st.guard_session.as_ref().map(|g| g.active && g.ui_locked).unwrap_or(false)
}

pub fn confirm_if_guard_locked(hwnd_raw: isize, st: &StatusSnapshot, action_label: &str) -> bool {
    if !is_guard_ui_locked(st) {
        return true;
    }
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO};
    let title = wide_z("Claude Guard 守护锁定提示");
    let body = wide_z(&format!(
        "当前正处于 Claude Guard 守护锁定状态。\n\n操作「{}」将立即触发 Claude Guard 熔断并强杀 Claude 进程！\n\n确定仍要继续吗？",
        action_label
    ));
    let ret = unsafe {
        MessageBoxW(
            HWND(hwnd_raw as *mut _),
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    ret == IDYES
}

/// Native Win32 modal input dialog with Per-Monitor High-DPI scaling, ClearType Microsoft YaHei UI font,
/// and full IME / Clipboard / Enter / Esc support.
pub fn prompt_text_dialog(
    parent_raw: isize,
    title: &str,
    prompt: &str,
    initial: &str,
    multiline: bool,
) -> Option<String> {
    use std::cell::RefCell;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::Graphics::Gdi::{
        CreateFontW, DeleteObject, GetStockObject, HBRUSH, HFONT, CLEARTYPE_QUALITY,
        DEFAULT_CHARSET, DEFAULT_GUI_FONT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Controls::EM_SETSEL;
    use windows::Win32::UI::HiDpi::GetDpiForWindow;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        EnableWindow, GetKeyState, SetFocus, VK_CONTROL, VK_ESCAPE, VK_RETURN,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW, GetWindowTextW, LoadCursorW,
        PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW,
        ShowWindow, TranslateMessage, BM_CLICK, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL,
        ES_AUTOVSCROLL, ES_MULTILINE, ES_WANTRETURN, GWLP_USERDATA, IDC_ARROW, MSG, SW_SHOW,
        WM_CLOSE, WM_COMMAND, WM_CREATE, WM_KEYDOWN, WM_SETFONT, WNDCLASSEXW, WS_BORDER,
        WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
        WS_VSCROLL,
    };

    const ID_EDIT: usize = 101;
    const ID_OK: usize = 102;
    const ID_CANCEL: usize = 103;

    struct DlgState {
        h_edit: HWND,
        accepted: bool,
        result: String,
    }

    unsafe extern "system" fn dlg_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<DlgState>;
                if !ptr.is_null() {
                    if id == ID_OK {
                        let mut st = (*ptr).borrow_mut();
                        let len = GetWindowTextLengthW(st.h_edit);
                        let mut buf = vec![0u16; (len + 1) as usize];
                        let got = GetWindowTextW(st.h_edit, &mut buf);
                        st.result = String::from_utf16_lossy(&buf[..got as usize]);
                        st.accepted = true;
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    } else if id == ID_CANCEL {
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    }
                }
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                return LRESULT(0);
            }
            windows::Win32::UI::WindowsAndMessaging::WM_DESTROY => {
                PostQuitMessage(0);
                return LRESULT(0);
            }
            _ => {}
        }
        let _ = BM_CLICK;
        let _ = WM_CREATE;
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    unsafe {
        let h_inst = HINSTANCE(GetModuleHandleW(None).ok()?.0);
        let cls_w = wide_z("KestrelMaxPromptDlg");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(dlg_proc),
            hInstance: h_inst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: HBRUSH((windows::Win32::Graphics::Gdi::COLOR_WINDOW.0 + 1) as *mut _),
            lpszClassName: PCWSTR(cls_w.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassExW(&wc);

        let parent = HWND(parent_raw as *mut _);
        let dpi = (GetDpiForWindow(parent) as f32).max(96.0);
        let s = dpi / 96.0;
        let sc = |v: i32| -> i32 { ((v as f32) * s).round() as i32 };

        let dlg_w = sc(480);
        let dlg_h = sc(if multiline { 290 } else { 170 });
        let mut pr = RECT::default();
        let _ = GetWindowRect(parent, &mut pr);
        let px = pr.left + (pr.right - pr.left - dlg_w) / 2;
        let py = pr.top + (pr.bottom - pr.top - dlg_h) / 2;

        let title_w = wide_z(title);
        let hwnd_dlg = CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_POPUP | WS_CAPTION | WS_SYSMENU,
            px,
            py,
            dlg_w,
            dlg_h,
            parent,
            None,
            h_inst,
            None,
        )
        .ok()?;
        let dark_val: u32 = 0;
        let _ = DwmSetWindowAttribute(
            hwnd_dlg,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );

        let font_name = wide_z("Microsoft YaHei UI");
        let mut hfont = CreateFontW(
            -sc(14),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            0,
            0,
            CLEARTYPE_QUALITY.0 as u32,
            0,
            PCWSTR(font_name.as_ptr()),
        );
        if hfont.is_invalid() {
            hfont = HFONT(GetStockObject(DEFAULT_GUI_FONT).0);
        }

        let static_cls = wide_z("STATIC");
        let prompt_w = wide_z(prompt);
        let h_lbl = CreateWindowExW(
            Default::default(),
            PCWSTR(static_cls.as_ptr()),
            PCWSTR(prompt_w.as_ptr()),
            WS_CHILD | WS_VISIBLE,
            sc(18),
            sc(14),
            dlg_w - sc(48),
            sc(20),
            hwnd_dlg,
            None,
            h_inst,
            None,
        )
        .unwrap_or_default();
        SendMessageW(h_lbl, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));

        let edit_cls = wide_z("EDIT");
        let init_w = wide_z(initial);
        let mut edit_style = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP;
        let edit_h = if multiline {
            edit_style |= windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(
                (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32,
            ) | WS_VSCROLL;
            sc(140)
        } else {
            edit_style |= windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(ES_AUTOHSCROLL as u32);
            sc(28)
        };
        let h_edit = CreateWindowExW(
            Default::default(),
            PCWSTR(edit_cls.as_ptr()),
            PCWSTR(init_w.as_ptr()),
            edit_style,
            sc(18),
            sc(42),
            dlg_w - sc(50),
            edit_h,
            hwnd_dlg,
            windows::Win32::UI::WindowsAndMessaging::HMENU(ID_EDIT as *mut _),
            h_inst,
            None,
        )
        .ok()?;
        SendMessageW(h_edit, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));
        SendMessageW(h_edit, EM_SETSEL, WPARAM(0), LPARAM(-1));

        let btn_cls = wide_z("BUTTON");
        let ok_w = wide_z("确定");
        let can_w = wide_z("取消");
        let by = sc(42) + edit_h + sc(16);
        let h_ok = CreateWindowExW(
            Default::default(),
            PCWSTR(btn_cls.as_ptr()),
            PCWSTR(ok_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            dlg_w - sc(194),
            by,
            sc(78),
            sc(30),
            hwnd_dlg,
            windows::Win32::UI::WindowsAndMessaging::HMENU(ID_OK as *mut _),
            h_inst,
            None,
        )
        .unwrap_or_default();
        SendMessageW(h_ok, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));

        let h_can = CreateWindowExW(
            Default::default(),
            PCWSTR(btn_cls.as_ptr()),
            PCWSTR(can_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            dlg_w - sc(106),
            by,
            sc(78),
            sc(30),
            hwnd_dlg,
            windows::Win32::UI::WindowsAndMessaging::HMENU(ID_CANCEL as *mut _),
            h_inst,
            None,
        )
        .unwrap_or_default();
        SendMessageW(h_can, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));

        let state = RefCell::new(DlgState {
            h_edit,
            accepted: false,
            result: String::new(),
        });
        SetWindowLongPtrW(hwnd_dlg, GWLP_USERDATA, &state as *const _ as isize);

        let _ = EnableWindow(parent, false);
        let _ = ShowWindow(hwnd_dlg, SW_SHOW);
        let _ = SetForegroundWindow(hwnd_dlg);
        let _ = SetFocus(h_edit);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_KEYDOWN {
                let vk = msg.wParam.0 as u16;
                if vk == VK_ESCAPE.0 {
                    let _ = SendMessageW(hwnd_dlg, WM_COMMAND, WPARAM(ID_CANCEL), LPARAM(0));
                    continue;
                }
                if vk == VK_RETURN.0 && (!multiline || (GetKeyState(VK_CONTROL.0 as i32) & (0x8000u16 as i16)) != 0) {
                    let _ = SendMessageW(hwnd_dlg, WM_COMMAND, WPARAM(ID_OK), LPARAM(0));
                    continue;
                }
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = EnableWindow(parent, true);
        let _ = SetForegroundWindow(parent);
        let _ = DeleteObject(hfont);

        let st = state.into_inner();
        if st.accepted {
            Some(st.result)
        } else {
            None
        }
    }
}

/// Native Win32 modal option picker dialog (LISTBOX) with Per-Monitor High-DPI scaling
/// and ClearType Microsoft YaHei UI font.
pub fn pick_option_dialog(
    parent_raw: isize,
    title: &str,
    prompt: &str,
    options: &[String],
    current_idx: usize,
) -> Option<usize> {
    if options.is_empty() {
        return None;
    }
    use std::cell::RefCell;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::Graphics::Gdi::{
        CreateFontW, DeleteObject, GetStockObject, HBRUSH, HFONT, CLEARTYPE_QUALITY,
        DEFAULT_CHARSET, DEFAULT_GUI_FONT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::GetDpiForWindow;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        EnableWindow, SetFocus, VK_ESCAPE, VK_RETURN,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, GetWindowRect, LoadCursorW, PostQuitMessage, RegisterClassExW,
        SendMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow, TranslateMessage,
        CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, IDC_ARROW, MSG, SW_SHOW, WM_CLOSE, WM_COMMAND,
        WM_KEYDOWN, WM_SETFONT, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME,
        WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
    };

    const ID_LIST: usize = 201;
    const ID_OK: usize = 202;
    const ID_CANCEL: usize = 203;
    const LB_ADDSTRING: u32 = 0x0180;
    const LB_SETCURSEL: u32 = 0x0186;
    const LB_GETCURSEL: u32 = 0x0188;
    const LBS_NOTIFY: u32 = 0x0001;
    const LBN_DBLCLK: usize = 2;

    struct PickState {
        h_list: HWND,
        accepted: bool,
        selected: usize,
    }

    unsafe extern "system" fn dlg_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let code = (wparam.0 >> 16) & 0xFFFF;
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<PickState>;
                if !ptr.is_null() {
                    if id == ID_OK || (id == ID_LIST && code == LBN_DBLCLK) {
                        let mut st = (*ptr).borrow_mut();
                        let sel = SendMessageW(st.h_list, LB_GETCURSEL, WPARAM(0), LPARAM(0)).0;
                        if sel >= 0 {
                            st.selected = sel as usize;
                            st.accepted = true;
                        }
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    } else if id == ID_CANCEL {
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    }
                }
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                return LRESULT(0);
            }
            windows::Win32::UI::WindowsAndMessaging::WM_DESTROY => {
                PostQuitMessage(0);
                return LRESULT(0);
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    unsafe {
        let h_inst = HINSTANCE(GetModuleHandleW(None).ok()?.0);
        let cls_w = wide_z("KestrelMaxPickDlg");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(dlg_proc),
            hInstance: h_inst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: HBRUSH((windows::Win32::Graphics::Gdi::COLOR_WINDOW.0 + 1) as *mut _),
            lpszClassName: PCWSTR(cls_w.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassExW(&wc);

        let parent = HWND(parent_raw as *mut _);
        let dpi = (GetDpiForWindow(parent) as f32).max(96.0);
        let s = dpi / 96.0;
        let sc = |v: i32| -> i32 { ((v as f32) * s).round() as i32 };

        let dlg_w = sc(460);
        let dlg_h = sc(330);
        let mut pr = RECT::default();
        let _ = GetWindowRect(parent, &mut pr);
        let px = pr.left + (pr.right - pr.left - dlg_w) / 2;
        let py = pr.top + (pr.bottom - pr.top - dlg_h) / 2;

        let title_w = wide_z(title);
        let hwnd_dlg = CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_POPUP | WS_CAPTION | WS_SYSMENU,
            px,
            py,
            dlg_w,
            dlg_h,
            parent,
            None,
            h_inst,
            None,
        )
        .ok()?;
        let dark_val: u32 = 0;
        let _ = DwmSetWindowAttribute(
            hwnd_dlg,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );

        let font_name = wide_z("Microsoft YaHei UI");
        let mut hfont = CreateFontW(
            -sc(14),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            0,
            0,
            CLEARTYPE_QUALITY.0 as u32,
            0,
            PCWSTR(font_name.as_ptr()),
        );
        if hfont.is_invalid() {
            hfont = HFONT(GetStockObject(DEFAULT_GUI_FONT).0);
        }

        let static_cls = wide_z("STATIC");
        let prompt_w = wide_z(prompt);
        let h_lbl = CreateWindowExW(
            Default::default(),
            PCWSTR(static_cls.as_ptr()),
            PCWSTR(prompt_w.as_ptr()),
            WS_CHILD | WS_VISIBLE,
            sc(18),
            sc(14),
            dlg_w - sc(48),
            sc(20),
            hwnd_dlg,
            None,
            h_inst,
            None,
        )
        .unwrap_or_default();
        SendMessageW(h_lbl, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));

        let list_cls = wide_z("LISTBOX");
        let list_h = sc(188);
        let list_style = WS_CHILD
            | WS_VISIBLE
            | WS_BORDER
            | WS_VSCROLL
            | WS_TABSTOP
            | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(LBS_NOTIFY);
        let h_list = CreateWindowExW(
            Default::default(),
            PCWSTR(list_cls.as_ptr()),
            None,
            list_style,
            sc(18),
            sc(42),
            dlg_w - sc(50),
            list_h,
            hwnd_dlg,
            windows::Win32::UI::WindowsAndMessaging::HMENU(ID_LIST as *mut _),
            h_inst,
            None,
        )
        .ok()?;
        SendMessageW(h_list, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));
        for opt in options {
            let opt_w = wide_z(opt);
            SendMessageW(h_list, LB_ADDSTRING, WPARAM(0), LPARAM(opt_w.as_ptr() as isize));
        }
        let init_sel = current_idx.min(options.len().saturating_sub(1));
        SendMessageW(h_list, LB_SETCURSEL, WPARAM(init_sel), LPARAM(0));

        let btn_cls = wide_z("BUTTON");
        let ok_w = wide_z("确定");
        let can_w = wide_z("取消");
        let by = sc(42) + list_h + sc(14);
        let h_ok = CreateWindowExW(
            Default::default(),
            PCWSTR(btn_cls.as_ptr()),
            PCWSTR(ok_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            dlg_w - sc(194),
            by,
            sc(78),
            sc(30),
            hwnd_dlg,
            windows::Win32::UI::WindowsAndMessaging::HMENU(ID_OK as *mut _),
            h_inst,
            None,
        )
        .unwrap_or_default();
        SendMessageW(h_ok, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));

        let h_can = CreateWindowExW(
            Default::default(),
            PCWSTR(btn_cls.as_ptr()),
            PCWSTR(can_w.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            dlg_w - sc(106),
            by,
            sc(78),
            sc(30),
            hwnd_dlg,
            windows::Win32::UI::WindowsAndMessaging::HMENU(ID_CANCEL as *mut _),
            h_inst,
            None,
        )
        .unwrap_or_default();
        SendMessageW(h_can, WM_SETFONT, WPARAM(hfont.0 as usize), LPARAM(1));

        let state = RefCell::new(PickState {
            h_list,
            accepted: false,
            selected: init_sel,
        });
        SetWindowLongPtrW(hwnd_dlg, GWLP_USERDATA, &state as *const _ as isize);

        let _ = EnableWindow(parent, false);
        let _ = ShowWindow(hwnd_dlg, SW_SHOW);
        let _ = SetForegroundWindow(hwnd_dlg);
        let _ = SetFocus(h_list);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_KEYDOWN {
                let vk = msg.wParam.0 as u16;
                if vk == VK_ESCAPE.0 {
                    let _ = SendMessageW(hwnd_dlg, WM_COMMAND, WPARAM(ID_CANCEL), LPARAM(0));
                    continue;
                }
                if vk == VK_RETURN.0 {
                    let _ = SendMessageW(hwnd_dlg, WM_COMMAND, WPARAM(ID_OK), LPARAM(0));
                    continue;
                }
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = EnableWindow(parent, true);
        let _ = SetForegroundWindow(parent);
        let _ = DeleteObject(hfont);

        let st = state.into_inner();
        if st.accepted {
            Some(st.selected)
        } else {
            None
        }
    }
}

fn stream_action_pill_style(
    action: &str,
    p: &Palette,
) -> (
    windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F,
    windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F,
    Option<windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F>,
) {
    match action {
        "CHAIN" => (p.brand, p.brand_tint, None),
        "PROXY" => (p.green, p.green_tint, None),
        "REJECT" => (p.red, p.red_tint, None),
        "DIRECT" => (p.purple, p.purple_tint, None),
        _ => (p.text_sub, p.surface_hover, Some(p.border)),
    }
}

fn effective_block_stun_bypass(st: &StatusSnapshot) -> bool {
    if let Some(tun) = st.tun.as_ref() {
        if tun.tun_active {
            return tun.block_stun_bypass;
        }
    }
    st.block_stun_bypass
}

fn overview_tun_policy_text(strict_route: bool, block_stun: bool) -> String {
    let nrpt = if strict_route {
        "NRPT 防 DNS 泄露已启用"
    } else {
        "NRPT 严格路由未启用"
    };
    if block_stun {
        format!("{} · STUN 防泄露已开启（强制走代理） · 绕过 LAN/NCSI/NTP", nrpt)
    } else {
        format!("{} · STUN 允许绕过直连 · 绕过 LAN/NCSI/NTP", nrpt)
    }
}

fn settings_bypass_domains_text(domains: &[String], block_stun: bool) -> String {
    if domains.is_empty() {
        if block_stun {
            "Fake-IP 过滤域名: (已内置 NCSI/NTP/LAN 通配符；STUN 防泄露已开启，强制走代理)".to_string()
        } else {
            "Fake-IP 过滤域名: (已内置 NCSI/NTP/LAN 通配符；STUN 允许绕过直连)".to_string()
        }
    } else {
        let stun_state = if block_stun {
            "STUN 防泄露已开启，强制走代理"
        } else {
            "STUN 允许绕过直连"
        };
        format!("Fake-IP 过滤域名: {} ({})", domains.join(", "), stun_state)
    }
}

fn fmt_quota_number(gb: f64) -> String {
    let rounded = (gb * 100.0).round() / 100.0;
    if (rounded - rounded.round()).abs() < 0.005 {
        format!("{:.0}", rounded.round())
    } else if (rounded * 10.0 - (rounded * 10.0).round()).abs() < 0.05 {
        format!("{:.1}", rounded)
    } else {
        format!("{:.2}", rounded)
    }
}

fn fmt_quota_gb(gb: f64) -> String {
    format!("{} GB", fmt_quota_number(gb))
}

fn parse_quota_gb_input(raw: &str) -> Result<f64, &'static str> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "0" || s == "不限" || s == "无" || s == "none" {
        return Ok(0.0);
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix("tb").or_else(|| s.strip_suffix('t')) {
        (v.trim(), 1024.0)
    } else if let Some(v) = s.strip_suffix("gb").or_else(|| s.strip_suffix('g')) {
        (v.trim(), 1.0)
    } else if let Some(v) = s.strip_suffix("mb").or_else(|| s.strip_suffix('m')) {
        (v.trim(), 1.0 / 1024.0)
    } else {
        (s.as_str(), 1.0)
    };
    let n: f64 = num_str.parse().map_err(|_| "请输入有效的数字，例如 800、1T 或 0")?;
    if !n.is_finite() || n < 0.0 {
        return Err("月流量配额不能为负数");
    }
    let gb = n * mult;
    if gb > 1_000_000.0 {
        return Err("月流量配额不能超过 1000000 GB");
    }
    if gb < 0.01 {
        return Ok(0.0);
    }
    Ok((gb * 100.0).round() / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_bridge::TunStatus;

    #[test]
    fn effective_block_stun_prefers_active_tun() {
        let mut st = StatusSnapshot::default();
        st.block_stun_bypass = false;
        st.tun = Some(TunStatus {
            tun_active: true,
            block_stun_bypass: true,
            ..Default::default()
        });
        assert!(effective_block_stun_bypass(&st));

        st.tun.as_mut().unwrap().tun_active = false;
        assert!(!effective_block_stun_bypass(&st));
    }

    #[test]
    fn stun_copy_reflects_policy_without_hardcoded_bypass() {
        let on_ov = overview_tun_policy_text(true, true);
        assert!(on_ov.contains("STUN 防泄露已开启（强制走代理）"));
        assert!(!on_ov.contains("自动绕过 STUN"));

        let off_ov = overview_tun_policy_text(false, false);
        assert!(off_ov.contains("STUN 允许绕过直连"));

        let on_set = settings_bypass_domains_text(&[], true);
        assert!(on_set.contains("STUN 防泄露已开启，强制走代理"));
        assert!(!on_set.contains("NCSI/NTP/STUN/LAN"));

        let off_set = settings_bypass_domains_text(&[], false);
        assert!(off_set.contains("STUN 允许绕过直连"));
    }

    #[test]
    fn quota_input_parser_and_formatter_work() {
        assert_eq!(parse_quota_gb_input("").unwrap(), 0.0);
        assert_eq!(parse_quota_gb_input("0").unwrap(), 0.0);
        assert_eq!(parse_quota_gb_input("不限").unwrap(), 0.0);
        assert_eq!(parse_quota_gb_input("800").unwrap(), 800.0);
        assert_eq!(parse_quota_gb_input("800G").unwrap(), 800.0);
        assert_eq!(parse_quota_gb_input("1.5T").unwrap(), 1536.0);
        assert_eq!(parse_quota_gb_input("512MB").unwrap(), 0.5);
        assert!(parse_quota_gb_input("-10").is_err());
        assert!(parse_quota_gb_input("abc").is_err());

        assert_eq!(fmt_quota_gb(800.0), "800 GB");
        assert_eq!(fmt_quota_gb(1.5), "1.5 GB");
        assert_eq!(fmt_quota_gb(10.25), "10.25 GB");
    }

    #[test]
    fn stream_action_pill_colors_distinguish_chain_proxy_direct() {
        use windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F;

        let rgba_tuple = |c: D2D1_COLOR_F| (c.r, c.g, c.b, c.a);
        let p = Palette::pure_white();

        let (fg, bg, brd) = stream_action_pill_style("CHAIN", &p);
        assert_eq!(rgba_tuple(fg), rgba_tuple(p.brand));
        assert_eq!(rgba_tuple(bg), rgba_tuple(p.brand_tint));
        assert!(brd.is_none());

        let (fg, bg, brd) = stream_action_pill_style("PROXY", &p);
        assert_eq!(rgba_tuple(fg), rgba_tuple(p.green));
        assert_eq!(rgba_tuple(bg), rgba_tuple(p.green_tint));
        assert!(brd.is_none());

        let (fg, bg, brd) = stream_action_pill_style("REJECT", &p);
        assert_eq!(rgba_tuple(fg), rgba_tuple(p.red));
        assert_eq!(rgba_tuple(bg), rgba_tuple(p.red_tint));
        assert!(brd.is_none());

        let (fg, bg, brd) = stream_action_pill_style("DIRECT", &p);
        assert_eq!(rgba_tuple(fg), rgba_tuple(p.purple));
        assert_eq!(rgba_tuple(bg), rgba_tuple(p.purple_tint));
        assert!(brd.is_none());

        let (fg, bg, brd) = stream_action_pill_style("UNKNOWN", &p);
        assert_eq!(rgba_tuple(fg), rgba_tuple(p.text_sub));
        assert_eq!(rgba_tuple(bg), rgba_tuple(p.surface_hover));
        assert_eq!(brd.map(rgba_tuple), Some(rgba_tuple(p.border)));
    }
}
