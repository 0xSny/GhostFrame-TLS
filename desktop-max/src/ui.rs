use crate::core_bridge::{CoreClient, CoreCmd, NodePingResult, StatusSnapshot};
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
    Top,
    Rules,
    Logs,
}

#[derive(Clone)]
pub enum Action {
    SwitchTab(Tab),
    ToggleConnect,
    PingNow,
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
    SetSubRoute(SubRoute),
    UpdateRules,
    EditRulesModal,
    AppendRuleClip,
    ClearLogs,
    CopyDiag,
    EditPortsModal,
    EditParamsModal,
    EditChainModal,
    ToggleChain,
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

    let dock_node = if st.state == "connected" && !st.node_name.is_empty() {
        format!("已连接 · {}", st.node_name)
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
            render_nodes(d2d, ui, cx, cw, dip_h, st, lat_map);
        }
        Tab::Routes => {
            render_routes(d2d, ui, cx, cw, dip_h, st);
        }
        Tab::Settings => {
            render_settings(d2d, ui, cx, cw, dip_h, st);
        }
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
        let (msg, msg_col) = if st.tun_enabled && !tun_active && !tun_err.is_empty() {
            (format!("诊断: {}", tun_err), p.amber)
        } else if st.tun_strict_route {
            ("NRPT 防 DNS 泄露已启用 · 自动绕过 LAN 与 NCSI/NTP/STUN".to_string(), p.text_muted)
        } else {
            ("NRPT 严格路由未启用 · 自动绕过 LAN 与 NCSI/NTP/STUN".to_string(), p.text_muted)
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
    d2d.draw_pill(tel_card.x + tel_card.w - 82.0, tel_card.y + 13.0, &rtt_txt, p.brand, p.brand_tint, None);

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
            d2d.draw_text(
                &s.target,
                FRect::new(tel_card.x + 18.0, ry, (tel_card.w - 190.0).max(100.0), row_h),
                TextKind::Mono,
                p.text,
                AlignH::Left,
                true,
            );
            let (fg, bg) = if s.action == "PROXY" { (p.brand, p.brand_tint) } else { (p.green, p.green_tint) };
            d2d.draw_pill(tel_card.x + tel_card.w - 166.0, ry + 1.0, &s.action, fg, bg, None);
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

fn render_nodes(
    d2d: &mut D2DRenderer,
    ui: &mut UIState,
    cx: f32,
    cw: f32,
    dip_h: f32,
    st: &StatusSnapshot,
    lat_map: &HashMap<usize, NodePingResult>,
) {
    let p = ui.palette;
    d2d.draw_text("节点矩阵", FRect::new(cx, 16.0, 200.0, 26.0), TextKind::H1, p.text, AlignH::Left, false);
    d2d.draw_text(
        &format!("已加载 {} 个节点 · 点击卡片直接切换 · 支持 ksl4:// / gft3://", st.nodes.len()),
        FRect::new(cx, 44.0, 440.0, 18.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        false,
    );

    let b_imp = FRect::new(cx + cw - 86.0, 22.0, 86.0, 28.0);
    ui.draw_btn(d2d, b_imp, "手动导入", true, false, Action::ImportModal);

    let b_clip = FRect::new(b_imp.x - 98.0, 22.0, 90.0, 28.0);
    ui.draw_btn(d2d, b_clip, "剪贴板导入", false, false, Action::ImportClip);

    let b_ping = FRect::new(b_clip.x - 90.0, 22.0, 82.0, 28.0);
    ui.draw_btn(d2d, b_ping, "全部测速", false, false, Action::PingAll);

    let mut top_y = 74.0_f32;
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

    if st.nodes.is_empty() {
        let empty_r = FRect::new(cx, top_y, cw, 160.0);
        d2d.draw_card(empty_r, &p, false);
        d2d.draw_text(
            "暂无节点，点击右上角「剪贴板导入」或「手动导入」添加节点",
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
    let card_h = 110.0_f32;
    let rows = (st.nodes.len() + 1) / 2;
    let total_h = (rows as f32) * (card_h + gap) - gap;
    let view_h = (dip_h - top_y - 14.0).max(200.0);
    ui.max_scroll = (total_h - view_h).max(0.0);
    ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);
    ui.scrollbar_view_h = view_h;

    let clip = FRect::new(cx - 4.0, top_y - 2.0, grid_w + 8.0, view_h + 4.0);
    d2d.push_clip(clip);
    ui.clip_rect = Some(clip);

    for (i, node) in st.nodes.iter().enumerate() {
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

        // Top-right: BOTH Protocol badge AND Latency badge side-by-side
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

        let by = cr.y + 70.0;
        let b_sel = FRect::new(cr.x + 16.0, by, 76.0, 26.0);
        let sel_hov = ui.is_hovered(b_sel);
        let sel_prs = sel_hov && ui.is_pressed(b_sel);
        d2d.draw_button_ex(b_sel, if is_act { "当前节点" } else { "切换使用" }, is_act, false, sel_hov, sel_prs, &p);
        if !is_act {
            ui.add_hit(b_sel, Action::SelectNode(node.index));
        }

        let b_p = FRect::new(b_sel.x + 82.0, by, 46.0, 26.0);
        ui.draw_btn(d2d, b_p, "测速", false, false, Action::PingNode(node.index));

        let b_r = FRect::new(b_p.x + 52.0, by, 46.0, 26.0);
        ui.draw_btn(d2d, b_r, "改名", false, false, Action::RenameNode(node.index, title));

        let b_c = FRect::new(b_r.x + 52.0, by, 46.0, 26.0);
        ui.draw_btn(d2d, b_c, "复制", false, false, Action::CopyNode(node.index));

        let confirming = ui
            .confirm_delete
            .map(|(di, until)| di == node.index && Instant::now() < until)
            .unwrap_or(false);
        let del_w = if confirming { 72.0 } else { 46.0 };
        let b_d = FRect::new(cr.x + cr.w - del_w - 14.0, by, del_w, 26.0);
        ui.draw_btn(d2d, b_d, if confirming { "确认删除?" } else { "删除" }, false, true, Action::DeleteNode(node.index));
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
        SubRoute::Top => "top",
        SubRoute::Rules => "rules",
        SubRoute::Logs => "logs",
    };
    let seg_w = d2d.measure_segmented_width(&["实时连接", "流量排行", "分流规则", "运行日志"]);
    draw_segmented_left_to_right(
        d2d,
        ui,
        cx + cw - seg_w,
        22.0,
        &[
            ("streams", "实时连接", Action::SetSubRoute(SubRoute::Streams)),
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
            d2d.draw_text("目标地址", FRect::new(box_r.x + 20.0, th_y, 200.0, 24.0), TextKind::SmallBold, p.text_sub, AlignH::Left, true);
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
                d2d.draw_text(&s.target, FRect::new(box_r.x + 20.0, y, cw - 320.0, row_h), TextKind::Mono, p.text, AlignH::Left, true);
                let (fg, bg) = if s.action == "PROXY" { (p.brand, p.brand_tint) } else { (p.green, p.green_tint) };
                d2d.draw_pill(box_r.x + cw - 286.0, y + 3.0, &s.action, fg, bg, None);
                d2d.draw_text(&format!("{}s", s.duration_s), FRect::new(box_r.x + cw - 208.0, y, 54.0, row_h), TextKind::Mono, p.text_sub, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(s.up_bytes), FRect::new(box_r.x + cw - 146.0, y, 60.0, row_h), TextKind::Mono, p.green, AlignH::Right, true);
                d2d.draw_text(&fmt_bytes(s.down_bytes), FRect::new(box_r.x + cw - 82.0, y, 60.0, row_h), TextKind::Mono, p.brand, AlignH::Right, true);
            }
            d2d.pop_clip();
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
                d2d.draw_text(&fmt_bytes(t.up_bytes), FRect::new(box_r.x + cw - 148.0, y, 62.0, row_h), TextKind::Mono, p.green, AlignH::Right, true);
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
        let track = FRect::new(box_r.x + box_r.w - 10.0, body_y, 6.0, ui.scrollbar_view_h);
        let hov = ui.hover_pos.map(|(mx, my)| track.contains(mx, my)).unwrap_or(false);
        let drag = ui.scrollbar_drag.is_some();
        ui.scrollbar_track = Some(track);
        ui.scrollbar_thumb = d2d.draw_scrollbar(track, ui.scroll_y, ui.max_scroll, ui.scrollbar_view_h, hov, drag, &p);
    }
}

fn render_settings(d2d: &mut D2DRenderer, ui: &mut UIState, cx: f32, cw: f32, dip_h: f32, st: &StatusSnapshot) {
    let p = ui.palette;
    d2d.draw_text("系统设置", FRect::new(cx, 16.0, 200.0, 26.0), TextKind::H1, p.text, AlignH::Left, false);
    d2d.draw_text(
        "TUN 守护服务、网络端口、住宅链式代理与程序更新",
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
    let content_h = 626.0_f32;
    ui.max_scroll = (content_h - view_h).max(0.0);
    ui.scroll_y = ui.scroll_y.clamp(0.0, ui.max_scroll);
    ui.scrollbar_view_h = view_h;

    let clip = FRect::new(cx - 4.0, top_y - 2.0, body_w + 8.0, view_h + 4.0);
    d2d.push_clip(clip);
    ui.clip_rect = Some(clip);

    let y0 = top_y - ui.scroll_y;

    // Card 1: TUN Service & Config
    let c1 = FRect::new(cx, y0, body_w, 276.0);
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

    d2d.draw_line(c1.x + 18.0, c1.y + 172.0, c1.x + c1.w - 18.0, c1.y + 172.0, 1.0, p.border_soft);

    d2d.draw_text(
        &format!("Fake-IP 过滤域名: {}", if st.tun_bypass_domains.is_empty() { "(已内置 NCSI/NTP/STUN/LAN 通配符)".to_string() } else { st.tun_bypass_domains.join(", ") }),
        FRect::new(c1.x + 18.0, c1.y + 182.0, c1.w - 148.0, 28.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let b_byp = FRect::new(c1.x + c1.w - 120.0, c1.y + 182.0, 102.0, 28.0);
    ui.draw_btn(d2d, b_byp, "编辑过滤域名", false, false, Action::EditBypassDomains);

    d2d.draw_text(
        &format!("路由排除网段: {}", if st.tun_exclude_cidrs.is_empty() { "(默认绕过 10/8, 172.16/12, 192.168/16, 100.64/10)".to_string() } else { st.tun_exclude_cidrs.join(", ") }),
        FRect::new(c1.x + 18.0, c1.y + 224.0, c1.w - 148.0, 28.0),
        TextKind::Small,
        p.text_sub,
        AlignH::Left,
        true,
    );
    let b_exc = FRect::new(c1.x + c1.w - 120.0, c1.y + 224.0, 102.0, 28.0);
    ui.draw_btn(d2d, b_exc, "编辑排除网段", false, false, Action::EditExcludeCIDRs);

    // Card 2: Ports, Failover, System Integration
    let gap = 14.0_f32;
    let hw = (body_w - gap) * 0.5;
    let c2 = FRect::new(cx, c1.y + c1.h + 14.0, hw, 200.0);
    d2d.draw_card(c2, &p, false);
    d2d.draw_text("本地端口与传输策略", FRect::new(c2.x + 18.0, c2.y + 14.0, 200.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);

    let s5_disp = if st.socks_addr.is_empty() { "127.0.0.1:10808".to_string() } else { st.socks_addr.clone() };
    let hp_disp = if st.http_addr.is_empty() { ":10809".to_string() } else { st.http_addr.replace("127.0.0.1", "") };
    d2d.draw_text(
        &format!("SOCKS5 {} · HTTP {}", s5_disp, hp_disp),
        FRect::new(c2.x + 18.0, c2.y + 46.0, c2.w - 116.0, 26.0),
        TextKind::Mono,
        p.text,
        AlignH::Left,
        true,
    );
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

    // Card 4: Chain Proxy
    let c4 = FRect::new(cx, c2.y + c2.h + 14.0, body_w, 106.0);
    d2d.draw_card(c4, &p, st.chain_proxy.enabled);
    d2d.draw_text("住宅链式代理 (Client -> Kestrel VPS -> ChainProxy -> Target)", FRect::new(c4.x + 18.0, c4.y + 14.0, 460.0, 22.0), TextKind::CardTitle, p.text, AlignH::Left, false);

    let cp_sw = FRect::new(c4.x + c4.w - 60.0, c4.y + 14.0, 44.0, 24.0);
    d2d.draw_toggle_switch(cp_sw.x, cp_sw.y, st.chain_proxy.enabled, ui.is_hovered(cp_sw), &p);
    ui.add_hit(cp_sw, Action::ToggleChain);

    let cp_desc = if st.chain_proxy.host.is_empty() {
        "尚未配置链式代理地址".to_string()
    } else {
        format!("当前配置: {}://{}:{} (用户: {})", st.chain_proxy.protocol, st.chain_proxy.host, st.chain_proxy.port, if st.chain_proxy.username.is_empty() { "-" } else { &st.chain_proxy.username })
    };
    d2d.draw_text(&cp_desc, FRect::new(c4.x + 18.0, c4.y + 54.0, c4.w - 148.0, 28.0), TextKind::Mono, p.text_sub, AlignH::Left, true);

    let b_cp = FRect::new(c4.x + c4.w - 120.0, c4.y + 54.0, 102.0, 28.0);
    ui.draw_btn(d2d, b_cp, "配置 URI...", false, false, Action::EditChainModal);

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
            client.post_empty(if busy { "/api/disconnect" } else { "/api/connect" });
        }
        Action::PingNow => client.send(CoreCmd::PingNow),
        Action::CopyTerminalProxy => {
            let hp = if st.http_addr.is_empty() { "127.0.0.1:10809" } else { &st.http_addr };
            let s5 = if st.socks_addr.is_empty() { "127.0.0.1:10808" } else { &st.socks_addr };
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
        Action::SetRoute(m) => client.post_json("/api/mode/route", serde_json::json!({ "mode": m })),
        Action::SetTransport(t) => client.post_json("/api/mode/transport", serde_json::json!({ "transport": t })),
        Action::ToggleIPv6 => client.post_json("/api/mode/ipv6", serde_json::json!({ "enabled": !st.enable_ipv6 })),
        Action::ToggleTun => client.post_json("/api/tun/toggle", serde_json::json!({ "enabled": !st.tun_enabled })),
        Action::InstallTunSvc(auto_en) => {
            client.send(CoreCmd::Post {
                path: "/api/tun/service/install".to_string(),
                body: Some(serde_json::json!({ "auto_enable": auto_en })),
                ok_msg: Some("正在请求 UAC 授权安装服务...".to_string()),
            });
        }
        Action::UninstallTunSvc => client.post_empty("/api/tun/service/uninstall"),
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
        Action::EditBypassDomains => {
            let init = st.tun_bypass_domains.join(", ");
            if let Some(val) = prompt_text_dialog(hwnd_raw, "编辑 Fake-IP 过滤域名", "请输入域名或通配符后缀（逗号分隔，如 *.msftncsi.com, stun.*）:", &init, false) {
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
                        client.post_json("/api/nodes/import", serde_json::json!({ "text": t }));
                    }
                }
            }
        }
        Action::ImportModal => {
            if let Some(txt) = prompt_text_dialog(hwnd_raw, "手动导入节点链接", "粘贴一条或多条 ksl4:// / gft3:// 链接（每行一条）:", "", true) {
                if !txt.trim().is_empty() {
                    client.post_json("/api/nodes/import", serde_json::json!({ "text": txt.trim() }));
                }
            }
        }
        Action::PingAll => client.send(CoreCmd::PingAllNodes),
        Action::DisconnectDraining => client.post_empty("/api/nodes/disconnect-draining"),
        Action::SelectNode(idx) => {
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
        Action::SetSubRoute(sr) => {
            ui.sub_route = sr;
            ui.scroll_y = 0.0;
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
            let sp = st.socks_addr.rsplit(':').next().unwrap_or("10808");
            let hp = st.http_addr.rsplit(':').next().unwrap_or("10809");
            let init = format!("{},{}", sp, hp);
            if let Some(val) = prompt_text_dialog(hwnd_raw, "修改本地代理端口", "格式: SOCKS5端口,HTTP端口（如 10808,10809）:", &init, false) {
                let parts: Vec<&str> = val.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    if let (Ok(s), Ok(h)) = (parts[0].parse::<i32>(), parts[1].parse::<i32>()) {
                        client.post_json("/api/settings/ports", serde_json::json!({ "socks_port": s, "http_port": h }));
                    }
                }
            }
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
        Action::ToggleChain => {
            client.post_json(
                "/api/settings/chain-proxy",
                serde_json::json!({
                    "enabled": !st.chain_proxy.enabled,
                    "protocol": if st.chain_proxy.protocol.is_empty() { "socks5" } else { &st.chain_proxy.protocol },
                    "host": st.chain_proxy.host,
                    "port": st.chain_proxy.port,
                    "username": st.chain_proxy.username,
                    "password": st.chain_proxy.password,
                    "block_udp": st.chain_proxy.block_udp.unwrap_or(true)
                }),
            );
        }
        Action::EditChainModal => {
            let init = if !st.chain_proxy.host.is_empty() {
                format!("{}://{}:{}@{}:{}", if st.chain_proxy.protocol.is_empty() { "socks5" } else { &st.chain_proxy.protocol }, st.chain_proxy.username, st.chain_proxy.password, st.chain_proxy.host, st.chain_proxy.port)
            } else {
                String::new()
            };
            if let Some(uri) = prompt_text_dialog(hwnd_raw, "配置住宅链式代理", "输入代理 URI (socks5://user:pass@host:port 或 http://...):", &init, false) {
                if !uri.trim().is_empty() {
                    client.post_json("/api/settings/chain-proxy", serde_json::json!({ "enabled": true, "uri": uri.trim() }));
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
