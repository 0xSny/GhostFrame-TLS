use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const WM_APP_REFRESH: u32 = 0x8004;
pub const WM_APP_QUIT: u32 = 0x8005;

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct RuleStats {
    #[serde(alias = "builtin_domains", deserialize_with = "null_as_default")]
    pub domain_rules: usize,
    #[serde(alias = "builtin_cidrs", deserialize_with = "null_as_default")]
    pub cn_cidrs: usize,
    #[serde(deserialize_with = "null_as_default")]
    pub custom_rules: usize,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct NodeSummary {
    #[serde(deserialize_with = "null_as_default")]
    pub index: usize,
    #[serde(deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub host: String,
    #[serde(deserialize_with = "null_as_default")]
    pub port: u16,
    #[serde(deserialize_with = "null_as_default")]
    pub sni: String,
    #[serde(deserialize_with = "null_as_default")]
    pub sni_rtt_ms: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub verify: String,
    #[serde(deserialize_with = "null_as_default")]
    pub transport: String,
    #[serde(deserialize_with = "null_as_default")]
    pub hop_range: String,
    #[serde(deserialize_with = "null_as_default")]
    pub group: String,
    #[serde(deserialize_with = "null_as_default")]
    pub monthly_quota_gb: f64,
    #[serde(deserialize_with = "null_as_default")]
    pub month_used_bytes: u64,
}

fn default_front_idx() -> i32 {
    -1
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ResidentialNode {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub protocol: String,
    #[serde(deserialize_with = "null_as_default")]
    pub host: String,
    #[serde(deserialize_with = "null_as_default")]
    pub port: u16,
    #[serde(deserialize_with = "null_as_default")]
    pub username: String,
    #[serde(deserialize_with = "null_as_default")]
    pub password: String,
    pub block_udp: Option<bool>,
    #[serde(default = "default_front_idx")]
    pub front_node_idx: i32,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct ResidentialPingResult {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub ok: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub rtt_ms: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub error: String,
}

fn default_neg_one() -> i32 {
    -1
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct IPSourceResult {
    #[serde(deserialize_with = "null_as_default")]
    pub source: String,
    #[serde(deserialize_with = "null_as_default")]
    pub ok: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub latency_ms: i64,
    #[serde(default = "default_neg_one")]
    pub risk_score: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub risk_level: String,
    #[serde(deserialize_with = "null_as_default")]
    pub country_code: String,
    #[serde(deserialize_with = "null_as_default")]
    pub city: String,
    #[serde(deserialize_with = "null_as_default")]
    pub isp: String,
    pub is_hosting: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_vpn: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_mobile: Option<bool>,
    #[serde(deserialize_with = "null_as_default")]
    pub summary: String,
    #[serde(deserialize_with = "null_as_default")]
    pub error: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct ResidentialCheckResult {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub ok: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub rtt_ms: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub exit_ip: String,
    #[serde(deserialize_with = "null_as_default")]
    pub country_code: String,
    #[serde(deserialize_with = "null_as_default")]
    pub region: String,
    #[serde(deserialize_with = "null_as_default")]
    pub city: String,
    #[serde(deserialize_with = "null_as_default")]
    pub timezone: String,
    #[serde(deserialize_with = "null_as_default")]
    pub isp: String,
    #[serde(deserialize_with = "null_as_default")]
    pub org: String,
    #[serde(rename = "as", deserialize_with = "null_as_default")]
    pub as_info: String,
    #[serde(deserialize_with = "null_as_default")]
    pub ip_range: String,
    #[serde(deserialize_with = "null_as_default")]
    pub hostname: String,
    #[serde(deserialize_with = "null_as_default")]
    pub rdns_type: String,
    #[serde(deserialize_with = "null_as_default")]
    pub hosting: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub proxy: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub vpn: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub tor: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub mobile: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub geo_consistent: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub geo_countries: Vec<String>,
    #[serde(default = "default_neg_one")]
    pub shared_devices_ip: i32,
    #[serde(default = "default_neg_one")]
    pub shared_devices_subnet: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub blacklists_hit: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub blacklists_checked: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub clean_source_count: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub total_risk_sources: i32,
    #[serde(default = "default_neg_one")]
    pub composite_score: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub verdict: String,
    #[serde(deserialize_with = "null_as_default")]
    pub ip_type: String,
    #[serde(default = "default_neg_one")]
    pub fraud_score: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub risk: String,
    #[serde(deserialize_with = "null_as_default")]
    pub public_proxy: String,
    #[serde(deserialize_with = "null_as_default")]
    pub sources: Vec<IPSourceResult>,
    #[serde(deserialize_with = "null_as_default")]
    pub checked_at: String,
    #[serde(deserialize_with = "null_as_default")]
    pub error: String,
    #[serde(skip)]
    pub checking: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct DrainingNodeInfo {
    #[serde(deserialize_with = "null_as_default")]
    pub id: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub node_name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub active_streams: usize,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct ActiveStreamInfo {
    #[serde(deserialize_with = "null_as_default")]
    pub id: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub source: String,
    #[serde(deserialize_with = "null_as_default")]
    pub target: String,
    #[serde(deserialize_with = "null_as_default")]
    pub action: String,
    #[serde(deserialize_with = "null_as_default")]
    pub app: String,
    #[serde(deserialize_with = "null_as_default")]
    pub started_at: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub duration_s: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub up_bytes: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub down_bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TopUploadStat {
    #[serde(deserialize_with = "null_as_default")]
    pub target: String,
    #[serde(deserialize_with = "null_as_default")]
    pub hits: u64,
    #[serde(alias = "total_up", deserialize_with = "null_as_default")]
    pub up_bytes: u64,
    #[serde(alias = "total_down", deserialize_with = "null_as_default")]
    pub down_bytes: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub window_10s_up: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub high_upload: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TrafficTotals {
    #[serde(deserialize_with = "null_as_default")]
    pub up: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub down: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TrafficOverview {
    #[serde(deserialize_with = "null_as_default")]
    pub today: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub week: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub month: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub all_time: TrafficTotals,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TrafficPeriodBucket {
    #[serde(deserialize_with = "null_as_default")]
    pub key: String,
    #[serde(deserialize_with = "null_as_default")]
    pub label: String,
    #[serde(deserialize_with = "null_as_default")]
    pub up: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub down: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TrafficNodeStat {
    #[serde(deserialize_with = "null_as_default")]
    pub key: String,
    #[serde(deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub up: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub down: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub total: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub pct: f64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TrafficAppStat {
    #[serde(deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub up: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub down: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub total: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub pct: f64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TrafficStatsSnapshot {
    #[serde(deserialize_with = "null_as_default")]
    pub today: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub week: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub month: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub all_time: TrafficTotals,
    #[serde(deserialize_with = "null_as_default")]
    pub daily: Vec<TrafficPeriodBucket>,
    #[serde(deserialize_with = "null_as_default")]
    pub weekly: Vec<TrafficPeriodBucket>,
    #[serde(deserialize_with = "null_as_default")]
    pub monthly: Vec<TrafficPeriodBucket>,
    #[serde(deserialize_with = "null_as_default")]
    pub nodes_today: Vec<TrafficNodeStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub nodes_week: Vec<TrafficNodeStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub nodes_month: Vec<TrafficNodeStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub nodes_all: Vec<TrafficNodeStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub apps_today: Vec<TrafficAppStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub apps_week: Vec<TrafficAppStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub apps_month: Vec<TrafficAppStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub apps_all: Vec<TrafficAppStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub pending_bytes: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub last_flush_at: String,
    #[serde(deserialize_with = "null_as_default")]
    pub storage_path: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct LogEntry {
    #[serde(deserialize_with = "null_as_default")]
    pub time: String,
    #[serde(deserialize_with = "null_as_default")]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ChainProxyConfig {
    #[serde(deserialize_with = "null_as_default")]
    pub enabled: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub protocol: String,
    #[serde(deserialize_with = "null_as_default")]
    pub host: String,
    #[serde(deserialize_with = "null_as_default")]
    pub port: u16,
    #[serde(deserialize_with = "null_as_default")]
    pub username: String,
    #[serde(deserialize_with = "null_as_default")]
    pub password: String,
    #[serde(deserialize_with = "null_as_default")]
    pub remark: String,
    pub block_udp: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TunStats {
    #[serde(deserialize_with = "null_as_default")]
    pub active: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub mtu: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub tcp_conns: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub udp_conns: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub active_tcp: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub active_udp: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub dns_queries: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub packets_in: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub packets_out: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub fakeip_entries: usize,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TunStatus {
    #[serde(deserialize_with = "null_as_default")]
    pub supported: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub service_state: String,
    #[serde(deserialize_with = "null_as_default")]
    pub service_name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_enabled: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_active: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub adapter_name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub adapter_ip: String,
    #[serde(deserialize_with = "null_as_default")]
    pub physical_iface: String,
    #[serde(deserialize_with = "null_as_default")]
    pub physical_gateway: String,
    #[serde(deserialize_with = "null_as_default")]
    pub stack_mode: String,
    #[serde(deserialize_with = "null_as_default")]
    pub effective_stack: String,
    #[serde(deserialize_with = "null_as_default")]
    pub last_error: String,
    #[serde(deserialize_with = "null_as_default")]
    pub block_stun_bypass: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub lockdown_active: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub lockdown_mode: String,
    pub stats: Option<TunStats>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct LocalProxyStatus {
    #[serde(deserialize_with = "null_as_default")]
    pub http_port: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub socks_port: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub mixed_port: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub listeners_active: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub silence_supported: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct GuardSessionStatus {
    #[serde(deserialize_with = "null_as_default")]
    pub active: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub supported: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub caller_pid: u32,
    #[serde(deserialize_with = "null_as_default")]
    pub ui_locked: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub ui_lock_label: String,
    #[serde(deserialize_with = "null_as_default")]
    pub expires_at: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub warning: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct AppInstallStatus {
    #[serde(deserialize_with = "null_as_default")]
    pub installed: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub install_dir: String,
    #[serde(rename = "auto_start", deserialize_with = "null_as_default")]
    pub autostart: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct UpdateState {
    #[serde(deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(deserialize_with = "null_as_default")]
    pub downloaded: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub total: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub pct: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub error: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct ToastState {
    #[serde(deserialize_with = "null_as_default")]
    pub text: String,
    #[serde(deserialize_with = "null_as_default")]
    pub err: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub success: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub seq: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct StatusSnapshot {
    #[serde(deserialize_with = "null_as_default")]
    pub version: String,
    #[serde(deserialize_with = "null_as_default")]
    pub state: String,
    #[serde(deserialize_with = "null_as_default")]
    pub last_err: String,
    #[serde(deserialize_with = "null_as_default")]
    pub active_transport: String,
    #[serde(deserialize_with = "null_as_default")]
    pub transport_pref: String,
    #[serde(deserialize_with = "null_as_default")]
    pub route_mode: String,
    #[serde(deserialize_with = "null_as_default")]
    pub rule_stats: RuleStats,
    #[serde(deserialize_with = "null_as_default")]
    pub hop_range: String,
    #[serde(deserialize_with = "null_as_default")]
    pub up_mbps: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub down_mbps: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub active_conns: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub active_streams: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub auto_failover: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub ping_ms: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub up_bps: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub down_bps: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub total_up: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub total_down: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub sys_proxy: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub enable_ipv6: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub close_to_tray: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub socks_addr: String,
    #[serde(deserialize_with = "null_as_default")]
    pub http_addr: String,
    #[serde(deserialize_with = "null_as_default")]
    pub node_name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub node_host: String,
    #[serde(deserialize_with = "null_as_default")]
    pub node_port: u16,
    #[serde(deserialize_with = "null_as_default")]
    pub sni: String,
    #[serde(deserialize_with = "null_as_default")]
    pub verify_mode: String,
    #[serde(deserialize_with = "null_as_default")]
    pub sni_rtt_ms: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub sni_rotating: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub active_node: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub nodes: Vec<NodeSummary>,
    #[serde(deserialize_with = "null_as_default")]
    pub node_groups: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub residential_nodes: Vec<ResidentialNode>,
    #[serde(deserialize_with = "null_as_default")]
    pub active_residential: String,
    #[serde(deserialize_with = "null_as_default")]
    pub draining_nodes: Vec<DrainingNodeInfo>,
    #[serde(deserialize_with = "null_as_default")]
    pub chain_proxy: ChainProxyConfig,
    #[serde(deserialize_with = "null_as_default")]
    pub live_streams: Vec<ActiveStreamInfo>,
    #[serde(deserialize_with = "null_as_default")]
    pub top_uploads: Vec<TopUploadStat>,
    #[serde(deserialize_with = "null_as_default")]
    pub traffic_overview: TrafficOverview,
    pub traffic_stats: Option<TrafficStatsSnapshot>,
    #[serde(deserialize_with = "null_as_default")]
    pub custom_rules: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub logs: Vec<LogEntry>,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_enabled: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_mtu: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_strict_route: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_stack: String,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_bypass_domains: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub tun_exclude_cidrs: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub block_stun_bypass: bool,
    pub tun: Option<TunStatus>,
    pub local_proxy: Option<LocalProxyStatus>,
    pub guard_session: Option<GuardSessionStatus>,
    pub app_install: Option<AppInstallStatus>,
    pub update_state: Option<UpdateState>,
    #[serde(deserialize_with = "null_as_default")]
    pub update_available: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub latest_version: String,
    pub toast: Option<ToastState>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct NodePingResult {
    #[serde(deserialize_with = "null_as_default")]
    pub index: usize,
    #[serde(deserialize_with = "null_as_default")]
    pub ok: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub rtt_ms: i64,
    #[serde(deserialize_with = "null_as_default")]
    pub error: String,
}

#[derive(Debug, Deserialize)]
struct Handshake {
    ok: bool,
    #[serde(default)]
    addr: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    error: String,
}

pub struct CoreProcess {
    child: Child,
    pub addr: String,
    pub token: String,
}

impl CoreProcess {
    pub fn spawn() -> Result<Self, String> {
        let exe = find_core_binary()?;
        let pid = std::process::id().to_string();
        let mut cmd = Command::new(&exe);
        cmd.arg("-parent-pid")
            .arg(pid)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动核心进程 {} 失败: {}", exe.display(), e))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法读取核心进程输出管道".to_string())?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    return Err("核心进程意外提前退出，未返回控制端地址".to_string());
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        if Instant::now() > deadline {
                            return Err("等待核心进程握手超时".to_string());
                        }
                        continue;
                    }
                    let hs: Handshake = serde_json::from_str(trimmed)
                        .map_err(|e| format!("解析核心握手 JSON 失败: {} ({})", e, trimmed))?;
                    if !hs.ok {
                        return Err(if hs.error.is_empty() {
                            "核心进程初始化失败".to_string()
                        } else {
                            hs.error
                        });
                    }
                    return Ok(Self {
                        child,
                        addr: hs.addr,
                        token: hs.token,
                    });
                }
                Err(e) => return Err(format!("读取核心握手失败: {}", e)),
            }
        }
    }
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        let _ = ureq::post(&format!("http://{}/api/app/quit", self.addr))
            .set("X-Kestrel-Token", &self.token)
            .timeout(Duration::from_millis(600))
            .call();
        let _ = self.child.stdin.take();
        for _ in 0..50 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(60));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn find_core_binary() -> Result<PathBuf, String> {
    let mut cands = Vec::new();
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            cands.push(dir.join("kestrel-max-core.exe"));
            if let Some(p1) = dir.parent() {
                if let Some(p2) = p1.parent() {
                    cands.push(p2.join("dist").join("kestrel-max-core.exe"));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        cands.push(cwd.join("kestrel-max-core.exe"));
        cands.push(cwd.join("dist").join("kestrel-max-core.exe"));
    }
    for p in &cands {
        if p.is_file() {
            return Ok(p.clone());
        }
    }
    Err("未找到 kestrel-max-core.exe（请确保它与 Kestrel-Max.exe 位于同一目录）".to_string())
}

#[derive(Default)]
pub struct SharedState {
    pub status: StatusSnapshot,
    pub active_tab: String,
    pub up_history: VecDeque<f32>,
    pub down_history: VecDeque<f32>,
    pub node_latencies: HashMap<usize, NodePingResult>,
    pub res_latencies: HashMap<String, ResidentialPingResult>,
    pub res_checks: HashMap<String, ResidentialCheckResult>,
    pub local_toast: Option<(String, bool, Instant)>,
    pub last_toast_seq: u64,
    pub parse_error: Option<String>,
}

impl SharedState {
    pub fn push_toast(&mut self, msg: impl Into<String>, err: bool) {
        self.local_toast = Some((msg.into(), err, Instant::now() + Duration::from_secs(3)));
    }
}

pub enum CoreCmd {
    Refresh,
    Post {
        path: String,
        body: Option<serde_json::Value>,
        ok_msg: Option<String>,
    },
    PingNow,
    RotateSNI,
    PingNode(usize),
    CheckResidential(String),
    PingAllNodes,
    CopyDiagnostic,
    CopyNodeURI(usize),
    ApplyUpdate,
}

#[cfg(windows)]
fn post_hwnd_msg(hwnd_raw: isize, msg: u32) {
    if hwnd_raw == 0 {
        return;
    }
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
    unsafe {
        let _ = PostMessageW(
            HWND(hwnd_raw as *mut std::ffi::c_void),
            msg,
            WPARAM(0),
            LPARAM(0),
        );
    }
}

#[cfg(not(windows))]
fn post_hwnd_msg(_hwnd_raw: isize, _msg: u32) {}

fn notify_hwnd(hwnd_raw: isize) {
    post_hwnd_msg(hwnd_raw, WM_APP_REFRESH);
}

pub struct CoreClient {
    pub shared: Arc<Mutex<SharedState>>,
    pub ui_visible: Arc<AtomicBool>,
    addr: String,
    token: String,
    cmd_tx: Sender<CoreCmd>,
}

impl CoreClient {
    pub fn start(addr: String, token: String, hwnd_raw: isize) -> Self {
        let mut init = SharedState::default();
        init.active_tab = "overview".to_string();
        init.up_history = VecDeque::from(vec![0.0; 60]);
        init.down_history = VecDeque::from(vec![0.0; 60]);
        let shared = Arc::new(Mutex::new(init));
        let ui_visible = Arc::new(AtomicBool::new(true));

        let (cmd_tx, cmd_rx) = mpsc::channel::<CoreCmd>();
        let (wake_tx, wake_rx) = mpsc::channel::<()>();

        // Poll loop
        {
            let shared = Arc::clone(&shared);
            let ui_visible = Arc::clone(&ui_visible);
            let addr = addr.clone();
            let token = token.clone();
            thread::spawn(move || {
                let agent = ureq::AgentBuilder::new()
                    .timeout(Duration::from_secs(4))
                    .build();
                loop {
                    let visible = ui_visible.load(Ordering::Relaxed);
                    let tab = if visible {
                        shared
                            .lock()
                            .map(|s| s.active_tab.clone())
                            .unwrap_or_else(|_| "overview".to_string())
                    } else {
                        "overview".to_string()
                    };
                    let url = format!("http://{}/api/status?tab={}", addr, tab);
                    if let Ok(resp) = agent.get(&url).set("X-Kestrel-Token", &token).call() {
                        if let Ok(text) = resp.into_string() {
                            match serde_json::from_str::<StatusSnapshot>(&text) {
                                Ok(snap) => {
                                    if let Ok(mut st) = shared.lock() {
                                        st.parse_error = None;
                                        if st.up_history.len() >= 60 {
                                            st.up_history.pop_front();
                                        }
                                        if st.down_history.len() >= 60 {
                                            st.down_history.pop_front();
                                        }
                                        st.up_history.push_back(snap.up_bps as f32);
                                        st.down_history.push_back(snap.down_bps as f32);
                                        if let Some(t) = &snap.toast {
                                            if t.seq > st.last_toast_seq {
                                                st.last_toast_seq = t.seq;
                                                st.push_toast(t.text.clone(), t.err);
                                            }
                                        }
                                        st.status = snap;
                                    }
                                    if ui_visible.load(Ordering::Relaxed) {
                                        notify_hwnd(hwnd_raw);
                                    }
                                }
                                Err(e) => {
                                    if let Ok(mut st) = shared.lock() {
                                        let msg = format!("状态解析异常: {}", e);
                                        if st.parse_error.as_deref() != Some(&msg) {
                                            st.parse_error = Some(msg.clone());
                                            st.push_toast(msg, true);
                                        }
                                    }
                                    if ui_visible.load(Ordering::Relaxed) {
                                        notify_hwnd(hwnd_raw);
                                    }
                                }
                            }
                        }
                    }
                    let wait_ms = if ui_visible.load(Ordering::Relaxed) { 900 } else { 5000 };
                    let _ = wake_rx.recv_timeout(Duration::from_millis(wait_ms));
                    while wake_rx.try_recv().is_ok() {}
                }
            });
        }

        // Command worker
        {
            let shared = Arc::clone(&shared);
            let addr_cmd = addr.clone();
            let token_cmd = token.clone();
            thread::spawn(move || {
                Self::run_cmd_loop(addr_cmd, token_cmd, shared, cmd_rx, wake_tx, hwnd_raw);
            });
        }

        Self {
            shared,
            ui_visible,
            addr,
            token,
            cmd_tx,
        }
    }

    pub fn set_visible(&self, visible: bool) {
        let prev = self.ui_visible.swap(visible, Ordering::Relaxed);
        if visible && !prev {
            self.send(CoreCmd::Refresh);
        }
    }

    pub fn is_visible(&self) -> bool {
        self.ui_visible.load(Ordering::Relaxed)
    }

    pub fn flush_traffic_sync(&self) {
        let _ = ureq::post(&format!("http://{}/api/traffic/flush", self.addr))
            .set("X-Kestrel-Token", &self.token)
            .timeout(Duration::from_millis(600))
            .call();
    }

    pub fn send(&self, cmd: CoreCmd) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn post_empty(&self, path: &str) {
        self.send(CoreCmd::Post {
            path: path.to_string(),
            body: None,
            ok_msg: None,
        });
    }

    pub fn post_json(&self, path: &str, body: serde_json::Value) {
        self.send(CoreCmd::Post {
            path: path.to_string(),
            body: Some(body),
            ok_msg: None,
        });
    }

    pub fn set_block_stun_bypass(&self, enabled: bool) {
        self.post_json(
            "/api/mode/block-stun",
            serde_json::json!({ "enabled": enabled }),
        );
    }

    fn run_cmd_loop(
        addr: String,
        token: String,
        shared: Arc<Mutex<SharedState>>,
        rx: Receiver<CoreCmd>,
        wake_tx: Sender<()>,
        hwnd_raw: isize,
    ) {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(12))
            .build();

        let parse_err =
            |res: Result<ureq::Response, ureq::Error>| -> Result<serde_json::Value, String> {
                match res {
                    Ok(r) => r
                        .into_json::<serde_json::Value>()
                        .map_err(|e| e.to_string()),
                    Err(ureq::Error::Status(_, r)) => {
                        let v = r.into_json::<serde_json::Value>().unwrap_or_default();
                        let msg = v
                            .get("error")
                            .and_then(|x| x.as_str())
                            .unwrap_or("请求失败")
                            .to_string();
                        Err(msg)
                    }
                    Err(e) => Err(e.to_string()),
                }
            };

        while let Ok(cmd) = rx.recv() {
            match cmd {
                CoreCmd::Refresh => {
                    let _ = wake_tx.send(());
                }
                CoreCmd::Post { path, body, ok_msg } => {
                    let url = format!("http://{}{}", addr, path);
                    let req = agent.post(&url).set("X-Kestrel-Token", &token);
                    let res = match body {
                        Some(v) => req.send_json(v),
                        None => req.call(),
                    };
                    match parse_err(res) {
                        Ok(_) => {
                            if let Some(m) = ok_msg {
                                if let Ok(mut st) = shared.lock() {
                                    st.push_toast(m, false);
                                }
                            }
                        }
                        Err(e) => {
                            if let Ok(mut st) = shared.lock() {
                                st.push_toast(e, true);
                            }
                        }
                    }
                    let _ = wake_tx.send(());
                    notify_hwnd(hwnd_raw);
                }
                CoreCmd::PingNow => {
                    let url = format!("http://{}/api/ping", addr);
                    let res = parse_err(agent.post(&url).set("X-Kestrel-Token", &token).call());
                    if let Ok(mut st) = shared.lock() {
                        match res {
                            Ok(v) => {
                                let rtt = v.get("rtt_ms").and_then(|x| x.as_i64()).unwrap_or(0);
                                let tr = v
                                    .get("transport")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("rtc");
                                st.push_toast(format!("测速延迟: {} ms ({})", rtt, tr), false);
                            }
                            Err(e) => st.push_toast(e, true),
                        }
                    }
                    let _ = wake_tx.send(());
                    notify_hwnd(hwnd_raw);
                }
                CoreCmd::RotateSNI => {
                    let already_busy = if let Ok(mut st) = shared.lock() {
                        if st.status.sni_rotating {
                            true
                        } else {
                            st.status.sni_rotating = true;
                            st.push_toast("正在远程优选并切换 SNI...", false);
                            false
                        }
                    } else {
                        false
                    };
                    if already_busy {
                        continue;
                    }
                    notify_hwnd(hwnd_raw);

                    let shared_bg = Arc::clone(&shared);
                    let addr_bg = addr.clone();
                    let token_bg = token.clone();
                    let wake_bg = wake_tx.clone();
                    thread::spawn(move || {
                        let bg_agent = ureq::AgentBuilder::new()
                            .timeout(Duration::from_secs(25))
                            .build();
                        let url = format!("http://{}/api/sni/rotate", addr_bg);
                        let res = parse_err(
                            bg_agent
                                .post(&url)
                                .set("X-Kestrel-Token", &token_bg)
                                .send_json(serde_json::json!({})),
                        );
                        if let Ok(mut st) = shared_bg.lock() {
                            st.status.sni_rotating = false;
                            match res {
                                Ok(v) => {
                                    let old_sni = v
                                        .get("old_sni")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    let new_sni = v
                                        .get("sni")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    let rtt = v
                                        .get("sni_rtt_ms")
                                        .and_then(|x| x.as_i64())
                                        .unwrap_or(0);
                                    if !new_sni.is_empty() {
                                        st.status.sni = new_sni.clone();
                                    }
                                    st.status.sni_rtt_ms = rtt;
                                    let msg = if rtt > 0 {
                                        if old_sni.is_empty() {
                                            format!("已更换 SNI: {} ({}ms)", new_sni, rtt)
                                        } else {
                                            format!("已更换 SNI: {} -> {} ({}ms)", old_sni, new_sni, rtt)
                                        }
                                    } else if old_sni.is_empty() {
                                        format!("已更换 SNI: {}", new_sni)
                                    } else {
                                        format!("已更换 SNI: {} -> {}", old_sni, new_sni)
                                    };
                                    st.push_toast(msg, false);
                                }
                                Err(err_msg) => {
                                    st.push_toast(err_msg, true);
                                }
                            }
                        }
                        let _ = wake_bg.send(());
                        notify_hwnd(hwnd_raw);
                    });
                }
                CoreCmd::PingNode(idx) => {
                    let url = format!("http://{}/api/nodes/ping", addr);
                    let res = parse_err(
                        agent
                            .post(&url)
                            .set("X-Kestrel-Token", &token)
                            .send_json(serde_json::json!({ "index": idx })),
                    );
                    if let Ok(v) = res {
                        if let Ok(pr) = serde_json::from_value::<NodePingResult>(v) {
                            if let Ok(mut st) = shared.lock() {
                                st.node_latencies.insert(pr.index, pr);
                            }
                        }
                    }
                    notify_hwnd(hwnd_raw);
                }
                CoreCmd::CheckResidential(id) => {
                    if let Ok(mut st) = shared.lock() {
                        let mut placeholder = ResidentialCheckResult::default();
                        placeholder.id = id.clone();
                        placeholder.checking = true;
                        st.res_checks.insert(id.clone(), placeholder);
                    }
                    notify_hwnd(hwnd_raw);

                    let shared_bg = Arc::clone(&shared);
                    let addr_bg = addr.clone();
                    let token_bg = token.clone();
                    thread::spawn(move || {
                        let bg_agent = ureq::AgentBuilder::new()
                            .timeout(Duration::from_secs(22))
                            .build();
                        let url = format!("http://{}/api/residential/check", addr_bg);
                        let resp = bg_agent
                            .post(&url)
                            .set("X-Kestrel-Token", &token_bg)
                            .send_json(serde_json::json!({ "id": id }));
                        match resp {
                            Ok(r) => match r.into_json::<ResidentialCheckResult>() {
                                Ok(mut cr) => {
                                    cr.checking = false;
                                    if let Ok(mut st) = shared_bg.lock() {
                                        if cr.ok {
                                            if cr.rtt_ms > 0 {
                                                st.res_latencies.insert(
                                                    cr.id.clone(),
                                                    ResidentialPingResult {
                                                        id: cr.id.clone(),
                                                        ok: true,
                                                        rtt_ms: cr.rtt_ms,
                                                        error: String::new(),
                                                    },
                                                );
                                            }
                                            let score_str = if cr.composite_score >= 0 {
                                                format!(" (综合分 {})", cr.composite_score)
                                            } else if cr.fraud_score >= 0 {
                                                format!(" (风险分 {})", cr.fraud_score)
                                            } else {
                                                String::new()
                                            };
                                            let kind = if !cr.verdict.is_empty() {
                                                cr.verdict.as_str()
                                            } else if !cr.ip_type.is_empty() {
                                                cr.ip_type.as_str()
                                            } else {
                                                "完成"
                                            };
                                            st.push_toast(
                                                format!("体检完成: {} · {}{}", cr.exit_ip, kind, score_str),
                                                false,
                                            );
                                        } else if !cr.error.is_empty() {
                                            st.push_toast(cr.error.clone(), true);
                                        }
                                        st.res_checks.insert(id.clone(), cr);
                                    }
                                }
                                Err(e) => {
                                    if let Ok(mut st) = shared_bg.lock() {
                                        let mut err_cr = ResidentialCheckResult::default();
                                        err_cr.id = id.clone();
                                        err_cr.error = format!("解析结果失败: {}", e);
                                        st.push_toast(err_cr.error.clone(), true);
                                        st.res_checks.insert(id.clone(), err_cr);
                                    }
                                }
                            },
                            Err(e) => {
                                if let Ok(mut st) = shared_bg.lock() {
                                    let mut err_cr = ResidentialCheckResult::default();
                                    err_cr.id = id.clone();
                                    err_cr.error = format!("体检请求失败: {}", e);
                                    st.push_toast(err_cr.error.clone(), true);
                                    st.res_checks.insert(id.clone(), err_cr);
                                }
                            }
                        }
                        notify_hwnd(hwnd_raw);
                    });
                }
                CoreCmd::PingAllNodes => {
                    if let Ok(mut st) = shared.lock() {
                        st.push_toast("正在并发测速全部节点...", false);
                    }
                    notify_hwnd(hwnd_raw);
                    let url = format!("http://{}/api/nodes/ping-all", addr);
                    if let Ok(v) = parse_err(agent.post(&url).set("X-Kestrel-Token", &token).call())
                    {
                        if let Some(arr) = v.get("results").and_then(|x| x.as_array()) {
                            if let Ok(mut st) = shared.lock() {
                                for item in arr {
                                    if let Ok(pr) =
                                        serde_json::from_value::<NodePingResult>(item.clone())
                                    {
                                        st.node_latencies.insert(pr.index, pr);
                                    }
                                }
                                st.push_toast("全部节点测速完成", false);
                            }
                        }
                    }
                    notify_hwnd(hwnd_raw);
                }
                CoreCmd::CopyDiagnostic => {
                    let url = format!("http://{}/api/diagnostic", addr);
                    if let Ok(v) = parse_err(agent.post(&url).set("X-Kestrel-Token", &token).call())
                    {
                        if let Some(txt) = v.get("text").and_then(|x| x.as_str()) {
                            if let Ok(mut cb) = arboard::Clipboard::new() {
                                let _ = cb.set_text(txt.to_string());
                            }
                            if let Ok(mut st) = shared.lock() {
                                st.push_toast("诊断报告已复制到剪贴板", false);
                            }
                        }
                    }
                    notify_hwnd(hwnd_raw);
                }
                CoreCmd::CopyNodeURI(idx) => {
                    let url = format!("http://{}/api/nodes/qr?index={}", addr, idx);
                    if let Ok(v) = parse_err(agent.get(&url).set("X-Kestrel-Token", &token).call()) {
                        if let Some(uri) = v.get("uri").and_then(|x| x.as_str()) {
                            if let Ok(mut cb) = arboard::Clipboard::new() {
                                let _ = cb.set_text(uri.to_string());
                            }
                            if let Ok(mut st) = shared.lock() {
                                st.push_toast("节点链接已复制到剪贴板", false);
                            }
                        }
                    }
                    notify_hwnd(hwnd_raw);
                }
                CoreCmd::ApplyUpdate => {
                    let url = format!("http://{}/api/update/apply", addr);
                    match parse_err(agent.post(&url).set("X-Kestrel-Token", &token).call()) {
                        Ok(_) => {
                            if let Ok(mut st) = shared.lock() {
                                st.push_toast("正在后台下载并校验更新安装包...", false);
                            }
                            notify_hwnd(hwnd_raw);
                        }
                        Err(e) => {
                            if let Ok(mut st) = shared.lock() {
                                st.push_toast(e, true);
                            }
                            notify_hwnd(hwnd_raw);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_snapshot_handles_go_null_slices_and_pro_nodes() {
        let raw = r#"{
            "version": "v4.2.18",
            "state": "disconnected",
            "route_mode": "rule",
            "rule_stats": {"builtin_domains": 12450, "builtin_cidrs": 5210, "custom_rules": 3},
            "transport_pref": "rtc",
            "active_node": -1,
            "nodes": [
                {"index": 0, "name": "4837", "host": "154.29.146.149", "port": 443, "sni": "mirrors.mit.edu", "transport": "tcp", "monthly_quota_gb": 800, "month_used_bytes": 107374182400},
                {"index": 1, "name": "GIA", "host": "38.105.30.170", "port": 443, "sni": "ftp.tsukuba.wide.ad.jp", "transport": "tcp"}
            ],
            "draining_nodes": null,
            "live_streams": [
                {"id": 1, "source": "main", "target": "api.openai.com:443", "action": "PROXY", "app": "Cursor.exe", "duration_s": 5, "up_bytes": 120, "down_bytes": 450}
            ],
            "top_uploads": [
                {"target": "api.openai.com:443", "hits": 12, "total_up": 4096, "total_down": 65536, "window_10s_up": 2048, "high_upload": false}
            ],
            "traffic_overview": {
                "today": {"up": 1000, "down": 2000, "total": 3000},
                "week": {"up": 3000, "down": 4000, "total": 7000},
                "month": {"up": 5000, "down": 6000, "total": 11000},
                "all_time": {"up": 7000, "down": 8000, "total": 15000}
            },
            "traffic_stats": {
                "today": {"up": 1000, "down": 2000, "total": 3000},
                "daily": [{"key": "2026-12-07", "label": "今天 (12/07)", "up": 1000, "down": 2000, "total": 3000}],
                "weekly": null,
                "monthly": null,
                "nodes_today": null,
                "nodes_week": null,
                "nodes_month": [{"key": "1.1.1.1:443", "name": "HK", "up": 5000, "down": 6000, "total": 11000, "pct": 100.0}],
                "nodes_all": null,
                "apps_today": [{"name": "chrome.exe", "up": 1000, "down": 2000, "total": 3000, "pct": 100.0}],
                "apps_week": null,
                "apps_month": null,
                "apps_all": null,
                "pending_bytes": 3000
            },
            "custom_rules": null,
            "logs": null,
            "tun_enabled": false,
            "tun_mtu": 1500,
            "tun_strict_route": true,
            "tun_stack": "mixed",
            "tun_bypass_domains": null,
            "tun_exclude_cidrs": ["192.168.50.0/24"],
            "app_install": {"installed": false, "auto_start": true},
            "tun": {
                "supported": true,
                "service_state": "not_installed",
                "tun_active": false,
                "effective_stack": "mixed",
                "stats": null
            }
        }"#;
        let snap: StatusSnapshot = serde_json::from_str(raw).expect("parse snapshot with nulls");
        assert_eq!(snap.active_node, -1);
        assert_eq!(snap.rule_stats.domain_rules, 12450);
        assert_eq!(snap.rule_stats.cn_cidrs, 5210);
        assert_eq!(snap.rule_stats.custom_rules, 3);
        assert_eq!(snap.nodes.len(), 2);
        assert_eq!(snap.nodes[0].name, "4837");
        assert_eq!(snap.nodes[0].monthly_quota_gb, 800.0);
        assert_eq!(snap.nodes[0].month_used_bytes, 107374182400);
        assert_eq!(snap.nodes[1].name, "GIA");
        assert_eq!(snap.nodes[1].monthly_quota_gb, 0.0);
        assert_eq!(snap.nodes[1].month_used_bytes, 0);
        assert_eq!(snap.top_uploads.len(), 1);
        assert_eq!(snap.top_uploads[0].hits, 12);
        assert_eq!(snap.top_uploads[0].up_bytes, 4096);
        assert_eq!(snap.top_uploads[0].down_bytes, 65536);
        assert_eq!(snap.live_streams.len(), 1);
        assert_eq!(snap.live_streams[0].app, "Cursor.exe");
        assert_eq!(snap.traffic_overview.month.total, 11000);
        let ts = snap.traffic_stats.as_ref().unwrap();
        assert_eq!(ts.daily.len(), 1);
        assert_eq!(ts.nodes_month[0].name, "HK");
        assert_eq!(ts.apps_today[0].name, "chrome.exe");
        assert!(ts.weekly.is_empty());
        assert_eq!(snap.tun_stack, "mixed");
        assert_eq!(snap.tun_exclude_cidrs, vec!["192.168.50.0/24"]);
        assert!(snap.app_install.as_ref().unwrap().autostart);
        assert_eq!(snap.tun.as_ref().unwrap().effective_stack, "mixed");
        assert!(snap.draining_nodes.is_empty());
        assert!(snap.custom_rules.is_empty());
        assert!(!snap.block_stun_bypass);
        assert!(!snap.tun.as_ref().unwrap().block_stun_bypass);
    }

    #[test]
    fn block_stun_bypass_handles_true_false_and_null() {
        let raw_true = r#"{
            "block_stun_bypass": true,
            "tun": { "block_stun_bypass": true }
        }"#;
        let s1: StatusSnapshot = serde_json::from_str(raw_true).expect("parse true");
        assert!(s1.block_stun_bypass);
        assert!(s1.tun.as_ref().unwrap().block_stun_bypass);

        let raw_false = r#"{
            "block_stun_bypass": false,
            "tun": { "block_stun_bypass": false }
        }"#;
        let s2: StatusSnapshot = serde_json::from_str(raw_false).expect("parse false");
        assert!(!s2.block_stun_bypass);
        assert!(!s2.tun.as_ref().unwrap().block_stun_bypass);

        let raw_null = r#"{
            "block_stun_bypass": null,
            "tun": { "block_stun_bypass": null }
        }"#;
        let s3: StatusSnapshot = serde_json::from_str(raw_null).expect("parse null");
        assert!(!s3.block_stun_bypass);
        assert!(!s3.tun.as_ref().unwrap().block_stun_bypass);
    }
}
