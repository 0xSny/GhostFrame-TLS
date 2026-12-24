#!/usr/bin/env bash
set -euo pipefail

# Kestrel-RTC Linux netns + tc netem 自动化恶劣链路回归压测脚本
# 拓扑: [ksl_cli 10.200.1.2] <--veth--> [ksl_rtr 10.200.1.1 | 10.200.2.1] <--veth--> [ksl_srv 10.200.2.2]
# 用法:
#   sudo bash tools/lossbench/lossbench.sh
# 可选环境变量:
#   LOSSES="0 1 5 10 20 30"   双向随机丢包百分比列表
#   RTT_MS=120                模拟双向 RTT (ms, 默认 120ms = 单向 60ms)
#   RATE=100mbit              链路带宽上限 (tc tbf)
#   MAX_RATE=100              服务端 -max-rate (Mbps, 0=不限)
#   DURATION=10s              每档下载压测时长
#   STREAMS=1                 并发流数
#   REORDER=0                 可选乱序百分比 (如 5 表示 5% 乱序)

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: lossbench.sh must run as root (for ip netns & tc netem)" >&2
  exit 1
fi

for cmd in ip tc go; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command '$cmd' not found" >&2
    exit 1
  fi
done

LOSSES="${LOSSES:-0 1 5 10 20 30}"
RTT_MS="${RTT_MS:-120}"
RATE="${RATE:-100mbit}"
MAX_RATE="${MAX_RATE:-100}"
DURATION="${DURATION:-10s}"
STREAMS="${STREAMS:-1}"
REORDER="${REORDER:-0}"
HALF_DELAY="$((RTT_MS / 2))ms"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIN="${1:-/tmp/kestrel-lossbench-$$}"
BUILT_BIN=0

NS_CLI="ksl_cli_$$"
NS_RTR="ksl_rtr_$$"
NS_SRV="ksl_srv_$$"
SRV_PID=""

cleanup() {
  set +e
  if [[ -n "$SRV_PID" ]]; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  ip netns del "$NS_CLI" 2>/dev/null || true
  ip netns del "$NS_RTR" 2>/dev/null || true
  ip netns del "$NS_SRV" 2>/dev/null || true
  if [[ "$BUILT_BIN" -eq 1 ]]; then
    rm -f "$BIN"
  fi
}
trap cleanup EXIT

if [[ $# -eq 0 ]]; then
  echo "[lossbench] Building ./tools/lossbench -> $BIN" >&2
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$BIN" ./tools/lossbench)
  BUILT_BIN=1
fi

echo "[lossbench] Setting up isolated netns topology (RTT=${RTT_MS}ms, rate=${RATE}, max_rate=${MAX_RATE}Mbps)" >&2
ip netns add "$NS_CLI"
ip netns add "$NS_RTR"
ip netns add "$NS_SRV"

ip link add veth_c type veth peer name veth_rc
ip link add veth_s type veth peer name veth_rs

ip link set veth_c  netns "$NS_CLI"
ip link set veth_rc netns "$NS_RTR"
ip link set veth_rs netns "$NS_RTR"
ip link set veth_s  netns "$NS_SRV"

ip -n "$NS_CLI" link set lo up
ip -n "$NS_CLI" link set veth_c up
ip -n "$NS_CLI" addr add 10.200.1.2/24 dev veth_c
ip -n "$NS_CLI" route add default via 10.200.1.1

ip -n "$NS_RTR" link set lo up
ip -n "$NS_RTR" link set veth_rc up
ip -n "$NS_RTR" link set veth_rs up
ip -n "$NS_RTR" addr add 10.200.1.1/24 dev veth_rc
ip -n "$NS_RTR" addr add 10.200.2.1/24 dev veth_rs
ip netns exec "$NS_RTR" sysctl -qw net.ipv4.ip_forward=1

ip -n "$NS_SRV" link set lo up
ip -n "$NS_SRV" link set veth_s up
ip -n "$NS_SRV" addr add 10.200.2.2/24 dev veth_s
ip -n "$NS_SRV" route add default via 10.200.2.1

apply_netem() {
  local loss_pct="$1"
  local dev
  for dev in veth_rc veth_rs; do
    ip netns exec "$NS_RTR" tc qdisc del dev "$dev" root 2>/dev/null || true
    ip netns exec "$NS_RTR" tc qdisc add dev "$dev" root handle 1: tbf rate "$RATE" burst 128kbit latency 80ms
    local args=(delay "$HALF_DELAY")
    if [[ "$loss_pct" != "0" ]]; then
      args+=(loss "${loss_pct}%")
    fi
    if [[ "$REORDER" != "0" ]]; then
      args+=(reorder "${REORDER}%" 50%)
    fi
    ip netns exec "$NS_RTR" tc qdisc add dev "$dev" parent 1:1 handle 10: netem "${args[@]}" limit 10000
  done
}

echo ""
echo "### Kestrel-RTC LossBench (${RATE}, ${RTT_MS}ms RTT, server max-rate=${MAX_RATE}Mbps, streams=${STREAMS}, dur=${DURATION})"
echo ""
echo "| 双向丢包 | 下载吞吐 | 线缆放大率 | 64KB 响应 (P50 / P95) | UDP 残余丢包 | FEC 恢复包数 | FEC 向量核 |"
echo "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |"

for loss in $LOSSES; do
  apply_netem "$loss"

  ip netns exec "$NS_SRV" "$BIN" -mode server -listen 10.200.2.2:15300 -max-rate "$MAX_RATE" >/dev/null 2>&1 &
  SRV_PID=$!
  sleep 0.3

  ip netns exec "$NS_CLI" "$BIN" \
    -mode client \
    -server 10.200.2.2:15300 \
    -duration "$DURATION" \
    -streams "$STREAMS" \
    -label "${loss}%" \
    -markdown

  kill "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
done
