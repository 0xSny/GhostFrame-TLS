# Kestrel-RTC LossBench（`netns + tc netem` 恶劣链路压测工具）

用于在单台 Linux 宿主机上通过隔离的 `ip netns` + `tc tbf` + `tc netem` 构造可复现的高丢包、长 RTT、有带宽上限的真实内核协议栈网络链路，回归验证 Kestrel-RTC 的：

- **批量下载吞吐（Mbit/s）**（实测 Linux `sendmmsg` / `UDP_GSO` / `UDP_GRO` 与 Smart-Brutal + `max-rate`）
- **线缆字节放大率（`×1.xx`）**（含 IPv4+UDP 头部在内的真实线缆发送字节 / 应用层有效交付字节）
- **64 KB 短响应延迟（P50 / P95 ms）**（网页/API 交互体验）
- **交互 UDP Echo 残余丢包率与 GF(256) RLC-FEC 恢复数**

## Linux 完整 `netem` 矩阵压测（需 root）

```bash
sudo bash tools/lossbench/lossbench.sh
```

支持通过环境变量自定义压测矩阵：

```bash
sudo LOSSES="0 1 5 10 20 30" RTT_MS=120 RATE=100mbit MAX_RATE=100 DURATION=10s \
  bash tools/lossbench/lossbench.sh
```

## 无 root 本地回环快速冒烟（Windows / macOS / Linux）

```bash
go run ./tools/lossbench -mode local -duration 2s -short-reqs 4 -udp-pkts 50
```
