# AGENTS.md — Kestrel (GhostFrame) 仓库工程与发版规范

## 1. 按需发版原则（“改了什么就发什么”）

- **禁止盲目全平台发版**：仅改动单一平台/模块时（如只改 `internal/sni`、`cmd/gft-server`、`desktop-max`、`android` 或 `ios`），**不要**同步全部 17 个版本文件，也**不要**强行重编所有平台。
- **组件与路径依赖矩阵**：

| Scope | 触发路径 | 受影响版本文件（除 `VERSION`、`README.md` 标题外） | Release 产物 |
|---|---|---|---|
| `server` | `cmd/gft-server/`、`internal/{server,sni,tui,qr}/`、`install.sh` | `internal/server/server.go`、`internal/tui/upgrade.go`、`internal/server/web/panel.html`、`install.sh` | `kestrel-server-linux-{amd64,arm64}`、`install.sh` |
| `kbox` | `cmd/0ghost/`、`openwrt/`、`scripts/install-kbox.sh`、`internal/{client,tproxy,tunstack}/` | `cmd/0ghost/main.go`、`internal/client/engine.go` | `kbox-istoreos-{arm64,amd64}.tar.gz`、`install-kbox.sh`、`kbox-manifest*.txt(.sig)` |
| `windows` | `cmd/kestrel-max*`、`desktop-max*`、`scripts/{fetch_wintun,pack_max_installer}*`、`internal/{client,wintun,tunsvc,winui,wininstall}/` | `internal/client/engine.go`、`desktop-max/Cargo.{toml,lock}`、`desktop-max-installer/Cargo.{toml,lock}` | `Kestrel-Max-Setup.exe` |
| `ios` | `ios/`、`mobile/`、`internal/{client,tunstack}/` | `mobile/mobile.go`、`internal/client/engine.go`、`ios/vpn/{App,Tunnel,Control}Info.plist` | `Kestrel-Duo-Unsigned.ipa`、`source.json` |
| `android` | `android/`、`mobile/`、`internal/{client,tunstack}/` | `mobile/mobile.go`、`internal/client/engine.go`、`android/app/build.gradle.kts` | `Kestrel-Android.apk` |
| **`all`**（全平台） | `go.mod`、`go.sum`、`internal/{gft,gftrtc,netbind}/`、`.github/workflows/release-dist.yml` | 以上全部 | 全平台重新构建 |

- **标准增量发版流程**：
  1. 用 `git diff <prev_tag>..HEAD --name-only` 确认本次改动命中的 scope；
  2. 将新版本号写入 `VERSION`，执行：
     ```bash
     bash scripts/sync-version.sh --scope <scopes>   # 例如 --scope server 或 --scope server,kbox
     ```
     仅当改动命中共享底座或用户明确要求时才使用 `--scope all`；
  3. 仅运行受影响模块的 `go vet` / `go test` / 构建验证；
  4. 提交 release commit、打 `vX.Y.Z` tag 并推送。`.github/workflows/release-dist.yml` 会自动根据与上一版 `v*` tag 的 diff **仅编译受影响平台**，未改动平台的二进制（含 `kbox-manifest*.txt(.sig)` 与 `source.json` 中的旧版本号）直接从 `0xSny/Ghost` 上一版 release 复用并重新签名 `checksums.txt`；
  5. 如确需强制全量重建，通过 `workflow_dispatch` 传入 `force_all=true`。

- **不可变发布红线**：禁止覆盖或强推已发布的 `v*` tag 及 `0xSny/Ghost` 上的历史 release 资产。

## 2. SNI 池子维护规范（`internal/sni`）

- 扩充重心为**东亚（JP / KR / HK / TW，不含新加坡/东南亚）**与**美西（US-West / CA-West）**，保留已验证的 `EU` 列表。
- `APAC-SG-HK` 保留旧键名兼容已有配置，内容仅收录港台（不得混入 `.sg`）。
- 新入选域名必须通过**连续两轮**大陆直连严格实测：
  1. AliDNS DoH 一致性校验，CNAME 无 CDN/边缘托管；
  2. Go 1.27+ TLS 1.3 + ALPN `h2` + 系统根证书校验通过，RTT ≤ 1500ms；
  3. uTLS `HelloChrome_Auto` 零 HRR，协商 `X25519MLKEM768` (`0x11ec`) 或 `X25519` (`0x001d`)；
  4. 通过 `internal/sni/prober.go` 加固版 CDN 检测，且排除停放/WAF/国内云 ASN（含 `AS139341` ACE、`AS136907` 华为云、阿里云、腾讯云、ParkLogic、Radware、Fly.io、Hostinger 等）；
  5. 全池 IPv4 全局唯一、同一 `/24` ≤ 2 个，优先独立非公有云 ASN。

## 3. 仓库卫生与代码风格

- 临时探测脚本和数据一律写入 scratch 目录，**严禁**提交或留在项目仓库工作区。
- 仅对本次实际修改的文件执行 `gofmt`，不要格式化无关文件。
- 保持 UTF-8（无 BOM）和 LF 换行。
- 所有回复与文档说明使用简洁、直接的简体中文。
