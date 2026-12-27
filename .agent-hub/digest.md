---
digest_commit: 1138d96
project: smartpac
---

# smartpac 架构路由摘要

## 1. 系统心智模型与主链路

`smartpac` 是零配置、跨平台（Windows/macOS/Linux，`CGO_ENABLED=0`，Go `1.27.5`）的 Go 代理客户端，集成 **VLESS / Hysteria2 出站**、**本地多协议入站**、**自学习 SmartPAC 内核与 Web 控制台**、**Cloudflare 优选 IP（含 Google 代理实测与 Gemini 地区检测）**、以及 **可插拔进程内 LocalProxy 插件**。

### 端到端数据流
1. **启动与装配（`cmd/smartpac/main.go`）**：解析命令行与默认 `config.json`（免配置自动落盘）→ 初始化 `cfip.Manager` 并注入 `vless.SetCFIPResolver` → 初始化 `outbound.Manager`（绑定 `DialWithCFIP`、`CFIPProvider`、后台 `StartAutoSelect`）→ 并行启动本地三组服务：
   - **混合代理（默认 `127.0.0.1:1180`）**：`mixed.Server` 首字节嗅探 `0x05` 分发至 `socks5` 或 `httpproxy`，直连 `outbound.Manager.DialContext`。
   - **可选 HTTPS TLS 代理（`--https-listen`）**：`httpsproxy.Server`（自定义或内存自签 ECDSA 证书）封装 `httpproxy.Handler`。
   - **SmartPAC 内核 + 控制台（默认 `127.0.0.1:1181`）**：`smartpac.Service` 通过 `mixed.Server` 复用单端口，对外提供 `/1180.pac.txt`、内嵌 `dashboard.html`、`/api/*` 管理接口，以及智能分流代理入口（`DialRouting`）。
2. **PAC 与智能分流链路（`internal/smartpac`）**：
   - `compiler.go` 生成严格 ES5、零 DNS 调用的 Fail-Open PAC（L0 本地/内网、L1 `.cn`、L2 极简底线种子直连 → `DIRECT`；L3 其余流量 → `PROXY 127.0.0.1:1181; SOCKS5 127.0.0.1:1181; DIRECT`）。
   - 请求进入 `Service.DialRouting` → `ClassifyHost` 判定类别 → `LEARNABLE` 按 **Exact-Host（v2）** 查 `.smart-pac-data.json`：未知主机默认走 `UPSTREAM` 并异步入队双通道探测；已学习 `DIRECT` 主机先直连（TCP 1.2s 超时），`443` 端口再套 `tlsFallbackConn`（缓冲完整 ClientHello，1.5s 内直连握手失败/重置/非 TLS 则无缝回放至上游并调用 `RecordDirectFailure` 立即改判 `PROXY`）。
   - 双通道探测（`probe.go`）：并发 Direct vs Proxy TLS+HTTP `HEAD`；直连 >400ms 追加稳定性采样，子域名额外校验 apex/`www` 防 CDN 分裂误判；非对称防抖（慢直连/失败/不稳定立即切 `PROXY`，`PROXY -> DIRECT` 需连续 2 次确认）。
3. **出站自动优选与无感容灾（`internal/outbound`）**：
   - `health.go` 周期探测全节点，区分 `ok` / `local_offline` / `all_proxies_down`，按稳定率优先（`85*sr^3 + speed - jitter - failPenalty`）打分并带指数冷却（30s/60s/120s）与 120s 驻留防抖。
   - `DialContext` 组合最多 4 个 `(node, overrideIP)` 候选（跨代理 + Gemini 优先 CF IP），连接外包 `failoverConn`：缓冲首包（含分片后量子 TLS ClientHello），主节点停顿时触发自适应对冲竞速（Hedged Request）并重放首包；同步监测流中途传输异常（忽略正常 QUIC code 0）。
4. **Cloudflare 优选 IP 流水线（`internal/cfip`）**：
   - 均匀覆盖 13 个非受限 `DefaultScanCIDRs` + 精英缓存池（`.cf-optimal-ips.json`，上限 64）+ 25% `/24` 邻域探索（亚太优先）。
   - 四阶段测速：Stage 1 边缘 `/cdn-cgi/trace` → Stage 2 多样性 3 轮边缘稳态 → Stage 3 经真实代理多轮 Google `generate_204` + 3 轮 Gemini SSR 地区检测（`gemini.go`）+ 同机房污染降级（`applyColoGeminiContamination`）→ Stage 4 补测回填候选，确保展示列表全量经过代理验证；按 4 档 Gemini 优先策略自动选路与故障轮换。

---

## 2. 文件-符号路由索引表

| 路径 | 核心职责 | 关键导出符号 | 上下游依赖 |
| :--- | :--- | :--- | :--- |
| `cmd/smartpac/main.go` | CLI 解析、零配置引导、日志初始化、组装启动所有服务与信号退出 | `main`, `version` | 依赖 `config`/`cfip`/`outbound`/`inbound/*`/`smartpac`/`autostart`/`sysproxy`；空白导入注册 `direct`/`vless`/`hysteria2` |
| `cmd/smartpac/browser_{windows,other}.go` | 跨平台自动打开 Web 控制台 | `openBrowser`（包内） | 被 `cmd/smartpac/main.go` 调用 |
| `internal/config/config.go` | 配置结构体、默认值、环境变量覆盖、零配置路径解析、原子保存 | `Config`, `CFOptimizeConfig`, `AutoSelectConfig`, `LocalProxyConfig`, `Default`, `Load`, `LoadOrDefault`, `ResolveDefaultConfigPath`, `(*Config).Save`, `SplitHostPortOrDefault` | 被 `cmd/smartpac`、`smartpac.Service` 使用 |
| `internal/inbound/inbound.go` | 入站接口、`PeekConn` 嗅探缓冲、`sync.Pool` 双向 `Relay` | `DialFunc`, `Inbound`, `PeekConn`, `NewPeekConn`, `Relay` | 被 `httpproxy`/`httpsproxy`/`socks5`/`mixed`/`smartpac` 依赖 |
| `internal/inbound/mixed/mixed.go` | 单端口首字节嗅探（`0x05`→SOCKS5，其余→HTTP/CONNECT） | `Server`, `New`, `(*Server).Start`, `Close`, `CloseIdleConnections` | 依赖 `inbound`/`socks5`/`httpproxy`；被 `main.go` 与 `smartpac.Service` 使用 |
| `internal/inbound/httpproxy/httpproxy.go` | HTTP 代理、HTTPS `CONNECT` 隧道、Basic 认证 | `Auth`, `Handler`, `NewHandler`, `(*Handler).ServeHTTP`, `Close` | 依赖 `inbound`；被 `mixed`/`httpsproxy`/`smartpac` 使用 |
| `internal/inbound/httpsproxy/httpsproxy.go` | 可选 TLS 加密 HTTPS 代理监听与自签 ECDSA 证书生成 | `Server`, `New`, `(*Server).Start`, `Close`, `CloseIdleConnections` | 依赖 `inbound`/`httpproxy`；被 `main.go` 可选启用 |
| `internal/inbound/socks5/socks5.go` | RFC 1928/1929 SOCKS5 握手（支持域名远程解析与账密认证） | `Auth`, `HandleConn` | 依赖 `inbound`；被 `mixed` 调用 |
| `internal/outbound/outbound.go` | 出站协议接口与可扩展 URI Scheme 注册表 | `Outbound`, `DialInfoProvider`, `IPOverrideDialer`, `PacketOutbound`, `Register`, `SupportedSchemes`, `ParseAndCreate` | 所有协议实现与 `Manager` 的核心契约 |
| `internal/outbound/manager.go` | 多节点生命周期、活跃连接追踪与重置、出口 IP 地理查询、单节点测速 | `Manager`, `NodeInfo`, `ExitIPInfo`, `NewManager`, `DialContext`, `DialWithCFIP`, `SelectAndCount`, `ResetActiveConnections`, `CloseIdleConnections`, `CheckExitIPInfo`, `TestLatency`, `ErrNoCFOutbound` | 依赖 `outbound.go`/`health.go`/`failover_conn.go`；被 `main.go`/`smartpac`/`cfip` 调用 |
| `internal/outbound/health.go` | 稳定率优先评分、周期探测、本地断网保护、多候选构建与自动切换 | `CFIPFailoverProvider`, `AutoSelectOptions`, `AutoSelectStatus`, `StartAutoSelect`, `ProbeAllNodes`, `TriggerProbeAll`, `AutoSelectStatus`, `SetAutoSelectEnabled` | 紧耦合 `manager.go` 与 `failover_conn.go` |
| `internal/outbound/failover_conn.go` | 首包缓冲、自适应对冲竞速（Hedge）、TLS 重放、流中途异常上报 | `failoverConn`, `newFailoverConn`（包内） | 被 `manager.go` 的 `DialContext` 包装返回 |
| `internal/outbound/vless/uri.go` | `vless://` URI 解析、`?ed=N` 提取、CF 测速域名提取 | `Config`, `ParseURI`, `ExtractCFTestHost` | 被 `vless.go`/`main.go`/`smartpac.Service` 使用 |
| `internal/outbound/vless/vless.go` | VLESS v0（WS+TLS+0-RTT Early Data / TCP+TLS）、对冲拨号、CFIP 解析与覆写 | `Outbound`, `CFIPResolver`, `SetCFIPResolver`, `New`, `DialContext`, `DialContextWithIP`, `DialInfo` | 依赖 `gorilla/websocket`、`outbound`；对接 `cfip.Manager` |
| `internal/outbound/hysteria2/{uri,hysteria2}.go` | `hysteria2://`/`hy2://` 解析、UDP 端口跳跃（`mport`）、Salamander 混淆、单飞重连 | `Config`, `ParseURI`, `Outbound`, `New`, `DialContext`, `Close` | 依赖 `apernet/hysteria/core/v2` 与 `extras/v2`；注册至 `outbound` |
| `internal/outbound/direct/direct.go` | 直连 TCP 出站实现 | `Outbound`, `New` | 注册 `direct` scheme 至 `outbound` |
| `internal/cfip/cfip.go` | CF 网段管理、分散采样、精英池持久化、4 阶段优选、Gemini 优先轮换 | `Manager`, `Options`, `IPResult`, `PoolEntry`, `Snapshot`, `DefaultCIDRs`, `DefaultScanCIDRs`, `NewManager`, `Start`, `TriggerScan`, `TriggerPoolScan`, `SelectIP`, `CurrentIP`, `BackupIP`, `GeminiPreferredIPs`, `ReportSuccess`, `ReportFailure`, `UpdateOptions` | 依赖 `colo.go`/`gemini.go`；被 `main.go`/`vless`/`outbound`/`smartpac` 注入使用 |
| `internal/cfip/colo.go` | 全球 CF IATA 机房中文归属地映射、ISO3→ISO2、Gemini 地区安全静态表 | `ColoInfo`, `LookupColo`, `FormatLocation`, `GeminiSafety`, `Alpha3ToAlpha2`, `IsAsiaPacificCountry` | 被 `cfip.go`/`gemini.go` 使用 |
| `internal/cfip/gemini.go` | 经代理多轮 Google `generate_204` 测速与 3 轮 Gemini SSR 地区实测 | `GeminiCheckResult`, `GoogleProbeResult`（导出）；`probeGoogleMultiRound`, `checkGemini`（包内） | 被 `cfip.go` Stage 3/4 调用 |
| `internal/smartpac/service.go` | SmartPAC 代理路由、异步探测队列、周期复检、HTTP/JSON API 与配置同步 | `Service`, `StateSnapshot`, `SettingsPayload`, `NewService`, `Start`, `Close`, `DialRouting`, `ServeHTTP`, `HandleProxyVisit`, `RecordDirectFailure`, `RebuildPACNow`, `RecheckSlowDirectDomains`, `RunPeriodicRecheckScan`, `SyncOutboundsConfig` | 聚合 `rules`/`store`/`probe`/`compiler`/`fallback_conn`/`dashboard.html` 及外部各 Manager |
| `internal/smartpac/rules.go` | L0-L4 主机规范化、种子直连集合与分类器 | `SeedRules`, `HostClassification`, `NormalizeHost`, `GetRootDomain`, `IsLocalOrIPHost`, `ClassifyHost` | 被 `service.go`/`store.go`/`compiler.go` 使用 |
| `internal/smartpac/probe.go` | 双通道 TLS+HTTP 探测、多样本稳态与根域校验、路由裁决状态机 | `ProbeResult`, `EvaluateOptions`, `Verdict`, `ProbeDirectTLS`, `ProbeProxyTLS`, `RunDualChannelProbe`, `EvaluateRoute`, `EvaluateRouteWithOptions` | 依赖 `inbound.DialFunc`；被 `service.go` 探测 worker 调用 |
| `internal/smartpac/fallback_conn.go` | 443 端口直连 TLS ClientHello 缓冲与握手失败透明回放至上游 | `tlsFallbackConn`, `newTLSFallbackConn`（包内） | 被 `service.go` 的 `DialRouting` 调用 |
| `internal/smartpac/store.go` | `.smart-pac-data.json` 读写、v1→v2 Exact-Host 迁移、原子写文件 | `CurrentSchemaVersion`, `DomainEntry`, `StoreStats`, `Store`, `LoadStore`, `AtomicWriteFile` | 被 `service.go`/`main.go` 使用 |
| `internal/smartpac/compiler.go` | 编译极简 ES5 Fail-Open `1180.pac.txt` | `PACOptions`, `BuildPACContent` | 依赖 `rules.go`/`store.go`；被 `service.go`/`main.go` 调用 |
| `internal/localproxy/service.go` | 可插拔 LocalProxy 进程内门面、启停、站点/Cookie 管理、出口热切 | `Service`, `Config`, `Site`, `State`, `New`, `Start`, `Stop`, `AddSite`, `RemoveSite`, `ImportCookies`, `ResetCookies`, `SetEgressMode`, `Configure` | 仅单向依赖 `internal/localproxy/*`，被 `smartpac.Service` 调用 |
| `internal/localproxy/proxy/{transport,handler}.go` | 出口隔离与 `direct`/`proxy` 热切、HTTP/WebSocket 反向代理与 `/__localproxy__/*` 端点 | `Handler`, `New`, `SetEgress`, `ValidateEgress`, `BuildClient`, `BuildTLSConfig` | 依赖 `audit`/`config`/`cookiejar`/`domainmap`/`rewrite` |
| `internal/localproxy/{audit,config,domainmap,cookiejar,rewrite}/*` | 审计日志、插件配置、域名映射与校验、Cookie 注入/导入/镜像、HTML/CSS/JS 重写与 `hook.js` | `audit.Logger`, `domainmap.SiteEntry`, `ValidateTargetOrigin`, `cookiejar.Manager`, `rewrite.HookJS` | 被 `localproxy.Service` 与 `localproxy/proxy` 使用 |
| `internal/smartpac/dashboard.html` | 单文件暗色 Web 控制台（节点管理、CF 优选表、分流规则、系统配置、LocalProxy 插件） | `//go:embed dashboard.html` | 嵌入 `service.go`，对接 `/api/*` 与 `/api/localproxy/*` |
| `internal/autostart/autostart*.go` | 跨平台静默开机启动（Win HKCU Run+清理旧计划任务 / macOS LaunchAgent / Linux XDG） | `Status`, `Manager`, `New`, `(*Manager).Status`, `SetEnabled` | 依赖 `golang.org/x/sys/windows/registry`（Win）；被 `main.go`/`service.go` 使用 |
| `internal/sysproxy/sysproxy*.go` | 系统 PAC 代理开关（Win 写 `AutoConfigURL` 并通知 WinINet；其余平台返回只读提示） | `Status`, `Manager`, `New`, `(*Manager).Status`, `SetEnabled` | 依赖 `wininet.dll` + 注册表（Win）；被 `main.go`/`service.go` 使用 |
| `build.ps1` / `Makefile` / `restart.ps1` / `.github/workflows/release.yml` | 6 目标跨平台静态编译、Windows 一键重启脚本、CI 测试与自动打 tag 发布 | — | 构建 `./cmd/smartpac` 输出至 `dist/` |

---

## 3. 硬性约束与历史踩坑备忘

- **静态零 CGO 与 Windows GUI 隐藏窗口红线**：
  - 全平台必须支持 `CGO_ENABLED=0` 静态编译；Windows 发布版带 `-ldflags="-s -w -H=windowsgui"`。
  - Windows GUI 模式下标准输出/错误句柄可能无效，`main.go` 必须通过 `bestEffortMultiWriter` 优先写 `smartpac.log` 并忽略无效 stdio 错误；所有 Windows 子进程调用（`browser_windows.go`、`autostart_windows.go`）必须设置 `SysProcAttr{HideWindow: true}` 避免闪黑窗。
- **VLESS WebSocket 0-RTT Early Data 踩坑**：
  - 绝不可将 Early Data 填入 `websocket.Dialer.Subprotocols`（Cloudflare/BPB Worker 不会在 `101` 响应回显该头，导致 `gorilla/websocket` 握手报错），必须手动写入 `Sec-WebSocket-Protocol` 请求头并使用 `base64.RawURLEncoding`。
  - WS+TLS 必须默认指定 ALPN `http/1.1`（避免协商 h2 导致 WS Upgrade 失败）。
- **后量子 TLS ClientHello 分片与首包死锁防护**：
  - Chrome 后量子 ClientHello 会分多次 `Write` 到达，`smartpac/fallback_conn.go` 与 `outbound/failover_conn.go` 必须按 TLS Record 头（`5 + len`，上限 `16389B`）拼齐后再发送/重放。
  - `80/443/8080/8443` 属于客户端先发端口，不可因浏览器 preconnect 延迟而提前退出 failover；非 HTTP 端口（SSH/SMTP 等服务端先发）需短超时放行（`failover_conn.go` 300ms / `vlessWSConn` 100ms）防死锁。
- **连接清理分级（保护存活长流）**：
  - 自动切节点、`cfip` 的 `scan` / `failover` 变更**只允许**调用 `CloseIdleConnections()`（保留已建立长流不中断）；仅手动切换节点/IP 或删除活跃节点才调用 `ResetActiveConnections()`。
- **健康评分防误杀与防乒乓红线**：
  - 全节点失败时必须先探测本地网络（`checkLocalNetwork`），`local_offline` 或目标站点本身不可达的普遍失败绝不可扣减节点分或触发冷却。
  - QUIC/Hysteria2 远端正常关闭（`error code 0` / `0x0`）视为良性关闭（`isBenignStreamClose`），不计入流异常。
  - 对冲竞速（Hedge）胜出只奖励胜者，不惩罚较慢但健康的原主节点，避免高延迟稳定节点与低延迟抖动节点反复乒乓。
- **Cloudflare 优选 IP 与 Gemini 污染防护**：
  - 采样严格排除受限/Error-1034 网段（`173.245.48.0/20`、`108.162.192.0/18`、`162.159.0.0/16`）。
  - 候选代理测速必须走 `DialContextWithIP`（不污染全局 CFIP 失败计数、不进 `activeConns`）。
  - 同机房（Colo）共享出口池可能混入受限地区（如 `HK`/`IR`），必须经 3 轮 Gemini 实测 + `applyColoGeminiContamination` 污染降级为 `unstable`。
- **SmartPAC 与文件持久化红线**：
  - `1180.pac.txt` 必须严格遵守 ES5 语法且禁止任何 DNS 阻塞函数；路由学习强制使用 Exact-Host（v2）防止同根域不同子域（如 `googleapis.com`）互相污染；存储上限 2000 条 LRU（永不淘汰 `Locked`/探测中条目）。
  - `config.json`、`*.pac.txt`、`.smart-pac-data.json`、`.cf-optimal-ips.json` 均在 `.gitignore` 中，严禁提交真实节点 URI。
  - **已知脚本注意点**：`restart.ps1` 的 `Get-HealthURL` 读取的是 `$cfg.pac_listen`，而 `config.go` JSON 字段为驼峰 `pacListen`（修改端口或改脚本时需留意同步）。
- **LocalProxy 进程内插件红线**：
  - `internal/localproxy` 严禁反向 import `smartpac` 其他内部包；数据和日志锚定显式 `DataDir`；仅通过 Web 控制台 `/api/localproxy/*`（含 `Content-Type: application/json` 与同源 `Origin` 校验）管理，不暴露 `/__open`、扩展、根 CA 或 `/__localproxy__/reset-cookies`，Cookie 导入响应严禁回显明文值。
  - `http`/`https` `proxyURL` 模式下 `Transport.DialContext` 必须使用 `directDialer.DialContext`（避免二次 `CONNECT`），仅 WebSocket 走 `dialHTTPProxy`；热切仅调用旧 `Transport.CloseIdleConnections()`。
- **CodePatch 与脚本编辑规范**：
  - 编辑含大量 `$` 的 `.ps1`/`.sh` 文件时使用 `[escape-dollar]` 并将字面 `$` 写作 `@@DOLLAR@@` 防 LaTeX 误解析；含三反引号文件外层必须用 `~~~~` 包裹；Windows 路径与注册表键名注意大小写无关比较（`strings.EqualFold`）。

---

## 4. 常用手动验证命令清单

### Windows (PowerShell)
```powershell
# 静态检查与全量单元测试
go vet ./...
go test -v ./...

# 针对核心子包快速定向测试（带竞态检测需 CGO，无 CGO 时去 -race）
go test -v ./internal/cfip ./internal/outbound/... ./internal/smartpac

# 跨平台静态编译全部 6 个目标至 dist/
.\build.ps1

# 一键停止、重新编译并静默重启（加 -OpenDashboard 可自动打开控制台）
.\restart.ps1 -Build
.\restart.ps1 -OpenDashboard

# 仅生成基线 PAC 文件或查看版本与已注册协议
go run ./cmd/smartpac --init-pac
go run ./cmd/smartpac -version
```

### macOS & Linux (Bash / Zsh)
```bash
# 静态检查与全量单元测试（可附带 -race）
go vet ./...
go test -v -race ./...

# 跨平台静态编译全部 6 个目标至 dist/
make build-all

# 本地开发运行（零配置或指定配置文件）
go run ./cmd/smartpac
go run ./cmd/smartpac -c config.json

# 验证版本、PAC 输出与 API 状态
go run ./cmd/smartpac -version
curl -s http://127.0.0.1:1181/1180.pac.txt | head -n 30
curl -s http://127.0.0.1:1181/api/state | head -c 500
```
