# smartpac

Cross-platform Go proxy client (**Windows / macOS / Linux**) supporting **VLESS (WS + TLS + Early Data `ed=2560`)** and **Hysteria2 (with UDP port hopping `mport`)**, exposing local **SOCKS5 / HTTP / HTTPS** proxies, and integrating a self-learning **Smart PAC** generator and Web Dashboard.

## Features

- **Outbound Protocols (Extensible Registry)**:
  - `vless://` — VLESS v0 over WebSocket + TLS (with 0-RTT `Sec-WebSocket-Protocol` Early Data `?ed=2560`, compatible with BPB-Worker-Panel / Xray-core) and TCP/TLS.
  - `hysteria2://` / `hy2://` — Powered by `apernet/hysteria/core/v2` with UDP port hopping (`mport=20000-50000`), `sni`, `insecure`, `pinSHA256`, and `salamander` obfs.
  - `direct://` — Direct TCP outbound.
  - Modular `internal/outbound` registry makes adding new protocols (`trojan`, `shadowsocks`, `vmess`, etc.) straightforward.
- **Local Inbound Protocols**:
  - **Unified SmartPAC Proxy + PAC Server + Dashboard (`127.0.0.1:1180`)**: Single port serving **SOCKS5** (RFC 1928, TCP + UDP ASSOCIATE), **HTTP** proxy, **HTTPS CONNECT** tunnel with SmartPAC self-learning routing, `[http://127.0.0.1:1180/proxy.pac.txt](http://127.0.0.1:1180/proxy.pac.txt)` (legacy aliases `/1180.pac.txt` and `/pac`), and Web UI `[http://127.0.0.1:1180/](http://127.0.0.1:1180/)`.
  - **HTTPS TLS Proxy (optional `--https-listen 127.0.0.1:1182`)**: TLS-wrapped HTTPS proxy listener with custom or auto-generated ECDSA certificate.
- **Zero-Config Startup & Web Configuration**:
  - Run `smartpac` directly without any `config.json` — it automatically creates/persists settings in `config.json` (next to the binary or in the OS user config directory) and opens the Web Dashboard (`[http://127.0.0.1:1180/](http://127.0.0.1:1180/)`) automatically on Windows / first run.
  - Use `-silent` to launch silently in the background (or toggle **开机静默启动** and **系统 PAC 代理** directly inside the Web Dashboard).
- **Dispersed Cloudflare Optimal IP (`cfip`) with Geolocation & Gemini Risk Hints**:
  - Uniformly samples across all non-restricted Cloudflare CIDR blocks (avoiding `104.x` over-concentration) and enforces CIDR/PoP diversity in the candidate table.
  - Annotates every candidate IP and outbound exit IP with PoP region/country/city and Gemini region risk (`safe` vs `restricted`), helping avoid risk-flagged regions.
- **Self-Learning Smart PAC Engine**:
  - Strict ES5 `FindProxyForURL(url, host)` compiler (`proxy.pac.txt`) with zero blocking DNS calls.
  - L0-L4 classification (LAN/loopback -> `DIRECT`, public IP -> `UPSTREAM`, `.cn` & seed domains -> `DIRECT`, unknown `.com` -> `LEARNER`, other TLDs -> `UPSTREAM`).
  - Dual-channel TLS + HTTP `HEAD` prober (`Direct` vs `Proxy` via active outbound) with gray-zone hysteresis and 2-consecutive-result debounce.
  - Periodic background recheck scanner + Web UI to switch/test/add/remove outbound nodes and lock/recheck domains.

## Quick Start

### Zero-Config (Recommended)

Download the binary for your OS and run it directly — **no config file required**:

```bash
./smartpac
```

It opens `[http://127.0.0.1:1180/](http://127.0.0.1:1180/)` automatically where you can paste `vless://` / `hysteria2://` links, enable **系统 PAC 代理** (Windows), and turn on **开机静默启动**. Pass `-silent` to start in the background without opening a browser tab.

### CLI / Config File (Optional)

1. Copy `config.example.json` to `config.json` and put your real `vless://` / `hysteria2://` URIs in `nodes` (note: `config.json` is gitignored):

```bash
cp config.example.json config.json
```

2. Build and run:

```bash
go run ./cmd/smartpac -c config.json
```

Or pass node URIs directly via CLI flags:

```bash
go run ./cmd/smartpac -u "vless://..." -u "hysteria2://..."
```

Generate only the baseline PAC file:

```bash
go run ./cmd/smartpac --init-pac
```

## Endpoints

| Endpoint | Default | Purpose |
| --- | --- | --- |
| Unified SmartPAC Proxy | `127.0.0.1:1180` | Self-learning SOCKS5 (TCP/UDP), HTTP proxy, and HTTPS `CONNECT` tunnel |
| HTTPS TLS Proxy | *(disabled)* | Enable with `--https-listen 127.0.0.1:1182` |
| PAC File URL | `[http://127.0.0.1:1180/proxy.pac.txt](http://127.0.0.1:1180/proxy.pac.txt)` | System PAC auto-config URL (aliases: `/1180.pac.txt`, `/pac`) |
| Web Dashboard | `[http://127.0.0.1:1180/](http://127.0.0.1:1180/)` | Node switcher, latency test, domain lock & recheck UI |

## Cross-Platform Build

- **Windows (PowerShell)**: `.\build.ps1` (or `powershell -ExecutionPolicy Bypass -File .\build.ps1`)
- **macOS / Linux (Make)**: `make build-all`

Binaries are output to `dist/` with `CGO_ENABLED=0`.

### One-Click Restart (Windows)

- Restart running service silently: `.\restart.ps1`
- Stop, rebuild, and restart: `.\restart.ps1 -Build`
- Restart and open Web Dashboard: `.\restart.ps1 -OpenDashboard`

## Adding a New Outbound Protocol

1. Create a package under `internal/outbound/<protocol>/` implementing `outbound.Outbound`.
2. Register the URI scheme in `init()` via `outbound.Register("<scheme>", factory)`.
3. Blank-import the package in `cmd/smartpac/main.go`.
