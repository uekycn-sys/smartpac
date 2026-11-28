# smartpac

Cross-platform Go proxy client (**Windows / macOS / Linux**) supporting **VLESS (WS + TLS + Early Data `ed=2560`)** and **Hysteria2 (with UDP port hopping `mport`)**, exposing local **SOCKS5 / HTTP / HTTPS** proxies, and integrating a self-learning **Smart PAC** generator and Web Dashboard.

## Features

- **Outbound Protocols (Extensible Registry)**:
  - `vless://` — VLESS v0 over WebSocket + TLS (with 0-RTT `Sec-WebSocket-Protocol` Early Data `?ed=2560`, compatible with BPB-Worker-Panel / Xray-core) and TCP/TLS.
  - `hysteria2://` / `hy2://` — Powered by `apernet/hysteria/core/v2` with UDP port hopping (`mport=20000-50000`), `sni`, `insecure`, `pinSHA256`, and `salamander` obfs.
  - `direct://` — Direct TCP outbound.
  - Modular `internal/outbound` registry makes adding new protocols (`trojan`, `shadowsocks`, `vmess`, etc.) straightforward.
- **Local Inbound Protocols**:
  - **Mixed Proxy (`127.0.0.1:1080`)**: Single port serving **SOCKS5** (RFC 1928, remote domain resolution), **HTTP** proxy, and **HTTPS CONNECT** tunnel.
  - **HTTPS TLS Proxy (optional `--https-listen 127.0.0.1:1081`)**: TLS-wrapped HTTPS proxy listener with custom or auto-generated ECDSA certificate.
  - **Smart PAC Learner + PAC Server + Dashboard (`127.0.0.1:1082`)**: Serves `http://127.0.0.1:1082/1080.pac.txt` and Web UI `http://127.0.0.1:1082/`, while acting as the fallback learner proxy for unknown `.com` domains.
- **Self-Learning Smart PAC Engine**:
  - Strict ES5 `FindProxyForURL(url, host)` compiler (`1080.pac.txt`) with zero blocking DNS calls.
  - L0-L4 classification (LAN/loopback -> `DIRECT`, public IP -> `UPSTREAM`, `.cn` & seed domains -> `DIRECT`, unknown `.com` -> `LEARNER`, other TLDs -> `UPSTREAM`).
  - Dual-channel TLS + HTTP `HEAD` prober (`Direct` vs `Proxy` via active outbound) with gray-zone hysteresis and 2-consecutive-result debounce.
  - Periodic background recheck scanner + Web UI to switch/test/add/remove outbound nodes and lock/recheck domains.

## Quick Start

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
| Mixed Proxy | `127.0.0.1:1080` | SOCKS5, HTTP proxy, and HTTPS `CONNECT` tunnel |
| HTTPS TLS Proxy | *(disabled)* | Enable with `--https-listen 127.0.0.1:1081` |
| Smart PAC Learner | `127.0.0.1:1082` | Learning HTTP/HTTPS/SOCKS5 proxy for unlearned `.com` |
| PAC File URL | `http://127.0.0.1:1082/1080.pac.txt` | System PAC auto-config URL |
| Web Dashboard | `http://127.0.0.1:1082/` | Node switcher, latency test, domain lock & recheck UI |

## Cross-Platform Build

- **Windows (PowerShell)**: `powershell -ExecutionPolicy Bypass -File .\build.ps1`
- **macOS / Linux (Make)**: `make build-all`

Binaries are output to `dist/` with `CGO_ENABLED=0`.

## Adding a New Outbound Protocol

1. Create a package under `internal/outbound/<protocol>/` implementing `outbound.Outbound`.
2. Register the URI scheme in `init()` via `outbound.Register("<scheme>", factory)`.
3. Blank-import the package in `cmd/smartpac/main.go`.
