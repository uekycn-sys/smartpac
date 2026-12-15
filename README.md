# smartpac

Cross-platform Go proxy client (**Windows / macOS / Linux**) supporting **VLESS (WS + TLS + uTLS + 0-RTT Early Data)** and **Hysteria2 (with UDP port hopping `mport`)**, unified on a single local port (`127.0.0.1:1180`) with a self-learning **Smart PAC** engine, **dual-stack Cloudflare optimal IP (`cfip`)**, **stability-first seamless failover**, and an embedded **Web Dashboard**.

---

## Core Capabilities

### 1. Unified Local Inbound (`127.0.0.1:1180`)
- **Single-Port Multi-Protocol Listener**: Automatically sniffs and serves **SOCKS5** (RFC 1928, TCP `CONNECT` + `UDP ASSOCIATE`), **HTTP** proxy, **HTTPS `CONNECT`** tunnel, **PAC script hosting**, and the **Web Dashboard** on `127.0.0.1:1180`.
- **SmartPAC TCP & UDP Routing**: Both TCP streams and SOCKS5 UDP datagrams (such as QUIC / HTTP/3) pass through the SmartPAC classifier so domestic traffic goes `DIRECT` while blocked or slow international traffic routes via `UPSTREAM`.
- **Optional TLS-Wrapped HTTPS Proxy (`--https-listen`)**: Dedicated TLS proxy listener (e.g., `127.0.0.1:1182`) with custom certificate/key or an auto-generated in-memory ECDSA P-256 certificate.
- **Local Security & Single-Instance Guard**: Binds safely to loopback by default, supports Basic/RFC 1929 authentication, and detects an already-running instance to focus the existing dashboard instead of spawning duplicate processes.

### 2. Outbound Protocols & Stability-First Failover
- **`vless://` (VLESS v0)**:
  - Supports WebSocket + TLS (`wss://`) and TCP/TLS, with **uTLS browser ClientHello fingerprinting** and **0-RTT `Sec-WebSocket-Protocol` Early Data (`?ed=2560`)** compatible with Xray-core and Cloudflare Workers / BPB-Worker-Panel.
- **`hysteria2://` / `hy2://`**:
  - Powered by `apernet/hysteria/core/v2` with **UDP port hopping (`mport=20000-50000`)**, `hopInterval`, `sni`, `insecure`, `pinSHA256`, and `salamander` obfuscation.
- **`direct://`**: Direct local TCP outbound.
- **Stability-First Auto Proxy Selection (`autoSelect`)**:
  - Continuously scores nodes using an exponentially decayed sliding window of **success rate (75% weight)**, **latency (25% weight)**, and **jitter penalty**, with exponential backoff circuit breakers (`30s -> 60s -> 120s`) and dwell-time hysteresis to prevent route flapping.
  - Distinguishes `local_offline` from `all_proxies_down` via multi-target local connectivity checks so local Wi-Fi/ISP drops never falsely penalize healthy proxy nodes.
- **Per-Request Seamless Failover (`failoverConn`)**:
  - Buffers the initial client payload (including fragmented post-quantum TLS `ClientHello` records) and transparently replays it onto a backup proxy node or a Gemini-preferred Cloudflare edge IP if the primary connection fails or stalls on first byte—while preserving active long-lived streams on node switches.

### 3. Dual-Stack Cloudflare Optimal IP (`cfip`) & Gemini Optimization
- **Dispersed Dual-Stack Sampling (IPv4 + IPv6)**:
  - Uniformly samples round-robin across all non-restricted Cloudflare IPv4 and IPv6 CIDR blocks (enforcing `/24` and `/48` subnet diversity and capping crowded `104.16.0.0/13` / `104.24.0.0/14` representation).
  - Automatically probes host IPv6 reachability and falls back cleanly to IPv4-only sampling when local IPv6 is unavailable.
- **4-Tier Gemini Availability & Region Hints**:
  - Annotates candidate IPs and active outbound exit IPs with IATA PoP geolocation (`countryCode`, city, ISP) and Gemini risk classification (`verified available` > `inferred safe` > `non-restricted` > `restricted fallback`).
  - Uses TTL result caching and early-stop quota throttling during scans to verify Gemini reachability quickly without excessive probing.

### 4. Self-Learning Smart PAC Engine
- **Zero-DNS-Blocking ES5 Compiler**: Compiles `proxy.pac.txt` in strict ES5 `FindProxyForURL(url, host)` syntax with debounced atomic writes.
- **5-Layer Domain Classification (`L0`–`L4`)**:
  - **L0**: Loopback, LAN, `.local`, and private IPv4/IPv6 -> `DIRECT`; public IP literals -> `UPSTREAM`.
  - **L1**: All `.cn` domains -> `DIRECT`.
  - **L2**: Built-in OS connectivity checks (`msftconnecttest.com`, `captive.apple.com`, Windows Update) and domestic seed domains -> `DIRECT`.
  - **L3**: `.com` root domains -> `DIRECT` or `UPSTREAM` once learned; unknown `.com` domains route through `LEARNER` on first visit and trigger background probing.
  - **L4**: All other TLDs -> `UPSTREAM`.
- **Dual-Channel Concurrent Prober**: Tests `Direct` vs. `Proxy` TLS + HTTP `HEAD` latency concurrently (with apex root-domain fallback), applying gray-zone hysteresis and 2-consecutive-result debouncing before flipping routes.

### 5. Zero-Config Startup & Embedded Web Dashboard
- Run `smartpac` with **no configuration file**—it automatically resolves/creates `config.json` (next to the binary or in the OS user config directory) and opens the Web Dashboard on first run or Windows startup.
- Manage nodes (single or multi-line batch import), inspect live exit IP & PoP geolocation, pin/filter Cloudflare IPs, lock/recheck learned domains, edit settings live, and toggle **System PAC Proxy** (Windows) and **Silent Login Autostart** (Windows / macOS / Linux).

---

## Quick Start

### Zero-Config Mode (Recommended)

Download the release binary for your OS and run it directly:

```bash
./smartpac
```

1. Your browser opens `http://127.0.0.1:1180/` automatically (pass `-silent` to start in the background).
2. Paste one or more `vless://` or `hysteria2://` share links in **出站代理节点**.
3. Toggle **系统 PAC 代理** (Windows) or point your OS/browser PAC setting to `http://127.0.0.1:1180/proxy.pac.txt`.

### CLI / Config File Mode (Optional)

```bash
# 1. Copy example config and add your real node URIs (config.json is gitignored)
cp config.example.json config.json
go run ./cmd/smartpac -c config.json

# 2. Or pass node URIs directly via CLI flags
go run ./cmd/smartpac -u "vless://..." -u "hysteria2://..."

# 3. Generate baseline PAC file and exit
go run ./cmd/smartpac --init-pac
```

---

## Local Endpoints

| Endpoint | Default URL / Address | Purpose |
| :--- | :--- | :--- |
| **Unified SmartPAC Proxy** | `127.0.0.1:1180` | Self-learning SOCKS5 (TCP + UDP), HTTP proxy, and HTTPS `CONNECT` tunnel |
| **Web Dashboard** | http://127.0.0.1:1180/ | Node manager, auto-select health monitor, CF IP table, domain rules & settings |
| **PAC Auto-Config URL** | http://127.0.0.1:1180/proxy.pac.txt | ES5 PAC script for OS/browser proxy settings (aliases: `/1180.pac.txt`, `/pac`) |
| **HTTPS TLS Proxy** | *(disabled)* | Optional TLS-wrapped HTTPS proxy via `--https-listen 127.0.0.1:1182` |

---

## CLI Flags & Configuration

### Common CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c` | *(auto-resolved)* | Path to JSON config file (`config.json` in CWD, binary dir, or OS user config dir) |
| `-u` | *(none)* | Outbound proxy URI (repeatable, e.g., `-u "vless://..." -u "hysteria2://..."`) |
| `-proxy-listen` | `127.0.0.1:1180` | Unified SmartPAC proxy, PAC HTTP server, and Web Dashboard listen address |
| `-https-listen` | `""` | Optional TLS-wrapped HTTPS proxy listen address (e.g., `127.0.0.1:1182`) |
| `-pac-file` | `proxy.pac.txt` | Output path for the compiled ES5 PAC file |
| `-data-file` | `.smart-pac-data.json` | Persistent JSON store for learned domains and daily routing stats |
| `-log-file` | `smartpac.log` *(Windows)* | Log file path (auto-rotates above 5 MB) |
| `-silent` | `false` | Start silently in background without opening a browser tab |
| `-init-pac` | `false` | Compile baseline PAC file and exit |
| `-version` | `false` | Print version and registered outbound protocols |

### Key `config.json` Sections

```json
{
  "proxyListen": "127.0.0.1:1180",
  "httpsListen": "",
  "pacFile": "proxy.pac.txt",
  "dataFile": ".smart-pac-data.json",
  "directTimeoutMs": 3000,
  "proxyTimeoutMs": 4000,
  "directSlowThresholdMs": 800,
  "activeNode": "BPB-Example",
  "cfOptimize": {
    "enabled": true,
    "ipv6Enabled": true,
    "sampleCount": 208,
    "concurrency": 48,
    "timeoutMs": 1800,
    "topCount": 15,
    "refreshIntervalMinutes": 60,
    "cacheFile": ".cf-optimal-ips.json"
  },
  "autoSelect": {
    "enabled": true,
    "probeIntervalSeconds": 30,
    "probeTimeoutMs": 4000,
    "failoverTimeoutMs": 3500,
    "probeTarget": "www.gstatic.com:443"
  },
  "nodes": [
    "vless://00000000-0000-0000-0000-000000000000@198.51.100.10:443?encryption=none&security=tls&type=ws&host=edge.example.com&sni=edge.example.com&path=%2Fvl%2FexampleToken%3Fed%3D2560#BPB-Example",
    "hysteria2://REPLACE_WITH_YOUR_PASSWORD@hy2.example.com:443?mport=20000-50000&sni=hy2.example.com#Hy2-Example"
  ]
}
```

---

## Project Structure

```text
smartpac/
├── cmd/smartpac/          # CLI entrypoint, single-instance guard, browser launcher
├── internal/
│   ├── autostart/         # Cross-platform silent autostart (Windows Registry, launchd, XDG)
│   ├── cfip/              # Dual-stack Cloudflare IP sampler, PoP geo lookup & Gemini prober
│   ├── config/            # Zero-config path resolution, JSON persistence & env overrides
│   ├── inbound/           # Mixed SOCKS5 (TCP/UDP) + HTTP/CONNECT & TLS HTTPS proxy servers
│   ├── outbound/          # Protocol registry (VLESS, Hysteria2, Direct), health scorer & failoverConn
│   ├── smartpac/          # L0-L4 classifier, dual-channel prober, ES5 PAC compiler & Web UI
│   └── sysproxy/          # OS system PAC proxy integration (Windows WinINet)
├── build.ps1              # Windows cross-platform build script
├── restart.ps1            # Windows one-click stop / rebuild / restart helper
└── Makefile               # Test, vet, and multi-OS build targets
```

---

## Build & Operations

### Cross-Platform Build

- **Windows (PowerShell)**:
  ```powershell
  .\build.ps1
  ```
- **macOS / Linux (Make)**:
  ```bash
  make build-all
  ```

All binaries are compiled with `CGO_ENABLED=0` into `dist/` (Windows builds include `-H=windowsgui` for console-free background execution).

### One-Click Restart (Windows)

```powershell
# Restart running service silently
.\restart.ps1

# Stop, rebuild binary, and restart
.\restart.ps1 -Build

# Restart and open Web Dashboard
.\restart.ps1 -OpenDashboard
```

### Adding a New Outbound Protocol

1. Create a package under `internal/outbound/<protocol>/` implementing `outbound.Outbound` (and optionally `outbound.PacketOutbound` for UDP relay).
2. Register the URI scheme in `init()` via `outbound.Register("<scheme>", factory)`.
3. Blank-import the package in `cmd/smartpac/main.go`.
