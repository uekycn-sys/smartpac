package smartpac

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// PACOptions specifies the proxy host:port addresses embedded into the generated PAC script.
type PACOptions struct {
	UpstreamHost string
	UpstreamPort string
	ListenHost   string
	ListenPort   string
}

func formatES5ObjectLiteral(keys []string, indent string) string {
	if len(keys) == 0 {
		return "{}"
	}
	lines := make([]string, len(keys))
	for i, k := range keys {
		b, _ := json.Marshal(k)
		lines[i] = fmt.Sprintf("%s%s: 1", indent, string(b))
	}
	return "{\n" + strings.Join(lines, ",\n") + "\n}"
}

// BuildPACContent compiles a lightweight ES5 fail-open FindProxyForURL PAC script.
// All non-local/non-CN/non-seed traffic is directed through the local SmartPAC router,
// falling back to DIRECT automatically if SmartPAC is offline.
func BuildPACContent(_ *Store, opts PACOptions) string {
	lnHost := opts.ListenHost
	if lnHost == "" {
		lnHost = opts.UpstreamHost
	}
	if lnHost == "" {
		lnHost = "127.0.0.1"
	}
	lnPort := opts.ListenPort
	if lnPort == "" {
		lnPort = opts.UpstreamPort
	}
	if lnPort == "" {
		lnPort = "1180"
	}

	subdomainDirectKeys := append([]string(nil), SeedRules.SubdomainDirect...)
	sort.Strings(subdomainDirectKeys)

	seedNonCnComKeys := append([]string(nil), SeedRules.SeedDirectNonCnCom...)
	sort.Strings(seedNonCnComKeys)

	seedDirectComKeys := append([]string(nil), SeedRules.SeedDirectCom...)
	sort.Strings(seedDirectComKeys)

	smartProxyStr := fmt.Sprintf("PROXY %s:%s; SOCKS5 %s:%s; DIRECT", lnHost, lnPort, lnHost, lnPort)
	smartProxyJSON, _ := json.Marshal(smartProxyStr)

	return fmt.Sprintf(`/**
 * SmartPAC 高可用分流 PAC 脚本 (Fail-Open 模式)
 * 本地/国内底线直连，其余流量统一经由本地 SmartPAC 内核智能路由与兜底；
 * 当 SmartPAC 未运行时，浏览器自动降级为 DIRECT。
 * 严格 ES5 语法，零 DNS 阻塞
 */

var DIRECT = "DIRECT";
var SMART_PROXY = %s;

var SUBDOMAIN_DIRECT = %s;

var SEED_DIRECT_NON_CN_COM = %s;

var SEED_DIRECT_COM = %s;

function getRootDomain(host) {
    var parts = host.split(".");
    if (parts.length <= 2) return host;
    return parts[parts.length - 2] + "." + parts[parts.length - 1];
}

function matchSubdomainTable(host, table) {
    var cur = host;
    while (true) {
        if (table.hasOwnProperty(cur)) return true;
        var dot = cur.indexOf(".");
        if (dot === -1) break;
        cur = cur.substring(dot + 1);
    }
    return false;
}

function FindProxyForURL(url, host) {
    if (!host) return DIRECT;
    var h = String(host).toLowerCase().replace(/\.+$/, "");
    var bare = h.replace(/^\[|\]$/g, "");

    // L0: 本地与局域网 -> DIRECT；公网纯 IP -> SMART_PROXY
    if (bare.indexOf(":") !== -1) {
        if (/^(::1$|::ffff:127\.|fe[89ab][0-9a-f]:|fe80:|f[cd][0-9a-f]{0,2}:)/i.test(bare)) {
            return DIRECT;
        }
        return SMART_PROXY;
    }
    if ((typeof isPlainHostName === "function" && isPlainHostName(bare)) || bare.indexOf(".") === -1) {
        return DIRECT;
    }
    if (bare === "local" || /\.local$/.test(bare)) {
        return DIRECT;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bare)) {
        if (/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.)/.test(bare)) {
            return DIRECT;
        }
        return SMART_PROXY;
    }

    // L1: 所有 .cn 域名 -> DIRECT
    if (bare === "cn" || /\.cn$/.test(bare)) {
        return DIRECT;
    }

    // L2: 极简底线直连种子 (系统探测/更新 + 国内银行/高频国内非 .cn)
    if (matchSubdomainTable(bare, SUBDOMAIN_DIRECT)) {
        return DIRECT;
    }
    var root = getRootDomain(bare);
    if (SEED_DIRECT_NON_CN_COM.hasOwnProperty(root)) {
        return DIRECT;
    }
    if (/\.com$/.test(bare) && SEED_DIRECT_COM.hasOwnProperty(root)) {
        return DIRECT;
    }

    // L3: 其余所有流量进入本地 SmartPAC 内核 (Exact-Host 智能路由 + 失败兜底)
    return SMART_PROXY;
}
`,
		string(smartProxyJSON),
		formatES5ObjectLiteral(subdomainDirectKeys, "    "),
		formatES5ObjectLiteral(seedNonCnComKeys, "    "),
		formatES5ObjectLiteral(seedDirectComKeys, "    "),
	)
}
