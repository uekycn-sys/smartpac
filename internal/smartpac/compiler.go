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

// BuildPACContent compiles a strict ES5 FindProxyForURL PAC script from the learned domain store.
func BuildPACContent(store *Store, opts PACOptions) string {
	upHost := opts.UpstreamHost
	if upHost == "" {
		upHost = "127.0.0.1"
	}
	upPort := opts.UpstreamPort
	if upPort == "" {
		upPort = "1180"
	}
	lnHost := opts.ListenHost
	if lnHost == "" {
		lnHost = "127.0.0.1"
	}
	lnPort := opts.ListenPort
	if lnPort == "" {
		lnPort = "1181"
	}

	directComSet := toSet(SeedRules.SeedDirectCom)
	proxyComSet := toSet(SeedRules.SeedProxyCom)

	if store != nil && store.Domains != nil {
		for rawDomain, entry := range store.Domains {
			root := GetRootDomain(rawDomain)
			if root == "" || !strings.HasSuffix(root, ".com") {
				continue
			}
			if _, isSeed := seedDirectComSet[root]; isSeed {
				continue
			}
			if _, isSeedProxy := seedProxyComSet[root]; isSeedProxy {
				continue
			}
			if entry == nil || entry.Route == nil {
				continue
			}
			switch *entry.Route {
			case "DIRECT":
				directComSet[root] = struct{}{}
			case "PROXY":
				proxyComSet[root] = struct{}{}
			}
		}
	}

	subdomainDirectKeys := append([]string(nil), SeedRules.SubdomainDirect...)
	sort.Strings(subdomainDirectKeys)

	seedNonCnComKeys := append([]string(nil), SeedRules.SeedDirectNonCnCom...)
	sort.Strings(seedNonCnComKeys)

	directComKeys := make([]string, 0, len(directComSet))
	for k := range directComSet {
		directComKeys = append(directComKeys, k)
	}
	sort.Strings(directComKeys)

	proxyComKeys := make([]string, 0, len(proxyComSet))
	for k := range proxyComSet {
		proxyComKeys = append(proxyComKeys, k)
	}
	sort.Strings(proxyComKeys)

	upstreamStr := fmt.Sprintf("SOCKS5 %s:%s; SOCKS %s:%s; PROXY %s:%s; DIRECT", upHost, upPort, upHost, upPort, upHost, upPort)
	learnerStr := fmt.Sprintf("PROXY %s:%s; SOCKS5 %s:%s; SOCKS %s:%s; DIRECT", lnHost, lnPort, upHost, upPort, upHost, upPort)

	upJSON, _ := json.Marshal(upstreamStr)
	lnJSON, _ := json.Marshal(learnerStr)

	return fmt.Sprintf(`/**
 * 渐进式自学习 PAC 分流脚本 (由 smartpac 自动编译生成)
 * 严格 ES5 语法，零 DNS 阻塞
 */

var DIRECT = "DIRECT";
var UPSTREAM = %s;
var LEARNER = %s;

var SUBDOMAIN_DIRECT = %s;

var SEED_DIRECT_NON_CN_COM = %s;

var DIRECT_COM = %s;

var PROXY_COM = %s;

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

    // L0: 本地与局域网 -> DIRECT；其他公网纯 IP -> UPSTREAM
    if (bare.indexOf(":") !== -1) {
        if (/^(::1$|::ffff:127\.|fe[89ab][0-9a-f]:|fe80:|f[cd][0-9a-f]{0,2}:)/i.test(bare)) {
            return DIRECT;
        }
        return UPSTREAM;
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
        return UPSTREAM;
    }

    // L1: 所有 .cn 域名 -> DIRECT
    if (bare === "cn" || /\.cn$/.test(bare)) {
        return DIRECT;
    }

    // L2: 极简底线种子 (系统探测/更新 + 高频国内非 .cn/.com)
    if (matchSubdomainTable(bare, SUBDOMAIN_DIRECT)) {
        return DIRECT;
    }
    var root = getRootDomain(bare);
    if (SEED_DIRECT_NON_CN_COM.hasOwnProperty(root)) {
        return DIRECT;
    }

    // L3: 已学习的 .com 一级域名表
    if (/\.com$/.test(bare)) {
        if (DIRECT_COM.hasOwnProperty(root)) return DIRECT;
        if (PROXY_COM.hasOwnProperty(root)) return UPSTREAM;
        return LEARNER;
    }

    // L4: 其余所有非 .cn/.com 域名 -> UPSTREAM
    return UPSTREAM;
}
`,
		string(upJSON),
		string(lnJSON),
		formatES5ObjectLiteral(subdomainDirectKeys, "    "),
		formatES5ObjectLiteral(seedNonCnComKeys, "    "),
		formatES5ObjectLiteral(directComKeys, "    "),
		formatES5ObjectLiteral(proxyComKeys, "    "),
	)
}
