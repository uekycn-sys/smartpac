package smartpac

import (
	"regexp"
	"strings"
)

// SeedRules mirrors the exact baseline rules from smart-pac.js.
var SeedRules = struct {
	SubdomainDirect    []string
	SeedDirectCom      []string
	SeedDirectNonCnCom []string
	SeedProxyCom       []string
}{
	SubdomainDirect: []string{
		"msftconnecttest.com",
		"msftncsi.com",
		"download.windowsupdate.com",
		"update.microsoft.com",
		"captive.apple.com",
	},
	SeedDirectCom: []string{
		"ccb.com",
		"abchina.com",
		"cmbchina.com",
		"bankcomm.com",
		"psbc.com",
		"pingan.com",
		"citicbank.com",
		"cebbank.com",
		"alipay.com",
		"tenpay.com",
		"unionpay.com",
		"95516.com",
		"apple.com",
		"icloud.com",
	},
	SeedDirectNonCnCom: []string{
		"ele.me",
		"126.net",
		"163.net",
		"csdn.net",
		"b23.tv",
	},
	// Overseas platforms whose subdomains (e.g. clientservices.googleapis.com, www.gstatic.com)
	// may be partially reachable directly and otherwise trick root-domain probing into DIRECT.
	SeedProxyCom: []string{
		"google.com",
		"googleapis.com",
		"gstatic.com",
		"googleusercontent.com",
		"googlevideo.com",
		"googleadservices.com",
		"googlesyndication.com",
		"googletagmanager.com",
		"googletagservices.com",
		"google-analytics.com",
		"withgoogle.com",
		"gvt1.com",
		"gvt2.com",
		"youtube.com",
		"ytimg.com",
		"ggpht.com",
		"github.com",
		"githubusercontent.com",
		"githubassets.com",
		"openai.com",
		"chatgpt.com",
		"anthropic.com",
		"claude.com",
		"discord.com",
		"discordapp.com",
		"x.com",
		"twitter.com",
		"twimg.com",
		"facebook.com",
		"instagram.com",
		"reddit.com",
		"netflix.com",
	},
}

var (
	subdomainDirectSet    = toSet(SeedRules.SubdomainDirect)
	seedDirectComSet      = toSet(SeedRules.SeedDirectCom)
	seedDirectNonCnComSet = toSet(SeedRules.SeedDirectNonCnCom)
	seedProxyComSet       = toSet(SeedRules.SeedProxyCom)

	reLocalIPv6 = regexp.MustCompile(`(?i)^(::1$|::ffff:127\.|fe[89ab][0-9a-f]:|fe80:|f[cd][0-9a-f]{0,2}:)`)
	reIPv4      = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	rePrivIPv4  = regexp.MustCompile(`^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.)`)
)

func toSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, item := range items {
		m[item] = struct{}{}
	}
	return m
}

// HostClassification represents the routing classification of a hostname or IP.
type HostClassification struct {
	Category string
	Exit     string // DIRECT, UPSTREAM, or LEARNER
	Root     string
	Host     string
}

// NormalizeHost normalizes a host or host:port / [ipv6]:port string into a bare lowercase hostname.
func NormalizeHost(rawHost string) string {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end != -1 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	return strings.TrimRight(h, ".")
}

// GetRootDomain extracts the two-label root domain (e.g., sub.example.com -> example.com).
func GetRootDomain(host string) string {
	bare := NormalizeHost(host)
	if bare == "" {
		return ""
	}
	parts := strings.Split(bare, ".")
	if len(parts) <= 2 {
		return bare
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// IsLocalOrIPHost checks whether a host is a LAN/loopback address or a public IP literal.
func IsLocalOrIPHost(rawHost string) (isLocal bool, isPublicIP bool) {
	bare := NormalizeHost(rawHost)
	if bare == "" {
		return true, false
	}
	if strings.Contains(bare, ":") {
		isLocalV6 := reLocalIPv6.MatchString(bare)
		return isLocalV6, !isLocalV6
	}
	if !strings.Contains(bare, ".") || bare == "local" || strings.HasSuffix(bare, ".local") {
		return true, false
	}
	if reIPv4.MatchString(bare) {
		isPrivateV4 := rePrivIPv4.MatchString(bare)
		return isPrivateV4, !isPrivateV4
	}
	return false, false
}

// MatchesSubdomainSet returns true if host or any parent domain exists in set.
func MatchesSubdomainSet(host string, set map[string]struct{}) bool {
	cur := NormalizeHost(host)
	for cur != "" {
		if _, ok := set[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot == -1 {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

// ClassifyHost classifies a hostname according to L0-L4 smart-pac rules.
func ClassifyHost(rawHost string) HostClassification {
	bare := NormalizeHost(rawHost)
	isLocal, isPublicIP := IsLocalOrIPHost(bare)
	if isLocal {
		return HostClassification{Category: "LOCAL", Exit: "DIRECT", Root: bare, Host: bare}
	}
	if isPublicIP {
		return HostClassification{Category: "PUBLIC_IP", Exit: "UPSTREAM", Root: bare, Host: bare}
	}
	if bare == "cn" || strings.HasSuffix(bare, ".cn") {
		return HostClassification{Category: "CN", Exit: "DIRECT", Root: GetRootDomain(bare), Host: bare}
	}
	if MatchesSubdomainSet(bare, subdomainDirectSet) {
		return HostClassification{Category: "SEED_SUBDOMAIN_DIRECT", Exit: "DIRECT", Root: GetRootDomain(bare), Host: bare}
	}
	root := GetRootDomain(bare)
	if _, ok := seedDirectNonCnComSet[root]; ok {
		return HostClassification{Category: "SEED_NON_CN_COM_DIRECT", Exit: "DIRECT", Root: root, Host: bare}
	}
	if strings.HasSuffix(bare, ".com") {
		if _, ok := seedDirectComSet[root]; ok {
			return HostClassification{Category: "SEED_COM_DIRECT", Exit: "DIRECT", Root: root, Host: bare}
		}
		if _, ok := seedProxyComSet[root]; ok {
			return HostClassification{Category: "SEED_COM_PROXY", Exit: "UPSTREAM", Root: root, Host: bare}
		}
		return HostClassification{Category: "LEARNABLE_COM", Exit: "LEARNER", Root: root, Host: bare}
	}
	return HostClassification{Category: "OTHER_TLD", Exit: "UPSTREAM", Root: root, Host: bare}
}
