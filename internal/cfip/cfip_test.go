package cfip

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsCloudflareIP(t *testing.T) {
	cfIPs := []string{"104.21.35.86", "172.67.216.56", "172.64.229.7", "104.16.132.229"}
	for _, s := range cfIPs {
		if !IsCloudflareIPString(s) {
			t.Errorf("IsCloudflareIPString(%q) = false, want true", s)
		}
	}

	nonCFIPs := []string{"8.8.8.8", "1.1.1.1", "192.168.1.1", "127.0.0.1", "35.212.180.83"}
	for _, s := range nonCFIPs {
		if IsCloudflareIPString(s) {
			t.Errorf("IsCloudflareIPString(%q) = true, want false", s)
		}
	}
}

func TestSampleCandidateIPs(t *testing.T) {
	m := NewManager(Options{
		Enabled:     true,
		SampleCount: 60,
		CacheFile:   filepath.Join(t.TempDir(), "cf.json"),
	})
	samples := m.sampleCandidateIPs()
	if len(samples) != 60 {
		t.Fatalf("sample count = %d, want 60", len(samples))
	}
	seen := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		if _, dup := seen[s]; dup {
			t.Fatalf("duplicate sampled IP: %s", s)
		}
		seen[s] = struct{}{}
		ip := net.ParseIP(s)
		if ip == nil || !IsCloudflareIP(ip) {
			t.Fatalf("sampled IP %q is not a valid Cloudflare IP", s)
		}
		last := ip.To4()[3]
		if last == 0 || last == 255 {
			t.Fatalf("sampled IP %q has network/broadcast last octet", s)
		}
	}
}

func TestManagerScanSelectAndFailover(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "fl=123f1\nh=%s\nip=1.2.3.4\ncolo=HKG\n", r.Host)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(t.TempDir(), ".cf-optimal-ips.json")
	m := NewManager(Options{
		Enabled:     true,
		SampleCount: 2,
		Concurrency: 2,
		Timeout:     2 * time.Second,
		TopCount:    5,
		CacheFile:   cacheFile,
		TestHost:    "example.com",
		CustomCIDRs: []string{"127.0.0.1/32"},
	})
	m.cidrs = parseCIDRList([]string{"127.0.0.1/32"})
	m.scanCIDRs = m.cidrs
	m.probePort = u.Port()
	m.insecureSkipVerify = true
	m.candidates = []IPResult{{IP: "127.0.0.1"}}

	m.runScan(context.Background())

	snap := m.Snapshot()
	if snap.CurrentIP != "127.0.0.1" {
		t.Fatalf("CurrentIP = %q, want 127.0.0.1", snap.CurrentIP)
	}
	if snap.CurrentColo != "HKG" {
		t.Fatalf("CurrentColo = %q, want HKG", snap.CurrentColo)
	}
	if len(snap.Candidates) != 1 || snap.Candidates[0].LossRate != 0 {
		t.Fatalf("unexpected candidates: %+v", snap.Candidates)
	}
	if hits.Load() < 3 {
		t.Fatalf("expected 3 trace probes (stage1 + 2 stage2), got %d", hits.Load())
	}

	// Verify cache persistence
	reloaded := NewManager(Options{Enabled: true, CacheFile: cacheFile, TestHost: "example.com"})
	if reloaded.CurrentIP() != "127.0.0.1" {
		t.Fatalf("reloaded CurrentIP = %q, want 127.0.0.1", reloaded.CurrentIP())
	}

	// Test manual select + failover rotation after 3 failures
	m.mu.Lock()
	m.candidates = []IPResult{
		{IP: "104.16.1.1", LatencyMs: 50, Colo: "HKG"},
		{IP: "104.16.1.2", LatencyMs: 80, Colo: "SIN"},
	}
	m.currentIP = "104.16.1.1"
	m.mu.Unlock()

	var rotatedTo atomic.Value
	m.SetOnIPChange(func(_, newIP string) {
		rotatedTo.Store(newIP)
	})

	m.ReportFailure("104.16.1.1")
	m.ReportFailure("104.16.1.1")
	if m.CurrentIP() != "104.16.1.1" {
		t.Fatalf("rotated too early after 2 failures: %s", m.CurrentIP())
	}
	m.ReportFailure("104.16.1.1")
	if m.CurrentIP() != "104.16.1.2" {
		t.Fatalf("did not rotate on 3rd failure: %s", m.CurrentIP())
	}
	time.Sleep(30 * time.Millisecond)
	if v, _ := rotatedTo.Load().(string); v != "104.16.1.2" {
		t.Fatalf("onIPChange = %q, want 104.16.1.2", v)
	}
}

func TestColoLookupAndGeminiSafety(t *testing.T) {
	info, ok := LookupColo("fra")
	if !ok {
		t.Fatalf("LookupColo(fra) = false, want true")
	}
	if info.CountryCode != "DE" || FormatLocation(info) != "德国 · 法兰克福" {
		t.Fatalf("FRA info = %+v, loc=%q", info, FormatLocation(info))
	}
	if got := GeminiSafety(info.CountryCode); got != "safe" {
		t.Fatalf("GeminiSafety(DE) = %q, want safe", got)
	}

	hkg, ok := LookupColo("HKG")
	if !ok || GeminiSafety(hkg.CountryCode) != "restricted" {
		t.Fatalf("HKG lookup/safety mismatch: ok=%v info=%+v", ok, hkg)
	}
	if got := GeminiSafety(""); got != "unknown" {
		t.Fatalf("GeminiSafety('') = %q, want unknown", got)
	}
	if !IsCrowdedCIDR("104.16.0.0/13") || !IsCrowdedCIDR("104.24.0.0/14") || IsCrowdedCIDR("172.64.0.0/13") {
		t.Fatalf("IsCrowdedCIDR mismatch")
	}
}

func TestSampleCandidateIPsDispersion(t *testing.T) {
	m := NewManager(Options{
		Enabled:     true,
		SampleCount: 208,
		CacheFile:   filepath.Join(t.TempDir(), "cf.json"),
	})
	samples := m.sampleCandidateIPs()
	if len(samples) != 208 {
		t.Fatalf("sample count = %d, want 208", len(samples))
	}
	cidrCounts := make(map[string]int)
	for _, s := range samples {
		cidr := m.MatchCIDR(s)
		if cidr == "" {
			t.Fatalf("sampled IP %q matched no CIDR", s)
		}
		cidrCounts[cidr]++
	}
	for _, cidr := range DefaultScanCIDRs {
		if cidrCounts[cidr] < 10 {
			t.Fatalf("CIDR %s under-sampled: got %d, want >= 10 (counts=%v)", cidr, cidrCounts[cidr], cidrCounts)
		}
	}
}

func TestSelectDiverseResultsAndAutoPick(t *testing.T) {
	sorted := []IPResult{
		{IP: "104.16.1.1", CIDR: "104.16.0.0/13", LatencyMs: 40, Colo: "HKG", CountryCode: "HK", GeminiSafe: "restricted", Crowded: true},
		{IP: "104.16.2.1", CIDR: "104.16.0.0/13", LatencyMs: 45, Colo: "HKG", CountryCode: "HK", GeminiSafe: "restricted", Crowded: true},
		{IP: "104.16.3.1", CIDR: "104.16.0.0/13", LatencyMs: 50, Colo: "FRA", CountryCode: "DE", GeminiSafe: "safe", Crowded: true},
		{IP: "104.24.1.1", CIDR: "104.24.0.0/14", LatencyMs: 55, Colo: "SIN", CountryCode: "SG", GeminiSafe: "safe", Crowded: true},
		{IP: "172.64.1.1", CIDR: "172.64.0.0/13", LatencyMs: 65, Colo: "FRA", CountryCode: "DE", GeminiSafe: "safe", Crowded: false},
		{IP: "162.158.1.1", CIDR: "162.158.0.0/16", LatencyMs: 70, Colo: "NRT", CountryCode: "JP", GeminiSafe: "safe", Crowded: false},
		{IP: "141.101.64.1", CIDR: "141.101.64.0/18", LatencyMs: 80, Colo: "SJC", CountryCode: "US", GeminiSafe: "safe", Crowded: false},
	}

	selected := selectDiverseResults(sorted, 5, 2, 2)
	if len(selected) != 5 {
		t.Fatalf("selected len = %d, want 5", len(selected))
	}
	crowded := 0
	for _, r := range selected {
		if r.Crowded {
			crowded++
		}
	}
	if crowded > 2 {
		t.Fatalf("crowded count = %d, want <= 2", crowded)
	}

	best := pickBestAutoIP(selected)
	if best == "104.16.1.1" || best == "104.16.2.1" {
		t.Fatalf("pickBestAutoIP picked restricted HKG IP %q despite safe candidates", best)
	}
	if best != "172.64.1.1" {
		t.Fatalf("pickBestAutoIP = %q, want non-crowded safe 172.64.1.1 (within 60ms of 104.16.3.1)", best)
	}
}

func TestUpdateOptions(t *testing.T) {
	m := NewManager(Options{
		Enabled:   false,
		CacheFile: filepath.Join(t.TempDir(), "cf.json"),
	})
	if m.CurrentIP() != "" {
		t.Fatalf("expected empty CurrentIP when disabled")
	}
	nowISO := time.Now().UTC().Format(time.RFC3339)
	m.mu.Lock()
	m.currentIP = "172.64.1.1"
	m.lastUpdated = &nowISO
	m.candidates = []IPResult{{IP: "172.64.1.1", Colo: "FRA", LatencyMs: 50}}
	m.mu.Unlock()

	m.UpdateOptions(Options{
		Enabled:     true,
		SampleCount: 100,
		TopCount:    8,
		TestHost:    "cf.example.com",
		CustomCIDRs: []string{"1.2.3.0/24"},
	})
	snap := m.Snapshot()
	if !snap.Enabled || snap.TestHost != "cf.example.com" || snap.CIDRCount != len(DefaultScanCIDRs)+1 {
		t.Fatalf("unexpected Snapshot after UpdateOptions: %+v", snap)
	}
	if len(snap.Candidates) != 1 || snap.Candidates[0].CountryCode != "DE" {
		t.Fatalf("expected enriched candidate after UpdateOptions: %+v", snap.Candidates)
	}
	if cidr := m.MatchCIDR("1.2.3.4"); cidr != "1.2.3.0/24" {
		t.Fatalf("MatchCIDR(1.2.3.4) = %q, want 1.2.3.0/24", cidr)
	}
}
