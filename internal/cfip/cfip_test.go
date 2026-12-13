package cfip

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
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
	samples, _ := m.sampleCandidateIPs(false)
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

	m.runScan(context.Background(), false)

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
	if Alpha3ToAlpha2("DEU") != "DE" || Alpha3ToAlpha2("IRN") != "IR" || Alpha3ToAlpha2("JPN") != "JP" {
		t.Fatalf("Alpha3ToAlpha2 mismatch")
	}
	if !IsAsiaPacificCountry("JP") || !IsAsiaPacificCountry("KR") || IsAsiaPacificCountry("DE") {
		t.Fatalf("IsAsiaPacificCountry mismatch")
	}
}

func TestSampleCandidateIPsDispersion(t *testing.T) {
	m := NewManager(Options{
		Enabled:     true,
		SampleCount: 208,
		CacheFile:   filepath.Join(t.TempDir(), "cf.json"),
	})
	samples, _ := m.sampleCandidateIPs(false)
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
		{IP: "104.16.1.1", CIDR: "104.16.0.0/13", LatencyMs: 40, Colo: "HKG", CountryCode: "HK", GeminiSafe: "restricted", Score: 840},
		{IP: "104.16.2.1", CIDR: "104.16.0.0/13", LatencyMs: 45, Colo: "HKG", CountryCode: "HK", GeminiSafe: "restricted", Score: 845},
		{IP: "104.16.3.1", CIDR: "104.16.0.0/13", LatencyMs: 50, Colo: "FRA", CountryCode: "DE", GeminiSafe: "safe", ProxyTested: true, GoogleLatencyMs: 120, GeminiChecked: true, GeminiStatus: "available", Score: 90},
		{IP: "104.24.1.1", CIDR: "104.24.0.0/14", LatencyMs: 55, Colo: "SIN", CountryCode: "SG", GeminiSafe: "safe", ProxyTested: true, GoogleLatencyMs: 150, GeminiChecked: true, GeminiStatus: "available", Score: 120},
		{IP: "172.64.1.1", CIDR: "172.64.0.0/13", LatencyMs: 65, Colo: "FRA", CountryCode: "DE", GeminiSafe: "safe", Score: 365},
		{IP: "162.158.1.1", CIDR: "162.158.0.0/16", LatencyMs: 70, Colo: "NRT", CountryCode: "JP", GeminiSafe: "safe", Score: 370},
		{IP: "141.101.64.1", CIDR: "141.101.64.0/18", LatencyMs: 80, Colo: "SJC", CountryCode: "US", GeminiSafe: "safe", Score: 380},
	}

	selected := selectDiverseResults(sorted, 5, 2)
	if len(selected) != 5 {
		t.Fatalf("selected len = %d, want 5", len(selected))
	}

	best := pickBestAutoIP(selected)
	if best == "104.16.1.1" || best == "104.16.2.1" {
		t.Fatalf("pickBestAutoIP picked restricted HKG IP %q despite safe candidates", best)
	}
	if best != "104.16.3.1" {
		t.Fatalf("pickBestAutoIP = %q, want 104.16.3.1 (lowest composite score)", best)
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

func TestCheckGeminiStatuses(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		redirectTo string
		body       string
		wantStatus string
		wantRegion string
	}{
		{
			name:       "DEU available",
			status:     http.StatusOK,
			body:       `<script>window.WIZ_global_data = {"x":1,"c":",2,1,200,\"DEU\",null"};</script>` + `,2,1,200,"DEU",null`,
			wantStatus: "available",
			wantRegion: "DE",
		},
		{
			name:       "HKG restricted",
			status:     http.StatusOK,
			body:       `window.WIZ_global_data = [",2,1,200,\"HKG\"",2,1,200,"HKG"]`,
			wantStatus: "restricted",
			wantRegion: "HK",
		},
		{
			name:       "IRN restricted",
			status:     http.StatusOK,
			body:       `["foo","",2,1,200,"IRN",null]`,
			wantStatus: "restricted",
			wantRegion: "IR",
		},
		{
			name:       "429 blocked",
			status:     http.StatusTooManyRequests,
			body:       `too many requests`,
			wantStatus: "blocked",
		},
		{
			name:       "redirect to faq",
			status:     http.StatusFound,
			redirectTo: "/faq",
			wantStatus: "restricted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/faq" {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("Gemini isn't currently supported in your country"))
					return
				}
				if tc.redirectTo != "" {
					http.Redirect(w, r, tc.redirectTo, tc.status)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, u.Host)
			}
			got := checkGemini(context.Background(), dialFn, srv.URL+"/app", true)
			if got.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q", got.Status, tc.wantStatus)
			}
			if tc.wantRegion != "" && got.Region != tc.wantRegion {
				t.Fatalf("region = %q, want %q", got.Region, tc.wantRegion)
			}
		})
	}
}

func TestProxyGoogleAndGeminiPipeline(t *testing.T) {
	// Edge trace server listening on 0.0.0.0 so both 127.0.0.1 and 127.0.0.2 can reach it.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fl=1f1\ncolo=FRA\n"))
	}))
	edgeSrv.Listener = ln
	edgeSrv.StartTLS()
	defer edgeSrv.Close()
	_, edgePort, _ := net.SplitHostPort(ln.Addr().String())

	// Proxied Google + Gemini server.
	var googleHits atomic.Int32
	proxyTargetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			googleHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/app" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`["",2,1,200,"DEU",null]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer proxyTargetSrv.Close()
	targetU, _ := url.Parse(proxyTargetSrv.URL)

	m := NewManager(Options{
		Enabled:          true,
		SampleCount:      2,
		Concurrency:      2,
		Timeout:          2 * time.Second,
		TopCount:         5,
		GoogleTestRounds: 4,
		GoogleTestCount:  5,
		CacheFile:        filepath.Join(t.TempDir(), "cf.json"),
		TestHost:         "example.com",
		CustomCIDRs:      []string{"127.0.0.1/32", "127.0.0.2/32"},
	})
	m.cidrs = parseCIDRList([]string{"127.0.0.1/32", "127.0.0.2/32"})
	m.scanCIDRs = m.cidrs
	m.probePort = edgePort
	m.insecureSkipVerify = true
	m.googleTestURL = proxyTargetSrv.URL + "/generate_204"
	m.geminiTestURL = proxyTargetSrv.URL + "/app"
	m.googleRoundDelay = 5 * time.Millisecond
	m.candidates = []IPResult{{IP: "127.0.0.1"}, {IP: "127.0.0.2"}}

	// Make 127.0.0.1 slow (or 50% lossy) on proxy Google, and 127.0.0.2 fast + Gemini DEU available.
	var ip1Calls atomic.Int32
	m.SetProxyDialer(func(ctx context.Context, cfIP, network, _ string) (net.Conn, error) {
		if cfIP == "127.0.0.1" {
			n := ip1Calls.Add(1)
			if n <= 4 && n%2 == 0 {
				return nil, fmt.Errorf("simulated evening peak packet loss")
			}
			time.Sleep(40 * time.Millisecond)
		}
		return (&net.Dialer{}).DialContext(ctx, network, targetU.Host)
	})

	m.runScan(context.Background(), false)

	snap := m.Snapshot()
	if !snap.ProxyProbeEnabled {
		t.Fatalf("expected ProxyProbeEnabled = true")
	}
	if snap.CurrentIP != "127.0.0.2" {
		t.Fatalf("CurrentIP = %q, want 127.0.0.2 (0%% proxy loss & faster Google)", snap.CurrentIP)
	}
	if !snap.CurrentGeminiChecked || snap.CurrentGeminiStatus != "available" || snap.CurrentGeminiRegion != "DE" {
		t.Fatalf("unexpected current Gemini state: checked=%v status=%q region=%q",
			snap.CurrentGeminiChecked, snap.CurrentGeminiStatus, snap.CurrentGeminiRegion)
	}
	if googleHits.Load() < 6 {
		t.Fatalf("expected multi-round Google probes (>=6 hits), got %d", googleHits.Load())
	}
}

func TestElitePoolPersistenceNeighborhoodAndEviction(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "pool.json")
	m := NewManager(Options{
		Enabled:     true,
		SampleCount: 40,
		PoolMaxSize: 5,
		CacheFile:   cacheFile,
		TestHost:    "speed.cloudflare.com",
	})

	now := time.Now().UTC()
	m.mu.Lock()
	m.currentIP = "172.64.10.5"
	m.updatePoolLocked([]IPResult{
		{IP: "172.64.10.5", CIDR: "172.64.0.0/13", Colo: "NRT", CountryCode: "JP", LatencyMs: 60, Score: 100},
		{IP: "162.158.20.8", CIDR: "162.158.0.0/16", Colo: "FRA", CountryCode: "DE", LatencyMs: 120, Score: 150},
	}, map[string]bool{"172.64.10.5": true, "162.158.20.8": true}, now, false)
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	// Verify pool persistence across reload.
	reloaded := NewManager(Options{
		Enabled:     true,
		SampleCount: 40,
		CacheFile:   cacheFile,
		TestHost:    "speed.cloudflare.com",
	})
	if reloaded.Snapshot().PoolSize != 2 {
		t.Fatalf("reloaded PoolSize = %d, want 2", reloaded.Snapshot().PoolSize)
	}

	// Verify pool IPs are prioritized + /24 neighbors are sampled.
	samples, poolSet := reloaded.sampleCandidateIPs(false)
	if !poolSet["172.64.10.5"] || !poolSet["162.158.20.8"] {
		t.Fatalf("poolSet missing seeded IPs: %+v", poolSet)
	}
	hasJPNeighbor := false
	for _, ip := range samples {
		if ip != "172.64.10.5" && strings.HasPrefix(ip, "172.64.10.") {
			hasJPNeighbor = true
			break
		}
	}
	if !hasJPNeighbor {
		t.Fatalf("expected /24 neighborhood sampling around 172.64.10.x")
	}

	// Verify poolOnly mode returns only current + pool IPs.
	poolOnlySamples, _ := reloaded.sampleCandidateIPs(true)
	if len(poolOnlySamples) != 2 {
		t.Fatalf("poolOnly sample len = %d, want 2 (%v)", len(poolOnlySamples), poolOnlySamples)
	}

	// Verify gradual eviction after 3 consecutive failures.
	reloaded.mu.Lock()
	for i := 0; i < 2; i++ {
		reloaded.updatePoolLocked(nil, map[string]bool{"162.158.20.8": true}, now, false)
		if _, ok := reloaded.pool["162.158.20.8"]; !ok {
			t.Fatalf("evicted 162.158.20.8 too early at fail %d", i+1)
		}
	}
	reloaded.updatePoolLocked(nil, map[string]bool{"162.158.20.8": true}, now, false)
	if _, ok := reloaded.pool["162.158.20.8"]; ok {
		t.Fatalf("expected 162.158.20.8 to be evicted after 3 consecutive failures")
	}
	reloaded.mu.Unlock()
}

func TestComputeScorePrefersProxyTestedOverUntested(t *testing.T) {
	testedGood := IPResult{
		IP:              "103.21.244.108",
		LatencyMs:       771,
		ProxyTested:     true,
		GoogleLatencyMs: 1890,
		GoogleJitterMs:  1153,
		ProxyLossRate:   0.25,
		GeminiChecked:   true,
		GeminiStatus:    "available",
		GeminiSafe:      "safe",
	}
	untested := IPResult{
		IP:          "103.31.4.218",
		LatencyMs:   899,
		ProxyTested: false,
		GeminiSafe:  "safe",
	}
	testedDead := IPResult{
		IP:            "104.24.1.1",
		LatencyMs:     400,
		ProxyTested:   true,
		ProxyLossRate: 1.0,
		GeminiSafe:    "safe",
	}

	sGood := computeScore(testedGood)
	sUntested := computeScore(untested)
	sDead := computeScore(testedDead)

	if !(sGood < sUntested && sUntested < sDead) {
		t.Fatalf("unexpected score ordering: testedGood=%.2f, untested=%.2f, testedDead=%.2f", sGood, sUntested, sDead)
	}
}

func TestProxyScanAllTopCandidatesTested(t *testing.T) {
	// Edge server serving different Colos by client IP / request (or returning FRA/SIN/LAX based on round-robin).
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fl=1f1\ncolo=FRA\n"))
	}))
	edgeSrv.Listener = ln
	edgeSrv.StartTLS()
	defer edgeSrv.Close()
	_, edgePort, _ := net.SplitHostPort(ln.Addr().String())

	proxyTargetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/app" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`["",2,1,200,"DEU",null]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer proxyTargetSrv.Close()
	targetU, _ := url.Parse(proxyTargetSrv.URL)

	// 4 loopback IPs with TopCount=3, GoogleTestCount=3: Stage 3 probes 3 diverse IPs,
	// leaving 127.0.0.4 untested; final Candidates (TopCount=3) must all have ProxyTested=true,
	// and m.pool must not contain the untested IP.
	cidrs := []string{"127.0.0.1/32", "127.0.0.2/32", "127.0.0.3/32", "127.0.0.4/32"}
	m := NewManager(Options{
		Enabled:          true,
		SampleCount:      4,
		Concurrency:      4,
		Timeout:          2 * time.Second,
		TopCount:         3,
		GoogleTestRounds: 2,
		GoogleTestCount:  3,
		CacheFile:        filepath.Join(t.TempDir(), "cf.json"),
		TestHost:         "example.com",
		CustomCIDRs:      cidrs,
	})
	m.cidrs = parseCIDRList(cidrs)
	m.scanCIDRs = m.cidrs
	m.probePort = edgePort
	m.insecureSkipVerify = true
	m.googleTestURL = proxyTargetSrv.URL + "/generate_204"
	m.geminiTestURL = proxyTargetSrv.URL + "/app"
	m.googleRoundDelay = 1 * time.Millisecond
	m.candidates = []IPResult{
		{IP: "127.0.0.1"},
		{IP: "127.0.0.2"},
		{IP: "127.0.0.3"},
		{IP: "127.0.0.4"},
	}

	m.SetProxyDialer(func(ctx context.Context, cfIP, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, targetU.Host)
	})

	m.runScan(context.Background(), false)

	snap := m.Snapshot()
	if len(snap.Candidates) != 3 {
		t.Fatalf("Candidates len = %d, want 3", len(snap.Candidates))
	}
	for _, c := range snap.Candidates {
		if !c.ProxyTested {
			t.Fatalf("expected all TopCount candidates to be ProxyTested, found untested IP %s", c.IP)
		}
	}
	m.mu.RLock()
	for ip, entry := range m.pool {
		if !entry.ProxyTested {
			m.mu.RUnlock()
			t.Fatalf("pool should not contain untested IP %s", ip)
		}
	}
	m.mu.RUnlock()
}

func TestReportFailureNoPingPong(t *testing.T) {
	m := NewManager(Options{
		Enabled:   true,
		CacheFile: filepath.Join(t.TempDir(), "cf.json"),
	})
	m.mu.Lock()
	m.candidates = []IPResult{
		{IP: "104.16.1.1", GeminiSafe: "safe"},
		{IP: "104.16.1.2", GeminiSafe: "safe"},
		{IP: "104.16.1.3", GeminiSafe: "safe"},
	}
	m.currentIP = "104.16.1.1"
	m.mu.Unlock()

	for i := 0; i < 3; i++ {
		m.ReportFailure("104.16.1.1")
	}
	if got := m.CurrentIP(); got != "104.16.1.2" {
		t.Fatalf("after IP1 failed 3x, CurrentIP = %q, want 104.16.1.2", got)
	}

	for i := 0; i < 3; i++ {
		m.ReportFailure("104.16.1.2")
	}
	if got := m.CurrentIP(); got != "104.16.1.3" {
		t.Fatalf("after IP2 failed 3x, CurrentIP = %q, want 104.16.1.3 (must not ping-pong to 104.16.1.1)", got)
	}
}

func TestPickBestAutoIPStickiness(t *testing.T) {
	results := []IPResult{
		{IP: "104.16.1.1", ProxyTested: true, ProxyLossRate: 0, GeminiSafe: "safe", Score: 1000},
		{IP: "104.16.1.2", ProxyTested: true, ProxyLossRate: 0, GeminiSafe: "safe", Score: 1100},
	}
	// <15% improvement (1100 -> 1000 is ~9.1%): should stick with 104.16.1.2.
	if ip, unhealthy := pickBestAutoIPWithStickiness(results, "104.16.1.2"); ip != "104.16.1.2" || unhealthy {
		t.Fatalf("expected stickiness to keep 104.16.1.2, got (%q, unhealthy=%v)", ip, unhealthy)
	}

	// >=15% and >=100 score improvement (1300 -> 1000): should switch to 104.16.1.1 with unhealthy=false.
	results[1].Score = 1300
	if ip, unhealthy := pickBestAutoIPWithStickiness(results, "104.16.1.2"); ip != "104.16.1.1" || unhealthy {
		t.Fatalf("expected switch to 104.16.1.1 with unhealthy=false, got (%q, unhealthy=%v)", ip, unhealthy)
	}

	// High proxy loss on currentIP -> immediate switch with unhealthy=true.
	results[1].Score = 1050
	results[1].ProxyLossRate = 0.5
	if ip, unhealthy := pickBestAutoIPWithStickiness(results, "104.16.1.2"); ip != "104.16.1.1" || !unhealthy {
		t.Fatalf("expected immediate switch on high loss, got (%q, unhealthy=%v)", ip, unhealthy)
	}

	// Restricted currentIP -> immediate switch with unhealthy=true.
	results[1].ProxyLossRate = 0
	results[1].GeminiSafe = "restricted"
	if ip, unhealthy := pickBestAutoIPWithStickiness(results, "104.16.1.2"); ip != "104.16.1.1" || !unhealthy {
		t.Fatalf("expected immediate switch on restricted IP, got (%q, unhealthy=%v)", ip, unhealthy)
	}
}

func TestGeminiPreferredIPsPriority(t *testing.T) {
	m := NewManager(Options{
		Enabled:   true,
		CacheFile: t.TempDir() + "/cf.json",
	})

	m.mu.Lock()
	m.currentIP = "104.16.0.1"
	m.candidates = []IPResult{
		{IP: "104.16.0.1", GeminiChecked: true, GeminiStatus: "available", GeminiSafe: "safe"},
		{IP: "104.16.0.2", GeminiChecked: true, GeminiStatus: "restricted", GeminiSafe: "restricted"},
		{IP: "104.16.0.3", GeminiChecked: false, GeminiSafe: ""},
		{IP: "104.16.0.4", GeminiChecked: false, GeminiSafe: "safe"},
		{IP: "104.16.0.5", GeminiChecked: true, GeminiStatus: "available", GeminiSafe: "safe"},
	}
	m.failedUntil["104.16.0.4"] = time.Now().Add(time.Minute) // cooled down
	m.mu.Unlock()

	got := m.GeminiPreferredIPs("104.16.0.1", 4)
	want := []string{"104.16.0.5", "104.16.0.3", "104.16.0.2"}
	if len(got) != len(want) {
		t.Fatalf("GeminiPreferredIPs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("GeminiPreferredIPs[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}

	if b := m.BackupIP("104.16.0.1"); b != "104.16.0.5" {
		t.Fatalf("BackupIP = %q, want 104.16.0.5", b)
	}
}

func TestCheckGeminiMultiRoundCatchesIntermittentRestricted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.WriteHeader(http.StatusOK)
		if n == 2 {
			_, _ = w.Write([]byte(`["",2,1,200,"IRN",null]`))
			return
		}
		_, _ = w.Write([]byte(`["",2,1,200,"DEU",null]`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, u.Host)
	}

	got := checkGemini(context.Background(), dialFn, srv.URL+"/app", true)
	if got.Status != "restricted" || got.Region != "IR" {
		t.Fatalf("checkGemini = %+v, want Status=restricted Region=IR", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected fail-fast after 2 calls on restricted round, got %d calls", calls.Load())
	}
}

func TestApplyColoGeminiContamination(t *testing.T) {
	results := []IPResult{
		{
			IP:            "104.24.218.129",
			Colo:          "FRA",
			CountryCode:   "DE",
			LatencyMs:     450,
			ProxyTested:   true,
			GeminiChecked: true,
			GeminiStatus:  "available",
			GeminiRegion:  "DE",
		},
		{
			IP:            "104.24.69.88",
			Colo:          "FRA",
			CountryCode:   "DE",
			LatencyMs:     480,
			ProxyTested:   true,
			GeminiChecked: true,
			GeminiStatus:  "restricted",
			GeminiRegion:  "IR",
		},
		{
			IP:            "103.31.4.121",
			Colo:          "DEN",
			CountryCode:   "US",
			LatencyMs:     580,
			ProxyTested:   true,
			GeminiChecked: true,
			GeminiStatus:  "available",
			GeminiRegion:  "US",
		},
	}

	applyColoGeminiContamination(results)
	m := NewManager(Options{Enabled: true, CacheFile: filepath.Join(t.TempDir(), "cf.json")})
	m.mu.RLock()
	for i := range results {
		m.enrichResultLocked(&results[i])
		results[i].Score = computeScore(results[i])
	}
	m.mu.RUnlock()

	if results[0].GeminiStatus != "unstable" {
		t.Fatalf("lucky FRA IP GeminiStatus = %q, want unstable", results[0].GeminiStatus)
	}
	if results[0].GeminiRegion != "DE/IR" {
		t.Fatalf("lucky FRA IP GeminiRegion = %q, want DE/IR", results[0].GeminiRegion)
	}
	if results[0].GeminiSafe != "restricted" {
		t.Fatalf("lucky FRA IP GeminiSafe = %q, want restricted", results[0].GeminiSafe)
	}
	if results[2].GeminiStatus != "available" || results[2].GeminiSafe != "safe" {
		t.Fatalf("clean DEN IP unexpectedly altered: %+v", results[2])
	}
	if best := pickBestAutoIP(results); best != "103.31.4.121" {
		t.Fatalf("pickBestAutoIP = %q, want 103.31.4.121", best)
	}
}

func TestPickBestAutoIPPrefersVerifiedAvailableOverUnknown(t *testing.T) {
	results := []IPResult{
		{
			IP:            "104.25.31.131",
			Colo:          "FRA",
			CountryCode:   "DE",
			ProxyTested:   true,
			GeminiChecked: true,
			GeminiStatus:  "unknown",
			GeminiSafe:    "unknown",
			Score:         900,
		},
		{
			IP:            "103.31.4.121",
			Colo:          "DEN",
			CountryCode:   "US",
			ProxyTested:   true,
			GeminiChecked: true,
			GeminiStatus:  "available",
			GeminiSafe:    "safe",
			Score:         1500,
		},
	}

	if got := pickBestAutoIP(results); got != "103.31.4.121" {
		t.Fatalf("pickBestAutoIP = %q, want 103.31.4.121 (verified available over unknown)", got)
	}

	ip, unhealthy := pickBestAutoIPWithStickiness(results, "104.25.31.131")
	if ip != "103.31.4.121" || !unhealthy {
		t.Fatalf("pickBestAutoIPWithStickiness(unknown) = (%q, unhealthy=%v), want (103.31.4.121, true)", ip, unhealthy)
	}

	results[0].GeminiStatus = "unstable"
	results[0].GeminiSafe = "restricted"
	ip, unhealthy = pickBestAutoIPWithStickiness(results, "104.25.31.131")
	if ip != "103.31.4.121" || !unhealthy {
		t.Fatalf("pickBestAutoIPWithStickiness(unstable) = (%q, unhealthy=%v), want (103.31.4.121, true)", ip, unhealthy)
	}
}

func TestIPv6CIDRMatchingRandomAndPrefixDiversity(t *testing.T) {
	cfV6 := []string{
		"2606:4700::6810:84e5",
		"[2606:4700:10::ac43:1]",
		"2a06:98c0:3600::103",
		"2803:f800:50::1",
		"2400:cb00:2048:1::1",
	}
	for _, s := range cfV6 {
		if !IsCloudflareIPString(s) {
			t.Errorf("IsCloudflareIPString(%q) = false, want true", s)
		}
	}

	nonCFV6 := []string{"2001:4860:4860::8888", "::1", "fe80::1", "2400:3200::1"}
	for _, s := range nonCFV6 {
		if IsCloudflareIPString(s) {
			t.Errorf("IsCloudflareIPString(%q) = true, want false", s)
		}
	}

	m := NewManager(Options{
		Enabled:     true,
		IPv6Enabled: true,
		CacheFile:   filepath.Join(t.TempDir(), "cf.json"),
	})
	if cidr := m.MatchCIDR("2606:4700:10::1"); cidr != "2606:4700::/32" {
		t.Fatalf("MatchCIDR(v6) = %q, want 2606:4700::/32", cidr)
	}
	if cidr := m.MatchCIDR("2400:cb00:2048::1"); cidr != "2400:cb00::/32" {
		t.Fatalf("MatchCIDR(v6 legacy) = %q, want 2400:cb00::/32", cidr)
	}

	// Verify randomUsableIP for IPv6 stays within CIDR and avoids Cloudflare DNS /48.
	_, netV6, err := net.ParseCIDR("2606:4700::/32")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		raw := randomUsableIP(netV6)
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() != nil || !netV6.Contains(ip) {
			t.Fatalf("randomUsableIP(v6) generated invalid IP %q", raw)
		}
		if cfDNSv6Prefix.Contains(ip) {
			t.Fatalf("randomUsableIP(v6) generated DNS prefix IP %q", raw)
		}
	}

	// Verify /48 prefix diversity in selectDiverseResults.
	sorted := []IPResult{
		{IP: "2606:4700:0010::1", IPVersion: 6, CIDR: "2606:4700::/32", Colo: "NRT", Score: 100},
		{IP: "2606:4700:0010::2", IPVersion: 6, CIDR: "2606:4700::/32", Colo: "NRT", Score: 105},
		{IP: "2606:4700:0020::1", IPVersion: 6, CIDR: "2606:4700::/32", Colo: "NRT", Score: 110},
		{IP: "2a06:98c0:0030::1", IPVersion: 6, CIDR: "2a06:98c0::/29", Colo: "SIN", Score: 115},
	}
	selected := selectDiverseResults(sorted, 3, 2)
	if len(selected) != 3 {
		t.Fatalf("selected len = %d, want 3", len(selected))
	}
	prefixes := make(map[string]bool)
	for _, r := range selected {
		prefixes[prefixKey(r.IP)] = true
	}
	if len(prefixes) != 3 {
		t.Fatalf("expected 3 distinct /48 prefixes, got %d (%+v)", len(prefixes), selected)
	}
}

func TestDualStackSelectIPAndCachePersistence(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), ".cf-optimal-ips.json")
	m := NewManager(Options{
		Enabled:     true,
		IPv6Enabled: true,
		CacheFile:   cacheFile,
		TestHost:    "speed.cloudflare.com",
	})

	if err := m.SelectIP("[2606:4700:10::ac43:1]"); err != nil {
		t.Fatalf("SelectIP(v6) failed: %v", err)
	}
	if got := m.CurrentIP(); got != "2606:4700:10::ac43:1" {
		t.Fatalf("CurrentIP = %q, want 2606:4700:10::ac43:1", got)
	}
	if err := m.SelectIP("not-an-ip"); err == nil {
		t.Fatalf("expected error for invalid IP")
	}

	now := time.Now().UTC()
	m.mu.Lock()
	m.candidates = []IPResult{
		{IP: "2606:4700:10::ac43:1", IPVersion: 6, Colo: "NRT", LatencyMs: 45, Score: 120},
		{IP: "104.16.1.1", IPVersion: 4, Colo: "SIN", LatencyMs: 55, Score: 140},
	}
	m.updatePoolLocked(m.candidates, map[string]bool{"2606:4700:10::ac43:1": true, "104.16.1.1": true}, now, false)
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	reloaded := NewManager(Options{
		Enabled:     true,
		IPv6Enabled: true,
		CacheFile:   cacheFile,
		TestHost:    "speed.cloudflare.com",
	})
	if reloaded.CurrentIP() != "2606:4700:10::ac43:1" {
		t.Fatalf("reloaded CurrentIP = %q, want 2606:4700:10::ac43:1", reloaded.CurrentIP())
	}
	snap := reloaded.Snapshot()
	if snap.PoolSize != 2 || len(snap.Candidates) != 2 || snap.Candidates[0].IPVersion != 6 {
		t.Fatalf("unexpected reloaded dual-stack snapshot: %+v", snap)
	}
}

func TestIPv6ConnectivityFallbackAndMixedSampling(t *testing.T) {
	m := NewManager(Options{
		Enabled:     true,
		IPv6Enabled: true,
		SampleCount: 80,
		CacheFile:   filepath.Join(t.TempDir(), "cf.json"),
	})
	m.mu.Lock()
	m.pool["2606:4700:10::1"] = &PoolEntry{IP: "2606:4700:10::1", IPVersion: 6, Score: 100}
	m.pool["104.16.10.1"] = &PoolEntry{IP: "104.16.10.1", IPVersion: 4, Score: 110}
	m.mu.Unlock()

	// 1. No IPv6 connectivity -> automatically falls back to IPv4 only.
	m.ipv6ProbeFn = func(context.Context) bool { return false }
	samplesV4Only, _ := m.sampleCandidateIPs(false)
	if len(samplesV4Only) != 80 {
		t.Fatalf("v4-only sample len = %d, want 80", len(samplesV4Only))
	}
	for _, s := range samplesV4Only {
		if ipVersionString(s) != 4 {
			t.Fatalf("expected IPv4-only fallback when IPv6 unavailable, got %q", s)
		}
	}

	// 2. IPv6 connectivity available -> mixed IPv4 + IPv6 sampling.
	m.mu.Lock()
	m.ipv6CheckedAt = time.Time{}
	m.mu.Unlock()
	m.ipv6ProbeFn = func(context.Context) bool { return true }
	samplesDual, _ := m.sampleCandidateIPs(false)
	v4Count, v6Count := 0, 0
	for _, s := range samplesDual {
		switch ipVersionString(s) {
		case 4:
			v4Count++
		case 6:
			v6Count++
		default:
			t.Fatalf("invalid sampled IP %q", s)
		}
	}
	if v4Count == 0 || v6Count == 0 {
		t.Fatalf("expected mixed IPv4+IPv6 sampling when IPv6 available, got v4=%d v6=%d", v4Count, v6Count)
	}
}

func TestGeminiTTLReuseAndForceRefresh(t *testing.T) {
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fl=1f1\ncolo=NRT\n"))
	}))
	edgeSrv.Listener = ln
	edgeSrv.StartTLS()
	defer edgeSrv.Close()
	_, edgePort, _ := net.SplitHostPort(ln.Addr().String())

	googleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer googleSrv.Close()
	googleU, _ := url.Parse(googleSrv.URL)

	cidrs := []string{"127.0.0.1/32", "127.0.0.2/32"}
	m := NewManager(Options{
		Enabled:          true,
		SampleCount:      2,
		Concurrency:      2,
		Timeout:          2 * time.Second,
		TopCount:         5,
		GoogleTestRounds: 1,
		GoogleTestCount:  5,
		CacheFile:        filepath.Join(t.TempDir(), "cf.json"),
		TestHost:         "example.com",
		CustomCIDRs:      cidrs,
	})
	m.cidrs = parseCIDRList(cidrs)
	m.scanCIDRs = m.cidrs
	m.probePort = edgePort
	m.insecureSkipVerify = true
	m.googleTestURL = googleSrv.URL + "/generate_204"
	m.googleRoundDelay = 1 * time.Millisecond
	m.geminiCacheTTL = 3 * time.Hour
	m.SetProxyDialer(func(ctx context.Context, cfIP, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, googleU.Host)
	})

	// Seed 127.0.0.1 with a fresh verified-available Gemini result and 127.0.0.2 with an expired one.
	freshAt := time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339)
	staleAt := time.Now().UTC().Add(-5 * time.Hour).Format(time.RFC3339)
	m.mu.Lock()
	m.pool["127.0.0.1"] = &PoolEntry{
		IP:              "127.0.0.1",
		IPVersion:       4,
		Colo:            "NRT",
		GeminiChecked:   true,
		GeminiStatus:    "available",
		GeminiRegion:    "JP",
		GeminiSafe:      "safe",
		GeminiCheckedAt: freshAt,
		ProxyTested:     true,
		Score:           100,
		LastGoodAt:      freshAt,
	}
	m.pool["127.0.0.2"] = &PoolEntry{
		IP:              "127.0.0.2",
		IPVersion:       4,
		Colo:            "NRT",
		GeminiChecked:   true,
		GeminiStatus:    "available",
		GeminiRegion:    "JP",
		GeminiSafe:      "safe",
		GeminiCheckedAt: staleAt,
		ProxyTested:     true,
		Score:           110,
		LastGoodAt:      staleAt,
	}
	m.candidates = []IPResult{{IP: "127.0.0.1"}, {IP: "127.0.0.2"}}
	m.mu.Unlock()

	var geminiCalls atomic.Int32
	m.geminiCheckFn = func(context.Context, func(context.Context, string, string) (net.Conn, error), string, bool) GeminiCheckResult {
		geminiCalls.Add(1)
		return GeminiCheckResult{Status: "available", Region: "JP"}
	}

	// Regular scan: 127.0.0.1 reuses TTL cache, only 127.0.0.2 calls geminiCheckFn.
	m.runScanWithOptions(context.Background(), false, false, false)
	if got := geminiCalls.Load(); got != 1 {
		t.Fatalf("regular scan gemini calls = %d, want 1 (TTL reuse for 127.0.0.1)", got)
	}

	// Force refresh scan: bypasses TTL cache, both IPs call geminiCheckFn.
	geminiCalls.Store(0)
	m.runScanWithOptions(context.Background(), false, false, true)
	if got := geminiCalls.Load(); got != 2 {
		t.Fatalf("force scan gemini calls = %d, want 2 (TTL bypassed)", got)
	}
}

func TestGeminiEarlyStopAndContaminationPreserved(t *testing.T) {
	var coloIdx atomic.Int32
	colos := []string{"NRT", "SIN", "SJC", "DEN"}
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := colos[int(coloIdx.Add(1)-1)%len(colos)]
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "fl=1f1\ncolo=%s\n", c)
	}))
	edgeSrv.Listener = ln
	edgeSrv.StartTLS()
	defer edgeSrv.Close()
	_, edgePort, _ := net.SplitHostPort(ln.Addr().String())

	googleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer googleSrv.Close()
	googleU, _ := url.Parse(googleSrv.URL)

	cidrs := []string{
		"127.0.0.1/32", "127.0.0.2/32", "127.0.0.3/32", "127.0.0.4/32",
		"127.0.0.5/32", "127.0.0.6/32", "127.0.0.7/32", "127.0.0.8/32",
	}
	m := NewManager(Options{
		Enabled:          true,
		SampleCount:      8,
		Concurrency:      4,
		Timeout:          2 * time.Second,
		TopCount:         8,
		GoogleTestRounds: 1,
		GoogleTestCount:  8,
		CacheFile:        filepath.Join(t.TempDir(), "cf.json"),
		TestHost:         "example.com",
		CustomCIDRs:      cidrs,
	})
	m.cidrs = parseCIDRList(cidrs)
	m.scanCIDRs = m.cidrs
	m.probePort = edgePort
	m.insecureSkipVerify = true
	m.googleTestURL = googleSrv.URL + "/generate_204"
	m.googleRoundDelay = 1 * time.Millisecond
	m.geminiEarlyStopCount = 3
	m.geminiMaxLiveProbes = 8
	m.candidates = make([]IPResult, 0, len(cidrs))
	for i := 1; i <= 8; i++ {
		m.candidates = append(m.candidates, IPResult{IP: fmt.Sprintf("127.0.0.%d", i)})
	}

	m.SetProxyDialer(func(ctx context.Context, cfIP, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, googleU.Host)
	})

	var geminiCalls atomic.Int32
	m.geminiCheckFn = func(context.Context, func(context.Context, string, string) (net.Conn, error), string, bool) GeminiCheckResult {
		geminiCalls.Add(1)
		time.Sleep(5 * time.Millisecond)
		return GeminiCheckResult{Status: "available", Region: "JP"}
	}

	m.runScanWithOptions(context.Background(), false, false, false)

	// With 3 workers and earlyStopCount=3, at most 5 calls can be in-flight before short-circuiting (< 8).
	if got := geminiCalls.Load(); got >= 8 {
		t.Fatalf("expected early-stop throttling (< 8 gemini calls), got %d", got)
	}
	snap := m.Snapshot()
	if snap.CurrentIP == "" {
		t.Fatalf("expected valid CurrentIP after throttled scan")
	}
	var verifiedTier0 int
	for _, c := range snap.Candidates {
		if geminiTier(c) == 0 {
			verifiedTier0++
		}
	}
	if verifiedTier0 < 3 {
		t.Fatalf("expected at least 3 verified Tier 0 candidates, got %d", verifiedTier0)
	}
}
