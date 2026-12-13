package smartpac

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uekycn-sys/smartpac/internal/cfip"
	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	_ "github.com/uekycn-sys/smartpac/internal/outbound/direct"
)

func newLocalReq(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Host = "127.0.0.1:1180"
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
		req.Header.Set("X-SmartPAC-Request", "1")
		req.Header.Set("Origin", "http://127.0.0.1:1180")
	}
	return req
}

func TestClassifyHost(t *testing.T) {
	cases := []struct {
		host     string
		category string
		exit     string
	}{
		{"localhost", "LOCAL", "DIRECT"},
		{"127.0.0.1:8080", "LOCAL", "DIRECT"},
		{"192.168.1.1", "LOCAL", "DIRECT"},
		{"[::1]:443", "LOCAL", "DIRECT"},
		{"8.8.8.8", "PUBLIC_IP", "UPSTREAM"},
		{"www.gov.cn", "CN", "DIRECT"},
		{"www.msftconnecttest.com", "SEED_SUBDOMAIN_DIRECT", "DIRECT"},
		{"img.b23.tv", "SEED_NON_CN_COM_DIRECT", "DIRECT"},
		{"www.apple.com", "SEED_COM_DIRECT", "DIRECT"},
		{"oauth2.googleapis.com", "LEARNABLE", "LEARNER"},
		{"www.gstatic.com", "LEARNABLE", "LEARNER"},
		{"api.openai.com", "LEARNABLE", "LEARNER"},
		{"news.ycombinator.com", "LEARNABLE", "LEARNER"},
		{"github.io", "LEARNABLE", "LEARNER"},
		{"api.telegram.org", "LEARNABLE", "LEARNER"},
	}

	for _, tc := range cases {
		got := ClassifyHost(tc.host)
		if got.Category != tc.category || got.Exit != tc.exit {
			t.Errorf("ClassifyHost(%q) = (%s, %s), want (%s, %s)",
				tc.host, got.Category, got.Exit, tc.category, tc.exit)
		}
	}
}

func TestEvaluateRoute(t *testing.T) {
	// 1. Both failed on first discovery -> PROXY + failStreak=1
	v := EvaluateRoute(nil, ProbeResult{OK: false}, ProbeResult{OK: false})
	if v.Route != "PROXY" || v.FailStreak != 1 || !v.Changed {
		t.Fatalf("both failed mismatch: %+v", v)
	}

	// 2. Single-side direct failure -> immediate PROXY
	v = EvaluateRoute(&DomainEntry{Route: strPtr("DIRECT")}, ProbeResult{OK: false}, ProbeResult{OK: true, Ms: int64Ptr(120)})
	if v.Route != "PROXY" || !v.Changed || v.PendingRoute != nil {
		t.Fatalf("direct fail mismatch: %+v", v)
	}

	// 3. Direct succeeded & proxy failed: fast direct -> DIRECT, slow direct -> keep PROXY + failStreak
	v = EvaluateRoute(nil, ProbeResult{OK: true, Ms: int64Ptr(177)}, ProbeResult{OK: false})
	if v.Route != "DIRECT" || !v.Changed || v.FailStreak != 0 {
		t.Fatalf("fast direct with proxy fail mismatch: %+v", v)
	}
	v = EvaluateRoute(nil, ProbeResult{OK: true, Ms: int64Ptr(1800)}, ProbeResult{OK: false})
	if v.Route != "PROXY" || v.FailStreak != 1 {
		t.Fatalf("slow direct with proxy fail mismatch: %+v", v)
	}

	// 4. Unstable direct while proxy succeeds -> immediate PROXY
	v = EvaluateRoute(&DomainEntry{Route: strPtr("DIRECT")}, ProbeResult{OK: true, Ms: int64Ptr(600), Unstable: true}, ProbeResult{OK: true, Ms: int64Ptr(1100)})
	if v.Route != "PROXY" || !v.Changed || v.PendingRoute != nil {
		t.Fatalf("unstable direct mismatch: %+v", v)
	}

	// 5. Fast direct -> DIRECT; domestic slow direct (e.g. 438ms vs 2179ms, 533ms vs 2263ms) -> DIRECT
	v = EvaluateRoute(nil, ProbeResult{OK: true, Ms: int64Ptr(80)}, ProbeResult{OK: true, Ms: int64Ptr(150)})
	if v.Route != "DIRECT" || !v.Changed {
		t.Fatalf("fast direct mismatch: %+v", v)
	}
	for _, tc := range [][2]int64{{438, 2179}, {533, 2263}} {
		v = EvaluateRoute(nil, ProbeResult{OK: true, Ms: int64Ptr(tc[0])}, ProbeResult{OK: true, Ms: int64Ptr(tc[1])})
		if v.Route != "DIRECT" {
			t.Fatalf("domestic slow direct (%d vs %d) = %+v, want DIRECT", tc[0], tc[1], v)
		}
	}

	// 6. High direct latency (>= 800ms) -> immediate PROXY even if proxyMs > directMs
	for _, tc := range [][2]int64{{2027, 2315}, {1345, 1939}, {1844, 1251}} {
		v = EvaluateRoute(&DomainEntry{Route: strPtr("DIRECT")}, ProbeResult{OK: true, Ms: int64Ptr(tc[0])}, ProbeResult{OK: true, Ms: int64Ptr(tc[1])})
		if v.Route != "PROXY" || !v.Changed || v.PendingRoute != nil {
			t.Fatalf("slow direct (%d vs %d) = %+v, want immediate PROXY", tc[0], tc[1], v)
		}
	}

	// 7. PROXY -> DIRECT requires 2-step debounce when ForceImmediate=false, immediate when ForceImmediate=true
	prev := &DomainEntry{Route: strPtr("PROXY")}
	v1 := EvaluateRouteWithOptions(prev, ProbeResult{OK: true, Ms: int64Ptr(100)}, ProbeResult{OK: true, Ms: int64Ptr(900)}, EvaluateOptions{})
	if v1.Route != "PROXY" || v1.Changed || v1.PendingRoute == nil || *v1.PendingRoute != "DIRECT" {
		t.Fatalf("proxy->direct debounce step 1 mismatch: %+v", v1)
	}
	prev.PendingRoute = v1.PendingRoute
	v2 := EvaluateRouteWithOptions(prev, ProbeResult{OK: true, Ms: int64Ptr(100)}, ProbeResult{OK: true, Ms: int64Ptr(900)}, EvaluateOptions{})
	if v2.Route != "DIRECT" || !v2.Changed || v2.PendingRoute != nil {
		t.Fatalf("proxy->direct debounce step 2 mismatch: %+v", v2)
	}

	vForce := EvaluateRouteWithOptions(&DomainEntry{Route: strPtr("PROXY")}, ProbeResult{OK: true, Ms: int64Ptr(100)}, ProbeResult{OK: true, Ms: int64Ptr(900)}, EvaluateOptions{ForceImmediate: true})
	if vForce.Route != "DIRECT" || !vForce.Changed || vForce.PendingRoute != nil {
		t.Fatalf("proxy->direct force immediate mismatch: %+v", vForce)
	}
}

func TestBuildPACContentAndServiceAPI(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "proxy.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")
	cfg.ProxyListen = "127.0.0.1:1180"

	svc := NewService(cfg, nil)
	defer svc.Close()

	// Lock exact hosts across TLDs via HTTP API
	req := newLocalReq(http.MethodPost, "/api/lock", strings.NewReader(`{"domain":"www.baidu.com","route":"DIRECT","locked":true}`))
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/lock status = %d, body = %s", rec.Code, rec.Body.String())
	}

	req = newLocalReq(http.MethodPost, "/api/lock", strings.NewReader(`{"domain":"oauth2.googleapis.com","route":"PROXY","locked":true}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/lock exact subdomain status = %d, body = %s", rec.Code, rec.Body.String())
	}

	req = newLocalReq(http.MethodPost, "/api/lock", strings.NewReader(`{"domain":"api.telegram.org","route":"PROXY","locked":true}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/lock non-.com host status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Rebuild PAC via HTTP API
	req = newLocalReq(http.MethodPost, "/api/rebuild", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rebuild status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Fetch PAC from canonical /proxy.pac.txt and legacy aliases /1180.pac.txt & /pac
	for _, pacPath := range []string{"/proxy.pac.txt", "/1180.pac.txt", "/pac"} {
		req = newLocalReq(http.MethodGet, pacPath, nil)
		rec = httptest.NewRecorder()
		svc.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", pacPath, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("GET %s Content-Type = %q, want text/plain", pacPath, ct)
		}
		if cd := rec.Header().Get("Content-Disposition"); cd != "inline" {
			t.Errorf("GET %s Content-Disposition = %q, want inline", pacPath, cd)
		}
		pacBody := rec.Body.String()
		for _, needle := range []string{
			`var SMART_PROXY = "PROXY 127.0.0.1:1180; SOCKS5 127.0.0.1:1180; DIRECT";`,
			`var SUBDOMAIN_DIRECT =`,
			`var SEED_DIRECT_COM =`,
			`"apple.com": 1`,
			`function FindProxyForURL(url, host)`,
		} {
			if !strings.Contains(pacBody, needle) {
				t.Errorf("GET %s PAC missing %q", pacPath, needle)
			}
		}
		for _, forbidden := range []string{`var DIRECT_COM =`, `var PROXY_COM =`, `"baidu.com": 1`} {
			if strings.Contains(pacBody, forbidden) {
				t.Errorf("GET %s minimal fail-open PAC should not contain %q", pacPath, forbidden)
			}
		}
	}

	// Fetch state
	req = newLocalReq(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state status = %d", rec.Code)
	}
	var snap StateSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Summary.DirectCount != 1 || snap.Summary.ProxyCount != 2 {
		t.Errorf("Summary = %+v, want DirectCount=1 ProxyCount=2", snap.Summary)
	}
	if snap.Config.PACURL != "http://127.0.0.1:1180/proxy.pac.txt" {
		t.Errorf("Config.PACURL = %q, want http://127.0.0.1:1180/proxy.pac.txt", snap.Config.PACURL)
	}

	// SeedDirectCom cannot be overridden via /api/lock
	req = newLocalReq(http.MethodPost, "/api/lock", strings.NewReader(`{"domain":"apple.com","route":"PROXY","locked":true}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/lock on SeedDirectCom status = %d, want 400", rec.Code)
	}
}

func TestServiceCFIPAndOutboundSwitchAPI(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	mgr, err := outbound.NewManager([]string{
		"direct://local#DirectA",
		"direct://local#DirectB",
	}, "DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	cfMgr := cfip.NewManager(cfip.Options{
		Enabled:   true,
		CacheFile: filepath.Join(dir, ".cf-optimal-ips.json"),
	})

	svc := NewService(cfg, mgr)
	svc.SetCFIPManager(cfMgr)
	defer svc.Close()

	// Switch outbound via API
	req := newLocalReq(http.MethodPost, "/api/outbounds/select", strings.NewReader(`{"name":"DIRECT-2"}`))
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/outbounds/select status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Select CF IP manually via API
	req = newLocalReq(http.MethodPost, "/api/cfip/select", strings.NewReader(`{"ip":"104.16.132.229"}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/cfip/select status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if cfMgr.CurrentIP() != "104.16.132.229" {
		t.Fatalf("cfMgr.CurrentIP() = %q, want 104.16.132.229", cfMgr.CurrentIP())
	}

	// Verify GET /api/state includes CFIP snapshot
	req = newLocalReq(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state status = %d", rec.Code)
	}
	var snap StateSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.CFIP == nil || snap.CFIP.CurrentIP != "104.16.132.229" {
		t.Fatalf("StateSnapshot.CFIP = %+v", snap.CFIP)
	}

	// Select IPv6 CF IP manually via API
	req = newLocalReq(http.MethodPost, "/api/cfip/select", strings.NewReader(`{"ip":"2606:4700:10::1"}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/cfip/select IPv6 status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if cfMgr.CurrentIP() != "2606:4700:10::1" {
		t.Fatalf("cfMgr.CurrentIP() = %q, want 2606:4700:10::1", cfMgr.CurrentIP())
	}
}

func TestRunDualChannelProbeStabilityAndRootCheck(t *testing.T) {
	ctx := context.Background()

	// 1. Fast direct (<= 400ms) only runs 1 direct probe
	directCalls := 0
	dRes, pRes := runDualChannelProbeWithProbers(
		ctx,
		"www.baidu.com",
		"baidu.com",
		time.Second,
		time.Second,
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			directCalls++
			return ProbeResult{OK: true, Ms: int64Ptr(120)}
		},
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			return ProbeResult{OK: true, Ms: int64Ptr(1800)}
		},
	)
	if directCalls != 1 || !dRes.OK || dRes.Unstable || *dRes.Ms != 120 || !pRes.OK {
		t.Fatalf("fast direct mismatch: calls=%d dRes=%+v pRes=%+v", directCalls, dRes, pRes)
	}

	// 2. Slow direct (> 400ms) with 2nd probe failure -> Unstable = true
	seq := []ProbeResult{
		{OK: true, Ms: int64Ptr(500)},
		{OK: false, Error: "i/o timeout"},
	}
	idx := 0
	dRes, _ = runDualChannelProbeWithProbers(
		ctx,
		"www.example.com",
		"example.com",
		time.Second,
		time.Second,
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			r := seq[idx]
			idx++
			return r
		},
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			return ProbeResult{OK: true, Ms: int64Ptr(1100)}
		},
	)
	if !dRes.Unstable || dRes.Error != "i/o timeout" {
		t.Fatalf("expected unstable on 2nd failure, got %+v", dRes)
	}

	// 3. Slow direct (> 400ms) with 3 successes [500, 620, 1100] -> reports worst 1100ms
	seq3 := []ProbeResult{
		{OK: true, Ms: int64Ptr(500)},
		{OK: true, Ms: int64Ptr(620)},
		{OK: true, Ms: int64Ptr(1100)},
	}
	idx3 := 0
	dRes, _ = runDualChannelProbeWithProbers(
		ctx,
		"www.example.com",
		"example.com",
		time.Second,
		time.Second,
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			r := seq3[idx3]
			idx3++
			return r
		},
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			return ProbeResult{OK: true, Ms: int64Ptr(1500)}
		},
	)
	if dRes.Unstable || dRes.Ms == nil || *dRes.Ms != 1100 {
		t.Fatalf("expected worst 1100ms across 3 samples, got %+v", dRes)
	}

	// 4. Non-www subdomain slow direct + apex fails direct while apex proxy succeeds -> Unstable = true
	dRes, _ = runDualChannelProbeWithProbers(
		ctx,
		"alive.github.com",
		"github.com",
		time.Second,
		time.Second,
		func(_ context.Context, target string, _ time.Duration) ProbeResult {
			if target == "github.com" {
				return ProbeResult{OK: false, Error: "connection reset by peer"}
			}
			return ProbeResult{OK: true, Ms: int64Ptr(550)}
		},
		func(_ context.Context, _ string, _ time.Duration) ProbeResult {
			return ProbeResult{OK: true, Ms: int64Ptr(1200)}
		},
	)
	if !dRes.Unstable {
		t.Fatalf("expected unstable when apex direct fails and apex proxy succeeds, got %+v", dRes)
	}

	// 5. Non-www subdomain slow direct + apex fails BOTH direct and proxy -> stays stable
	dRes, _ = runDualChannelProbeWithProbers(
		ctx,
		"cdn.example.com",
		"example.com",
		time.Second,
		time.Second,
		func(_ context.Context, target string, _ time.Duration) ProbeResult {
			if target == "example.com" {
				return ProbeResult{OK: false, Error: "connection refused"}
			}
			return ProbeResult{OK: true, Ms: int64Ptr(520)}
		},
		func(_ context.Context, target string, _ time.Duration) ProbeResult {
			if target == "example.com" {
				return ProbeResult{OK: false, Error: "connection refused"}
			}
			return ProbeResult{OK: true, Ms: int64Ptr(1200)}
		},
	)
	if dRes.Unstable || dRes.Ms == nil || *dRes.Ms != 520 {
		t.Fatalf("expected stable when apex fails both channels, got %+v", dRes)
	}

	// 6. Fast non-www subdomain (<= 400ms) + apex fails both + www fails direct while proxy succeeds -> Unstable = true
	dRes, _ = runDualChannelProbeWithProbers(
		ctx,
		"sub.splitcdn.com",
		"splitcdn.com",
		time.Second,
		time.Second,
		func(_ context.Context, target string, _ time.Duration) ProbeResult {
			switch target {
			case "sub.splitcdn.com":
				return ProbeResult{OK: true, Ms: int64Ptr(231)}
			default:
				return ProbeResult{OK: false, Error: "i/o timeout"}
			}
		},
		func(_ context.Context, target string, _ time.Duration) ProbeResult {
			if target == "splitcdn.com" {
				return ProbeResult{OK: false, Error: "connection refused"}
			}
			return ProbeResult{OK: true, Ms: int64Ptr(690)}
		},
	)
	if !dRes.Unstable {
		t.Fatalf("expected unstable when fast subdomain masks blocked www host, got %+v", dRes)
	}
}

func TestServiceRecheckSlowAndPendingScan(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")
	cfg.ProbeConcurrency = 1
	cfg.RecheckEnqueueIntervalMs = 10000 // keep delayed enqueues out of immediate queuedSet checks

	svc := NewService(cfg, nil)
	defer svc.Close()

	now := time.Now().UTC()
	stale13h := now.Add(-13 * time.Hour).Format(time.RFC3339)
	fresh1h := now.Add(-1 * time.Hour).Format(time.RFC3339)

	seedDomains := func() map[string]*DomainEntry {
		return map[string]*DomainEntry{
			"pending.com": {
				ProbeHost:    "pending.com",
				Route:        strPtr("DIRECT"),
				DirectMs:     int64Ptr(300),
				PendingRoute: strPtr("PROXY"),
				LastChecked:  strPtr(fresh1h),
			},
			"slow-stale.com": {
				ProbeHost:   "slow-stale.com",
				Route:       strPtr("DIRECT"),
				DirectMs:    int64Ptr(700),
				LastChecked: strPtr(stale13h),
			},
			"fast-recent.com": {
				ProbeHost:   "fast-recent.com",
				Route:       strPtr("DIRECT"),
				DirectMs:    int64Ptr(100),
				LastChecked: strPtr(stale13h),
			},
			"locked-slow.com": {
				ProbeHost:   "locked-slow.com",
				Route:       strPtr("DIRECT"),
				DirectMs:    int64Ptr(1500),
				Locked:      true,
				LastChecked: strPtr(stale13h),
			},
			"already-proxy.com": {
				ProbeHost:   "already-proxy.com",
				Route:       strPtr("PROXY"),
				DirectMs:    int64Ptr(1500),
				LastChecked: strPtr(stale13h),
			},
		}
	}

	// 1. POST /api/recheck-slow queues pending.com and slow-stale.com, skips fast-recent.com, locked-slow.com, already-proxy.com
	svc.mu.Lock()
	svc.store.Domains = seedDomains()
	svc.mu.Unlock()

	req := newLocalReq(http.MethodPost, "/api/recheck-slow", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/recheck-slow status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK      bool     `json:"ok"`
		Queued  int      `json:"queued"`
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Queued != 2 || len(resp.Domains) != 2 || resp.Domains[0] != "pending.com" || resp.Domains[1] != "slow-stale.com" {
		t.Fatalf("POST /api/recheck-slow resp = %+v", resp)
	}

	// 2. RunPeriodicRecheckScan on a fresh service selects pending.com and slow-stale.com
	svc2 := NewService(cfg, nil)
	defer svc2.Close()
	svc2.mu.Lock()
	svc2.store.Domains = seedDomains()
	svc2.mu.Unlock()

	count := svc2.RunPeriodicRecheckScan()
	if count != 2 {
		t.Fatalf("RunPeriodicRecheckScan() = %d, want 2", count)
	}

	// 3. Exact-host tracking: visiting splitprobe.com does not overwrite alive.splitprobe.com
	svc.mu.Lock()
	svc.store.Domains["alive.splitprobe.com"] = &DomainEntry{
		ProbeHost:   "alive.splitprobe.com",
		Route:       strPtr("PROXY"),
		LastChecked: strPtr(fresh1h),
	}
	svc.mu.Unlock()

	if exit := svc.HandleProxyVisit("splitprobe.com"); exit != "UPSTREAM" {
		t.Fatalf("HandleProxyVisit(splitprobe.com) = %q, want UPSTREAM", exit)
	}
	svc.mu.Lock()
	_, hasApex := svc.store.Domains["splitprobe.com"]
	_, hasSub := svc.store.Domains["alive.splitprobe.com"]
	svc.mu.Unlock()
	if !hasApex || !hasSub {
		t.Fatalf("expected exact-host separation: hasApex=%v hasSub=%v", hasApex, hasSub)
	}
}

func TestLoadStoreMigrationV1ToV2(t *testing.T) {
	dir := t.TempDir()
	dataFile := filepath.Join(dir, ".smart-pac-data.json")
	legacyJSON := `{
  "domains": {
    "googleapis.com": {
      "probeHost": "clientservices.googleapis.com",
      "route": "DIRECT",
      "directMs": 231,
      "locked": false
    },
    "apple.com": {
      "probeHost": "www.apple.com",
      "route": "DIRECT",
      "locked": true
    }
  },
  "stats": {
    "todayDate": "2026-11-30",
    "todayRequests": 42
  }
}`
	if err := os.WriteFile(dataFile, []byte(legacyJSON), 0644); err != nil {
		t.Fatal(err)
	}

	store := LoadStore(dataFile)
	if store.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", store.SchemaVersion, CurrentSchemaVersion)
	}
	if _, hasRoot := store.Domains["googleapis.com"]; hasRoot {
		t.Fatalf("expected v1 root key googleapis.com to be migrated to exact probeHost")
	}
	if _, hasSeed := store.Domains["apple.com"]; hasSeed {
		t.Fatalf("expected seed direct domain apple.com to be skipped during migration")
	}
	entry := store.Domains["clientservices.googleapis.com"]
	if entry == nil || entry.ProbeHost != "clientservices.googleapis.com" {
		t.Fatalf("migrated entry mismatch: %+v", entry)
	}
}

func TestExactHostIsolation(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	svc := NewService(cfg, nil)
	defer svc.Close()

	svc.mu.Lock()
	svc.store.Domains["clientservices.googleapis.com"] = &DomainEntry{
		ProbeHost: "clientservices.googleapis.com",
		Route:     strPtr("DIRECT"),
		DirectMs:  int64Ptr(120),
	}
	svc.mu.Unlock()

	if exit := svc.HandleProxyVisit("clientservices.googleapis.com"); exit != "DIRECT" {
		t.Fatalf("clientservices.googleapis.com exit = %q, want DIRECT", exit)
	}
	if exit := svc.HandleProxyVisit("oauth2.googleapis.com"); exit != "UPSTREAM" {
		t.Fatalf("oauth2.googleapis.com exit = %q, want UPSTREAM (must not inherit sibling subdomain DIRECT)", exit)
	}
}

func TestDialRoutingDirectFailureFallback(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	mgr, err := outbound.NewManager([]string{"direct://local#Direct"}, "Direct")
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	svc := NewService(cfg, mgr)
	defer svc.Close()

	host := "sub.blocked.invalid"
	svc.mu.Lock()
	svc.store.Domains[host] = &DomainEntry{
		ProbeHost: host,
		Route:     strPtr("DIRECT"),
	}
	svc.mu.Unlock()

	// Dialing a host that fails direct immediately calls RecordDirectFailure and attempts upstream fallback.
	_, _ = svc.DialRouting(context.Background(), "tcp", net.JoinHostPort(host, "443"))

	svc.mu.Lock()
	entry := svc.store.Domains[host]
	svc.mu.Unlock()
	if entry == nil || entry.Route == nil || *entry.Route != "PROXY" || entry.FailStreak != 1 {
		t.Fatalf("after failed DialRouting, entry = %+v, want route=PROXY failStreak=1", entry)
	}
	if exit := svc.HandleProxyVisit(host); exit != "UPSTREAM" {
		t.Fatalf("after direct failure, HandleProxyVisit = %q, want UPSTREAM", exit)
	}
}

func TestStoreLRUPruning(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	svc := NewService(cfg, nil)
	defer svc.Close()

	svc.mu.Lock()
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	svc.store.Domains["locked-oldest.com"] = &DomainEntry{
		ProbeHost: "locked-oldest.com",
		Route:     strPtr("PROXY"),
		Locked:    true,
		LastSeen:  strPtr(base.Add(-100 * time.Hour).Format(time.RFC3339)),
	}
	for i := 0; i < maxLearnedHosts+15; i++ {
		h := fmt.Sprintf("host-%04d.example.com", i)
		svc.store.Domains[h] = &DomainEntry{
			ProbeHost: h,
			Route:     strPtr("DIRECT"),
			LastSeen:  strPtr(base.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)),
		}
	}
	svc.pruneStoreLocked()
	total := len(svc.store.Domains)
	_, hasLocked := svc.store.Domains["locked-oldest.com"]
	_, hasOldestUnlocked := svc.store.Domains["host-0000.example.com"]
	_, hasNewestUnlocked := svc.store.Domains[fmt.Sprintf("host-%04d.example.com", maxLearnedHosts+14)]
	svc.mu.Unlock()

	if total != maxLearnedHosts {
		t.Fatalf("total after prune = %d, want %d", total, maxLearnedHosts)
	}
	if !hasLocked {
		t.Fatalf("locked entry should never be evicted")
	}
	if hasOldestUnlocked {
		t.Fatalf("oldest unlocked entry should be evicted")
	}
	if !hasNewestUnlocked {
		t.Fatalf("newest unlocked entry should be retained")
	}
}

func TestSettingsAndMultiAddAPI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	mgr, err := outbound.NewManager(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	cfMgr := cfip.NewManager(cfip.Options{
		Enabled:   true,
		CacheFile: filepath.Join(dir, ".cf-optimal-ips.json"),
	})

	onChangeDone := make(chan struct{}, 4)
	svc := NewService(cfg, mgr)
	svc.SetCFIPManager(cfMgr)
	svc.SetConfigPath(cfgPath)
	mgr.SetOnChange(func(activeName string, allURIs []string) {
		svc.SyncOutboundsConfig(activeName, allURIs)
		onChangeDone <- struct{}{}
	})
	defer svc.Close()

	// Multi-line outbound add
	req := newLocalReq(http.MethodPost, "/api/outbounds/add", strings.NewReader(`{"uri":"direct://local#N1\ndirect://local#N2"}`))
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/outbounds/add status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := len(mgr.List()); got != 2 {
		t.Fatalf("outbound count = %d, want 2", got)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-onChangeDone:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for SyncOutboundsConfig #%d", i+1)
		}
	}

	// Update settings via POST /api/settings
	body := `{
		"proxyListen": "127.0.0.1:1180",
		"httpsListen": "",
		"directTimeoutMs": 2500,
		"proxyTimeoutMs": 3500,
		"directSlowThresholdMs": 700,
		"cfEnabled": true,
		"cfIPv6Enabled": false,
		"cfSampleCount": 120,
		"cfTopCount": 12,
		"cfRefreshIntervalMinutes": 30,
		"cfTestHost": "cf.test.example",
		"cfCustomCIDRs": ["104.18.0.0/20"]
	}`
	req = newLocalReq(http.MethodPost, "/api/settings", strings.NewReader(body))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/settings status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Verify persisted config.json on disk
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected config.json to be written at %s: %v", cfgPath, err)
	}
	reloaded, _, err := config.LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.DirectTimeoutMs != 2500 || reloaded.CFOptimize.SampleCount != 120 || reloaded.CFOptimize.TestHost != "cf.test.example" || reloaded.CFIPv6Enabled() {
		t.Fatalf("persisted config mismatch: %+v", reloaded)
	}
	if snap := cfMgr.Snapshot(); snap.TestHost != "cf.test.example" {
		t.Fatalf("cfMgr TestHost = %q, want cf.test.example", snap.TestHost)
	}

	// Verify GET /api/settings
	req = newLocalReq(http.MethodGet, "/api/settings", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings status = %d", rec.Code)
	}

	// Verify POST /api/outbounds/auto-select persists and toggles manager state
	req = newLocalReq(http.MethodPost, "/api/outbounds/auto-select", strings.NewReader(`{"enabled":false}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/outbounds/auto-select status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if mgr.AutoSelectStatus().Enabled {
		t.Fatalf("expected autoSelect disabled after toggle")
	}
	reloaded2, _, err := config.LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded2.AutoSelectEnabled() {
		t.Fatalf("expected persisted AutoSelectEnabled=false")
	}

	// Verify POST /api/outbounds/probe-all
	req = newLocalReq(http.MethodPost, "/api/outbounds/probe-all", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/outbounds/probe-all status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Verify GET /api/state includes autoSelect
	req = newLocalReq(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"autoSelect"`) {
		t.Fatalf("GET /api/state missing autoSelect: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLocalSecurityDNSRebindingCSRFAndProxyBypass(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ProxyListen = "192.168.10.20:1180"
	cfg.PACFile = filepath.Join(dir, "proxy.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	svc := NewService(cfg, nil)
	defer svc.Close()

	// 1. DNS Rebinding protection rejects non-local Host headers
	for _, path := range []string{"/", "/proxy.pac.txt", "/api/state"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "rebind.evil.com:1180"
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("DNS rebinding GET %s status = %d, want 403", path, rec.Code)
		}
	}

	// 2. Valid local hosts (loopback + explicit configured bind host) are allowed on GET
	for _, host := range []string{"127.0.0.1:1180", "localhost:1180", "[::1]:1180", "192.168.10.20:1180"} {
		for _, path := range []string{"/", "/proxy.pac.txt", "/api/state"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = host
			rec := httptest.NewRecorder()
			svc.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s with Host=%q status = %d, want 200", path, host, rec.Code)
			}
		}
	}

	// 3. CSRF protection on state-changing /api/* requests
	// Missing X-SmartPAC-Request header -> 403
	req := httptest.NewRequest(http.MethodPost, "/api/rebuild", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:1180"
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without X-SmartPAC-Request status = %d, want 403", rec.Code)
	}

	// Cross-origin Origin header -> 403
	for _, badOrigin := range []string{"https://evil.com", "null", "http://127.0.0.1:9999"} {
		req = httptest.NewRequest(http.MethodPost, "/api/rebuild", strings.NewReader(`{}`))
		req.Host = "127.0.0.1:1180"
		req.Header.Set("X-SmartPAC-Request", "1")
		req.Header.Set("Origin", badOrigin)
		rec = httptest.NewRecorder()
		svc.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST with Origin=%q status = %d, want 403", badOrigin, rec.Code)
		}
	}

	// Cross-origin Referer header -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/rebuild", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:1180"
	req.Header.Set("X-SmartPAC-Request", "1")
	req.Header.Set("Referer", "https://evil.com/attack.html")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST with cross-origin Referer status = %d, want 403", rec.Code)
	}

	// Same-origin Origin + Referer + X-SmartPAC-Request -> 200
	req = httptest.NewRequest(http.MethodPost, "/api/rebuild", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:1180"
	req.Header.Set("X-SmartPAC-Request", "1")
	req.Header.Set("Origin", "http://127.0.0.1:1180")
	req.Header.Set("Referer", "http://127.0.0.1:1180/")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid same-origin POST status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}

	// 4. Normal HTTP proxy requests (absolute URL) bypass local security checks
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer upstream.Close()

	proxyReq := httptest.NewRequest(http.MethodGet, upstream.URL+"/hello", nil)
	proxyReq.Host = "external-target.example.com"
	proxyRec := httptest.NewRecorder()
	svc.ServeHTTP(proxyRec, proxyReq)
	if proxyRec.Code != http.StatusOK || proxyRec.Body.String() != "proxied-ok" {
		t.Fatalf("HTTP proxy request should bypass local Host check: code=%d body=%q", proxyRec.Code, proxyRec.Body.String())
	}

	// 5. CONNECT proxy requests bypass local security checks (reaches proxy handler rather than 403)
	connectReq := httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:1", nil)
	connectReq.Host = "external-target.example.com:443"
	connectRec := httptest.NewRecorder()
	svc.ServeHTTP(connectRec, connectReq)
	if connectRec.Code == http.StatusForbidden {
		t.Fatalf("CONNECT proxy request should not be rejected with 403")
	}
}

func TestAtomicWriteFileOverwrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nested", "proxy.pac.txt")

	if err := AtomicWriteFile(target, []byte("first-version")); err != nil {
		t.Fatalf("first AtomicWriteFile failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "first-version" {
		t.Fatalf("first read = (%q, %v), want first-version", string(got), err)
	}

	if err := AtomicWriteFile(target, []byte("second-version-longer")); err != nil {
		t.Fatalf("overwrite AtomicWriteFile failed: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil || string(got) != "second-version-longer" {
		t.Fatalf("second read = (%q, %v), want second-version-longer", string(got), err)
	}

	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}
}
