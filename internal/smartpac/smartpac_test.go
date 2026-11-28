package smartpac

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uekycn-sys/smartpac/internal/cfip"
	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	_ "github.com/uekycn-sys/smartpac/internal/outbound/direct"
)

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
		{"api.openai.com", "LEARNABLE_COM", "LEARNER"},
		{"news.ycombinator.com", "LEARNABLE_COM", "LEARNER"},
		{"github.io", "OTHER_TLD", "UPSTREAM"},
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

	// 2. Single-side failure -> immediate switch
	v = EvaluateRoute(&DomainEntry{Route: strPtr("DIRECT")}, ProbeResult{OK: false}, ProbeResult{OK: true, Ms: int64Ptr(120)})
	if v.Route != "PROXY" || !v.Changed || v.PendingRoute != nil {
		t.Fatalf("direct fail mismatch: %+v", v)
	}

	// 3. Fast direct -> DIRECT
	v = EvaluateRoute(nil, ProbeResult{OK: true, Ms: int64Ptr(80)}, ProbeResult{OK: true, Ms: int64Ptr(150)})
	if v.Route != "DIRECT" || !v.Changed {
		t.Fatalf("fast direct mismatch: %+v", v)
	}

	// 4. Slow direct + fast proxy -> 2-step debounce when flipping from DIRECT
	prev := &DomainEntry{Route: strPtr("DIRECT")}
	v1 := EvaluateRoute(prev, ProbeResult{OK: true, Ms: int64Ptr(600)}, ProbeResult{OK: true, Ms: int64Ptr(100)})
	if v1.Route != "DIRECT" || v1.Changed || v1.PendingRoute == nil || *v1.PendingRoute != "PROXY" {
		t.Fatalf("debounce step 1 mismatch: %+v", v1)
	}
	prev.PendingRoute = v1.PendingRoute
	v2 := EvaluateRoute(prev, ProbeResult{OK: true, Ms: int64Ptr(600)}, ProbeResult{OK: true, Ms: int64Ptr(100)})
	if v2.Route != "PROXY" || !v2.Changed || v2.PendingRoute != nil {
		t.Fatalf("debounce step 2 mismatch: %+v", v2)
	}
}

func TestBuildPACContentAndServiceAPI(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "1180.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")
	cfg.ProxyListen = "127.0.0.1:1180"
	cfg.PACListen = "127.0.0.1:1181"

	svc := NewService(cfg, nil)
	defer svc.Close()

	// Lock a .com domain via HTTP API
	req := httptest.NewRequest(http.MethodPost, "/api/lock", strings.NewReader(`{"domain":"www.baidu.com","route":"DIRECT","locked":true}`))
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/lock status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Rebuild PAC via HTTP API
	req = httptest.NewRequest(http.MethodPost, "/api/rebuild", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rebuild status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Fetch PAC
	req = httptest.NewRequest(http.MethodGet, "/1180.pac.txt", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /1180.pac.txt status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("GET /1180.pac.txt Content-Type = %q, want text/plain", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != "inline" {
		t.Errorf("GET /1180.pac.txt Content-Disposition = %q, want inline", cd)
	}
	pacBody := rec.Body.String()
	for _, needle := range []string{
		`var UPSTREAM = "SOCKS5 127.0.0.1:1180;`,
		`var LEARNER = "PROXY 127.0.0.1:1181;`,
		`"baidu.com": 1`,
		`function FindProxyForURL(url, host)`,
	} {
		if !strings.Contains(pacBody, needle) {
			t.Errorf("PAC missing %q", needle)
		}
	}

	// Fetch state
	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state status = %d", rec.Code)
	}
	var snap StateSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Summary.DirectCount != 1 {
		t.Errorf("DirectCount = %d, want 1", snap.Summary.DirectCount)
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
	req := httptest.NewRequest(http.MethodPost, "/api/outbounds/select", strings.NewReader(`{"name":"DIRECT-2"}`))
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/outbounds/select status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Select CF IP manually via API
	req = httptest.NewRequest(http.MethodPost, "/api/cfip/select", strings.NewReader(`{"ip":"104.16.132.229"}`))
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/cfip/select status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if cfMgr.CurrentIP() != "104.16.132.229" {
		t.Fatalf("cfMgr.CurrentIP() = %q, want 104.16.132.229", cfMgr.CurrentIP())
	}

	// Verify GET /api/state includes CFIP snapshot
	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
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
}
