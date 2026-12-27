package smartpac

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	_ "github.com/uekycn-sys/smartpac/internal/outbound/direct"
)

func newLocalProxyReq(method, target string, body io.Reader, contentType, origin string) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Host = "127.0.0.1:1180"
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
		req.Header.Set("X-SmartPAC-Request", "1")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
	}
	return req
}

func TestLocalProxyAPISecurity(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "proxy.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")
	svc := NewService(cfg, nil)
	svc.SetConfigPath(filepath.Join(dir, "config.json"))
	defer svc.Close()

	// Default GET state should succeed and report disabled/direct.
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodGet, "/api/localproxy/state", nil, "", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/localproxy/state status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var stResp struct {
		OK         bool `json:"ok"`
		Enabled    bool `json:"enabled"`
		LocalProxy struct {
			Running    bool   `json:"running"`
			EgressMode string `json:"egressMode"`
		} `json:"localProxy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if !stResp.OK || stResp.Enabled || stResp.LocalProxy.Running || stResp.LocalProxy.EgressMode != "direct" {
		t.Fatalf("unexpected default localproxy state: %+v", stResp)
	}

	// Missing Content-Type: application/json -> 415
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/sites", strings.NewReader(`{"origin":"https://example.com"}`), "text/plain", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 without application/json, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Missing Origin -> 403
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/sites", strings.NewReader(`{"origin":"https://example.com"}`), "application/json", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without Origin, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Cross-origin Origin -> 403
	for _, badOrigin := range []string{"https://evil.example", "null", "http://127.0.0.1:9999"} {
		rec = httptest.NewRecorder()
		svc.ServeHTTP(rec, newLocalProxyReq(http.MethodDelete, "/api/localproxy/sites", strings.NewReader(`{"id":"abcd1234"}`), "application/json", badOrigin))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("DELETE with Origin=%q got %d, want 403", badOrigin, rec.Code)
		}
	}

	// No /__open route exposed on smartpac
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodGet, "/__open?url=https://example.com", nil, "", ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /__open status = %d, want 404", rec.Code)
	}
}

func TestLocalProxyAPILifecycleSitesCookiesAndEgress(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AppData", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.PACFile = filepath.Join(dir, "proxy.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	mgr, err := outbound.NewManager([]string{"direct://local#DirectOne"}, "DirectOne")
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	svc := NewService(cfg, mgr)
	svc.SetConfigPath(cfgPath)
	defer svc.Close()

	// Start plugin on ephemeral port.
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/toggle", strings.NewReader(`{"enabled":true,"listen":"127.0.0.1:0","egressMode":"direct"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle on status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Reject loopback / private / non-HTTP origins.
	for _, bad := range []string{"http://127.0.0.1:8080", "http://192.168.1.5", "ftp://example.com"} {
		rec = httptest.NewRecorder()
		svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/sites", strings.NewReader(`{"origin":"`+bad+`"}`), "application/json", "http://127.0.0.1:1180"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST site %q status = %d, want 400", bad, rec.Code)
		}
	}

	// Register valid site and verify persistence.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/sites", strings.NewReader(`{"origin":"https://example.com"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST site status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var addResp struct {
		Site struct {
			ID          string `json:"id"`
			Origin      string `json:"origin"`
			LocalOrigin string `json:"localOrigin"`
		} `json:"site"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &addResp); err != nil {
		t.Fatal(err)
	}
	if addResp.Site.ID == "" || addResp.Site.Origin != "https://example.com" {
		t.Fatalf("unexpected site response: %+v", addResp.Site)
	}

	// Import cookies and ensure secret values are never echoed back.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/cookies/import", strings.NewReader(`{"origin":"https://example.com","raw":"Cookie: sid=super-secret-1;\n token=a=b=="}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("import cookies status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-1") || strings.Contains(rec.Body.String(), "a=b==") {
		t.Fatalf("import response leaked cookie values: %s", rec.Body.String())
	}
	var impResp struct {
		CookieNames []string `json:"cookieNames"`
		CookieCount int      `json:"cookieCount"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &impResp); err != nil {
		t.Fatal(err)
	}
	if impResp.CookieCount != 2 || !reflect.DeepEqual(impResp.CookieNames, []string{"sid", "token"}) {
		t.Fatalf("unexpected imported cookie names: %+v", impResp)
	}

	// Hot-switch egressMode to proxy via injected outbound manager callback.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/egress", strings.NewReader(`{"egressMode":"proxy"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("egress proxy status = %d, body = %s", rec.Code, rec.Body.String())
	}
	reloaded, _, err := config.LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.LocalProxyEnabled() || reloaded.LocalProxy.EgressMode != "proxy" || len(reloaded.LocalProxy.Sites) != 1 {
		t.Fatalf("persisted localProxy config mismatch: %+v", reloaded.LocalProxy)
	}

	// Reject invalid egressMode.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/egress", strings.NewReader(`{"egressMode":"pac"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid egressMode status = %d, want 400", rec.Code)
	}

	// Reset cookies for target origin.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/cookies/reset", strings.NewReader(`{"origin":"https://example.com"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("reset cookies status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Delete site and verify removal from config.json and .localproxy-sites.json.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodDelete, "/api/localproxy/sites", strings.NewReader(`{"id":"`+addResp.Site.ID+`"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete site status = %d, body = %s", rec.Code, rec.Body.String())
	}
	reloaded2, _, err := config.LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded2.LocalProxy.Sites) != 0 {
		t.Fatalf("expected site removed from config.json, got %+v", reloaded2.LocalProxy.Sites)
	}
	udir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	rawSites, err := os.ReadFile(filepath.Join(udir, "smartpac", ".localproxy-sites.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawSites), "example.com") {
		t.Fatalf("expected site removed from .localproxy-sites.json, got %s", rawSites)
	}

	// Toggle off, then verify occupied port failure stays isolated.
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/toggle", strings.NewReader(`{"enabled":false}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle off status = %d, body = %s", rec.Code, rec.Body.String())
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodPost, "/api/localproxy/toggle", strings.NewReader(`{"enabled":true,"listen":"`+occupied.Addr().String()+`"}`), "application/json", "http://127.0.0.1:1180"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("port conflict toggle status = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, newLocalProxyReq(http.MethodGet, "/api/state", nil, "", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state failed after plugin port conflict: %d", rec.Code)
	}
}