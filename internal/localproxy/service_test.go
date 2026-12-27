package localproxy

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	lpconfig "github.com/uekycn-sys/smartpac/internal/localproxy/config"
	"github.com/uekycn-sys/smartpac/internal/localproxy/cookiejar"
	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
	"github.com/uekycn-sys/smartpac/internal/localproxy/proxy"
)

func TestEgressModeDirectIgnoresEnvProxy(t *testing.T) {
	var proxyHits atomic.Int32
	dummyProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "env proxy should not be used", http.StatusBadGateway)
	}))
	defer dummyProxy.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer target.Close()

	t.Setenv("HTTP_PROXY", dummyProxy.URL)
	t.Setenv("HTTPS_PROXY", dummyProxy.URL)
	t.Setenv("NO_PROXY", "")

	client, tr, _, err := proxy.BuildClient(&lpconfig.Config{
		EgressMode:  lpconfig.EgressModeDirect,
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatalf("BuildClient(direct) error = %v", err)
	}
	defer tr.CloseIdleConnections()

	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("GET target error = %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "direct-ok" || proxyHits.Load() != 0 {
		t.Fatalf("body=%q proxyHits=%d, want direct-ok and 0", string(body), proxyHits.Load())
	}
}

func TestEgressModeProxyPriorityAndValidation(t *testing.T) {
	var proxyHits atomic.Int32
	dummyProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.Method == http.MethodConnect {
			http.Error(w, "unexpected CONNECT for HTTP target", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("via-proxy-url"))
	}))
	defer dummyProxy.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-callback"))
	}))
	defer target.Close()

	t.Run("callback overrides proxyURL", func(t *testing.T) {
		var dialCalls atomic.Int32
		dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, target.Listener.Addr().String())
		}
		client, tr, _, err := proxy.BuildClient(&lpconfig.Config{
			EgressMode:  lpconfig.EgressModeProxy,
			ProxyURL:    dummyProxy.URL,
			DialContext: dialFn,
			Fingerprint: "chrome",
		})
		if err != nil {
			t.Fatalf("BuildClient(proxy callback) error = %v", err)
		}
		defer tr.CloseIdleConnections()
		resp, err := client.Get("http://upstream.example.com/ping")
		if err != nil {
			t.Fatalf("GET error = %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "via-callback" || dialCalls.Load() == 0 || proxyHits.Load() != 0 {
			t.Fatalf("body=%q dialCalls=%d proxyHits=%d", string(body), dialCalls.Load(), proxyHits.Load())
		}
	})

	t.Run("explicit proxyURL used when callback nil", func(t *testing.T) {
		client, tr, _, err := proxy.BuildClient(&lpconfig.Config{
			EgressMode:  lpconfig.EgressModeProxy,
			ProxyURL:    dummyProxy.URL,
			Fingerprint: "chrome",
		})
		if err != nil {
			t.Fatalf("BuildClient(proxyURL) error = %v", err)
		}
		defer tr.CloseIdleConnections()
		resp, err := client.Get("http://upstream.example.com/ping")
		if err != nil {
			t.Fatalf("GET error = %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "via-proxy-url" || proxyHits.Load() != 1 {
			t.Fatalf("body=%q proxyHits=%d", string(body), proxyHits.Load())
		}
	})

	t.Run("proxy mode rejects missing callback and proxyURL", func(t *testing.T) {
		if _, _, _, err := proxy.BuildClient(&lpconfig.Config{EgressMode: lpconfig.EgressModeProxy}); err == nil {
			t.Fatalf("expected error when proxy egress lacks callback and proxyURL")
		}
	})
}

func TestServiceLifecycleSitesCookiesAndEgressSwitch(t *testing.T) {
	dir := t.TempDir()
	svc, err := New(Config{
		Listen:          "127.0.0.1:0",
		DataDir:         dir,
		EgressMode:      "direct",
		MirrorJSCookies: true,
		LogPath:         "audit.jsonl",
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := svc.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() { _ = svc.Stop() }()

	st := svc.State()
	if !st.Running || st.EgressMode != "direct" || st.LogPath != filepath.Join(dir, "audit.jsonl") {
		t.Fatalf("unexpected running state: %+v", st)
	}

	for _, bad := range []string{"http://127.0.0.1:8080", "http://192.168.1.10", "http://10.0.0.1", "ftp://example.com"} {
		if _, err := svc.AddSite(bad); err == nil {
			t.Fatalf("AddSite(%q) should have been rejected", bad)
		}
	}

	site, err := svc.AddSite("https://example.com/path")
	if err != nil {
		t.Fatalf("AddSite() error = %v", err)
	}
	if site.Origin != "https://example.com" || !strings.HasPrefix(site.LocalOrigin, "http://"+site.ID+".localhost:") {
		t.Fatalf("unexpected site: %+v", site)
	}

	names, err := svc.ImportCookies("https://example.com", "Cookie: sid=topsecret;\n token=a=b==")
	if err != nil {
		t.Fatalf("ImportCookies() error = %v", err)
	}
	if !reflect.DeepEqual(names, []string{"sid", "token"}) {
		t.Fatalf("ImportCookies() names = %v, want [sid token]", names)
	}
	rawJSON, _ := json.Marshal(svc.State())
	if strings.Contains(string(rawJSON), "topsecret") || strings.Contains(string(rawJSON), "a=b==") {
		t.Fatalf("State JSON leaked cookie value: %s", rawJSON)
	}

	if err := svc.SetEgressMode("proxy"); err != nil {
		t.Fatalf("SetEgressMode(proxy) error = %v", err)
	}
	if svc.State().EgressMode != "proxy" {
		t.Fatalf("expected egressMode=proxy")
	}
	if err := svc.SetEgressMode("invalid"); err == nil {
		t.Fatalf("expected invalid egressMode error")
	}
	if err := svc.SetEgressMode("direct"); err != nil {
		t.Fatalf("SetEgressMode(direct) error = %v", err)
	}

	if err := svc.ResetCookies("https://example.com"); err != nil {
		t.Fatalf("ResetCookies() error = %v", err)
	}
	if len(svc.State().Sites[0].CookieNames) != 0 {
		t.Fatalf("expected cookies cleared, got %+v", svc.State().Sites[0].CookieNames)
	}

	svc2, err := New(Config{Listen: "127.0.0.1:0", DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(svc2.State().Sites) != 1 {
		t.Fatalf("expected persisted site on reload, got %+v", svc2.State().Sites)
	}
	if err := svc.RemoveSite(site.ID); err != nil {
		t.Fatalf("RemoveSite() error = %v", err)
	}
	svc3, err := New(Config{Listen: "127.0.0.1:0", DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(svc3.State().Sites) != 0 {
		t.Fatalf("expected site deletion persisted, got %+v", svc3.State().Sites)
	}

	if err := svc.Stop(); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if err := svc.Stop(); err != nil {
		t.Fatalf("second Stop() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.jsonl")); err != nil {
		t.Fatalf("expected audit log file created: %v", err)
	}
}

func TestServicePortConflictIsolation(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	svc, err := New(Config{Listen: occupied.Addr().String(), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(); err == nil {
		_ = svc.Stop()
		t.Fatalf("expected port conflict error")
	}
	st := svc.State()
	if st.Running || st.LastError == "" {
		t.Fatalf("expected Running=false and non-empty LastError, got %+v", st)
	}
}

func TestHandlerDisablesOpenAndBlocksPrivateRegister(t *testing.T) {
	reg := domainmap.New(nil, "http://localhost:8080")
	jar, _ := cookiejar.New()
	h, err := proxy.New(&lpconfig.Config{EgressMode: lpconfig.EgressModeDirect}, reg, jar, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/__open?url=https://example.com", "/__localproxy__/reset-cookies"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Host = "localhost:8080"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatalf("%s should not succeed", path)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/__localproxy__/register?origin=http://127.0.0.1:9000", nil)
	req.Host = "localhost:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("register loopback status = %d, want 400", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/__localproxy__/register?origin=https://example.com", nil)
	req2.Host = "evil.example.com:8080"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("register non-local host status = %d, want 403", rec2.Code)
	}
}