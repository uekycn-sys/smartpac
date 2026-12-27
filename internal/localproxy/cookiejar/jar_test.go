package cookiejar

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestInjectMergesClientAndJarCookies(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	upstream, _ := url.Parse("https://example.com/api")

	resp := &http.Response{
		Header: http.Header{
			"Set-Cookie": []string{
				"sid=server-sid; Path=/; HttpOnly; Secure",
				"shared=server-val; Path=/",
			},
		},
	}
	mirrored := m.Capture(resp, upstream)
	if len(mirrored) != 1 || mirrored[0].Name != "shared" {
		t.Fatalf("unexpected mirrored cookies: %+v", mirrored)
	}
	if mirrored[0].SameSite != http.SameSiteLaxMode || mirrored[0].Path != "/" {
		t.Fatalf("unexpected mirrored cookie attrs: %+v", mirrored[0])
	}

	req, _ := http.NewRequest(http.MethodPost, upstream.String(), nil)
	req.Header.Set("Cookie", "shared=client-val; js_sig=abc123; extra=1")
	m.Inject(req, upstream)

	got := map[string]string{}
	for _, c := range req.Cookies() {
		got[c.Name] = c.Value
	}
	want := map[string]string{
		"sid":    "server-sid",
		"shared": "server-val", // server jar wins on duplicate name
		"js_sig": "abc123",     // browser JS-written cookie preserved
		"extra":  "1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Inject() cookies = %v, want %v", got, want)
	}

	names := m.CookieNames(upstream)
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "sid") || !strings.Contains(joined, "shared") {
		t.Fatalf("CookieNames() = %v, want sid and shared", names)
	}
}

func TestInjectEmptyWhenNoCookies(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	upstream, _ := url.Parse("https://example.com/")
	req, _ := http.NewRequest(http.MethodGet, upstream.String(), nil)
	m.Inject(req, upstream)
	if got := req.Header.Get("Cookie"); got != "" {
		t.Fatalf("expected empty Cookie header, got %q", got)
	}
}

func TestResetClearsJar(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	upstream, _ := url.Parse("https://example.com/")
	resp := &http.Response{
		Header: http.Header{
			"Set-Cookie": []string{"token=secret; Path=/"},
		},
	}
	m.Capture(resp, upstream)
	if err := m.Reset(); err != nil {
		t.Fatalf("Reset() error = %v", err)
	}
	if got := m.CookieNames(upstream); len(got) != 0 {
		t.Fatalf("expected empty cookie names after Reset, got %v", got)
	}
}

func TestImportParsesPrefixNewlinesAndEqualsInValue(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	upstream, _ := url.Parse("https://example.com/api")

	raw := "Cookie: sid=first-val;\r\n jwt=a=b=c==; empty=;\nsid=latest-val\n"
	names, err := m.Import(upstream, raw)
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	wantNames := []string{"empty", "jwt", "sid"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("Import() names = %v, want %v", names, wantNames)
	}
	for _, n := range names {
		if strings.Contains(n, "=") || strings.Contains(n, "latest-val") || strings.Contains(n, "a=b=c==") {
			t.Fatalf("Import() leaked cookie value in name: %q", n)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, upstream.String(), nil)
	m.Inject(req, upstream)
	got := map[string]string{}
	for _, c := range req.Cookies() {
		got[c.Name] = c.Value
	}
	want := map[string]string{
		"sid":   "latest-val",
		"jwt":   "a=b=c==",
		"empty": "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Inject() after Import = %v, want %v", got, want)
	}
}

func TestImportRejectsInvalidWithoutLeakingValue(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	upstream, _ := url.Parse("https://example.com/")

	cases := []struct {
		name   string
		raw    string
		secret string
	}{
		{name: "missing equals", raw: "supersecret123", secret: "supersecret123"},
		{name: "invalid name", raw: "bad name=secretval", secret: "secretval"},
		{name: "empty input", raw: "Cookie:   \n ; ", secret: "none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			names, err := m.Import(upstream, tc.raw)
			if err == nil {
				t.Fatalf("expected error for %s, got names=%v", tc.name, names)
			}
			if tc.secret != "none" && strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error leaked secret value: %v", err)
			}
		})
	}
}

func TestResetOriginClearsOnlyTargetSite(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	alpha, _ := url.Parse("https://alpha.example.com")
	alphaSub, _ := url.Parse("https://alpha.example.com/sub/page")
	beta, _ := url.Parse("https://beta.example.com")

	m.Capture(&http.Response{
		Header: http.Header{
			"Set-Cookie": []string{"dom=secret-dom; Domain=.alpha.example.com; Path=/sub; HttpOnly"},
		},
	}, alphaSub)
	if _, err := m.Import(alpha, "sid=secret-a"); err != nil {
		t.Fatalf("Import(alpha) error = %v", err)
	}
	if _, err := m.Import(beta, "tok=secret-b"); err != nil {
		t.Fatalf("Import(beta) error = %v", err)
	}

	if err := m.ResetOrigin(alpha); err != nil {
		t.Fatalf("ResetOrigin(alpha) error = %v", err)
	}
	if got := m.CookieNames(alpha); len(got) != 0 {
		t.Fatalf("expected alpha root cookies cleared, got %v", got)
	}
	if got := m.CookieNames(alphaSub); len(got) != 0 {
		t.Fatalf("expected alpha /sub domain cookies cleared, got %v", got)
	}
	if got := m.CookieNames(beta); !reflect.DeepEqual(got, []string{"tok"}) {
		t.Fatalf("expected beta cookies intact, got %v", got)
	}
}