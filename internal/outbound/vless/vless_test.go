package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestParseURI_BPBStyle(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?encryption=none&security=tls&type=ws&host=edge.example.com&sni=edge.example.com&path=%2Fvl%2FsampleToken%3Fed%3D2560#BPB-Test"
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if cfg.Name != "BPB-Test" {
		t.Errorf("Name = %q, want BPB-Test", cfg.Name)
	}
	if cfg.ServerHost != "198.51.100.10" || cfg.ServerPort != "443" {
		t.Errorf("ServerAddr = %s, want 198.51.100.10:443", cfg.ServerAddr())
	}
	if cfg.Type != "ws" || cfg.Security != "tls" || cfg.Encryption != "none" {
		t.Errorf("unexpected transport/security: type=%s sec=%s enc=%s", cfg.Type, cfg.Security, cfg.Encryption)
	}
	if cfg.Host != "edge.example.com" || cfg.SNI != "edge.example.com" {
		t.Errorf("host/sni mismatch: host=%s sni=%s", cfg.Host, cfg.SNI)
	}
	if cfg.WSPath != "/vl/sampleToken" {
		t.Errorf("WSPath = %q, want /vl/sampleToken", cfg.WSPath)
	}
	if cfg.MaxEarlyData != 2560 {
		t.Errorf("MaxEarlyData = %d, want 2560", cfg.MaxEarlyData)
	}
	if cfg.Fingerprint != "chrome" {
		t.Errorf("Fingerprint = %q, want default chrome", cfg.Fingerprint)
	}
}

func TestParseURI_Fingerprint(t *testing.T) {
	base := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&type=ws"
	cases := []struct {
		query string
		want  string
	}{
		{"", "chrome"},
		{"&fp=chrome", "chrome"},
		{"&fp=Firefox", "firefox"},
		{"&fp=safari", "safari"},
		{"&fp=ios", "ios"},
		{"&fp=randomized", "randomized"},
		{"&fp=none", "none"},
		{"&fp=golang", "golang"},
	}
	for _, tc := range cases {
		cfg, err := ParseURI(base + tc.query + "#fp-test")
		if err != nil {
			t.Fatalf("ParseURI(%q) failed: %v", tc.query, err)
		}
		if cfg.Fingerprint != tc.want {
			t.Fatalf("ParseURI(%q) Fingerprint = %q, want %q", tc.query, cfg.Fingerprint, tc.want)
		}
	}
	if _, err := ParseURI(base + "&fp=unsupported_browser#bad"); err == nil {
		t.Fatalf("expected error for unsupported fp value")
	}
}

func TestVlessWSEarlyDataAndStandard(t *testing.T) {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var early []byte
		if proto := r.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
			decoded, err := base64.RawURLEncoding.DecodeString(proto)
			if err != nil {
				http.Error(w, "bad early data", http.StatusBadRequest)
				return
			}
			early = decoded
		}

		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		var buf bytes.Buffer
		if len(early) > 0 {
			buf.Write(early)
		}

		readMore := func() ([]byte, error) {
			_, msg, err := ws.ReadMessage()
			return msg, err
		}

		for buf.Len() < 24 {
			msg, err := readMore()
			if err != nil {
				return
			}
			buf.Write(msg)
		}

		raw := buf.Bytes()
		if raw[0] != 0x00 || raw[18] != 0x01 {
			t.Errorf("invalid vless header: ver=%d cmd=%d", raw[0], raw[18])
			return
		}
		addrType := raw[21]
		headerEnd := 22
		switch addrType {
		case addrTypeDomain:
			dlen := int(raw[22])
			headerEnd = 23 + dlen
		case addrTypeIPv4:
			headerEnd = 26
		case addrTypeIPv6:
			headerEnd = 38
		}
		for buf.Len() < headerEnd {
			msg, err := readMore()
			if err != nil {
				return
			}
			buf.Write(msg)
			raw = buf.Bytes()
		}

		// Respond with VLESS response header + initial payload
		resp := append([]byte{0x00, 0x00}, raw[headerEnd:]...)
		if err := ws.WriteMessage(websocket.BinaryMessage, resp); err != nil {
			return
		}

		// Echo any remaining WebSocket frames
		for {
			msg, err := readMore()
			if err != nil {
				return
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host := u.Hostname()
	port := u.Port()

	for _, ed := range []string{"2560", "0"} {
		t.Run("ed="+ed, func(t *testing.T) {
			wsPath := url.QueryEscape("/vl/test?ed=" + ed)
			uri := "vless://11111111-2222-3333-4444-555555555555@" + host + ":" + port +
				"?encryption=none&security=tls&type=ws&host=example.com&sni=example.com&allowInsecure=1&path=" + wsPath + "#mock"

			ob, err := New(uri)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			conn, err := ob.DialContext(context.Background(), "tcp", "example.com:80")
			if err != nil {
				t.Fatalf("DialContext failed: %v", err)
			}
			defer conn.Close()

			// Send payload > 2560 bytes to exercise both early data and follow-up binary frames
			payload := []byte(strings.Repeat("HELLO-VLESS-STREAM-", 200))
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write failed: %v", err)
			}

			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull failed: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
			}
		})
	}
}

func TestEncodeRequestHeader(t *testing.T) {
	uuid, err := parseUUID("11111111-2222-3333-4444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := encodeRequestHeader(uuid, cmdTCP, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if hdr[0] != 0x00 || hdr[17] != 0x00 || hdr[18] != cmdTCP {
		t.Fatalf("unexpected header prefix: %x", hdr[:19])
	}
	if binary.BigEndian.Uint16(hdr[19:21]) != 443 {
		t.Fatalf("port mismatch: %d", binary.BigEndian.Uint16(hdr[19:21]))
	}
	if hdr[21] != addrTypeDomain || hdr[22] != 11 || string(hdr[23:]) != "example.com" {
		t.Fatalf("domain encoding mismatch: %x", hdr[21:])
	}
}

type mockCFResolver struct {
	isCF    bool
	ip      string
	success atomic.Int32
	failure atomic.Int32
}

func (m *mockCFResolver) IsCloudflareHost(_ context.Context, _ string) (bool, error) {
	return m.isCF, nil
}
func (m *mockCFResolver) CurrentIP() string      { return m.ip }
func (m *mockCFResolver) ReportSuccess(_ string) { m.success.Add(1) }
func (m *mockCFResolver) ReportFailure(_ string) { m.failure.Add(1) }

func TestVlessCFIPResolverRedirect(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	var gotHost, gotSNI atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost.Store(r.Host)
		if r.TLS != nil {
			gotSNI.Store(r.TLS.ServerName)
		}
		early, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Protocol"))
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		var buf bytes.Buffer
		buf.Write(early)
		for buf.Len() < 23 {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			buf.Write(msg)
		}
		raw := buf.Bytes()
		headerEnd := 23 + int(raw[22])
		resp := append([]byte{0x00, 0x00}, raw[headerEnd:]...)
		_ = ws.WriteMessage(websocket.BinaryMessage, resp)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port := u.Port()

	mr := &mockCFResolver{isCF: true, ip: "127.0.0.1"}
	SetCFIPResolver(mr)
	defer SetCFIPResolver(nil)

	wsPath := url.QueryEscape("/vl/test?ed=2560")
	uri := "vless://11111111-2222-3333-4444-555555555555@cf.ueky.cn:" + port +
		"?encryption=none&security=tls&type=ws&host=cf.ueky.cn&sni=cf.ueky.cn&allowInsecure=1&path=" + wsPath + "#BPB"

	ob, err := New(uri)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	conn, err := ob.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("PING-CFIP")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: %q", got)
	}
	dialAddr, cfOpt := ob.DialInfo()
	if !cfOpt || dialAddr != "127.0.0.1:"+port {
		t.Fatalf("DialInfo = (%q, %v), want (127.0.0.1:%s, true)", dialAddr, cfOpt, port)
	}
	if h, _ := gotHost.Load().(string); h != "cf.ueky.cn" {
		t.Fatalf("HTTP Host = %q, want cf.ueky.cn", h)
	}
	if sni, _ := gotSNI.Load().(string); sni != "cf.ueky.cn" {
		t.Fatalf("TLS SNI = %q, want cf.ueky.cn", sni)
	}
	if mr.success.Load() < 1 {
		t.Fatalf("expected ReportSuccess to be called")
	}
}

func TestVlessDialContextWithIPNoGlobalReport(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		early, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Protocol"))
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		var buf bytes.Buffer
		buf.Write(early)
		for buf.Len() < 23 {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			buf.Write(msg)
		}
		raw := buf.Bytes()
		headerEnd := 23 + int(raw[22])
		resp := append([]byte{0x00, 0x00}, raw[headerEnd:]...)
		_ = ws.WriteMessage(websocket.BinaryMessage, resp)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port := u.Port()

	mr := &mockCFResolver{isCF: true, ip: "198.51.100.1"} // unreachable global IP
	SetCFIPResolver(mr)
	defer SetCFIPResolver(nil)

	wsPath := url.QueryEscape("/vl/test?ed=2560")
	uri := "vless://11111111-2222-3333-4444-555555555555@cf.ueky.cn:" + port +
		"?encryption=none&security=tls&type=ws&host=cf.ueky.cn&sni=cf.ueky.cn&allowInsecure=1&path=" + wsPath + "#BPB"

	ob, err := New(uri)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Override with reachable 127.0.0.1 instead of global 198.51.100.1
	conn, err := ob.DialContextWithIP(context.Background(), "tcp", "example.com:80", "127.0.0.1")
	if err != nil {
		t.Fatalf("DialContextWithIP failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("OVERRIDE-OK")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: %q", got)
	}
	if mr.success.Load() != 0 || mr.failure.Load() != 0 {
		t.Fatalf("expected DialContextWithIP not to mutate global resolver counters, got success=%d failure=%d",
			mr.success.Load(), mr.failure.Load())
	}
}

func TestVlessTLSSessionCacheAndConcurrentClose(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	wsPath := url.QueryEscape("/vl/test?ed=2560")
	uri := "vless://11111111-2222-3333-4444-555555555555@" + u.Hostname() + ":" + u.Port() +
		"?encryption=none&security=tls&type=ws&host=example.com&sni=example.com&allowInsecure=1&path=" + wsPath + "#mock"

	ob, err := New(uri)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if ob.tlsSessionCache == nil {
		t.Fatalf("expected tlsSessionCache to be initialized")
	}

	for i := 0; i < 10; i++ {
		conn, err := ob.DialContext(context.Background(), "tcp", "example.com:80")
		if err != nil {
			t.Fatalf("DialContext failed: %v", err)
		}
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 64)
			_, _ = conn.Read(buf)
		}()
		go func() {
			defer wg.Done()
			_ = conn.Close()
		}()
		wg.Wait()
	}
}

func TestDialTCPHedged_FallsBackToFastBackup(t *testing.T) {
	// Blackhole primary using TEST-NET-2 or a non-listening/slow listener;
	// use a local listener that is never accepted? No, OS backlog accepts SYN immediately.
	// Instead use a closed port vs fast listener, or test hedgeDelay with an unaccepted/slow path:
	// On Windows loopback, dialing an unused port returns ECONNREFUSED quickly (~1-2s on Windows!).
	// Wait: Windows loopback RST takes ~2s! Even better: let's test both:
	// 1) primary is 192.0.2.1 (RFC 5737 TEST-NET-1, blackhole/hangs) and backup is fast 127.0.0.1 listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	conn, usedBackup, err := dialTCPHedged(ctx, "192.0.2.1:443", ln.Addr().String(), 80*time.Millisecond)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dialTCPHedged failed: %v", err)
	}
	defer conn.Close()

	if !usedBackup {
		t.Fatalf("expected usedBackup=true when primary hangs")
	}
	if elapsed > 1000*time.Millisecond {
		t.Fatalf("dialTCPHedged took %v, expected fast backup fallback", elapsed)
	}

	select {
	case srvConn := <-accepted:
		_ = srvConn.Close()
	case <-time.After(time.Second):
		t.Fatalf("backup listener did not receive connection")
	}
}

func TestVlessUTLS_WSALPNForcesHTTP11AndFingerprints(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	var lastClientProtos []string
	var lastNegotiated string
	var lastSNI string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			mu.Lock()
			lastNegotiated = r.TLS.NegotiatedProtocol
			lastSNI = r.TLS.ServerName
			mu.Unlock()
		}
		early, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Protocol"))
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		var buf bytes.Buffer
		buf.Write(early)
		for buf.Len() < 23 {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			buf.Write(msg)
		}
		raw := buf.Bytes()
		headerEnd := 23 + int(raw[22])
		resp := append([]byte{0x00, 0x00}, raw[headerEnd:]...)
		_ = ws.WriteMessage(websocket.BinaryMessage, resp)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	// Wrap server TLS config to capture the raw ClientHello ALPN list while offering h2 + http/1.1.
	baseTLS := srv.TLS.Clone()
	baseTLS.NextProtos = []string{"h2", "http/1.1"}
	baseTLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		lastClientProtos = append([]string(nil), chi.SupportedProtos...)
		mu.Unlock()
		return baseTLS, nil
	}
	srv.TLS = baseTLS

	u, _ := url.Parse(srv.URL)
	wsPath := url.QueryEscape("/vl/fp?ed=2560")

	for _, fp := range []string{"chrome", "firefox", "safari", "ios", "randomized", "none", "golang"} {
		t.Run("fp="+fp, func(t *testing.T) {
			mu.Lock()
			lastClientProtos = nil
			lastNegotiated = ""
			lastSNI = ""
			mu.Unlock()

			uri := "vless://11111111-2222-3333-4444-555555555555@" + u.Hostname() + ":" + u.Port() +
				"?encryption=none&security=tls&type=ws&host=ws-fp.example.com&sni=ws-fp.example.com&allowInsecure=1&fp=" + fp + "&path=" + wsPath + "#fp"

			ob, err := New(uri)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			conn, err := ob.DialContext(context.Background(), "tcp", "example.com:80")
			if err != nil {
				t.Fatalf("DialContext failed: %v", err)
			}
			defer conn.Close()

			payload := []byte("UTLS-WS-" + fp)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull failed: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %q, want %q", got, payload)
			}

			mu.Lock()
			protos := append([]string(nil), lastClientProtos...)
			neg := lastNegotiated
			sni := lastSNI
			mu.Unlock()

			if sni != "ws-fp.example.com" {
				t.Fatalf("SNI = %q, want ws-fp.example.com", sni)
			}
			for _, p := range protos {
				if p == "h2" {
					t.Fatalf("fp=%s advertised forbidden h2 ALPN on WS+TLS: %v", fp, protos)
				}
			}
			if neg == "h2" {
				t.Fatalf("fp=%s negotiated forbidden h2 on WS+TLS", fp)
			}
		})
	}
}

func TestVlessUTLS_TCPTLSAndNoneFallback(t *testing.T) {
	// Borrow a self-signed cert from httptest.NewTLSServer for a raw TCP+TLS VLESS mock listener.
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer certSrv.Close()
	cert := certSrv.TLS.Certificates[0]

	var mu sync.Mutex
	var lastSNI string
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			lastSNI = chi.ServerName
			mu.Unlock()
			return nil, nil
		},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 23)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				dlen := int(hdr[22])
				domain := make([]byte, dlen)
				if _, err := io.ReadFull(conn, domain); err != nil {
					return
				}
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				resp := append([]byte{0x00, 0x00}, buf[:n]...)
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, fp := range []string{"chrome", "firefox", "none"} {
		t.Run("tcp_fp="+fp, func(t *testing.T) {
			mu.Lock()
			lastSNI = ""
			mu.Unlock()

			uri := "vless://11111111-2222-3333-4444-555555555555@" + host + ":" + port +
				"?encryption=none&security=tls&type=tcp&sni=tcp-fp.example.com&allowInsecure=1&fp=" + fp + "#tcp-fp"

			ob, err := New(uri)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			conn, err := ob.DialContext(context.Background(), "tcp", "example.com:80")
			if err != nil {
				t.Fatalf("DialContext failed: %v", err)
			}
			defer conn.Close()

			payload := []byte("UTLS-TCP-" + fp)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull failed: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %q, want %q", got, payload)
			}

			mu.Lock()
			sni := lastSNI
			mu.Unlock()
			if sni != "tcp-fp.example.com" {
				t.Fatalf("SNI = %q, want tcp-fp.example.com", sni)
			}
		})
	}
}
