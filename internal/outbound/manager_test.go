package outbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubOutbound struct {
	name     string
	dialFunc func(ctx context.Context, network, address string) (net.Conn, error)
}

func (s *stubOutbound) Name() string     { return s.name }
func (s *stubOutbound) Protocol() string { return "stub" }
func (s *stubOutbound) Address() string  { return "127.0.0.1:1" }
func (s *stubOutbound) RawURI() string   { return "stub://" + s.name }
func (s *stubOutbound) Close() error     { return nil }
func (s *stubOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialFunc(ctx, network, address)
}

func TestSelectResetsActiveConnections(t *testing.T) {
	var closedCount atomic.Int32
	var mu sync.Mutex
	var serverConns []net.Conn

	mkStub := func(name string) *managedNode {
		return &managedNode{
			name: name,
			outbound: &stubOutbound{
				name: name,
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					mu.Lock()
					serverConns = append(serverConns, c2)
					mu.Unlock()
					return c1, nil
				},
			},
		}
	}

	m := &Manager{
		nodes:       []*managedNode{mkStub("n1"), mkStub("n2")},
		activeName:  "n1",
		activeConns: make(map[*trackedConn]struct{}),
	}
	defer func() {
		mu.Lock()
		for _, c := range serverConns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	var resetCalled atomic.Int32
	m.RegisterConnResetter(func() {
		resetCalled.Add(1)
	})

	conn, err := m.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}

	// Reading from peer should fail as soon as Select resets active connections.
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, rerr := conn.Read(buf)
		closedCount.Add(1)
		errCh <- rerr
	}()

	closed, err := m.SelectAndCount("n2")
	if err != nil {
		t.Fatalf("SelectAndCount failed: %v", err)
	}
	if closed != 1 {
		t.Fatalf("closed = %d, want 1", closed)
	}
	if resetCalled.Load() != 1 {
		t.Fatalf("resetCalled = %d, want 1", resetCalled.Load())
	}
	select {
	case rerr := <-errCh:
		if rerr == nil {
			t.Fatalf("expected read error after connection reset")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for active conn to close")
	}
}

func TestLatencyDynamicHostAndDefaultTarget(t *testing.T) {
	var seenReq atomic.Value
	var seenTarget atomic.Value
	var seenSNI atomic.Value

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenSNI.Store(r.TLS.ServerName)
		}
		seenReq.Store(fmt.Sprintf("%s %s Host=%s", r.Method, r.URL.Path, r.Host))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsSrv.Close()

	prevTLSFn := probeTLSConfigFn
	probeTLSConfigFn = func(serverName string) *tls.Config {
		return &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		}
	}
	defer func() { probeTLSConfigFn = prevTLSFn }()

	m := &Manager{
		nodes: []*managedNode{
			{
				name: "test-node",
				outbound: &stubOutbound{
					name: "test-node",
					dialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
						seenTarget.Store(address)
						if strings.HasSuffix(address, ":443") {
							var d net.Dialer
							return d.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
						}
						clientConn, serverConn := net.Pipe()
						go func() {
							defer serverConn.Close()
							req, err := http.ReadRequest(bufio.NewReader(serverConn))
							if err != nil {
								return
							}
							seenReq.Store(fmt.Sprintf("%s %s Host=%s", req.Method, req.URL.Path, req.Host))
							_, _ = serverConn.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
						}()
						return clientConn, nil
					},
				},
			},
		},
		activeName:  "test-node",
		activeConns: make(map[*trackedConn]struct{}),
	}

	ms, err := m.TestLatency(context.Background(), "test-node", "")
	if err != nil {
		t.Fatalf("TestLatency default HTTPS failed: %v", err)
	}
	if ms < 1 {
		t.Fatalf("ms = %d, want >= 1", ms)
	}
	if tgt, _ := seenTarget.Load().(string); tgt != "www.gstatic.com:443" {
		t.Fatalf("default target = %q, want www.gstatic.com:443", tgt)
	}
	if sni, _ := seenSNI.Load().(string); sni != "www.gstatic.com" {
		t.Fatalf("default SNI = %q, want www.gstatic.com", sni)
	}
	if rq, _ := seenReq.Load().(string); !strings.Contains(rq, "GET /generate_204") || !strings.Contains(rq, "Host=www.gstatic.com") {
		t.Fatalf("request = %q, expected GET /generate_204 Host=www.gstatic.com", rq)
	}

	// Legacy plain host:port compatibility
	_, err = m.TestLatency(context.Background(), "test-node", "example.org:80")
	if err != nil {
		t.Fatalf("TestLatency legacy host:port failed: %v", err)
	}
	if tgt, _ := seenTarget.Load().(string); tgt != "example.org:80" {
		t.Fatalf("legacy target = %q, want example.org:80", tgt)
	}
	if rq, _ := seenReq.Load().(string); !strings.Contains(rq, "Host=example.org") {
		t.Fatalf("custom request = %q, expected Host=example.org", rq)
	}
}

func TestProbeSingleOutbound_HTTPSWithLocalTLSServer(t *testing.T) {
	var seenPath atomic.Value
	var seenTLS atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath.Store(r.URL.RequestURI())
		seenTLS.Store(r.TLS != nil && r.TLS.HandshakeComplete)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	prevTLSFn := probeTLSConfigFn
	probeTLSConfigFn = func(serverName string) *tls.Config {
		return &tls.Config{
			ServerName: serverName,
			RootCAs:    pool,
			NextProtos: []string{"http/1.1"},
		}
	}
	defer func() { probeTLSConfigFn = prevTLSFn }()

	ob := &stubOutbound{
		name: "direct-local",
		dialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	}

	ms, err := probeSingleOutbound(context.Background(), ob, srv.URL+"/generate_204")
	if err != nil {
		t.Fatalf("probeSingleOutbound HTTPS failed: %v", err)
	}
	if ms < 1 {
		t.Fatalf("ms = %d, want >= 1", ms)
	}
	if !seenTLS.Load() {
		t.Fatalf("expected real TLS handshake to complete")
	}
	if p, _ := seenPath.Load().(string); p != "/generate_204" {
		t.Fatalf("request path = %q, want /generate_204", p)
	}
}

type stubPacketConn struct {
	owner  string
	closed atomic.Bool
}

func (p *stubPacketConn) ReadFrom(_ []byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (p *stubPacketConn) WriteTo(b []byte, _ string) (int, error)  { return len(b), nil }
func (p *stubPacketConn) Close() error {
	p.closed.Store(true)
	return nil
}

type stubPacketOutbound struct {
	stubOutbound
	dialPacketFn func(ctx context.Context) (PacketConn, error)
}

func (s *stubPacketOutbound) DialPacket(ctx context.Context) (PacketConn, error) {
	return s.dialPacketFn(ctx)
}

func TestManagerDialPacket_ActiveAndAutoSelectFallback(t *testing.T) {
	now := time.Now()
	newHealthyNode := func(name string, score float64, lastConn **stubPacketConn) *managedNode {
		n := &managedNode{
			name: name,
			outbound: &stubPacketOutbound{
				stubOutbound: stubOutbound{name: name},
				dialPacketFn: func(_ context.Context) (PacketConn, error) {
					pc := &stubPacketConn{owner: name}
					if lastConn != nil {
						*lastConn = pc
					}
					return pc, nil
				},
			},
			health: newNodeHealth(),
		}
		n.health.score = score
		n.health.healthState = "healthy"
		return n
	}

	tcpOnly := &managedNode{
		name:     "vless-tcp-only",
		outbound: &stubOutbound{name: "vless-tcp-only"},
		health:   newNodeHealth(),
	}
	var hyLowConn, hyHighConn *stubPacketConn
	hyLow := newHealthyNode("hy2-low", 72.0, &hyLowConn)
	hyHigh := newHealthyNode("hy2-high", 94.0, &hyHighConn)
	hyCooldown := newHealthyNode("hy2-cooldown", 99.0, nil)
	hyCooldown.health.cooldownUntil = now.Add(time.Minute)
	hyCooldown.health.healthState = "cooldown"

	m := &Manager{
		nodes:             []*managedNode{tcpOnly, hyLow, hyHigh, hyCooldown},
		activeName:        "vless-tcp-only",
		activeConns:       make(map[*trackedConn]struct{}),
		activePacketConns: make(map[*trackedPacketConn]struct{}),
	}

	// 1. autoSelect disabled + TCP-only active node -> clear error
	if _, err := m.DialPacket(context.Background()); err == nil || !strings.Contains(err.Error(), "does not support UDP") {
		t.Fatalf("expected UDP unsupported error when autoSelect=false, got %v", err)
	}

	// 2. autoSelect enabled -> falls back to highest-score healthy UDP node (skips cooldown)
	m.autoSelect.Enabled = true
	pc, err := m.DialPacket(context.Background())
	if err != nil {
		t.Fatalf("DialPacket fallback failed: %v", err)
	}
	if hyHighConn == nil || hyHighConn.owner != "hy2-high" {
		t.Fatalf("expected fallback to hy2-high, got low=%v high=%v", hyLowConn, hyHighConn)
	}

	// 3. Selecting another node resets active packet connections as well.
	closed, err := m.SelectAndCount("hy2-low")
	if err != nil {
		t.Fatalf("SelectAndCount failed: %v", err)
	}
	if closed != 1 || !hyHighConn.closed.Load() {
		t.Fatalf("expected active UDP session closed on switch, closed=%d, connClosed=%v", closed, hyHighConn.closed.Load())
	}
	_ = pc.Close()

	// 4. Active UDP-capable node is used directly even when autoSelect=false.
	m.autoSelect.Enabled = false
	pc2, err := m.DialPacket(context.Background())
	if err != nil {
		t.Fatalf("DialPacket active UDP node failed: %v", err)
	}
	if hyLowConn == nil || hyLowConn.owner != "hy2-low" {
		t.Fatalf("expected active node hy2-low, got %v", hyLowConn)
	}
	_ = pc2.Close()
}
