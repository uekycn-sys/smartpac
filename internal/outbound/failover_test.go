package outbound

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type cfStubOutbound struct {
	name          string
	dialFunc      func(ctx context.Context, network, address string) (net.Conn, error)
	dialWithIPFn  func(ctx context.Context, network, address, overrideIP string) (net.Conn, error)
	dialAddr      string
	cfOptimized   bool
}

func (s *cfStubOutbound) Name() string     { return s.name }
func (s *cfStubOutbound) Protocol() string { return "vless" }
func (s *cfStubOutbound) Address() string  { return "bpb.example.com:443" }
func (s *cfStubOutbound) RawURI() string   { return "vless://stub#" + s.name }
func (s *cfStubOutbound) Close() error     { return nil }
func (s *cfStubOutbound) DialInfo() (string, bool) {
	return s.dialAddr, s.cfOptimized
}
func (s *cfStubOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialFunc(ctx, network, address)
}
func (s *cfStubOutbound) DialContextWithIP(ctx context.Context, network, address, overrideIP string) (net.Conn, error) {
	if s.dialWithIPFn != nil {
		return s.dialWithIPFn(ctx, network, address, overrideIP)
	}
	return s.dialFunc(ctx, network, address)
}

type stubCFProvider struct {
	mu        sync.Mutex
	curIP     string
	geminiIPs []string
	successes []string
	failures  []string
}

func (p *stubCFProvider) CurrentIP() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.curIP
}

func (p *stubCFProvider) GeminiPreferredIPs(excludeIP string, limit int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, ip := range p.geminiIPs {
		if ip == "" || ip == excludeIP {
			continue
		}
		out = append(out, ip)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (p *stubCFProvider) ReportSuccess(ip string) {
	p.mu.Lock()
	p.successes = append(p.successes, ip)
	p.mu.Unlock()
}

func (p *stubCFProvider) ReportFailure(ip string) {
	p.mu.Lock()
	p.failures = append(p.failures, ip)
	p.mu.Unlock()
}

func buildTestTLSRecord(recordType byte, payloadLen int, fill byte) []byte {
	rec := make([]byte, 5+payloadLen)
	rec[0] = recordType
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	for i := 5; i < len(rec); i++ {
		rec[i] = fill
	}
	return rec
}

func newEchoHTTPPipeConn(reply string) net.Conn {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		buf := make([]byte, 4096)
		n, err := c2.Read(buf)
		if err != nil || n == 0 {
			return
		}
		_, _ = c2.Write([]byte(reply))
	}()
	return c1
}

func newTestManagerWithNodes(nodes []*managedNode, activeName string) *Manager {
	for _, n := range nodes {
		n.health = newNodeHealth()
	}
	return &Manager{
		nodes:         nodes,
		activeName:    activeName,
		activeConns:   make(map[*trackedConn]struct{}),
		networkHealth: "unknown",
		autoOptsCh:    make(chan struct{}, 1),
		autoSelect: AutoSelectOptions{
			Enabled:         true,
			ProbeInterval:   30 * time.Second,
			ProbeTimeout:    500 * time.Millisecond,
			FailoverTimeout: 500 * time.Millisecond,
			ProbeTarget:     "www.gstatic.com:80",
		},
	}
}

func TestDialFailureSeamlessFailover(t *testing.T) {
	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "GCE-Hysteria2",
			outbound: &stubOutbound{
				name: "GCE-Hysteria2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					return nil, errors.New("quic handshake timeout")
				},
			},
		},
		{
			name: "bpb",
			outbound: &stubOutbound{
				name: "bpb",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\n\r\n"), nil
				},
			},
		},
	}, "GCE-Hysteria2")

	conn, err := m.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("DialContext failed despite healthy backup: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || !bytes.Contains(buf[:n], []byte("200 OK")) {
		t.Fatalf("Read = (%q, %v), want 200 OK", string(buf[:n]), err)
	}

	st := m.AutoSelectStatus()
	if st.FailoverCount != 1 {
		t.Fatalf("FailoverCount = %d, want 1", st.FailoverCount)
	}
}

func TestPostDialTLSFragmentedClientHelloReplayFailover(t *testing.T) {
	hello := buildTestTLSRecord(0x16, 120, 0xAA)
	serverHello := buildTestTLSRecord(0x16, 48, 0xBB)

	var bpbSawHello atomic.Bool
	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "GCE-Hysteria2",
			outbound: &stubOutbound{
				name: "GCE-Hysteria2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					// Simulates FastOpen: dial succeeds, but server drops/resets after ClientHello.
					c1, c2 := net.Pipe()
					go func() {
						buf := make([]byte, len(hello))
						_, _ = io.ReadFull(c2, buf)
						_ = c2.Close()
					}()
					return c1, nil
				},
			},
		},
		{
			name: "bpb",
			outbound: &stubOutbound{
				name: "bpb",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						buf := make([]byte, len(hello))
						if _, err := io.ReadFull(c2, buf); err != nil {
							return
						}
						if bytes.Equal(buf, hello) {
							bpbSawHello.Store(true)
						}
						_, _ = c2.Write(serverHello)
						ping := make([]byte, 4)
						if _, err := io.ReadFull(c2, ping); err == nil {
							_, _ = c2.Write([]byte("pong"))
						}
					}()
					return c1, nil
				},
			},
		},
	}, "GCE-Hysteria2")

	conn, err := m.DialContext(context.Background(), "tcp", "www.google.com:443")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	// Write fragmented Chrome-like post-quantum ClientHello across 3 writes.
	if _, err := conn.Write(hello[:3]); err != nil {
		t.Fatalf("Write frag 1: %v", err)
	}
	if _, err := conn.Write(hello[3:40]); err != nil {
		t.Fatalf("Write frag 2: %v", err)
	}
	if _, err := conn.Write(hello[40:]); err != nil {
		t.Fatalf("Write frag 3: %v", err)
	}

	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("Read ServerHello failed: %v", err)
	}
	if !bytes.Equal(got, serverHello) {
		t.Fatalf("ServerHello mismatch")
	}
	if !bpbSawHello.Load() {
		t.Fatalf("backup node did not receive full replayed ClientHello")
	}

	// Verify fast-path subsequent traffic works cleanly.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write ping: %v", err)
	}
	pong := make([]byte, 4)
	if _, err := io.ReadFull(conn, pong); err != nil || string(pong) != "pong" {
		t.Fatalf("Read pong = (%q, %v)", string(pong), err)
	}
	if st := m.AutoSelectStatus(); st.FailoverCount != 1 {
		t.Fatalf("FailoverCount = %d, want 1", st.FailoverCount)
	}
}

func TestServerSpeaksFirstPassthrough(t *testing.T) {
	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "n1",
			outbound: &stubOutbound{
				name: "n1",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						_, _ = c2.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
					}()
					return c1, nil
				},
			},
		},
		{
			name: "n2",
			outbound: &stubOutbound{
				name:     "n2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) { return nil, errors.New("unused") },
			},
		},
	}, "n1")

	conn, err := m.DialContext(context.Background(), "tcp", "git.example.com:22")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || !bytes.HasPrefix(buf[:n], []byte("SSH-2.0")) {
		t.Fatalf("server-speaks-first Read = (%q, %v)", string(buf[:n]), err)
	}
}

func TestCrossProxyAndGeminiCFIPFailover(t *testing.T) {
	cfProv := &stubCFProvider{
		curIP:     "104.16.0.10",
		geminiIPs: []string{"104.16.0.88", "104.16.0.99"},
	}

	var dialedIPs []string
	var mu sync.Mutex

	bpbNode := &managedNode{
		name: "bpb",
		outbound: &cfStubOutbound{
			name:        "bpb",
			dialAddr:    "104.16.0.10:443",
			cfOptimized: true,
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, errors.New("unexpected default dial without IP")
			},
			dialWithIPFn: func(_ context.Context, _, _, overrideIP string) (net.Conn, error) {
				mu.Lock()
				dialedIPs = append(dialedIPs, overrideIP)
				mu.Unlock()
				if overrideIP == "104.16.0.10" {
					return nil, errors.New("cf edge IP 104.16.0.10 blocked")
				}
				return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\nX-IP: " + overrideIP + "\r\n\r\n"), nil
			},
		},
	}
	hy2Node := &managedNode{
		name: "GCE-Hysteria2",
		outbound: &stubOutbound{
			name: "GCE-Hysteria2",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, errors.New("hy2 udp loss")
			},
		},
	}

	m := newTestManagerWithNodes([]*managedNode{bpbNode, hy2Node}, "bpb")
	m.SetCFIPProvider(cfProv)

	// Mark hy2Node as degraded so bpb tries Gemini backup IP 104.16.0.88 before degraded hy2.
	m.mu.Lock()
	hy2Node.health.recordFailure(time.Now())
	hy2Node.health.recordFailure(time.Now())
	m.mu.Unlock()

	conn, err := m.DialContext(context.Background(), "tcp", "gemini.google.com:80")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: gemini.google.com\r\n\r\n")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || !bytes.Contains(buf[:n], []byte("X-IP: 104.16.0.88")) {
		t.Fatalf("expected failover to Gemini-preferred CF IP 104.16.0.88, got (%q, %v)", string(buf[:n]), err)
	}

	cfProv.mu.Lock()
	failures := append([]string(nil), cfProv.failures...)
	successes := append([]string(nil), cfProv.successes...)
	cfProv.mu.Unlock()
	if len(failures) != 1 || failures[0] != "104.16.0.10" {
		t.Fatalf("CF failures = %v, want [104.16.0.10]", failures)
	}
	if len(successes) != 1 || successes[0] != "104.16.0.88" {
		t.Fatalf("CF successes = %v, want [104.16.0.88]", successes)
	}
	// Same-node CF IP failover must NOT mark bpb node itself as failed.
	if bpbNode.health.consecutiveFails != 0 {
		t.Fatalf("bpb consecutiveFails = %d, want 0", bpbNode.health.consecutiveFails)
	}
}

func TestUniversalFailureDoesNotBlacklistNodes(t *testing.T) {
	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "hy2",
			outbound: &stubOutbound{
				name: "hy2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					return nil, errors.New("target unreachable")
				},
			},
		},
		{
			name: "bpb",
			outbound: &stubOutbound{
				name: "bpb",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					return nil, errors.New("target unreachable")
				},
			},
		},
	}, "hy2")
	m.localNetCheck = func(context.Context) bool { return true }

	_, err := m.DialContext(context.Background(), "tcp", "dead-site.example:443")
	if err == nil {
		t.Fatalf("expected DialContext error when all proxies fail")
	}

	for _, n := range m.List() {
		if n.ConsecutiveFails != 0 || n.HealthState == "cooldown" {
			t.Fatalf("universal failure falsely penalized node %s: %+v", n.Name, n)
		}
	}
	if st := m.AutoSelectStatus(); st.FailoverCount != 0 {
		t.Fatalf("FailoverCount = %d, want 0 when all proxies fail", st.FailoverCount)
	}
}

func TestStabilityFirstScoringAndLocalOfflineRobustness(t *testing.T) {
	now := time.Now()
	var hy2Health, bpbHealth nodeHealth
	hy2Health = newNodeHealth()
	bpbHealth = newNodeHealth()

	// GCE-Hysteria2: fast 150ms, but 25% packet loss (5 fails out of 20)
	for i := 0; i < 20; i++ {
		if i%4 == 0 {
			hy2Health.recordFailure(now.Add(-time.Duration(20-i) * time.Second))
		} else {
			hy2Health.recordSuccess(150, now.Add(-time.Duration(20-i)*time.Second))
		}
	}
	// bpb: slower 380ms, but 100% stable (20/20)
	for i := 0; i < 20; i++ {
		bpbHealth.recordSuccess(380, now.Add(-time.Duration(20-i)*time.Second))
	}

	if bpbHealth.score <= hy2Health.score {
		t.Fatalf("expected 100%% stable bpb (%.1f) to outscore lossy hy2 (%.1f)", bpbHealth.score, hy2Health.score)
	}

	// Test local_offline protection during ProbeAllNodes
	var localOnline atomic.Bool
	var proxyOnline atomic.Bool
	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "hy2",
			outbound: &stubOutbound{
				name: "hy2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					if !proxyOnline.Load() {
						return nil, errors.New("network unreachable")
					}
					return newEchoHTTPPipeConn("HTTP/1.1 204 No Content\r\n\r\n"), nil
				},
			},
		},
		{
			name: "bpb",
			outbound: &stubOutbound{
				name: "bpb",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					if !proxyOnline.Load() {
						return nil, errors.New("network unreachable")
					}
					return newEchoHTTPPipeConn("HTTP/1.1 204 No Content\r\n\r\n"), nil
				},
			},
		},
	}, "bpb")
	m.localNetCheck = func(context.Context) bool { return localOnline.Load() }

	// 1. Local network is offline -> NetworkHealth = local_offline, no node penalties
	localOnline.Store(false)
	proxyOnline.Store(false)
	m.ProbeAllNodes(context.Background())
	if st := m.AutoSelectStatus(); st.NetworkHealth != "local_offline" {
		t.Fatalf("NetworkHealth = %q, want local_offline", st.NetworkHealth)
	}
	for _, n := range m.List() {
		if n.ConsecutiveFails != 0 {
			t.Fatalf("local_offline should not penalize node %s", n.Name)
		}
	}

	// 2. Local network online, all proxies down -> NetworkHealth = all_proxies_down
	localOnline.Store(true)
	m.ProbeAllNodes(context.Background())
	if st := m.AutoSelectStatus(); st.NetworkHealth != "all_proxies_down" {
		t.Fatalf("NetworkHealth = %q, want all_proxies_down", st.NetworkHealth)
	}

	// 3. Proxies come back -> recovers to ok cleanly
	proxyOnline.Store(true)
	m.ProbeAllNodes(context.Background())
	if st := m.AutoSelectStatus(); st.NetworkHealth != "ok" {
		t.Fatalf("NetworkHealth = %q, want ok after recovery", st.NetworkHealth)
	}
}

func TestAutoSelectDisabledAndLiveStreamPreservation(t *testing.T) {
	var bpbCalls atomic.Int32
	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "hy2",
			outbound: &stubOutbound{
				name: "hy2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					return nil, errors.New("hy2 down")
				},
			},
		},
		{
			name: "bpb",
			outbound: &stubOutbound{
				name: "bpb",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					bpbCalls.Add(1)
					return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\n\r\n"), nil
				},
			},
		},
	}, "hy2")

	// When disabled, DialContext must NOT failover to bpb.
	m.SetAutoSelectEnabled(false)
	if _, err := m.DialContext(context.Background(), "tcp", "example.com:80"); err == nil {
		t.Fatalf("expected error when autoSelect is disabled and active node fails")
	}
	if bpbCalls.Load() != 0 {
		t.Fatalf("bpb should not be called when autoSelect is disabled")
	}

	// When enabled, auto-switch calls CloseIdleConnections (not ResetActiveConnections), preserving live streams.
	m.SetAutoSelectEnabled(true)
	var idleClosed atomic.Int32
	m.RegisterConnResetter(func() {
		idleClosed.Add(1)
	})
	liveClient, liveServer := net.Pipe()
	defer liveClient.Close()
	defer liveServer.Close()
	tracked := m.trackConn(liveClient)
	defer tracked.Close()

	conn, err := m.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("DialContext with autoSelect enabled failed: %v", err)
	}
	_ = conn.Close()

	// Verify liveClient is still open (not force-killed by auto-switch)
	go func() {
		_, _ = liveServer.Write([]byte("ok"))
	}()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(tracked, buf); err != nil {
		t.Fatalf("live stream on previous node should be preserved during auto-switch: %v", err)
	}
}
