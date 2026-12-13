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

func TestHTTPSDelayedClientHelloDoesNotBypassFailover(t *testing.T) {
	hello := buildTestTLSRecord(0x16, 120, 0xAA)
	serverHello := buildTestTLSRecord(0x16, 48, 0xBB)

	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "GCE-Hysteria2",
			outbound: &stubOutbound{
				name: "GCE-Hysteria2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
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
						_, _ = c2.Write(serverHello)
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

	type readRes struct {
		data []byte
		err  error
	}
	readCh := make(chan readRes, 1)
	go func() {
		got := make([]byte, len(serverHello))
		_, err := io.ReadFull(conn, got)
		readCh <- readRes{data: got, err: err}
	}()

	// Exceed the old 150ms serverSpeaksFirstWait before sending ClientHello.
	time.Sleep(220 * time.Millisecond)
	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("Write hello failed: %v", err)
	}

	res := <-readCh
	if res.err != nil || !bytes.Equal(res.data, serverHello) {
		t.Fatalf("expected failover ServerHello despite delayed ClientHello, got err=%v", res.err)
	}
	if st := m.AutoSelectStatus(); st.FailoverCount != 1 {
		t.Fatalf("FailoverCount = %d, want 1", st.FailoverCount)
	}
}

func TestHedgedParallelFailoverOnStalledPrimary(t *testing.T) {
	hello := buildTestTLSRecord(0x16, 96, 0xCC)
	serverHello := buildTestTLSRecord(0x16, 48, 0xDD)

	m := newTestManagerWithNodes([]*managedNode{
		{
			name: "GCE-Hysteria2",
			outbound: &stubOutbound{
				name: "GCE-Hysteria2",
				dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						buf := make([]byte, len(hello))
						_, _ = io.ReadFull(c2, buf)
						time.Sleep(2 * time.Second)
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
						time.Sleep(20 * time.Millisecond)
						_, _ = c2.Write(serverHello)
					}()
					return c1, nil
				},
			},
		},
	}, "GCE-Hysteria2")
	m.autoSelect.FailoverTimeout = 1200 * time.Millisecond

	start := time.Now()
	conn, err := m.DialContext(context.Background(), "tcp", "www.google.com:443")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("Write hello failed: %v", err)
	}
	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("Read ServerHello failed: %v", err)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, serverHello) {
		t.Fatalf("ServerHello mismatch")
	}
	if elapsed >= 900*time.Millisecond {
		t.Fatalf("hedged failover took too long (%v), want < 900ms", elapsed)
	}
	if st := m.AutoSelectStatus(); st.FailoverCount != 1 {
		t.Fatalf("FailoverCount = %d, want 1", st.FailoverCount)
	}
}

type midStreamErrConn struct {
	net.Conn
	readErr error
}

func (c *midStreamErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && c.readErr != nil {
		return n, c.readErr
	}
	return n, err
}

func TestMidStreamFailureTriggersHealthPenaltyAndSwitch(t *testing.T) {
	hello := buildTestTLSRecord(0x16, 64, 0xEE)
	serverHello := buildTestTLSRecord(0x16, 32, 0xFF)

	hy2Node := &managedNode{
		name: "GCE-Hysteria2",
		outbound: &stubOutbound{
			name: "GCE-Hysteria2",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					buf := make([]byte, len(hello))
					if _, err := io.ReadFull(c2, buf); err != nil {
						_ = c2.Close()
						return
					}
					_, _ = c2.Write(serverHello)
					// Wait briefly, then drop mid-stream after handshake succeeds.
					req := make([]byte, 4)
					_, _ = io.ReadFull(c2, req)
					_ = c2.Close()
				}()
				return &midStreamErrConn{Conn: c1, readErr: errors.New("quic stream reset")}, nil
			},
		},
	}
	bpbNode := &managedNode{
		name: "bpb",
		outbound: &stubOutbound{
			name: "bpb",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\n\r\n"), nil
			},
		},
	}

	m := newTestManagerWithNodes([]*managedNode{hy2Node, bpbNode}, "GCE-Hysteria2")
	now := time.Now()
	m.mu.Lock()
	for i := 0; i < 3; i++ {
		hy2Node.health.recordSuccess(200, now.Add(-time.Duration(3-i)*time.Second))
		bpbNode.health.recordSuccess(350, now.Add(-time.Duration(3-i)*time.Second))
	}
	m.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		conn, err := m.DialContext(context.Background(), "tcp", "www.google.com:443")
		if err != nil {
			t.Fatalf("attempt %d DialContext failed: %v", attempt, err)
		}
		if _, err := conn.Write(hello); err != nil {
			t.Fatalf("attempt %d Write hello failed: %v", attempt, err)
		}
		got := make([]byte, len(serverHello))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("attempt %d Read ServerHello failed: %v", attempt, err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("attempt %d Write ping failed: %v", attempt, err)
		}
		resp := make([]byte, 16)
		if _, err := conn.Read(resp); err == nil {
			t.Fatalf("attempt %d expected mid-stream read error", attempt)
		}
		_ = conn.Close()
	}

	st := m.AutoSelectStatus()
	if st.ActiveNode != "bpb" {
		t.Fatalf("ActiveNode = %q, want bpb after mid-stream failures", st.ActiveNode)
	}
	if hy2Node.health.consecutiveFails < 1 {
		t.Fatalf("hy2 consecutiveFails = %d, want >= 1", hy2Node.health.consecutiveFails)
	}
}

func TestStableActiveNodeNotYankedForPingOnly(t *testing.T) {
	bpbNode := &managedNode{
		name:     "bpb",
		outbound: &stubOutbound{name: "bpb"},
	}
	hy2Node := &managedNode{
		name:     "GCE-Hysteria2",
		outbound: &stubOutbound{name: "GCE-Hysteria2"},
	}
	m := newTestManagerWithNodes([]*managedNode{bpbNode, hy2Node}, "bpb")

	now := time.Now()
	m.mu.Lock()
	for i := 0; i < 5; i++ {
		bpbNode.health.recordSuccess(750, now.Add(-time.Duration(5-i)*time.Second))
		hy2Node.health.recordSuccess(200, now.Add(-time.Duration(5-i)*time.Second))
	}
	changed, oldName, newName := m.evaluateAutoSwitchLocked("probe", now)
	active := m.activeName
	m.mu.Unlock()

	if changed {
		t.Fatalf("expected stable active node bpb not to switch solely for ping (%s -> %s)", oldName, newName)
	}
	if active != "bpb" {
		t.Fatalf("activeName = %q, want bpb", active)
	}
}

func TestBenignQUICErrorCodeZeroIgnored(t *testing.T) {
	hello := buildTestTLSRecord(0x16, 64, 0x11)
	serverHello := buildTestTLSRecord(0x16, 32, 0x22)

	hy2Node := &managedNode{
		name: "GCE-Hysteria2",
		outbound: &stubOutbound{
			name: "GCE-Hysteria2",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					buf := make([]byte, len(hello))
					if _, err := io.ReadFull(c2, buf); err != nil {
						_ = c2.Close()
						return
					}
					_, _ = c2.Write(serverHello)
					req := make([]byte, 4)
					_, _ = io.ReadFull(c2, req)
					_ = c2.Close()
				}()
				return &midStreamErrConn{Conn: c1, readErr: errors.New("stream 12 canceled by remote with error code 0")}, nil
			},
		},
	}
	bpbNode := &managedNode{
		name:     "bpb",
		outbound: &stubOutbound{name: "bpb"},
	}

	m := newTestManagerWithNodes([]*managedNode{hy2Node, bpbNode}, "GCE-Hysteria2")
	now := time.Now()
	m.mu.Lock()
	for i := 0; i < 3; i++ {
		hy2Node.health.recordSuccess(200, now.Add(-time.Duration(3-i)*time.Second))
		bpbNode.health.recordSuccess(400, now.Add(-time.Duration(3-i)*time.Second))
	}
	m.mu.Unlock()

	for attempt := 0; attempt < 3; attempt++ {
		conn, err := m.DialContext(context.Background(), "tcp", "www.google.com:443")
		if err != nil {
			t.Fatalf("attempt %d DialContext failed: %v", attempt, err)
		}
		if _, err := conn.Write(hello); err != nil {
			t.Fatalf("attempt %d Write hello failed: %v", attempt, err)
		}
		got := make([]byte, len(serverHello))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("attempt %d Read ServerHello failed: %v", attempt, err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("attempt %d Write ping failed: %v", attempt, err)
		}
		resp := make([]byte, 16)
		if _, err := conn.Read(resp); err == nil {
			t.Fatalf("attempt %d expected close error", attempt)
		}
		_ = conn.Close()
	}

	st := m.AutoSelectStatus()
	if st.ActiveNode != "GCE-Hysteria2" {
		t.Fatalf("ActiveNode = %q, want GCE-Hysteria2 (benign error code 0 should not trigger switch)", st.ActiveNode)
	}
	if hy2Node.health.consecutiveFails != 0 {
		t.Fatalf("hy2 consecutiveFails = %d, want 0", hy2Node.health.consecutiveFails)
	}
}

func TestAdaptiveHedgeDelayForHigherLatencyHealthyNode(t *testing.T) {
	bpbNode := &managedNode{
		name:     "bpb",
		outbound: &stubOutbound{name: "bpb"},
	}
	m := newTestManagerWithNodes([]*managedNode{bpbNode}, "bpb")
	now := time.Now()
	m.mu.Lock()
	bpbNode.health.recordSuccess(1100, now.Add(-2*time.Second))
	bpbNode.health.recordSuccess(1700, now.Add(-1*time.Second))
	m.mu.Unlock()

	fc := newFailoverConn(m, nil, dialCandidate{node: bpbNode}, nil, nil, "www.google.com:443", 3500*time.Millisecond)
	delay := fc.computeHedgeDelay()
	if delay <= 1200*time.Millisecond || delay > 2200*time.Millisecond {
		t.Fatalf("adaptive healthy hedge delay = %v, want in (1200ms, 2200ms]", delay)
	}

	m.mu.Lock()
	bpbNode.health.recordFailure(now)
	m.mu.Unlock()

	degradedDelay := fc.computeHedgeDelay()
	if degradedDelay > 600*time.Millisecond {
		t.Fatalf("degraded hedge delay = %v, want <= 600ms", degradedDelay)
	}
}

func TestHedgeWinOnSlowHealthyPrimaryDoesNotPenalizeOrPingPong(t *testing.T) {
	hello := buildTestTLSRecord(0x16, 96, 0x33)
	serverHello := buildTestTLSRecord(0x16, 48, 0x44)

	bpbNode := &managedNode{
		name: "bpb",
		outbound: &stubOutbound{
			name: "bpb",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					buf := make([]byte, len(hello))
					_, _ = io.ReadFull(c2, buf)
					time.Sleep(2 * time.Second)
				}()
				return c1, nil
			},
		},
	}
	hy2Node := &managedNode{
		name: "GCE-Hysteria2",
		outbound: &stubOutbound{
			name: "GCE-Hysteria2",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					buf := make([]byte, len(hello))
					if _, err := io.ReadFull(c2, buf); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
					_, _ = c2.Write(serverHello)
				}()
				return c1, nil
			},
		},
	}

	m := newTestManagerWithNodes([]*managedNode{bpbNode, hy2Node}, "bpb")
	now := time.Now()
	m.mu.Lock()
	for i := 0; i < 3; i++ {
		bpbNode.health.recordSuccess(700, now.Add(-time.Duration(3-i)*time.Second))
		hy2Node.health.recordSuccess(200, now.Add(-time.Duration(3-i)*time.Second))
	}
	m.mu.Unlock()
	m.autoSelect.FailoverTimeout = 1000 * time.Millisecond

	conn, err := m.DialContext(context.Background(), "tcp", "www.google.com:443")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("Write hello failed: %v", err)
	}
	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("Read ServerHello failed: %v", err)
	}
	if !bytes.Equal(got, serverHello) {
		t.Fatalf("ServerHello mismatch")
	}

	st := m.AutoSelectStatus()
	if st.FailoverCount != 1 {
		t.Fatalf("FailoverCount = %d, want 1", st.FailoverCount)
	}
	if bpbNode.health.consecutiveFails != 0 {
		t.Fatalf("slow healthy primary bpb consecutiveFails = %d, want 0", bpbNode.health.consecutiveFails)
	}
	if st.ActiveNode != "bpb" {
		t.Fatalf("ActiveNode = %q, want bpb (hedge win on slow primary must not ping-pong)", st.ActiveNode)
	}
}

func TestPassiveTelemetryThrottlingProtectsWindowAndWeight(t *testing.T) {
	now := time.Now()
	h := newNodeHealth()

	// Seed 10 active probe samples: 2 failures + 8 successes.
	for i := 0; i < 10; i++ {
		ts := now.Add(-time.Duration(20-i) * time.Second)
		if i < 2 {
			h.recordFailure(ts)
		} else {
			h.recordSuccess(200, ts)
		}
	}
	if len(h.samples) != 10 {
		t.Fatalf("seed samples = %d, want 10", len(h.samples))
	}

	// Simulate a burst of 30 concurrent browser requests within 300ms.
	accepted := 0
	for i := 0; i < 30; i++ {
		if h.recordPassiveSuccess(120, now.Add(time.Duration(i)*10*time.Millisecond)) {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("passive samples accepted in burst = %d, want 1", accepted)
	}
	if len(h.samples) != 11 {
		t.Fatalf("samples after burst = %d, want 11 (must not flush 20-sample window)", len(h.samples))
	}
	if h.samples[len(h.samples)-1].weight != passiveSampleWeight {
		t.Fatalf("passive sample weight = %v, want %v", h.samples[len(h.samples)-1].weight, passiveSampleWeight)
	}
	if h.successRate >= 0.90 {
		t.Fatalf("single passive sample should not wash out prior failures, successRate=%.3f", h.successRate)
	}

	// After passiveSampleMinInterval elapses, the next passive sample is accepted.
	if !h.recordPassiveSuccess(150, now.Add(passiveSampleMinInterval+100*time.Millisecond)) {
		t.Fatalf("expected passive sample after throttle interval to be accepted")
	}
	if len(h.samples) != 12 {
		t.Fatalf("samples after interval = %d, want 12", len(h.samples))
	}

	// End-to-end failoverConn primary-success burst should also be throttled to 1 sample.
	n1 := &managedNode{
		name: "n1",
		outbound: &stubOutbound{
			name: "n1",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\n\r\n"), nil
			},
		},
	}
	n2 := &managedNode{
		name: "n2",
		outbound: &stubOutbound{
			name: "n2",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\n\r\n"), nil
			},
		},
	}
	m := newTestManagerWithNodes([]*managedNode{n1, n2}, "n1")

	for i := 0; i < 8; i++ {
		conn, err := m.DialContext(context.Background(), "tcp", "example.com:80")
		if err != nil {
			t.Fatalf("burst DialContext %d failed: %v", i, err)
		}
		if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
			t.Fatalf("burst Write %d failed: %v", i, err)
		}
		buf := make([]byte, 32)
		if _, err := conn.Read(buf); err != nil {
			t.Fatalf("burst Read %d failed: %v", i, err)
		}
		_ = conn.Close()
	}

	m.mu.RLock()
	gotSamples := len(n1.health.samples)
	m.mu.RUnlock()
	if gotSamples != 1 {
		t.Fatalf("failoverConn burst recorded %d samples on n1, want 1", gotSamples)
	}
}

func TestPassiveTelemetrySingleNodeSuccessAndNoFalsePenalty(t *testing.T) {
	var shouldFail atomic.Bool
	node := &managedNode{
		name: "solo",
		outbound: &stubOutbound{
			name: "solo",
			dialFunc: func(_ context.Context, _, _ string) (net.Conn, error) {
				if shouldFail.Load() {
					return nil, errors.New("target site unreachable")
				}
				return newEchoHTTPPipeConn("HTTP/1.1 200 OK\r\n\r\n"), nil
			},
		},
	}
	m := newTestManagerWithNodes([]*managedNode{node}, "solo")
	m.autoSelect.Enabled = false

	// 5 rapid successful dials on single-node path -> throttled to 1 passive sample.
	for i := 0; i < 5; i++ {
		conn, err := m.DialContext(context.Background(), "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext %d failed: %v", i, err)
		}
		_ = conn.Close()
	}

	m.mu.RLock()
	samplesAfterOK := len(node.health.samples)
	hasSamples := node.health.hasSamples
	m.mu.RUnlock()
	if !hasSamples || samplesAfterOK != 1 {
		t.Fatalf("single-node passive telemetry = (has=%v, samples=%d), want (true, 1)", hasSamples, samplesAfterOK)
	}

	// Subsequent target-site dial failures must NOT penalize the node or trigger cooldown.
	shouldFail.Store(true)
	for i := 0; i < 3; i++ {
		if _, err := m.DialContext(context.Background(), "tcp", "dead-site.example:443"); err == nil {
			t.Fatalf("expected error on attempt %d", i)
		}
	}

	m.mu.RLock()
	fails := node.health.consecutiveFails
	state := node.health.healthState
	samplesAfterFail := len(node.health.samples)
	m.mu.RUnlock()
	if fails != 0 || state == "cooldown" || samplesAfterFail != 1 {
		t.Fatalf("single-node dial failure falsely penalized node: fails=%d state=%q samples=%d", fails, state, samplesAfterFail)
	}
}
