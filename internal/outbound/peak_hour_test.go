package outbound

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type mockCFProvider struct {
	cur     string
	backups []string
}

func (p *mockCFProvider) CurrentIP() string { return p.cur }
func (p *mockCFProvider) GeminiPreferredIPs(excludeIP string, limit int) []string {
	var out []string
	for _, ip := range p.backups {
		if ip != excludeIP {
			out = append(out, ip)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}
func (p *mockCFProvider) ReportSuccess(string) {}
func (p *mockCFProvider) ReportFailure(string) {}

type slowEchoOutbound struct {
	name      string
	proto     string
	cfOpt     bool
	delay     time.Duration
	dialCount atomic.Int32
}

func (o *slowEchoOutbound) Name() string     { return o.name }
func (o *slowEchoOutbound) Protocol() string { return o.proto }
func (o *slowEchoOutbound) Address() string  { return "example.com:443" }
func (o *slowEchoOutbound) RawURI() string   { return o.proto + "://example.com:443#" + o.name }
func (o *slowEchoOutbound) Close() error     { return nil }
func (o *slowEchoOutbound) DialInfo() (string, bool) {
	return "104.21.236.6:443", o.cfOpt
}
func (o *slowEchoOutbound) DialContextWithIP(ctx context.Context, network, address, overrideIP string) (net.Conn, error) {
	return o.DialContext(ctx, network, address)
}
func (o *slowEchoOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o.dialCount.Add(1)
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		n, err := c2.Read(buf)
		if err != nil || n == 0 {
			return
		}
		time.Sleep(o.delay)
		_, _ = c2.Write([]byte("OK"))
	}()
	return c1, nil
}

func TestPeakHourSameNodeHealthySuppressesHedgeStorm(t *testing.T) {
	cfOb := &slowEchoOutbound{name: "BPB", proto: "vless", cfOpt: true, delay: 450 * time.Millisecond}
	mgr := &Manager{
		nodes: []*managedNode{
			{name: "BPB", outbound: cfOb, health: newNodeHealth()},
		},
		activeName:    "BPB",
		activeConns:   make(map[*trackedConn]struct{}),
		networkHealth: "ok",
		autoOptsCh:    make(chan struct{}, 1),
		cfProvider: &mockCFProvider{
			cur:     "104.21.236.6",
			backups: []string{"103.31.4.148", "188.114.97.251"},
		},
		autoSelect: AutoSelectOptions{
			Enabled:         true,
			FailoverTimeout: 800 * time.Millisecond,
		},
	}
	now := time.Now()
	mgr.nodes[0].health.recordSuccess(300, now)

	conn, err := mgr.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	resp := make([]byte, 8)
	n, err := conn.Read(resp)
	if err != nil || string(resp[:n]) != "OK" {
		t.Fatalf("Read got %q, err=%v", string(resp[:n]), err)
	}

	if got := cfOb.dialCount.Load(); got != 1 {
		t.Fatalf("expected 1 dial without same-node healthy hedge storm, got %d", got)
	}
	if fc := mgr.failoverCount.Load(); fc != 0 {
		t.Fatalf("expected failoverCount=0 when same-node healthy request succeeds, got %d", fc)
	}
}

func TestPeakHourCongestedActivePromotesFastBackupCandidate(t *testing.T) {
	cfOb := &slowEchoOutbound{name: "BPB", proto: "vless", cfOpt: true, delay: 1200 * time.Millisecond}
	hyOb := &slowEchoOutbound{name: "GCE-Hy2", proto: "hysteria2", cfOpt: false, delay: 350 * time.Millisecond}

	mgr := &Manager{
		nodes: []*managedNode{
			{name: "BPB", outbound: cfOb, health: newNodeHealth()},
			{name: "GCE-Hy2", outbound: hyOb, health: newNodeHealth()},
		},
		activeName:    "BPB",
		activeConns:   make(map[*trackedConn]struct{}),
		networkHealth: "ok",
		autoOptsCh:    make(chan struct{}, 1),
		cfProvider: &mockCFProvider{
			cur:     "104.21.236.6",
			backups: []string{"103.31.4.148", "188.114.97.251"},
		},
		autoSelect: AutoSelectOptions{
			Enabled:         true,
			FailoverTimeout: 2500 * time.Millisecond,
		},
	}

	now := time.Now()
	mgr.nodes[0].health.recordSuccess(1189, now)
	mgr.nodes[1].health.recordSuccess(368, now.Add(-3*time.Second))
	mgr.nodes[1].health.recordFailure(now.Add(-2 * time.Second))
	mgr.nodes[1].health.recordSuccess(368, now.Add(-1*time.Second))
	mgr.nodes[1].health.recordSuccess(368, now)

	cands := mgr.buildDialCandidatesLocked(now)
	if len(cands) < 2 {
		t.Fatalf("expected at least 2 candidates, got %d", len(cands))
	}
	if cands[0].node.name != "BPB" || cands[1].node.name != "GCE-Hy2" {
		t.Fatalf("expected GCE-Hy2 as immediate #1 backup behind congested BPB, got [0]=%s [1]=%s", cands[0].node.name, cands[1].node.name)
	}
}
