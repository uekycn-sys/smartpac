package smartpac

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/uekycn-sys/smartpac/internal/config"
	"github.com/uekycn-sys/smartpac/internal/outbound"
)

type mockUDPEchoOutbound struct {
	name   string
	mu     sync.Mutex
	sentTo []string
}

func (m *mockUDPEchoOutbound) Name() string     { return m.name }
func (m *mockUDPEchoOutbound) Protocol() string { return "mockudp" }
func (m *mockUDPEchoOutbound) Address() string  { return "127.0.0.1:9999" }
func (m *mockUDPEchoOutbound) RawURI() string   { return "mockudp://127.0.0.1:9999#" + m.name }
func (m *mockUDPEchoOutbound) Close() error     { return nil }
func (m *mockUDPEchoOutbound) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (m *mockUDPEchoOutbound) DialPacket(_ context.Context) (outbound.PacketConn, error) {
	return &mockUpstreamPacketConn{
		parent: m,
		ch:     make(chan smartPacketMsg, 4),
		done:   make(chan struct{}),
	}, nil
}

type mockUpstreamPacketConn struct {
	parent *mockUDPEchoOutbound
	ch     chan smartPacketMsg
	done   chan struct{}
	once   sync.Once
}

func (p *mockUpstreamPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case msg := <-p.ch:
		return copy(b, msg.data), msg.addr, nil
	case <-p.done:
		return 0, nil, net.ErrClosed
	}
}

func (p *mockUpstreamPacketConn) WriteTo(b []byte, addr string) (int, error) {
	p.parent.mu.Lock()
	p.parent.sentTo = append(p.parent.sentTo, addr)
	p.parent.mu.Unlock()
	reply := append([]byte("upstream:"), b...)
	select {
	case p.ch <- smartPacketMsg{data: reply, addr: &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}}:
	case <-p.done:
		return 0, net.ErrClosed
	}
	return len(b), nil
}

func (p *mockUpstreamPacketConn) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

func TestSmartPAC_DialPacketRouting_DirectVsUpstream(t *testing.T) {
	mockOb := &mockUDPEchoOutbound{name: "mock-hy2"}
	outbound.Register("mockudp", func(_ string) (outbound.Outbound, error) {
		return mockOb, nil
	})

	mgr, err := outbound.NewManager([]string{"mockudp://127.0.0.1:9999#mock-hy2"}, "mock-hy2")
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer mgr.Close()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.ProxyListen = "127.0.0.1:0"
	cfg.PACFile = filepath.Join(dir, "proxy.pac.txt")
	cfg.DataFile = filepath.Join(dir, ".smart-pac-data.json")

	svc := NewService(cfg, mgr)
	defer svc.Close()

	// Start local UDP echo for DIRECT route verification (127.0.0.1 -> LOCAL -> DIRECT).
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, raddr, rerr := echoConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(append([]byte("direct:"), buf[:n]...), raddr)
		}
	}()

	pc, err := svc.DialPacketRouting(context.Background())
	if err != nil {
		t.Fatalf("DialPacketRouting failed: %v", err)
	}
	defer pc.Close()

	// 1. Local IP routes DIRECT
	if _, err := pc.WriteTo([]byte("lan"), echoConn.LocalAddr().String()); err != nil {
		t.Fatalf("WriteTo local failed: %v", err)
	}
	buf := make([]byte, 128)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "direct:lan" {
		t.Fatalf("local reply = (%q, %v), want direct:lan", string(buf[:n]), err)
	}

	// 2. Public IP routes UPSTREAM (ClassifyHost -> PUBLIC_IP -> UPSTREAM)
	if _, err := pc.WriteTo([]byte("dns"), "8.8.8.8:53"); err != nil {
		t.Fatalf("WriteTo public IP failed: %v", err)
	}
	done := make(chan string, 1)
	go func() {
		rn, _, rerr := pc.ReadFrom(buf)
		if rerr == nil {
			done <- string(buf[:rn])
		}
	}()
	select {
	case got := <-done:
		if got != "upstream:dns" {
			t.Fatalf("public IP reply = %q, want upstream:dns", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream UDP reply")
	}

	mockOb.mu.Lock()
	sentCount := len(mockOb.sentTo)
	mockOb.mu.Unlock()
	if sentCount != 1 {
		t.Fatalf("expected 1 packet routed upstream, got %d", sentCount)
	}
}
