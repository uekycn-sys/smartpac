package hysteria2

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
)

func TestParseURI_WithMPort(t *testing.T) {
	uri := "hysteria2://TestPassword123@hy2.example.com:443?mport=20000-50000&sni=hy2.example.com#Hy2-Test"
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if cfg.Name != "Hy2-Test" {
		t.Errorf("Name = %q, want Hy2-Test", cfg.Name)
	}
	if cfg.Auth != "TestPassword123" {
		t.Errorf("Auth = %q, want TestPassword123", cfg.Auth)
	}
	if cfg.ServerHost != "hy2.example.com" || cfg.ServerPort != "443" {
		t.Errorf("Server = %s:%s, want hy2.example.com:443", cfg.ServerHost, cfg.ServerPort)
	}
	if cfg.MPort != "20000-50000" {
		t.Errorf("MPort = %q, want 20000-50000", cfg.MPort)
	}
	if cfg.SNI != "hy2.example.com" {
		t.Errorf("SNI = %q, want hy2.example.com", cfg.SNI)
	}
	if cfg.HopInterval != 30*time.Second {
		t.Errorf("HopInterval = %v, want 30s", cfg.HopInterval)
	}
}

func TestParseURI_Hy2SchemeUserPassObfsPin(t *testing.T) {
	pinHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	uri := "hy2://alice:s3cr3t@198.51.100.20:8443?sni=edge.example.com&insecure=1&obfs=salamander&obfs-password=my-obfs-key&pinSHA256=" + pinHex + "&hopInterval=15s#MyHy2"
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if cfg.Auth != "alice:s3cr3t" {
		t.Errorf("Auth = %q, want alice:s3cr3t", cfg.Auth)
	}
	if !cfg.Insecure {
		t.Errorf("Insecure = false, want true")
	}
	if cfg.Obfs != "salamander" || cfg.ObfsPassword != "my-obfs-key" {
		t.Errorf("Obfs = %s / %s", cfg.Obfs, cfg.ObfsPassword)
	}
	if len(cfg.PinSHA256) != 32 {
		t.Errorf("PinSHA256 len = %d, want 32", len(cfg.PinSHA256))
	}
	if cfg.HopInterval != 15*time.Second {
		t.Errorf("HopInterval = %v, want 15s", cfg.HopInterval)
	}

	// Verify udphop address resolution and lazy New() construction work cleanly
	if _, err := udphop.ResolveUDPHopAddr("127.0.0.1:20000-50000"); err != nil {
		t.Fatalf("ResolveUDPHopAddr failed: %v", err)
	}
	ob, err := New("hysteria2://TestPassword123@127.0.0.1:443?mport=20000-50000&sni=hy2.example.com#LocalTest")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer ob.Close()
	if ob.Protocol() != "hysteria2" {
		t.Errorf("Protocol = %q, want hysteria2", ob.Protocol())
	}
}

type fakeHyClient struct {
	tcpFn   func(addr string) (net.Conn, error)
	udpFn   func() (client.HyUDPConn, error)
	closed  atomic.Bool
	closes  atomic.Int32
	closeCh chan struct{}
}

func newFakeHyClient(tcpFn func(addr string) (net.Conn, error)) *fakeHyClient {
	return &fakeHyClient{tcpFn: tcpFn, closeCh: make(chan struct{})}
}

func (f *fakeHyClient) TCP(addr string) (net.Conn, error) {
	return f.tcpFn(addr)
}

func (f *fakeHyClient) UDP() (client.HyUDPConn, error) {
	if f.udpFn != nil {
		return f.udpFn()
	}
	return nil, errors.New("unsupported")
}

func (f *fakeHyClient) Close() error {
	f.closes.Add(1)
	if f.closed.CompareAndSwap(false, true) {
		close(f.closeCh)
	}
	return nil
}

func TestDialContext_CoalescesReconnectAndHonorsTimeout(t *testing.T) {
	releaseConnect := make(chan struct{})
	var connectCalls atomic.Int32
	fc := newFakeHyClient(func(addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})

	ob := &Outbound{
		cfg: &Config{Name: "test"},
		newClient: func() (client.Client, error) {
			connectCalls.Add(1)
			<-releaseConnect
			return fc, nil
		},
	}
	defer ob.Close()

	// Launch 5 callers with short timeouts while newClient is blocked.
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			_, errs[idx] = ob.DialContext(ctx, "tcp", "example.com:443")
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller %d err = %v, want context.DeadlineExceeded", i, err)
		}
	}
	if got := connectCalls.Load(); got != 1 {
		t.Fatalf("connectCalls = %d, want 1 (coalesced singleflight)", got)
	}

	// Unblock connect; subsequent DialContext should reuse the established client without reconnecting.
	close(releaseConnect)
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		conn, err := ob.DialContext(ctx, "tcp", "example.com:443")
		cancel()
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected reused connection after connect completed, got %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := connectCalls.Load(); got != 1 {
		t.Fatalf("connectCalls after reuse = %d, want 1", got)
	}
}

func TestDialContext_ClosedErrorClosesOldClientAndRetries(t *testing.T) {
	var connectCalls atomic.Int32
	first := newFakeHyClient(func(addr string) (net.Conn, error) {
		return nil, coreErrs.ClosedError{Err: errors.New("idle timeout")}
	})
	second := newFakeHyClient(func(addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})

	ob := &Outbound{
		cfg:    &Config{Name: "test"},
		client: first,
		newClient: func() (client.Client, error) {
			connectCalls.Add(1)
			return second, nil
		},
	}
	defer ob.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := ob.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("expected transparent retry after ClosedError, got %v", err)
	}
	_ = conn.Close()

	select {
	case <-first.closeCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected invalidated old client to be closed")
	}
	if got := first.closes.Load(); got != 1 {
		t.Fatalf("first.closes = %d, want 1", got)
	}
	if got := connectCalls.Load(); got != 1 {
		t.Fatalf("connectCalls = %d, want 1", got)
	}
}

func TestClose_ClosesLateConnectedClient(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	lateClient := newFakeHyClient(func(addr string) (net.Conn, error) {
		return nil, errors.New("unused")
	})

	ob := &Outbound{
		cfg: &Config{Name: "test"},
		newClient: func() (client.Client, error) {
			close(entered)
			<-release
			return lateClient, nil
		},
	}

	dialDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := ob.DialContext(ctx, "tcp", "example.com:443")
		dialDone <- err
	}()

	<-entered
	if err := ob.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	close(release)

	err := <-dialDone
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("DialContext err = %v, want net.ErrClosed", err)
	}
	select {
	case <-lateClient.closeCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected late client created after Close() to be closed")
	}
}

func TestParseURI_BandwidthAndFastOpen(t *testing.T) {
	cfg, err := ParseURI("hysteria2://pass@127.0.0.1:443?upmbps=30&downmbps=150#Hy2-Brutal")
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if !cfg.FastOpen {
		t.Errorf("FastOpen = false, want true by default")
	}
	if cfg.UpBps != 30_000_000/8 {
		t.Errorf("UpBps = %d, want %d", cfg.UpBps, 30_000_000/8)
	}
	if cfg.DownBps != 150_000_000/8 {
		t.Errorf("DownBps = %d, want %d", cfg.DownBps, 150_000_000/8)
	}

	cCfg, err := buildClientConfig(cfg)
	if err != nil {
		t.Fatalf("buildClientConfig failed: %v", err)
	}
	if !cCfg.FastOpen {
		t.Errorf("client.Config.FastOpen = false, want true")
	}
	if cCfg.BandwidthConfig.MaxTx != cfg.UpBps || cCfg.BandwidthConfig.MaxRx != cfg.DownBps {
		t.Errorf("BandwidthConfig = %+v, want MaxTx=%d MaxRx=%d", cCfg.BandwidthConfig, cfg.UpBps, cfg.DownBps)
	}

	cfg2, err := ParseURI("hy2://pass@127.0.0.1:443?up=50mbps&down=1gbps&fastopen=0#Hy2-Units")
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if cfg2.FastOpen {
		t.Errorf("FastOpen = true, want false when fastopen=0")
	}
	if cfg2.UpBps != 50_000_000/8 {
		t.Errorf("UpBps = %d, want %d", cfg2.UpBps, 50_000_000/8)
	}
	if cfg2.DownBps != 1_000_000_000/8 {
		t.Errorf("DownBps = %d, want %d", cfg2.DownBps, 1_000_000_000/8)
	}
}

type fakeHyUDPConn struct {
	mu      sync.Mutex
	sent    []struct {
		data []byte
		addr string
	}
	recvCh  chan struct {
		data []byte
		addr string
		err  error
	}
	closed  atomic.Bool
	closeCh chan struct{}
}

func newFakeHyUDPConn() *fakeHyUDPConn {
	return &fakeHyUDPConn{
		recvCh: make(chan struct {
			data []byte
			addr string
			err  error
		}, 4),
		closeCh: make(chan struct{}),
	}
}

func (u *fakeHyUDPConn) Receive() ([]byte, string, error) {
	pkt, ok := <-u.recvCh
	if !ok {
		return nil, "", net.ErrClosed
	}
	return pkt.data, pkt.addr, pkt.err
}

func (u *fakeHyUDPConn) Send(b []byte, addr string) error {
	if u.closed.Load() {
		return net.ErrClosed
	}
	cp := append([]byte(nil), b...)
	u.mu.Lock()
	u.sent = append(u.sent, struct {
		data []byte
		addr string
	}{data: cp, addr: addr})
	u.mu.Unlock()
	return nil
}

func (u *fakeHyUDPConn) Close() error {
	if u.closed.CompareAndSwap(false, true) {
		close(u.closeCh)
		close(u.recvCh)
	}
	return nil
}

func TestDialPacket_SendReceiveAndRetryOnClosedError(t *testing.T) {
	var connectCalls atomic.Int32
	udpConn := newFakeHyUDPConn()

	first := newFakeHyClient(nil)
	first.udpFn = func() (client.HyUDPConn, error) {
		return nil, coreErrs.ClosedError{Err: errors.New("quic idle closed")}
	}
	second := newFakeHyClient(nil)
	second.udpFn = func() (client.HyUDPConn, error) {
		return udpConn, nil
	}

	ob := &Outbound{
		cfg:    &Config{Name: "hy2-udp"},
		client: first,
		newClient: func() (client.Client, error) {
			connectCalls.Add(1)
			return second, nil
		},
	}
	defer ob.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	pc, err := ob.DialPacket(ctx)
	if err != nil {
		t.Fatalf("DialPacket retry failed: %v", err)
	}
	defer pc.Close()

	select {
	case <-first.closeCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected stale client to be closed")
	}
	if connectCalls.Load() != 1 {
		t.Fatalf("connectCalls = %d, want 1", connectCalls.Load())
	}

	if n, err := pc.WriteTo([]byte("hello-hy2"), "8.8.8.8:53"); err != nil || n != len("hello-hy2") {
		t.Fatalf("WriteTo = (%d, %v), want (%d, nil)", n, err, len("hello-hy2"))
	}

	// Push both IPv4 and domain source addresses to verify ReadFrom address handling.
	udpConn.recvCh <- struct {
		data []byte
		addr string
		err  error
	}{data: []byte("reply-ip"), addr: "8.8.8.8:53"}
	udpConn.recvCh <- struct {
		data []byte
		addr string
		err  error
	}{data: []byte("reply-dom"), addr: "dns.google:53"}

	buf := make([]byte, 64)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "reply-ip" {
		t.Fatalf("ReadFrom IP = (%q, %v), want reply-ip", string(buf[:n]), err)
	}
	if _, ok := addr.(*net.UDPAddr); !ok || addr.String() != "8.8.8.8:53" {
		t.Fatalf("expected *net.UDPAddr 8.8.8.8:53, got %T %v", addr, addr)
	}

	n, addr, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "reply-dom" {
		t.Fatalf("ReadFrom domain = (%q, %v), want reply-dom", string(buf[:n]), err)
	}
	if addr.Network() != "udp" || addr.String() != "dns.google:53" {
		t.Fatalf("expected udp addr dns.google:53, got %s %s", addr.Network(), addr.String())
	}
}
