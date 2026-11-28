package outbound

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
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

	m := &Manager{
		nodes: []*managedNode{
			{
				name: "test-node",
				outbound: &stubOutbound{
					name: "test-node",
					dialFunc: func(_ context.Context, _, address string) (net.Conn, error) {
						seenTarget.Store(address)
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
		t.Fatalf("TestLatency default failed: %v", err)
	}
	if ms < 1 {
		t.Fatalf("ms = %d, want >= 1", ms)
	}
	if tgt, _ := seenTarget.Load().(string); tgt != "www.gstatic.com:80" {
		t.Fatalf("default target = %q, want www.gstatic.com:80", tgt)
	}
	if rq, _ := seenReq.Load().(string); !strings.Contains(rq, "Host=www.gstatic.com") {
		t.Fatalf("request = %q, expected Host=www.gstatic.com", rq)
	}

	_, err = m.TestLatency(context.Background(), "test-node", "example.org:80")
	if err != nil {
		t.Fatalf("TestLatency custom failed: %v", err)
	}
	if rq, _ := seenReq.Load().(string); !strings.Contains(rq, "Host=example.org") {
		t.Fatalf("custom request = %q, expected Host=example.org", rq)
	}
}
