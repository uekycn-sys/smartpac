package mixed

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/socks5"
)

// Server listens on a single TCP port and automatically dispatches SOCKS5 (0x05)
// and HTTP/HTTPS CONNECT traffic to the appropriate handler.
type Server struct {
	addr         string
	dialFn       inbound.DialFunc
	packetDialFn inbound.PacketDialFunc
	socksAuth    *socks5.Auth
	httpHandler  http.Handler
	httpCloser   func()

	mu       sync.Mutex
	closed   bool
	listener net.Listener
	httpLn   *chanListener
	httpSrv  *http.Server
}

// New creates a mixed SOCKS5 + HTTP/HTTPS CONNECT proxy server.
// If customHTTPHandler is nil, a standard httpproxy.Handler is created automatically.
func New(listenAddr string, dialFn inbound.DialFunc, username, password string, customHTTPHandler http.Handler) *Server {
	var socksAuth *socks5.Auth
	var httpAuth *httpproxy.Auth
	if username != "" || password != "" {
		socksAuth = &socks5.Auth{Username: username, Password: password}
		httpAuth = &httpproxy.Auth{Username: username, Password: password}
	}

	var closer func()
	if customHTTPHandler == nil {
		h := httpproxy.NewHandler(dialFn, httpAuth)
		customHTTPHandler = h
		closer = h.Close
	}

	return &Server{
		addr:        listenAddr,
		dialFn:      dialFn,
		socksAuth:   socksAuth,
		httpHandler: customHTTPHandler,
		httpCloser:  closer,
	}
}

func (s *Server) Name() string       { return "mixed-proxy" }
func (s *Server) Protocol() string   { return "socks5+http" }
func (s *Server) ListenAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// SetPacketDialer configures the optional UDP PacketDialFunc used for SOCKS5 UDP ASSOCIATE.
func (s *Server) SetPacketDialer(fn inbound.PacketDialFunc) {
	s.mu.Lock()
	s.packetDialFn = fn
	s.mu.Unlock()
}

// Start binds the TCP listener and dispatches incoming connections until ctx is cancelled or Close is called.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("mixed proxy listen %s: %w", s.addr, err)
	}

	httpLn := newChanListener(ln.Addr())
	httpSrv := &http.Server{
		Handler:           s.httpHandler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpLn = httpLn
	s.httpSrv = httpSrv
	s.addr = ln.Addr().String()
	s.mu.Unlock()

	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("[mixed] http server stopped: %v", err)
		}
	}()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	var tempDelay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			if tempDelay == 0 {
				tempDelay = 5 * time.Millisecond
			} else {
				tempDelay *= 2
			}
			if tempDelay > time.Second {
				tempDelay = time.Second
			}
			log.Printf("[mixed] accept error on %s (retrying in %v): %v", s.addr, tempDelay, err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(tempDelay):
			}
			continue
		}
		tempDelay = 0
		go s.dispatch(ctx, conn)
	}
}

func (s *Server) dispatch(ctx context.Context, raw net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[mixed] panic handling connection %v: %v", raw.RemoteAddr(), r)
			_ = raw.Close()
		}
	}()

	pc := inbound.NewPeekConn(raw)
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := pc.Reader.Peek(1)
	_ = pc.SetReadDeadline(time.Time{})
	if err != nil {
		_ = pc.Close()
		return
	}

	if b[0] == 0x05 {
		s.mu.Lock()
		packetDialFn := s.packetDialFn
		s.mu.Unlock()
		socks5.HandleConnWithUDP(ctx, pc, s.dialFn, packetDialFn, s.socksAuth)
		return
	}
	if !s.httpLn.enqueue(pc) {
		_ = pc.Close()
	}
}

// CloseIdleConnections closes any idle pooled outbound HTTP connections held by the embedded HTTP proxy.
func (s *Server) CloseIdleConnections() {
	if s.httpCloser != nil {
		s.httpCloser()
	}
}

// Close shuts down the listener and embedded HTTP server.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	httpLn := s.httpLn
	httpSrv := s.httpSrv
	s.mu.Unlock()

	if s.httpCloser != nil {
		s.httpCloser()
	}
	if httpSrv != nil {
		_ = httpSrv.Close()
	}
	if httpLn != nil {
		_ = httpLn.Close()
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	done   chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 512),
		done: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case <-l.done:
		return false
	case l.ch <- c:
		return true
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.done)
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}
