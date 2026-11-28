package httpsproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
	"github.com/uekycn-sys/smartpac/internal/inbound/httpproxy"
)

// Server implements a TLS-wrapped HTTPS proxy listener (e.g. Chrome/Firefox "HTTPS" proxy).
type Server struct {
	addr     string
	certFile string
	keyFile  string
	handler  *httpproxy.Handler

	mu       sync.Mutex
	listener net.Listener
	httpSrv  *http.Server
}

// New creates a new HTTPS proxy Server. If certFile/keyFile are empty, an in-memory self-signed ECDSA cert is generated.
func New(listenAddr, certFile, keyFile string, dialFn inbound.DialFunc, auth *httpproxy.Auth) *Server {
	return &Server{
		addr:     listenAddr,
		certFile: certFile,
		keyFile:  keyFile,
		handler:  httpproxy.NewHandler(dialFn, auth),
	}
}

func (s *Server) Name() string       { return "https-proxy" }
func (s *Server) Protocol() string   { return "https" }
func (s *Server) ListenAddr() string { return s.addr }

// Start binds the TLS listener and serves proxy requests until ctx is cancelled or Close is called.
func (s *Server) Start(ctx context.Context) error {
	cert, err := s.loadOrGenerateCert()
	if err != nil {
		return err
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := tls.Listen("tcp", s.addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("https proxy listen %s: %w", s.addr, err)
	}

	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 30 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpSrv = srv
	s.addr = ln.Addr().String()
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// CloseIdleConnections closes any idle pooled outbound HTTP connections.
func (s *Server) CloseIdleConnections() {
	s.handler.Close()
}

// Close stops the HTTPS proxy server.
func (s *Server) Close() error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.listener
	s.mu.Unlock()

	s.handler.Close()
	if srv != nil {
		return srv.Close()
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) loadOrGenerateCert() (tls.Certificate, error) {
	if s.certFile != "" && s.keyFile != "" {
		return tls.LoadX509KeyPair(s.certFile, s.keyFile)
	}
	return generateSelfSignedCert()
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "smartpac-local-https-proxy",
			Organization: []string{"smartpac"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
