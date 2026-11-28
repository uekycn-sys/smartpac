package hysteria2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
	"github.com/uekycn-sys/smartpac/internal/outbound"
)

func init() {
	factory := func(rawURI string) (outbound.Outbound, error) {
		return New(rawURI)
	}
	outbound.Register("hysteria2", factory)
	outbound.Register("hy2", factory)
}

// Outbound implements a Hysteria2 client outbound with optional UDP port hopping (mport) and obfs.
type Outbound struct {
	cfg    *Config
	client client.Client

	mu     sync.Mutex
	closed bool
}

// New constructs a lazy, auto-reconnecting Hysteria2 Outbound from a hysteria2:// or hy2:// URI.
func New(rawURI string) (*Outbound, error) {
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}

	hyClient, err := client.NewReconnectableClient(
		func() (*client.Config, error) {
			return buildClientConfig(cfg)
		},
		func(_ client.Client, _ *client.HandshakeInfo, _ int) {},
		true, // lazy connect on first DialContext
	)
	if err != nil {
		return nil, fmt.Errorf("create hysteria2 client: %w", err)
	}

	return &Outbound{
		cfg:    cfg,
		client: hyClient,
	}, nil
}

func buildClientConfig(cfg *Config) (*client.Config, error) {
	var serverAddr net.Addr
	var err error
	var connFactory client.ConnFactory

	if cfg.MPort != "" {
		hopSpec := net.JoinHostPort(cfg.ServerHost, cfg.MPort)
		hopAddr, err := udphop.ResolveUDPHopAddr(hopSpec)
		if err != nil {
			return nil, fmt.Errorf("resolve udphop addr %q: %w", hopSpec, err)
		}
		serverAddr = hopAddr
		connFactory = &hyConnFactory{
			hopAddr:      hopAddr,
			hopInterval:  cfg.HopInterval,
			obfsType:     cfg.Obfs,
			obfsPassword: cfg.ObfsPassword,
		}
	} else {
		serverAddr, err = net.ResolveUDPAddr("udp", cfg.SingleServerAddr())
		if err != nil {
			return nil, fmt.Errorf("resolve udp addr %q: %w", cfg.SingleServerAddr(), err)
		}
		if cfg.Obfs != "" {
			connFactory = &hyConnFactory{
				obfsType:     cfg.Obfs,
				obfsPassword: cfg.ObfsPassword,
			}
		}
	}

	tlsCfg := client.TLSConfig{
		ServerName:         cfg.SNI,
		InsecureSkipVerify: cfg.Insecure || len(cfg.PinSHA256) > 0,
	}
	if len(cfg.PinSHA256) > 0 {
		expectedPin := cfg.PinSHA256
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			for _, raw := range rawCerts {
				cert, err := x509.ParseCertificate(raw)
				if err != nil {
					continue
				}
				sum := sha256.Sum256(cert.Raw)
				if bytes.Equal(sum[:], expectedPin) {
					return nil
				}
			}
			return fmt.Errorf("server certificate does not match pinSHA256")
		}
	}

	return &client.Config{
		ConnFactory: connFactory,
		ServerAddr:  serverAddr,
		Auth:        cfg.Auth,
		TLSConfig:   tlsCfg,
		QUICConfig: client.QUICConfig{
			MaxIdleTimeout:  30 * time.Second,
			KeepAlivePeriod: 10 * time.Second,
		},
	}, nil
}

type hyConnFactory struct {
	hopAddr      *udphop.UDPHopAddr
	hopInterval  time.Duration
	obfsType     string
	obfsPassword string
}

func (f *hyConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	listenUDP := func() (net.PacketConn, error) {
		return net.ListenUDP("udp", nil)
	}

	var pc net.PacketConn
	var err error
	if hopAddr, ok := addr.(*udphop.UDPHopAddr); ok {
		interval := f.hopInterval
		if interval < 5*time.Second {
			interval = 30 * time.Second
		}
		pc, err = udphop.NewUDPHopPacketConn(
			hopAddr,
			udphop.HopIntervalConfig{Min: interval, Max: interval},
			listenUDP,
		)
	} else {
		pc, err = listenUDP()
	}
	if err != nil {
		return nil, err
	}

	if f.obfsType == "salamander" {
		wrapped, err := obfs.WrapPacketConnSalamander(pc, []byte(f.obfsPassword))
		if err != nil {
			_ = pc.Close()
			return nil, fmt.Errorf("init salamander obfs: %w", err)
		}
		return wrapped, nil
	}
	return pc, nil
}

func (o *Outbound) Name() string     { return o.cfg.Name }
func (o *Outbound) Protocol() string { return "hysteria2" }
func (o *Outbound) Address() string  { return o.cfg.ServerAddr() }
func (o *Outbound) RawURI() string   { return o.cfg.RawURI }

// DialContext opens a TCP stream through Hysteria2 while honoring ctx cancellation/timeouts.
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.HasPrefix(strings.ToLower(network), "tcp") {
		return nil, fmt.Errorf("hysteria2 DialContext supports tcp only, got %q", network)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	o.mu.Lock()
	closed := o.closed
	o.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}

	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := o.client.TCP(address)
		ch <- result{conn: conn, err: err}
	}()

	select {
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

// Close closes the underlying Hysteria2 client.
func (o *Outbound) Close() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	o.mu.Unlock()
	return o.client.Close()
}
