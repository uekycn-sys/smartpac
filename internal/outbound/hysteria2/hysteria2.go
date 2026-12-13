package hysteria2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
	"github.com/uekycn-sys/smartpac/internal/outbound"
)

var _ outbound.PacketOutbound = (*Outbound)(nil)

func init() {
	factory := func(rawURI string) (outbound.Outbound, error) {
		return New(rawURI)
	}
	outbound.Register("hysteria2", factory)
	outbound.Register("hy2", factory)
}

type connectCall struct {
	done   chan struct{}
	client client.Client
	err    error
}

// Outbound implements a Hysteria2 client outbound with optional UDP port hopping (mport) and obfs.
type Outbound struct {
	cfg       *Config
	newClient func() (client.Client, error)

	mu         sync.Mutex
	client     client.Client
	connecting *connectCall
	closed     bool
}

// New constructs a lazy, auto-reconnecting Hysteria2 Outbound from a hysteria2:// or hy2:// URI.
func New(rawURI string) (*Outbound, error) {
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}

	return &Outbound{
		cfg: cfg,
		newClient: func() (client.Client, error) {
			cCfg, err := buildClientConfig(cfg)
			if err != nil {
				return nil, err
			}
			hyClient, _, err := client.NewClient(cCfg)
			if err != nil {
				return nil, err
			}
			return hyClient, nil
		},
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
			hopCustom:    cfg.HopIntervalCustom,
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

	cCfg := &client.Config{
		ConnFactory: connFactory,
		ServerAddr:  serverAddr,
		Auth:        cfg.Auth,
		TLSConfig:   tlsCfg,
		FastOpen:    cfg.FastOpen,
		QUICConfig: client.QUICConfig{
			InitialStreamReceiveWindow:     8 * 1024 * 1024,
			MaxStreamReceiveWindow:         16 * 1024 * 1024,
			InitialConnectionReceiveWindow: 16 * 1024 * 1024,
			MaxConnectionReceiveWindow:     32 * 1024 * 1024,
			MaxIdleTimeout:                 45 * time.Second,
			KeepAlivePeriod:                5 * time.Second,
		},
	}
	if cfg.UpBps > 0 || cfg.DownBps > 0 {
		cCfg.BandwidthConfig = client.BandwidthConfig{
			MaxTx: cfg.UpBps,
			MaxRx: cfg.DownBps,
		}
	}
	return cCfg, nil
}

type hyConnFactory struct {
	hopAddr      *udphop.UDPHopAddr
	hopInterval  time.Duration
	hopCustom    bool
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
		minHop := 10 * time.Second
		maxHop := 20 * time.Second
		if f.hopCustom && f.hopInterval >= 5*time.Second {
			minHop = f.hopInterval
			maxHop = f.hopInterval
		}
		pc, err = udphop.NewUDPHopPacketConn(
			hopAddr,
			udphop.HopIntervalConfig{Min: minHop, Max: maxHop},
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

func isClosedErr(err error) bool {
	if err == nil {
		return false
	}
	var closedErr coreErrs.ClosedError
	return errors.As(err, &closedErr)
}

func (o *Outbound) getOrConnect(ctx context.Context) (c client.Client, reused bool, err error) {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil, false, net.ErrClosed
	}
	if o.client != nil {
		c := o.client
		o.mu.Unlock()
		return c, true, nil
	}
	call := o.connecting
	if call == nil {
		call = &connectCall{done: make(chan struct{})}
		o.connecting = call
		go o.runConnect(call)
	}
	o.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-call.done:
		if call.err != nil {
			return nil, false, call.err
		}
		return call.client, false, nil
	}
}

func (o *Outbound) runConnect(call *connectCall) {
	var c client.Client
	var err error
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[hysteria2] connect panic: %v", r)
			err = fmt.Errorf("hysteria2 connect panic: %v", r)
			if c != nil {
				_ = c.Close()
				c = nil
			}
		}

		var oldToClose client.Client
		o.mu.Lock()
		if o.connecting == call {
			o.connecting = nil
		}
		if err == nil && c != nil {
			if o.closed {
				err = net.ErrClosed
			} else {
				if o.client != nil && o.client != c {
					oldToClose = o.client
				}
				o.client = c
			}
		}
		o.mu.Unlock()

		if oldToClose != nil {
			go func() {
				_ = oldToClose.Close()
			}()
		}
		if err == net.ErrClosed && c != nil {
			_ = c.Close()
			c = nil
		}
		call.client = c
		call.err = err
		close(call.done)
	}()

	c, err = o.newClient()
}

func (o *Outbound) invalidateClient(bad client.Client) {
	if bad == nil {
		return
	}
	o.mu.Lock()
	var toClose client.Client
	if o.client == bad {
		o.client = nil
		toClose = bad
	}
	o.mu.Unlock()
	if toClose != nil {
		go func() {
			_ = toClose.Close()
		}()
	}
}

// DialContext opens a TCP stream through Hysteria2 while honoring ctx cancellation/timeouts.
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.HasPrefix(strings.ToLower(network), "tcp") {
		return nil, fmt.Errorf("hysteria2 DialContext supports tcp only, got %q", network)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type result struct {
		conn net.Conn
		err  error
	}

	for attempt := 0; attempt < 2; attempt++ {
		c, reused, err := o.getOrConnect(ctx)
		if err != nil {
			return nil, err
		}

		ch := make(chan result, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[hysteria2] TCP dial panic for %s: %v", address, r)
					ch <- result{err: fmt.Errorf("hysteria2 tcp panic: %v", r)}
				}
			}()
			conn, err := c.TCP(address)
			ch <- result{conn: conn, err: err}
		}()

		select {
		case <-ctx.Done():
			go func(cl client.Client) {
				r := <-ch
				if r.conn != nil {
					_ = r.conn.Close()
				}
				if isClosedErr(r.err) {
					o.invalidateClient(cl)
				}
			}(c)
			return nil, ctx.Err()
		case r := <-ch:
			if isClosedErr(r.err) {
				o.invalidateClient(c)
				if reused && attempt == 0 && ctx.Err() == nil {
					continue
				}
			} else if r.err != nil && reused && attempt == 0 && ctx.Err() == nil {
				o.invalidateClient(c)
				continue
			}
			return r.conn, r.err
		}
	}
	return nil, net.ErrClosed
}

// DialPacket opens a Hysteria2 UDP session while honoring ctx cancellation and singleflight reconnection.
func (o *Outbound) DialPacket(ctx context.Context) (outbound.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type result struct {
		conn client.HyUDPConn
		err  error
	}

	for attempt := 0; attempt < 2; attempt++ {
		c, reused, err := o.getOrConnect(ctx)
		if err != nil {
			return nil, err
		}

		ch := make(chan result, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[hysteria2] UDP dial panic: %v", r)
					ch <- result{err: fmt.Errorf("hysteria2 udp panic: %v", r)}
				}
			}()
			conn, err := c.UDP()
			ch <- result{conn: conn, err: err}
		}()

		select {
		case <-ctx.Done():
			go func(cl client.Client) {
				r := <-ch
				if r.conn != nil {
					_ = r.conn.Close()
				}
				if isClosedErr(r.err) {
					o.invalidateClient(cl)
				}
			}(c)
			return nil, ctx.Err()
		case r := <-ch:
			if isClosedErr(r.err) {
				o.invalidateClient(c)
				if reused && attempt == 0 && ctx.Err() == nil {
					continue
				}
			} else if r.err != nil && reused && attempt == 0 && ctx.Err() == nil {
				o.invalidateClient(c)
				continue
			}
			if r.err != nil {
				return nil, r.err
			}
			return &hyPacketConn{conn: r.conn}, nil
		}
	}
	return nil, net.ErrClosed
}

type hyPacketConn struct {
	conn client.HyUDPConn
}

func (p *hyPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data, addrStr, err := p.conn.Receive()
	if err != nil {
		return 0, nil, err
	}
	n := copy(b, data)
	return n, parsePacketAddr(addrStr), nil
}

func (p *hyPacketConn) WriteTo(b []byte, addr string) (int, error) {
	if err := p.conn.Send(b, addr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *hyPacketConn) Close() error {
	return p.conn.Close()
}

type packetAddr string

func (a packetAddr) Network() string { return "udp" }
func (a packetAddr) String() string  { return string(a) }

func parsePacketAddr(raw string) net.Addr {
	host, portStr, err := net.SplitHostPort(raw)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if port, perr := strconv.Atoi(portStr); perr == nil && port >= 0 && port <= 65535 {
				return &net.UDPAddr{IP: ip, Port: port}
			}
		}
	}
	return packetAddr(raw)
}

// Close closes the underlying Hysteria2 client.
func (o *Outbound) Close() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	c := o.client
	o.client = nil
	o.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}
