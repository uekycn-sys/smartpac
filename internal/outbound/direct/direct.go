package direct

import (
	"context"
	"net"
	"time"

	"github.com/uekycn-sys/smartpac/internal/outbound"
)

func init() {
	outbound.Register("direct", func(rawURI string) (outbound.Outbound, error) {
		return New(rawURI), nil
	})
}

// Outbound implements a direct TCP dialer.
type Outbound struct {
	name   string
	rawURI string
	dialer *net.Dialer
}

// New creates a new direct Outbound.
func New(rawURI string) *Outbound {
	if rawURI == "" {
		rawURI = "direct://local#DIRECT"
	}
	return &Outbound{
		name:   "DIRECT",
		rawURI: rawURI,
		dialer: &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}
}

func (d *Outbound) Name() string     { return d.name }
func (d *Outbound) Protocol() string { return "direct" }
func (d *Outbound) Address() string  { return "local" }
func (d *Outbound) RawURI() string   { return d.rawURI }

func (d *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, address)
}

func (d *Outbound) Close() error { return nil }
