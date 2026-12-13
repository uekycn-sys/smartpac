package direct

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/uekycn-sys/smartpac/internal/outbound"
)

var _ outbound.PacketOutbound = (*Outbound)(nil)

func init() {
	outbound.Register("direct", func(rawURI string) (outbound.Outbound, error) {
		return New(rawURI), nil
	})
}

// Outbound implements a direct TCP and UDP dialer.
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

// DialPacket opens an unconnected local UDP socket for direct packet forwarding.
func (d *Outbound) DialPacket(ctx context.Context) (outbound.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("direct listen udp: %w", err)
	}
	return &directPacketConn{conn: conn}, nil
}

func (d *Outbound) Close() error { return nil }

type directPacketConn struct {
	conn *net.UDPConn
}

func (p *directPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return p.conn.ReadFrom(b)
}

func (p *directPacketConn) WriteTo(b []byte, addr string) (int, error) {
	udpAddr, err := resolveDirectUDPAddr(addr)
	if err != nil {
		return 0, err
	}
	return p.conn.WriteToUDP(b, udpAddr)
}

func (p *directPacketConn) Close() error {
	return p.conn.Close()
}

func resolveDirectUDPAddr(addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid udp destination %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port < 0 || port > 65535 {
			return nil, fmt.Errorf("invalid udp port in %q", addr)
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve udp addr %q: %w", addr, err)
	}
	return udpAddr, nil
}
