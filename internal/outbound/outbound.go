package outbound

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Outbound represents an upstream proxy protocol implementation (e.g., vless, hysteria2, direct).
// New protocols can register themselves via Register() without changing caller code.
type Outbound interface {
	Name() string
	Protocol() string
	Address() string
	RawURI() string
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Close() error
}

// DialInfoProvider can be implemented by outbounds that dynamically resolve an optimal dial address (e.g. Cloudflare IP).
type DialInfoProvider interface {
	DialInfo() (dialAddr string, cfOptimized bool)
}

// IPOverrideDialer is an optional interface for outbounds that can dial a specific
// edge IP override for a single connection without mutating global health state.
type IPOverrideDialer interface {
	DialContextWithIP(ctx context.Context, network, address, overrideIP string) (net.Conn, error)
}

// PacketConn is an optional UDP packet connection abstraction for future UDP relay support.
type PacketConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, addr string) (int, error)
	Close() error
}

// PacketOutbound is an optional interface implemented by outbounds supporting UDP packet forwarding.
type PacketOutbound interface {
	Outbound
	DialPacket(ctx context.Context) (PacketConn, error)
}

// Factory constructs an Outbound from a share URI (e.g. vless://..., hysteria2://...).
type Factory func(rawURI string) (Outbound, error)

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Factory)
)

// Register registers an Outbound factory for a URI scheme (case-insensitive).
func Register(scheme string, fn Factory) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[strings.ToLower(strings.TrimSpace(scheme))] = fn
}

// SupportedSchemes returns the sorted list of registered outbound URI schemes.
func SupportedSchemes() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseAndCreate parses the scheme from rawURI and instantiates the corresponding Outbound.
func ParseAndCreate(rawURI string) (Outbound, error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return nil, fmt.Errorf("empty outbound URI")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid outbound URI: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		return nil, fmt.Errorf("outbound URI missing scheme")
	}

	registryMu.RLock()
	factory, ok := registry[scheme]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported outbound protocol %q (supported: %s)", scheme, strings.Join(SupportedSchemes(), ", "))
	}
	return factory(trimmed)
}
