package inbound

import (
	"bufio"
	"context"
	"io"
	"net"
	"sync"

	"github.com/uekycn-sys/smartpac/internal/outbound"
)

// DialFunc dials a destination address through either an Outbound or Smart PAC router.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// PacketDialFunc opens an upstream UDP PacketConn through an Outbound or Smart PAC router.
type PacketDialFunc func(ctx context.Context) (outbound.PacketConn, error)

// Inbound represents a local proxy listener (e.g., mixed SOCKS5+HTTP, HTTPS TLS proxy, Smart PAC learner).
type Inbound interface {
	Name() string
	Protocol() string
	ListenAddr() string
	Start(ctx context.Context) error
	Close() error
}

// PeekConn wraps a net.Conn with a buffered reader so protocol sniffers can peek bytes without losing data.
type PeekConn struct {
	net.Conn
	Reader *bufio.Reader
}

// NewPeekConn wraps conn in a PeekConn with a 4 KiB read buffer.
func NewPeekConn(conn net.Conn) *PeekConn {
	return &PeekConn{
		Conn:   conn,
		Reader: bufio.NewReaderSize(conn, 4096),
	}
}

func (c *PeekConn) Read(p []byte) (int, error) {
	return c.Reader.Read(p)
}

type closeWriter interface {
	CloseWrite() error
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Relay copies bytes bidirectionally between a and b until both directions complete or error.
func Relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		bufPtr := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bufPtr)
		_, err := io.CopyBuffer(dst, src, *bufPtr)
		if err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyDir(a, b)
	go copyDir(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
