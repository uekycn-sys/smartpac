package smartpac

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
)

const (
	maxTLSRecordBytes       = 16389 // 5-byte TLS record header + 16384 max plaintext fragment
	defaultUpstreamDialWait = 15 * time.Second
)

type connBox struct {
	conn net.Conn
}

// tlsFallbackConn wraps a directly-dialed TCP connection to port 443.
// On the first TLS ClientHello record, it buffers the complete record (including
// multi-write post-quantum Chrome ClientHello fragments), sends it over directConn,
// and waits up to handshakeTimeout for a valid TLS ServerHello/Alert (0x16/0x15).
// If direct handshake fails (reset, EOF, timeout, or non-TLS hijack), it closes
// directConn, notifies onDirectFail, dials upstream, and replays the exact ClientHello.
type tlsFallbackConn struct {
	targetAddr       string
	handshakeTimeout time.Duration
	dialUpstream     inbound.DialFunc
	onDirectFail     func(reason string)

	fastPath     atomic.Bool
	hasFirstResp atomic.Bool
	connPtr      atomic.Pointer[connBox]

	firstWriteDone chan struct{}
	doneOnce       sync.Once

	dialCtx    context.Context
	dialCancel context.CancelFunc

	writeMu sync.Mutex
	mu      sync.Mutex

	activeConn net.Conn
	writeBuf   []byte
	firstResp  []byte
	initErr    error
	closed     bool
}

func newTLSFallbackConn(
	directConn net.Conn,
	targetAddr string,
	handshakeTimeout time.Duration,
	dialUpstream inbound.DialFunc,
	onDirectFail func(reason string),
) *tlsFallbackConn {
	if handshakeTimeout <= 0 {
		handshakeTimeout = 1500 * time.Millisecond
	}
	dialCtx, dialCancel := context.WithCancel(context.Background())
	c := &tlsFallbackConn{
		targetAddr:       targetAddr,
		handshakeTimeout: handshakeTimeout,
		dialUpstream:     dialUpstream,
		onDirectFail:     onDirectFail,
		firstWriteDone:   make(chan struct{}),
		dialCtx:          dialCtx,
		dialCancel:       dialCancel,
		activeConn:       directConn,
	}
	c.connPtr.Store(&connBox{conn: directConn})
	return c
}

func (c *tlsFallbackConn) getActiveConn() net.Conn {
	if box := c.connPtr.Load(); box != nil {
		return box.conn
	}
	return nil
}

func (c *tlsFallbackConn) finishFirstWrite(err error) {
	if err != nil {
		c.mu.Lock()
		if c.initErr == nil {
			c.initErr = err
		}
		c.mu.Unlock()
	}
	c.fastPath.Store(true)
	c.doneOnce.Do(func() {
		close(c.firstWriteDone)
	})
}

func (c *tlsFallbackConn) Write(p []byte) (int, error) {
	if c.fastPath.Load() {
		conn := c.getActiveConn()
		if conn == nil {
			return 0, net.ErrClosed
		}
		return conn.Write(p)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.fastPath.Load() {
		conn := c.getActiveConn()
		if conn == nil {
			return 0, net.ErrClosed
		}
		return conn.Write(p)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	directConn := c.activeConn
	c.mu.Unlock()

	c.writeBuf = append(c.writeBuf, p...)

	// Wait until we can classify whether this stream starts with a TLS Handshake record (0x16 0x03).
	if len(c.writeBuf) < 5 {
		if len(c.writeBuf) >= 2 && (c.writeBuf[0] != 0x16 || c.writeBuf[1] != 0x03) {
			return c.passthroughWriteLocked(directConn, len(p))
		}
		return len(p), nil
	}

	isTLS := c.writeBuf[0] == 0x16 && c.writeBuf[1] == 0x03 && c.writeBuf[2] <= 0x03
	recLen := 5 + (int(c.writeBuf[3])<<8 | int(c.writeBuf[4]))
	if !isTLS || recLen <= 5 || recLen > maxTLSRecordBytes {
		return c.passthroughWriteLocked(directConn, len(p))
	}

	// Accumulate fragmented ClientHello writes until the full TLS record has arrived.
	if len(c.writeBuf) < recLen {
		return len(p), nil
	}

	helloBytes := c.writeBuf

	// Attempt direct TLS ClientHello + first server response within handshakeTimeout.
	_ = directConn.SetDeadline(time.Now().Add(c.handshakeTimeout))
	if err := writeAll(directConn, helloBytes); err != nil {
		return c.fallbackToUpstreamLocked(directConn, helloBytes, err.Error(), len(p))
	}

	resp := make([]byte, 4096)
	n, err := directConn.Read(resp)
	if err != nil || n == 0 {
		reason := "empty TLS response"
		if err != nil {
			reason = err.Error()
		}
		return c.fallbackToUpstreamLocked(directConn, helloBytes, reason, len(p))
	}

	// Valid TLS server response begins with Handshake (0x16) or Alert (0x15).
	if resp[0] != 0x16 && resp[0] != 0x15 {
		return c.fallbackToUpstreamLocked(directConn, helloBytes, fmt.Sprintf("non-TLS response byte 0x%02x", resp[0]), len(p))
	}

	_ = directConn.SetDeadline(time.Time{})

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.finishFirstWrite(net.ErrClosed)
		return 0, net.ErrClosed
	}
	c.firstResp = append([]byte(nil), resp[:n]...)
	c.hasFirstResp.Store(true)
	c.writeBuf = nil
	c.mu.Unlock()

	c.finishFirstWrite(nil)
	return len(p), nil
}

func (c *tlsFallbackConn) passthroughWriteLocked(directConn net.Conn, currentLen int) (int, error) {
	buf := c.writeBuf
	c.writeBuf = nil
	if err := writeAll(directConn, buf); err != nil {
		c.finishFirstWrite(err)
		return 0, err
	}
	c.finishFirstWrite(nil)
	return currentLen, nil
}

func (c *tlsFallbackConn) fallbackToUpstreamLocked(directConn net.Conn, helloBytes []byte, reason string, currentLen int) (int, error) {
	_ = directConn.Close()

	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		c.finishFirstWrite(net.ErrClosed)
		return 0, net.ErrClosed
	}

	if c.onDirectFail != nil {
		c.onDirectFail(reason)
	}
	if c.dialUpstream == nil {
		err := errors.New("no upstream dialer configured")
		c.finishFirstWrite(err)
		return 0, err
	}

	upCtx, cancel := context.WithTimeout(c.dialCtx, defaultUpstreamDialWait)
	defer cancel()

	upConn, err := c.dialUpstream(upCtx, "tcp", c.targetAddr)
	if err != nil {
		c.finishFirstWrite(err)
		return 0, err
	}

	if err := writeAll(upConn, helloBytes); err != nil {
		_ = upConn.Close()
		c.finishFirstWrite(err)
		return 0, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = upConn.Close()
		c.finishFirstWrite(net.ErrClosed)
		return 0, net.ErrClosed
	}
	c.activeConn = upConn
	c.connPtr.Store(&connBox{conn: upConn})
	c.writeBuf = nil
	c.mu.Unlock()

	c.finishFirstWrite(nil)
	return currentLen, nil
}

func (c *tlsFallbackConn) Read(p []byte) (int, error) {
	if c.fastPath.Load() && !c.hasFirstResp.Load() {
		conn := c.getActiveConn()
		if conn == nil {
			return 0, net.ErrClosed
		}
		return conn.Read(p)
	}

	<-c.firstWriteDone

	if c.hasFirstResp.Load() {
		c.mu.Lock()
		if len(c.firstResp) > 0 {
			n := copy(p, c.firstResp)
			if n == len(c.firstResp) {
				c.firstResp = nil
				c.hasFirstResp.Store(false)
			} else {
				c.firstResp = c.firstResp[n:]
			}
			c.mu.Unlock()
			return n, nil
		}
		c.mu.Unlock()
	}

	c.mu.Lock()
	initErr := c.initErr
	conn := c.activeConn
	c.mu.Unlock()

	if initErr != nil {
		return 0, initErr
	}
	if conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Read(p)
}

func (c *tlsFallbackConn) Close() error {
	c.dialCancel()

	c.mu.Lock()
	c.closed = true
	if !c.fastPath.Load() && c.initErr == nil {
		c.initErr = net.ErrClosed
	}
	conn := c.activeConn
	c.writeBuf = nil
	c.firstResp = nil
	c.hasFirstResp.Store(false)
	c.mu.Unlock()

	c.fastPath.Store(true)
	c.doneOnce.Do(func() {
		close(c.firstWriteDone)
	})

	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *tlsFallbackConn) CloseWrite() error {
	if !c.fastPath.Load() {
		c.writeMu.Lock()
		if !c.fastPath.Load() {
			c.mu.Lock()
			conn := c.activeConn
			buf := c.writeBuf
			c.writeBuf = nil
			closed := c.closed
			c.mu.Unlock()

			var err error
			if !closed && conn != nil && len(buf) > 0 {
				err = writeAll(conn, buf)
			}
			c.finishFirstWrite(err)
			if err != nil {
				c.writeMu.Unlock()
				return err
			}
		}
		c.writeMu.Unlock()
	}

	conn := c.getActiveConn()
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *tlsFallbackConn) LocalAddr() net.Addr {
	if conn := c.getActiveConn(); conn != nil {
		return conn.LocalAddr()
	}
	return nil
}

func (c *tlsFallbackConn) RemoteAddr() net.Addr {
	if conn := c.getActiveConn(); conn != nil {
		return conn.RemoteAddr()
	}
	return nil
}

func (c *tlsFallbackConn) SetDeadline(t time.Time) error {
	if conn := c.getActiveConn(); conn != nil {
		return conn.SetDeadline(t)
	}
	return net.ErrClosed
}

func (c *tlsFallbackConn) SetReadDeadline(t time.Time) error {
	if conn := c.getActiveConn(); conn != nil {
		return conn.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (c *tlsFallbackConn) SetWriteDeadline(t time.Time) error {
	if conn := c.getActiveConn(); conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return net.ErrClosed
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return ioErrShortWrite()
		}
	}
	return nil
}

func ioErrShortWrite() error {
	return errors.New("short write")
}
