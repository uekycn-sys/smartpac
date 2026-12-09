package outbound

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	failoverMaxTLSRecordBytes  = 16389 // 5-byte TLS record header + 16384 max plaintext fragment
	failoverMaxInitialPlainBuf = 16384
	serverSpeaksFirstWait      = 150 * time.Millisecond
)

type failoverConnBox struct {
	conn net.Conn
}

type dialAttemptOutcome struct {
	candidate dialCandidate
	conn      net.Conn
	err       error
}

// failoverConn wraps an initial outbound connection and transparently buffers the first
// client write (TLS ClientHello including post-quantum fragments, or initial plain payload).
// If writing or reading the first server response fails, it closes the failed connection,
// dials the next backup candidate (another proxy or Gemini-preferred CF IP), and replays
// the buffered payload so the client's request completes without interruption.
type failoverConn struct {
	mgr              *Manager
	targetAddr       string
	firstByteTimeout time.Duration
	initialCand      dialCandidate
	failedCands      []dialCandidate
	backups          []dialCandidate

	fastPath     atomic.Bool
	hasFirstResp atomic.Bool
	connPtr      atomic.Pointer[failoverConnBox]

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

func newFailoverConn(
	mgr *Manager,
	initialConn net.Conn,
	initialCand dialCandidate,
	priorFailed []dialCandidate,
	backups []dialCandidate,
	targetAddr string,
	firstByteTimeout time.Duration,
) *failoverConn {
	if firstByteTimeout <= 0 {
		firstByteTimeout = defaultFailoverTimeout
	}
	dialCtx, dialCancel := context.WithCancel(context.Background())
	fc := &failoverConn{
		mgr:              mgr,
		targetAddr:       targetAddr,
		firstByteTimeout: firstByteTimeout,
		initialCand:      initialCand,
		failedCands:      append([]dialCandidate(nil), priorFailed...),
		backups:          append([]dialCandidate(nil), backups...),
		firstWriteDone:   make(chan struct{}),
		dialCtx:          dialCtx,
		dialCancel:       dialCancel,
		activeConn:       initialConn,
	}
	fc.connPtr.Store(&failoverConnBox{conn: initialConn})
	return fc
}

func (c *failoverConn) getActiveConn() net.Conn {
	if box := c.connPtr.Load(); box != nil {
		return box.conn
	}
	return nil
}

func (c *failoverConn) finishFirstWrite(err error) {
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

func (c *failoverConn) Write(p []byte) (int, error) {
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
	curConn := c.activeConn
	c.mu.Unlock()

	c.writeBuf = append(c.writeBuf, p...)

	if len(c.writeBuf) < 5 {
		if len(c.writeBuf) >= 2 && (c.writeBuf[0] != 0x16 || c.writeBuf[1] != 0x03) {
			return c.exchangeWithFailoverLocked(curConn, c.writeBuf, false, len(p))
		}
		return len(p), nil
	}

	isTLS := c.writeBuf[0] == 0x16 && c.writeBuf[1] == 0x03 && c.writeBuf[2] <= 0x03
	if isTLS {
		recLen := 5 + (int(c.writeBuf[3])<<8 | int(c.writeBuf[4]))
		if recLen > 5 && recLen <= failoverMaxTLSRecordBytes {
			if len(c.writeBuf) < recLen {
				return len(p), nil
			}
			return c.exchangeWithFailoverLocked(curConn, c.writeBuf, true, len(p))
		}
	}

	return c.exchangeWithFailoverLocked(curConn, c.writeBuf, false, len(p))
}

func (c *failoverConn) exchangeWithFailoverLocked(curConn net.Conn, payload []byte, requireTLS bool, currentLen int) (int, error) {
	failed := append([]dialCandidate(nil), c.failedCands...)
	cand := c.initialCand
	conn := curConn

	attemptStart := time.Now()
	resp, n, err := c.tryExchange(conn, payload, requireTLS)
	if err == nil {
		latencyMs := time.Since(attemptStart).Milliseconds()
		c.mgr.recordFailoverOutcome(failed, &cand, latencyMs)
		return c.commitSuccessLocked(conn, resp[:n], currentLen)
	}

	// Primary first-exchange failed; try backup candidates sequentially.
	_ = conn.Close()
	failed = append(failed, cand)

	for _, backup := range c.backups {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			c.finishFirstWrite(net.ErrClosed)
			return 0, net.ErrClosed
		}

		dialCtx, cancel := context.WithTimeout(c.dialCtx, c.firstByteTimeout)
		bStart := time.Now()
		bConn, bErr := c.mgr.dialCandidateDirect(dialCtx, backup, "tcp", c.targetAddr)
		cancel()
		if bErr != nil {
			failed = append(failed, backup)
			continue
		}

		bResp, bN, exErr := c.tryExchange(bConn, payload, requireTLS)
		if exErr != nil {
			_ = bConn.Close()
			failed = append(failed, backup)
			continue
		}

		latencyMs := time.Since(bStart).Milliseconds()
		c.mgr.recordFailoverOutcome(failed, &backup, latencyMs)
		return c.commitSuccessLocked(bConn, bResp[:bN], currentLen)
	}

	// Every attempted candidate failed (universal failure).
	c.mgr.recordFailoverOutcome(failed, nil, 0)
	c.mu.Lock()
	c.writeBuf = nil
	c.mu.Unlock()
	c.finishFirstWrite(err)
	return 0, err
}

func (c *failoverConn) tryExchange(conn net.Conn, payload []byte, requireTLS bool) ([]byte, int, error) {
	_ = conn.SetDeadline(time.Now().Add(c.firstByteTimeout))
	if err := failoverWriteAll(conn, payload); err != nil {
		return nil, 0, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil || n == 0 {
		if err == nil {
			err = errors.New("empty response during failover check")
		}
		return nil, 0, err
	}
	if requireTLS && resp[0] != 0x16 && resp[0] != 0x15 {
		return nil, 0, errors.New("non-TLS response on TLS port")
	}
	_ = conn.SetDeadline(time.Time{})
	return resp, n, nil
}

func (c *failoverConn) commitSuccessLocked(conn net.Conn, firstResp []byte, currentLen int) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		c.finishFirstWrite(net.ErrClosed)
		return 0, net.ErrClosed
	}
	c.activeConn = conn
	c.connPtr.Store(&failoverConnBox{conn: conn})
	c.firstResp = append([]byte(nil), firstResp...)
	c.hasFirstResp.Store(true)
	c.writeBuf = nil
	c.mu.Unlock()

	c.finishFirstWrite(nil)
	return currentLen, nil
}

func (c *failoverConn) Read(p []byte) (int, error) {
	if c.fastPath.Load() && !c.hasFirstResp.Load() {
		conn := c.getActiveConn()
		if conn == nil {
			return 0, net.ErrClosed
		}
		return conn.Read(p)
	}

	// Wait briefly for Write() to arrive; if server speaks first (e.g. SSH/SMTP),
	// transition cleanly to passthrough without deadlocking.
	select {
	case <-c.firstWriteDone:
	case <-time.After(serverSpeaksFirstWait):
		if !c.fastPath.Load() {
			c.writeMu.Lock()
			if !c.fastPath.Load() {
				c.mu.Lock()
				bufEmpty := len(c.writeBuf) == 0
				c.mu.Unlock()
				if bufEmpty {
					c.finishFirstWrite(nil)
				}
			}
			c.writeMu.Unlock()
			<-c.firstWriteDone
		}
	}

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

func (c *failoverConn) Close() error {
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

func (c *failoverConn) CloseWrite() error {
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
				err = failoverWriteAll(conn, buf)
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

func (c *failoverConn) LocalAddr() net.Addr {
	if conn := c.getActiveConn(); conn != nil {
		return conn.LocalAddr()
	}
	return nil
}

func (c *failoverConn) RemoteAddr() net.Addr {
	if conn := c.getActiveConn(); conn != nil {
		return conn.RemoteAddr()
	}
	return nil
}

func (c *failoverConn) SetDeadline(t time.Time) error {
	if conn := c.getActiveConn(); conn != nil {
		return conn.SetDeadline(t)
	}
	return net.ErrClosed
}

func (c *failoverConn) SetReadDeadline(t time.Time) error {
	if conn := c.getActiveConn(); conn != nil {
		return conn.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (c *failoverConn) SetWriteDeadline(t time.Time) error {
	if conn := c.getActiveConn(); conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return net.ErrClosed
}

func failoverWriteAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("short write")
		}
	}
	return nil
}
