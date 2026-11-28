package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/uekycn-sys/smartpac/internal/outbound"
)

func init() {
	outbound.Register("vless", func(rawURI string) (outbound.Outbound, error) {
		return New(rawURI)
	})
}

const (
	vlessVersion    byte = 0x00
	cmdTCP          byte = 0x01
	addrTypeIPv4    byte = 0x01
	addrTypeDomain  byte = 0x02
	addrTypeIPv6    byte = 0x03
	defaultDialWait      = 15 * time.Second
)

// Outbound implements VLESS v0 client transport (WebSocket + TLS + Early Data, and TCP).
type Outbound struct {
	cfg *Config
}

// New constructs a VLESS Outbound from a vless:// share URI.
func New(rawURI string) (*Outbound, error) {
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}
	return &Outbound{cfg: cfg}, nil
}

func (o *Outbound) Name() string     { return o.cfg.Name }
func (o *Outbound) Protocol() string { return "vless" }
func (o *Outbound) Address() string  { return o.cfg.ServerAddr() }
func (o *Outbound) RawURI() string   { return o.cfg.RawURI }
func (o *Outbound) Close() error     { return nil }

// DialContext opens a VLESS tunnel to the destination address (host:port).
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.HasPrefix(strings.ToLower(network), "tcp") {
		return nil, fmt.Errorf("vless outbound currently supports tcp only, got %q", network)
	}
	reqHeader, err := encodeRequestHeader(o.cfg.UUID, cmdTCP, address)
	if err != nil {
		return nil, err
	}

	if o.cfg.Type == "ws" {
		return o.dialWS(ctx, reqHeader)
	}
	return o.dialTCP(ctx, reqHeader)
}

func (o *Outbound) dialTCP(ctx context.Context, reqHeader []byte) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", o.cfg.ServerAddr())
	if err != nil {
		return nil, fmt.Errorf("vless tcp dial %s: %w", o.cfg.ServerAddr(), err)
	}

	conn := rawConn
	if o.cfg.Security == "tls" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         o.cfg.SNI,
			InsecureSkipVerify: o.cfg.Insecure,
			NextProtos:         o.cfg.ALPN,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("vless tls handshake %s: %w", o.cfg.SNI, err)
		}
		conn = tlsConn
	}

	if _, err := conn.Write(reqHeader); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vless write header: %w", err)
	}
	return &vlessStreamConn{Conn: conn}, nil
}

func (o *Outbound) dialWS(ctx context.Context, reqHeader []byte) (net.Conn, error) {
	scheme := "ws"
	if o.cfg.Security == "tls" {
		scheme = "wss"
	}

	wsURL := url.URL{
		Scheme: scheme,
		Host:   o.cfg.Host,
		Path:   o.cfg.WSPath,
	}
	if strings.Contains(o.cfg.WSPath, "?") {
		if parsed, err := url.Parse(o.cfg.WSPath); err == nil {
			wsURL.Path = parsed.Path
			wsURL.RawQuery = parsed.RawQuery
		}
	}

	var tlsCfg *tls.Config
	if o.cfg.Security == "tls" {
		tlsCfg = &tls.Config{
			ServerName:         o.cfg.SNI,
			InsecureSkipVerify: o.cfg.Insecure,
			NextProtos:         o.cfg.ALPN,
		}
	}

	dialer := &websocket.Dialer{
		NetDialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
			return d.DialContext(dCtx, network, o.cfg.ServerAddr())
		},
		TLSClientConfig:  tlsCfg,
		HandshakeTimeout: defaultDialWait,
		ReadBufferSize:   32 * 1024,
		WriteBufferSize:  32 * 1024,
	}

	// If early data is enabled, defer the WebSocket handshake until the first Write
	// so the VLESS header + initial payload can be packed into Sec-WebSocket-Protocol (0-RTT).
	if o.cfg.MaxEarlyData > 0 {
		wc := &vlessWSConn{
			dialer:       dialer,
			wsURL:        wsURL.String(),
			hostHeader:   o.cfg.Host,
			reqHeader:    reqHeader,
			maxEarlyData: o.cfg.MaxEarlyData,
			dialedCh:     make(chan struct{}),
		}
		return wc, nil
	}

	wsConn, err := dialWebSocket(ctx, dialer, wsURL.String(), o.cfg.Host, nil)
	if err != nil {
		return nil, err
	}
	if err := wsConn.WriteMessage(websocket.BinaryMessage, reqHeader); err != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("vless ws write header: %w", err)
	}
	wc := &vlessWSConn{
		dialer:   dialer,
		wsURL:    wsURL.String(),
		ws:       wsConn,
		dialed:   true,
		dialedCh: make(chan struct{}),
	}
	close(wc.dialedCh)
	return wc, nil
}

func dialWebSocket(ctx context.Context, dialer *websocket.Dialer, wsURL, hostHeader string, earlyData []byte) (*websocket.Conn, error) {
	headers := http.Header{}
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	if hostHeader != "" {
		headers.Set("Host", hostHeader)
	}
	if len(earlyData) > 0 {
		// Important: Do NOT set dialer.Subprotocols because Cloudflare/BPB workers
		// accept Sec-WebSocket-Protocol as early data without echoing it in the 101 response.
		headers.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(earlyData))
	}

	conn, resp, err := dialer.DialContext(ctx, wsURL, headers)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("vless ws dial %s (HTTP %d): %w", wsURL, resp.StatusCode, err)
		}
		return nil, fmt.Errorf("vless ws dial %s: %w", wsURL, err)
	}
	return conn, nil
}

// encodeRequestHeader builds a VLESS v0 request header:
// [1B version=0] [16B UUID] [1B addonsLen=0] [1B cmd] [2B port BE] [1B addrType] [addr...]
func encodeRequestHeader(uuid [16]byte, cmd byte, address string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", address, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	var addrBuf bytes.Buffer
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addrBuf.WriteByte(addrTypeIPv4)
			addrBuf.Write(ip4)
		} else {
			addrBuf.WriteByte(addrTypeIPv6)
			addrBuf.Write(ip.To16())
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid target domain length: %q", host)
		}
		addrBuf.WriteByte(addrTypeDomain)
		addrBuf.WriteByte(byte(len(host)))
		addrBuf.WriteString(host)
	}

	out := make([]byte, 0, 22+addrBuf.Len())
	out = append(out, vlessVersion)
	out = append(out, uuid[:]...)
	out = append(out, 0x00) // addons length = 0
	out = append(out, cmd)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	out = append(out, portBytes[:]...)
	out = append(out, addrBuf.Bytes()...)
	return out, nil
}

// vlessStreamConn wraps a raw TCP/TLS net.Conn and strips the VLESS response header on first Read.
type vlessStreamConn struct {
	net.Conn
	respRead bool
	readMu   sync.Mutex
}

func (c *vlessStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if !c.respRead {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[0] != vlessVersion {
			return 0, fmt.Errorf("unexpected vless response version: %d", hdr[0])
		}
		if hdr[1] > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(hdr[1])); err != nil {
				return 0, err
			}
		}
		c.respRead = true
	}
	return c.Conn.Read(p)
}

// vlessWSConn adapts a WebSocket connection into a net.Conn with VLESS v0 framing and 0-RTT early data.
type vlessWSConn struct {
	dialer       *websocket.Dialer
	wsURL        string
	hostHeader   string
	reqHeader    []byte
	maxEarlyData int

	dialMu   sync.Mutex
	dialed   bool
	dialErr  error
	dialedCh chan struct{}
	ws       *websocket.Conn

	writeMu sync.Mutex
	readMu  sync.Mutex

	respParsed bool
	reader     io.Reader
	closed     bool
}

func (c *vlessWSConn) ensureDialedWithPayload(firstPayload []byte) ([]byte, error) {
	c.dialMu.Lock()
	defer c.dialMu.Unlock()

	if c.closed {
		return nil, net.ErrClosed
	}
	if c.dialed {
		if c.dialErr != nil {
			return nil, c.dialErr
		}
		return firstPayload, nil
	}

	combined := make([]byte, 0, len(c.reqHeader)+len(firstPayload))
	combined = append(combined, c.reqHeader...)
	combined = append(combined, firstPayload...)

	var early []byte
	var rest []byte
	if c.maxEarlyData > 0 {
		cut := len(combined)
		if cut > c.maxEarlyData {
			cut = c.maxEarlyData
		}
		early = combined[:cut]
		rest = combined[cut:]
	} else {
		rest = combined
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultDialWait)
	defer cancel()

	wsConn, err := dialWebSocket(ctx, c.dialer, c.wsURL, c.hostHeader, early)
	c.dialed = true
	if err != nil {
		c.dialErr = err
		close(c.dialedCh)
		return nil, err
	}
	c.ws = wsConn
	close(c.dialedCh)
	return rest, nil
}

func (c *vlessWSConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.dialMu.Lock()
	alreadyDialed := c.dialed
	closed := c.closed
	c.dialMu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}

	var toSend []byte
	if !alreadyDialed {
		rest, err := c.ensureDialedWithPayload(p)
		if err != nil {
			return 0, err
		}
		toSend = rest
	} else {
		if c.dialErr != nil {
			return 0, c.dialErr
		}
		toSend = p
	}

	if len(toSend) > 0 {
		if err := c.ws.WriteMessage(websocket.BinaryMessage, toSend); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *vlessWSConn) waitDialedForRead() error {
	// Wait briefly for Write() to initiate the 0-RTT dial so client-speaks-first protocols
	// (TLS, HTTP) include their initial payload in Sec-WebSocket-Protocol.
	// If no Write arrives within 100ms (server-speaks-first, e.g. SSH/SMTP), dial with VLESS header only.
	select {
	case <-c.dialedCh:
	case <-time.After(100 * time.Millisecond):
		rest, err := c.ensureDialedWithPayload(nil)
		if err != nil {
			return err
		}
		if len(rest) > 0 {
			c.writeMu.Lock()
			werr := c.ws.WriteMessage(websocket.BinaryMessage, rest)
			c.writeMu.Unlock()
			if werr != nil {
				return werr
			}
		}
	}
	if c.dialErr != nil {
		return c.dialErr
	}
	if c.ws == nil {
		return net.ErrClosed
	}
	return nil
}

func (c *vlessWSConn) Read(p []byte) (int, error) {
	if err := c.waitDialedForRead(); err != nil {
		return 0, err
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.reader == nil {
			msgType, r, err := c.ws.NextReader()
			if err != nil {
				var closeErr *websocket.CloseError
				if errors.As(err, &closeErr) {
					return 0, io.EOF
				}
				return 0, err
			}
			if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
				continue
			}
			c.reader = r
		}

		if !c.respParsed {
			var hdr [2]byte
			if _, err := io.ReadFull(c.reader, hdr[:]); err != nil {
				if errors.Is(err, io.EOF) {
					c.reader = nil
					continue
				}
				return 0, err
			}
			if hdr[0] != vlessVersion {
				return 0, fmt.Errorf("unexpected vless response version: %d", hdr[0])
			}
			if hdr[1] > 0 {
				if _, err := io.CopyN(io.Discard, c.reader, int64(hdr[1])); err != nil {
					return 0, err
				}
			}
			c.respParsed = true
		}

		n, err := c.reader.Read(p)
		if errors.Is(err, io.EOF) {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *vlessWSConn) Close() error {
	c.dialMu.Lock()
	if c.closed {
		c.dialMu.Unlock()
		return nil
	}
	c.closed = true
	if !c.dialed {
		c.dialed = true
		c.dialErr = net.ErrClosed
		close(c.dialedCh)
	}
	ws := c.ws
	c.dialMu.Unlock()

	if ws != nil {
		_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		return ws.Close()
	}
	return nil
}

func (c *vlessWSConn) LocalAddr() net.Addr {
	if c.ws != nil {
		return c.ws.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *vlessWSConn) RemoteAddr() net.Addr {
	if c.ws != nil {
		return c.ws.RemoteAddr()
	}
	return &net.TCPAddr{}
}

func (c *vlessWSConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *vlessWSConn) SetReadDeadline(t time.Time) error {
	c.dialMu.Lock()
	ws := c.ws
	c.dialMu.Unlock()
	if ws == nil {
		return nil
	}
	return ws.SetReadDeadline(t)
}

func (c *vlessWSConn) SetWriteDeadline(t time.Time) error {
	c.dialMu.Lock()
	ws := c.ws
	c.dialMu.Unlock()
	if ws == nil {
		return nil
	}
	return ws.SetWriteDeadline(t)
}
