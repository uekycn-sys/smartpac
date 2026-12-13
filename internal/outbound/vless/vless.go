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
	utls "github.com/refraction-networking/utls"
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

var tcpHedgeDelay = 450 * time.Millisecond

// CFIPResolver provides Cloudflare optimal edge IP resolution and health feedback.
type CFIPResolver interface {
	IsCloudflareHost(ctx context.Context, host string) (bool, error)
	CurrentIP() string
	ReportSuccess(ip string)
	ReportFailure(ip string)
}

type cfBackupResolver interface {
	BackupIP(excludeIP string) string
}

var (
	cfResolverMu sync.RWMutex
	cfResolver   CFIPResolver
)

// SetCFIPResolver sets the global Cloudflare optimal IP resolver used by VLESS outbounds.
func SetCFIPResolver(r CFIPResolver) {
	cfResolverMu.Lock()
	cfResolver = r
	cfResolverMu.Unlock()
}

func getCFIPResolver() CFIPResolver {
	cfResolverMu.RLock()
	r := cfResolver
	cfResolverMu.RUnlock()
	return r
}

// Outbound implements VLESS v0 client transport (WebSocket + TLS + Early Data, and TCP).
type Outbound struct {
	cfg              *Config
	tlsSessionCache  tls.ClientSessionCache
	utlsSessionCache utls.ClientSessionCache

	cfMu       sync.Mutex
	cfChecked  bool
	cfHost     bool
	cfChecking bool
}

// New constructs a VLESS Outbound from a vless:// share URI.
func New(rawURI string) (*Outbound, error) {
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}
	ob := &Outbound{
		cfg:              cfg,
		tlsSessionCache:  tls.NewLRUClientSessionCache(64),
		utlsSessionCache: utls.NewLRUClientSessionCache(64),
	}
	if r := getCFIPResolver(); r != nil && cfg.Type == "ws" && cfg.Security == "tls" && cfg.CFOptimize == "auto" {
		ob.cfChecking = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			ob.isCFEnabled(ctx)
		}()
	}
	return ob, nil
}

func (o *Outbound) Name() string     { return o.cfg.Name }
func (o *Outbound) Protocol() string { return "vless" }
func (o *Outbound) Address() string  { return o.cfg.ServerAddr() }
func (o *Outbound) RawURI() string   { return o.cfg.RawURI }
func (o *Outbound) Close() error     { return nil }

// DialInfo reports the effective dial target and whether Cloudflare IP optimization applies to this outbound.
func (o *Outbound) DialInfo() (string, bool) {
	r := getCFIPResolver()
	if r == nil || o.cfg.CFOptimize == "off" {
		return o.cfg.ServerAddr(), false
	}

	var cfEnabled bool
	switch o.cfg.CFOptimize {
	case "on":
		cfEnabled = true
	default:
		if o.cfg.Type != "ws" || o.cfg.Security != "tls" {
			return o.cfg.ServerAddr(), false
		}
		o.cfMu.Lock()
		checked := o.cfChecked
		cfEnabled = o.cfHost
		checking := o.cfChecking
		if !checked && !checking {
			o.cfChecking = true
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				o.isCFEnabled(ctx)
			}()
		}
		o.cfMu.Unlock()
	}

	if !cfEnabled {
		return o.cfg.ServerAddr(), false
	}
	if ip := r.CurrentIP(); ip != "" {
		return net.JoinHostPort(ip, o.cfg.ServerPort), true
	}
	return o.cfg.ServerAddr(), true
}

func (o *Outbound) isCFEnabled(ctx context.Context) bool {
	if o.cfg.CFOptimize == "off" {
		return false
	}
	if o.cfg.CFOptimize == "on" {
		return true
	}
	if o.cfg.Type != "ws" || o.cfg.Security != "tls" {
		return false
	}

	o.cfMu.Lock()
	if o.cfChecked {
		res := o.cfHost
		o.cfMu.Unlock()
		return res
	}
	o.cfMu.Unlock()

	r := getCFIPResolver()
	if r == nil {
		return false
	}

	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ok, err := r.IsCloudflareHost(checkCtx, o.cfg.ServerHost)

	o.cfMu.Lock()
	o.cfChecking = false
	if err == nil {
		o.cfChecked = true
		o.cfHost = ok
	}
	res := o.cfHost
	o.cfMu.Unlock()
	return res
}

func (o *Outbound) resolveDialAddr(ctx context.Context) (dialAddr string, optIP string) {
	r := getCFIPResolver()
	if r != nil && o.isCFEnabled(ctx) {
		if ip := r.CurrentIP(); ip != "" {
			return net.JoinHostPort(ip, o.cfg.ServerPort), ip
		}
	}
	return o.cfg.ServerAddr(), ""
}

func (o *Outbound) resolveBackupDialAddr(primaryIP string) (dialAddr string, optIP string) {
	if primaryIP == "" {
		return o.cfg.ServerAddr(), ""
	}
	if r := getCFIPResolver(); r != nil {
		if br, ok := r.(cfBackupResolver); ok {
			if bIP := br.BackupIP(primaryIP); bIP != "" {
				return net.JoinHostPort(bIP, o.cfg.ServerPort), bIP
			}
		}
	}
	return net.JoinHostPort(primaryIP, o.cfg.ServerPort), primaryIP
}

type tcpDialAttempt struct {
	conn net.Conn
	err  error
}

// dialTCPHedged starts a primary TCP dial and, if it has not completed within hedgeDelay,
// launches a parallel backup dial. Whichever succeeds first wins and the slower connection
// is closed cleanly if it completes later.
func dialTCPHedged(ctx context.Context, primaryAddr, backupAddr string, hedgeDelay time.Duration) (net.Conn, bool, error) {
	if backupAddr == "" || hedgeDelay <= 0 {
		d := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
		c, err := d.DialContext(ctx, "tcp", primaryAddr)
		return c, false, err
	}

	subCtx, cancel := context.WithCancel(ctx)
	primaryCh := make(chan tcpDialAttempt, 1)
	go func() {
		d := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
		c, err := d.DialContext(subCtx, "tcp", primaryAddr)
		primaryCh <- tcpDialAttempt{conn: c, err: err}
	}()

	drainAndClose := func(ch <-chan tcpDialAttempt) {
		go func() {
			r := <-ch
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
	}

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		cancel()
		drainAndClose(primaryCh)
		return nil, false, ctx.Err()
	case r := <-primaryCh:
		if r.err == nil {
			cancel()
			return r.conn, false, nil
		}
		// Primary failed before hedgeDelay: immediately try backup without waiting.
		d := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
		bc, berr := d.DialContext(subCtx, "tcp", backupAddr)
		cancel()
		if berr == nil {
			return bc, true, nil
		}
		return nil, false, r.err
	case <-timer.C:
	}

	backupCh := make(chan tcpDialAttempt, 1)
	go func() {
		d := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
		c, err := d.DialContext(subCtx, "tcp", backupAddr)
		backupCh <- tcpDialAttempt{conn: c, err: err}
	}()

	var primaryErr, backupErr error
	primaryDone, backupDone := false, false
	for !primaryDone || !backupDone {
		select {
		case <-ctx.Done():
			cancel()
			if !primaryDone {
				drainAndClose(primaryCh)
			}
			if !backupDone {
				drainAndClose(backupCh)
			}
			return nil, false, ctx.Err()
		case r := <-primaryCh:
			primaryDone = true
			if r.err == nil {
				cancel()
				if !backupDone {
					drainAndClose(backupCh)
				}
				return r.conn, false, nil
			}
			primaryErr = r.err
		case r := <-backupCh:
			backupDone = true
			if r.err == nil {
				cancel()
				if !primaryDone {
					drainAndClose(primaryCh)
				}
				return r.conn, true, nil
			}
			backupErr = r.err
		}
	}

	cancel()
	if primaryErr != nil {
		return nil, false, primaryErr
	}
	return nil, true, backupErr
}

func (o *Outbound) reportDialResult(optIP string, err error) {
	if optIP == "" {
		return
	}
	if r := getCFIPResolver(); r != nil {
		if err != nil {
			r.ReportFailure(optIP)
		} else {
			r.ReportSuccess(optIP)
		}
	}
}

// DialContext opens a VLESS tunnel to the destination address (host:port).
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return o.dialWithOverride(ctx, network, address, "")
}

// DialContextWithIP opens a VLESS tunnel to address using overrideIP as the dial target IP
// without mutating global CF IP failure counters.
func (o *Outbound) DialContextWithIP(ctx context.Context, network, address, overrideIP string) (net.Conn, error) {
	return o.dialWithOverride(ctx, network, address, strings.TrimSpace(overrideIP))
}

func (o *Outbound) dialWithOverride(ctx context.Context, network, address, overrideIP string) (net.Conn, error) {
	if !strings.HasPrefix(strings.ToLower(network), "tcp") {
		return nil, fmt.Errorf("vless outbound currently supports tcp only, got %q", network)
	}
	reqHeader, err := encodeRequestHeader(o.cfg.UUID, cmdTCP, address)
	if err != nil {
		return nil, err
	}

	if o.cfg.Type == "ws" {
		return o.dialWSWithOverride(ctx, reqHeader, overrideIP)
	}
	return o.dialTCPWithOverride(ctx, reqHeader, overrideIP)
}

func (o *Outbound) dialTCPWithOverride(ctx context.Context, reqHeader []byte, overrideIP string) (net.Conn, error) {
	var rawConn net.Conn
	var optIP string
	var err error
	if overrideIP != "" {
		dialAddr := net.JoinHostPort(overrideIP, o.cfg.ServerPort)
		dialer := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
		rawConn, err = dialer.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			return nil, fmt.Errorf("vless tcp dial %s: %w", dialAddr, err)
		}
	} else {
		dialAddr, primaryOptIP := o.resolveDialAddr(ctx)
		backupAddr, backupOptIP := o.resolveBackupDialAddr(primaryOptIP)
		var usedBackup bool
		rawConn, usedBackup, err = dialTCPHedged(ctx, dialAddr, backupAddr, tcpHedgeDelay)
		if usedBackup {
			optIP = backupOptIP
		} else {
			optIP = primaryOptIP
		}
		if err != nil {
			o.reportDialResult(primaryOptIP, err)
			return nil, fmt.Errorf("vless tcp dial %s: %w", dialAddr, err)
		}
	}

	conn := rawConn
	if o.cfg.Security == "tls" {
		tlsConn, err := o.wrapTLS(ctx, rawConn, overrideIP)
		if err != nil {
			_ = rawConn.Close()
			o.reportDialResult(optIP, err)
			return nil, fmt.Errorf("vless tls handshake %s: %w", o.cfg.SNI, err)
		}
		conn = tlsConn
	}
	o.reportDialResult(optIP, nil)

	if _, err := conn.Write(reqHeader); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vless write header: %w", err)
	}
	return &vlessStreamConn{Conn: conn}, nil
}

func resolveUTLSHelloID(fp string) (utls.ClientHelloID, bool) {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome":
		return utls.HelloChrome_Auto, true
	case "firefox":
		return utls.HelloFirefox_Auto, true
	case "safari":
		return utls.HelloSafari_Auto, true
	case "ios":
		return utls.HelloIOS_Auto, true
	case "randomized":
		return utls.HelloRandomized, true
	case "none", "golang":
		return utls.ClientHelloID{}, false
	default:
		return utls.HelloChrome_Auto, true
	}
}

func applySpecALPN(spec *utls.ClientHelloSpec, alpn []string) {
	if len(alpn) == 0 {
		return
	}
	protos := append([]string(nil), alpn...)
	for _, ext := range spec.Extensions {
		if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
			alpnExt.AlpnProtocols = protos
			return
		}
	}
	spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: protos})
}

func (o *Outbound) wrapTLS(ctx context.Context, rawConn net.Conn, overrideIP string) (net.Conn, error) {
	helloID, useUTLS := resolveUTLSHelloID(o.cfg.Fingerprint)
	if !useUTLS {
		var sessionCache tls.ClientSessionCache
		if overrideIP == "" {
			sessionCache = o.tlsSessionCache
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         o.cfg.SNI,
			InsecureSkipVerify: o.cfg.Insecure,
			NextProtos:         o.cfg.ALPN,
			ClientSessionCache: sessionCache,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return tlsConn, nil
	}

	var uSessionCache utls.ClientSessionCache
	if overrideIP == "" {
		uSessionCache = o.utlsSessionCache
	}
	uCfg := &utls.Config{
		ServerName:                         o.cfg.SNI,
		InsecureSkipVerify:                 o.cfg.Insecure,
		NextProtos:                         append([]string(nil), o.cfg.ALPN...),
		ClientSessionCache:                 uSessionCache,
		PreferSkipResumptionOnNilExtension: true,
	}

	var uConn *utls.UConn
	if spec, err := utls.UTLSIdToSpec(helloID); err == nil {
		// Override preset ALPN (e.g. Chrome's default ["h2", "http/1.1"]) with cfg.ALPN
		// so WebSocket over TLS never negotiates HTTP/2.
		applySpecALPN(&spec, o.cfg.ALPN)
		uConn = utls.UClient(rawConn, uCfg, utls.HelloCustom)
		if err := uConn.ApplyPreset(&spec); err != nil {
			return nil, err
		}
	} else {
		fallbackID := helloID
		if helloID == utls.HelloRandomized && o.cfg.Type == "ws" {
			fallbackID = utls.HelloRandomizedNoALPN
		}
		uConn = utls.UClient(rawConn, uCfg, fallbackID)
	}

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}

func (o *Outbound) dialWSWithOverride(ctx context.Context, reqHeader []byte, overrideIP string) (net.Conn, error) {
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

	dialWSWithReport := func(dCtx context.Context, earlyData []byte) (*websocket.Conn, error) {
		var dialAddr, optIP, backupAddr, backupOptIP string
		if overrideIP != "" {
			dialAddr = net.JoinHostPort(overrideIP, o.cfg.ServerPort)
		} else {
			dialAddr, optIP = o.resolveDialAddr(dCtx)
			backupAddr, backupOptIP = o.resolveBackupDialAddr(optIP)
		}
		usedOptIP := optIP
		dialRawTCP := func(ndCtx context.Context, network, _ string) (net.Conn, error) {
			if overrideIP != "" {
				d := &net.Dialer{Timeout: defaultDialWait, KeepAlive: 30 * time.Second}
				return d.DialContext(ndCtx, network, dialAddr)
			}
			c, usedBackup, err := dialTCPHedged(ndCtx, dialAddr, backupAddr, tcpHedgeDelay)
			if usedBackup {
				usedOptIP = backupOptIP
			}
			return c, err
		}
		dialer := &websocket.Dialer{
			NetDialContext:   dialRawTCP,
			HandshakeTimeout: defaultDialWait,
			ReadBufferSize:   32 * 1024,
			WriteBufferSize:  32 * 1024,
		}
		if o.cfg.Security == "tls" {
			dialer.NetDialTLSContext = func(ndCtx context.Context, network, addr string) (net.Conn, error) {
				rawConn, err := dialRawTCP(ndCtx, network, addr)
				if err != nil {
					return nil, err
				}
				tlsConn, err := o.wrapTLS(ndCtx, rawConn, overrideIP)
				if err != nil {
					_ = rawConn.Close()
					return nil, err
				}
				return tlsConn, nil
			}
		}
		wsConn, err := dialWebSocket(dCtx, dialer, wsURL.String(), o.cfg.Host, earlyData)
		o.reportDialResult(usedOptIP, err)
		return wsConn, err
	}

	// If early data is enabled, defer the WebSocket handshake until the first Write
	// so the VLESS header + initial payload can be packed into Sec-WebSocket-Protocol (0-RTT).
	if o.cfg.MaxEarlyData > 0 {
		wc := &vlessWSConn{
			dialWSFn:     dialWSWithReport,
			wsURL:        wsURL.String(),
			hostHeader:   o.cfg.Host,
			reqHeader:    reqHeader,
			maxEarlyData: o.cfg.MaxEarlyData,
			dialedCh:     make(chan struct{}),
		}
		return wc, nil
	}

	wsConn, err := dialWSWithReport(ctx, nil)
	if err != nil {
		return nil, err
	}
	if err := wsConn.WriteMessage(websocket.BinaryMessage, reqHeader); err != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("vless ws write header: %w", err)
	}
	wc := &vlessWSConn{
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
	dialWSFn     func(ctx context.Context, earlyData []byte) (*websocket.Conn, error)
	wsURL        string
	hostHeader   string
	reqHeader    []byte
	maxEarlyData int

	dialMu        sync.Mutex
	dialed        bool
	dialErr       error
	dialedCh      chan struct{}
	ws            *websocket.Conn
	readDeadline  time.Time
	writeDeadline time.Time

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

	dialTimeout := defaultDialWait
	if !c.writeDeadline.IsZero() {
		if rem := time.Until(c.writeDeadline); rem < dialTimeout {
			if rem <= 0 {
				rem = time.Millisecond
			}
			dialTimeout = rem
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()

	wsConn, err := c.dialWSFn(ctx, early)
	c.dialed = true
	if err != nil {
		c.dialErr = err
		close(c.dialedCh)
		return nil, err
	}
	if !c.readDeadline.IsZero() {
		_ = wsConn.SetReadDeadline(c.readDeadline)
	}
	if !c.writeDeadline.IsZero() {
		_ = wsConn.SetWriteDeadline(c.writeDeadline)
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
	dialErr := c.dialErr
	ws := c.ws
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
		c.dialMu.Lock()
		closed = c.closed
		ws = c.ws
		c.dialMu.Unlock()
		if closed || ws == nil {
			return 0, net.ErrClosed
		}
	} else {
		if dialErr != nil {
			return 0, dialErr
		}
		if ws == nil {
			return 0, net.ErrClosed
		}
		toSend = p
	}

	if len(toSend) > 0 {
		if err := ws.WriteMessage(websocket.BinaryMessage, toSend); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *vlessWSConn) waitDialedForRead() (*websocket.Conn, error) {
	// Wait briefly for Write() to initiate the 0-RTT dial so client-speaks-first protocols
	// (TLS, HTTP) include their initial payload in Sec-WebSocket-Protocol.
	// If no Write arrives within 100ms (server-speaks-first, e.g. SSH/SMTP), dial with VLESS header only.
	select {
	case <-c.dialedCh:
	case <-time.After(100 * time.Millisecond):
		rest, err := c.ensureDialedWithPayload(nil)
		if err != nil {
			return nil, err
		}
		if len(rest) > 0 {
			c.dialMu.Lock()
			ws := c.ws
			closed := c.closed
			c.dialMu.Unlock()
			if closed || ws == nil {
				return nil, net.ErrClosed
			}
			c.writeMu.Lock()
			werr := ws.WriteMessage(websocket.BinaryMessage, rest)
			c.writeMu.Unlock()
			if werr != nil {
				return nil, werr
			}
		}
	}
	c.dialMu.Lock()
	dialErr := c.dialErr
	ws := c.ws
	closed := c.closed
	c.dialMu.Unlock()
	if dialErr != nil {
		return nil, dialErr
	}
	if closed || ws == nil {
		return nil, net.ErrClosed
	}
	return ws, nil
}

func (c *vlessWSConn) Read(p []byte) (int, error) {
	ws, err := c.waitDialedForRead()
	if err != nil {
		return 0, err
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.reader == nil {
			msgType, r, err := ws.NextReader()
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
		_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(100*time.Millisecond))
		return ws.Close()
	}
	return nil
}

func (c *vlessWSConn) LocalAddr() net.Addr {
	c.dialMu.Lock()
	ws := c.ws
	c.dialMu.Unlock()
	if ws != nil {
		return ws.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *vlessWSConn) RemoteAddr() net.Addr {
	c.dialMu.Lock()
	ws := c.ws
	c.dialMu.Unlock()
	if ws != nil {
		return ws.RemoteAddr()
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
	c.readDeadline = t
	ws := c.ws
	c.dialMu.Unlock()
	if ws == nil {
		return nil
	}
	return ws.SetReadDeadline(t)
}

func (c *vlessWSConn) SetWriteDeadline(t time.Time) error {
	c.dialMu.Lock()
	c.writeDeadline = t
	ws := c.ws
	c.dialMu.Unlock()
	if ws == nil {
		return nil
	}
	return ws.SetWriteDeadline(t)
}
