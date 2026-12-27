package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/uekycn-sys/smartpac/internal/localproxy/config"
	xproxy "golang.org/x/net/proxy"
)

type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func BuildTLSConfig(insecure bool, fingerprint string, wsOnly bool) *tls.Config {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: insecure,
	}
	if !strings.EqualFold(strings.TrimSpace(fingerprint), "off") {
		tlsCfg.MinVersion = tls.VersionTLS12
		if wsOnly {
			tlsCfg.NextProtos = []string{"http/1.1"}
		} else {
			tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		}
		tlsCfg.CurvePreferences = []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		}
		tlsCfg.CipherSuites = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		}
	} else if wsOnly {
		tlsCfg.NextProtos = []string{"http/1.1"}
	}
	return tlsCfg
}

func ValidateEgress(cfg *config.Config) error {
	_, _, _, err := resolveEgress(cfg)
	return err
}

func resolveEgress(cfg *config.Config) (proxyFunc func(*http.Request) (*url.URL, error), trDialFn DialContextFunc, wsDialFn DialContextFunc, err error) {
	if cfg == nil {
		return nil, nil, nil, fmt.Errorf("localproxy config is nil")
	}
	mode, err := config.NormalizeEgressMode(cfg.EgressMode)
	if err != nil {
		return nil, nil, nil, err
	}
	directDialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if mode == config.EgressModeDirect {
		// Explicitly disable environment proxies and system PAC to prevent loops.
		return nil, directDialer.DialContext, directDialer.DialContext, nil
	}

	if cfg.DialContext != nil {
		return nil, cfg.DialContext, cfg.DialContext, nil
	}
	rawProxy := strings.TrimSpace(cfg.ProxyURL)
	if rawProxy == "" {
		return nil, nil, nil, fmt.Errorf("proxy egress mode requires an injected DialContext or explicit proxyURL")
	}
	pu, err := url.Parse(rawProxy)
	if err != nil || pu.Host == "" {
		return nil, nil, nil, fmt.Errorf("invalid proxyURL %q", rawProxy)
	}
	scheme := strings.ToLower(pu.Scheme)
	switch scheme {
	case "http", "https":
		wsDial := func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialHTTPProxy(ctx, directDialer, pu, address)
		}
		// Transport must dial the HTTP proxy itself directly, while WebSocket uses CONNECT tunneling.
		return http.ProxyURL(pu), directDialer.DialContext, wsDial, nil
	case "socks5", "socks5h":
		addr := pu.Host
		if _, _, serr := net.SplitHostPort(addr); serr != nil {
			addr = net.JoinHostPort(pu.Hostname(), "1080")
		}
		var auth *xproxy.Auth
		if pu.User != nil {
			pass, _ := pu.User.Password()
			auth = &xproxy.Auth{User: pu.User.Username(), Password: pass}
		}
		sd, serr := xproxy.SOCKS5("tcp", addr, auth, directDialer)
		if serr != nil {
			return nil, nil, nil, fmt.Errorf("invalid socks5 proxyURL: %w", serr)
		}
		if cd, ok := sd.(xproxy.ContextDialer); ok {
			return nil, cd.DialContext, cd.DialContext, nil
		}
		dialFn := func(_ context.Context, network, address string) (net.Conn, error) {
			return sd.Dial(network, address)
		}
		return nil, dialFn, dialFn, nil
	default:
		return nil, nil, nil, fmt.Errorf("unsupported proxyURL scheme %q (supported: http, https, socks5, socks5h)", pu.Scheme)
	}
}

func dialHTTPProxy(ctx context.Context, directDialer *net.Dialer, pu *url.URL, targetAddr string) (net.Conn, error) {
	if strings.ContainsAny(targetAddr, "\r\n") {
		return nil, fmt.Errorf("invalid target address")
	}
	proxyAddr := pu.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		port := "80"
		if strings.EqualFold(pu.Scheme, "https") {
			port = "443"
		}
		proxyAddr = net.JoinHostPort(pu.Hostname(), port)
	}
	conn, err := directDialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(pu.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: pu.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}
	var b strings.Builder
	b.WriteString("CONNECT ")
	b.WriteString(targetAddr)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(targetAddr)
	b.WriteString("\r\n")
	if pu.User != nil {
		pass, _ := pu.User.Password()
		tok := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pass))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(tok)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	if _, err := conn.Write([]byte(b.String())); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: targetAddr}, Host: targetAddr}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s returned %s", targetAddr, resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func BuildClient(cfg *config.Config) (*http.Client, *http.Transport, DialContextFunc, error) {
	proxyFunc, trDialFn, wsDialFn, err := resolveEgress(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	tr := &http.Transport{
		Proxy:                 proxyFunc,
		DialContext:           trDialFn,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       BuildTLSConfig(cfg.Insecure, cfg.Fingerprint, false),
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, tr, wsDialFn, nil
}