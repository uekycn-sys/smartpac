package httpproxy

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
)

// Auth holds optional Basic proxy authentication credentials.
type Auth struct {
	Username string
	Password string
}

func (a *Auth) check(r *http.Request) bool {
	if a == nil || (a.Username == "" && a.Password == "") {
		return true
	}
	hdr := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(hdr, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hdr, "Basic "))
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return false
	}
	return parts[0] == a.Username && parts[1] == a.Password
}

// Handler serves standard HTTP proxy requests and HTTPS CONNECT tunnels over a DialFunc.
type Handler struct {
	dialFn    inbound.DialFunc
	auth      *Auth
	transport *http.Transport
}

// NewHandler creates a new HTTP/HTTPS CONNECT proxy handler.
func NewHandler(dialFn inbound.DialFunc, auth *Auth) *Handler {
	tr := &http.Transport{
		DialContext:           dialFn,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return &Handler{
		dialFn:    dialFn,
		auth:      auth,
		transport: tr,
	}
}

// Close closes idle transport connections.
func (h *Handler) Close() {
	h.transport.CloseIdleConnections()
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.auth.check(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="smartpac"`)
		http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handleHTTP(w, r)
}

func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := normalizeConnectTarget(r.Host, "443")
	if target == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	remote, err := h.dialFn(ctx, "tcp", target)
	if err != nil {
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = remote.Close()
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		_ = remote.Close()
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = remote.Close()
		_ = clientConn.Close()
		return
	}

	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		buffered := make([]byte, bufRW.Reader.Buffered())
		if n, err := bufRW.Read(buffered); err == nil && n > 0 {
			if _, err := remote.Write(buffered[:n]); err != nil {
				_ = remote.Close()
				_ = clientConn.Close()
				return
			}
		}
	}

	inbound.Relay(clientConn, remote)
}

func (h *Handler) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		http.Error(w, "Proxy request must use absolute URL", http.StatusBadRequest)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopHeaders(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	resp, err := h.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func normalizeConnectTarget(hostport, defaultPort string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), defaultPort)
}

func stripHopHeaders(h http.Header) {
	for _, key := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(key)
	}
}
