package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/uekycn-sys/smartpac/internal/localproxy/audit"
	"github.com/uekycn-sys/smartpac/internal/localproxy/config"
	"github.com/uekycn-sys/smartpac/internal/localproxy/cookiejar"
	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
	"github.com/uekycn-sys/smartpac/internal/localproxy/rewrite"
)

type Handler struct {
	mu        sync.RWMutex
	cfg       *config.Config
	reg       *domainmap.Registry
	jar       *cookiejar.Manager
	logger    *audit.Logger
	client    *http.Client
	transport *http.Transport
	dialFn    DialContextFunc
}

func New(cfg *config.Config, reg *domainmap.Registry, jar *cookiejar.Manager, logger *audit.Logger) (*Handler, error) {
	cp := cfg.Clone()
	cp.Normalize()
	client, tr, dialFn, err := BuildClient(cp)
	if err != nil {
		return nil, err
	}
	return &Handler{
		cfg:       cp,
		reg:       reg,
		jar:       jar,
		logger:    logger,
		client:    client,
		transport: tr,
		dialFn:    dialFn,
	}, nil
}

// SetEgress atomically rebuilds and swaps the HTTP transport/client, closing idle connections
// on the previous transport without disrupting live streams.
func (h *Handler) SetEgress(cfg *config.Config) error {
	cp := cfg.Clone()
	cp.Normalize()
	client, tr, dialFn, err := BuildClient(cp)
	if err != nil {
		return err
	}
	h.mu.Lock()
	oldTr := h.transport
	h.cfg.EgressMode = cp.EgressMode
	h.cfg.ProxyURL = cp.ProxyURL
	h.cfg.DialContext = cp.DialContext
	h.cfg.Fingerprint = cp.Fingerprint
	h.cfg.Insecure = cp.Insecure
	h.client = client
	h.transport = tr
	h.dialFn = dialFn
	h.mu.Unlock()
	if oldTr != nil {
		oldTr.CloseIdleConnections()
	}
	return nil
}

func (h *Handler) SetMirrorJSCookies(enabled bool) {
	h.mu.Lock()
	h.cfg.MirrorJSCookies = enabled
	h.mu.Unlock()
}

func (h *Handler) SetSaveImages(enabled bool, dir string, minKB int) {
	if minKB < 0 {
		minKB = 0
	}
	h.mu.Lock()
	h.cfg.SaveImages = enabled
	h.cfg.SaveImagesDir = strings.TrimSpace(dir)
	h.cfg.SaveImagesMinKB = minKB
	h.mu.Unlock()
}

func (h *Handler) SetLogger(logger *audit.Logger) {
	h.mu.Lock()
	h.logger = logger
	h.mu.Unlock()
}

func (h *Handler) CloseIdleConnections() {
	h.mu.RLock()
	tr := h.transport
	h.mu.RUnlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (h *Handler) snapshotRuntime() (*http.Client, DialContextFunc, *audit.Logger, bool, bool, bool, bool, string, bool, string, int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.client, h.dialFn, h.logger, h.cfg.ReadOnly, h.cfg.MirrorJSCookies, h.cfg.NoJSHook, h.cfg.Insecure, h.cfg.Fingerprint, h.cfg.SaveImages, h.cfg.SaveImagesDir, h.cfg.SaveImagesMinKB
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__localproxy__/hook.js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(rewrite.HookJS)
		return
	case "/__localproxy__/register":
		h.handleRegister(w, r)
		return
	case "/__localproxy__/lookup":
		h.handleLookup(w, r)
		return
	}

	client, _, logger, readOnly, mirrorJS, noJSHook, _, _, saveImages, saveImagesDir, saveImagesMinKB := h.snapshotRuntime()

	if readOnly && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		http.Error(w, "blocked by read-only mode", http.StatusMethodNotAllowed)
		return
	}

	upstream, id, ok := h.reg.ResolveRequest(r)
	if !ok {
		status := http.StatusBadGateway
		msg := "unknown proxied origin"
		if id == "" {
			status = http.StatusNotFound
			msg = "no site registered for this origin; manage sites in SmartPAC Web Console"
		}
		logger.Log(r.Method, "UNKNOWN", r.URL.RequestURI(), status, r.Header.Clone(), nil, nil, "")
		http.Error(w, msg, status)
		return
	}

	if isWebSocketUpgrade(r) {
		h.handleWebSocket(w, r, upstream)
		return
	}

	outReq, err := rewrite.PrepareUpstreamRequest(r, upstream, h.reg)
	if err != nil {
		logger.Log(r.Method, upstream.Host, r.URL.RequestURI(), http.StatusBadGateway, r.Header.Clone(), nil, nil, "")
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	h.jar.Inject(outReq, upstream)

	rawReqHeaders := outReq.Header.Clone()
	resp, err := client.Do(outReq)
	if err != nil {
		logger.Log(r.Method, upstream.Host, outReq.URL.RequestURI(), http.StatusBadGateway, rawReqHeaders, nil, nil, "")
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	rawRespHeaders := resp.Header.Clone()
	mirrored := h.jar.Capture(resp, upstream)
	if !mirrorJS {
		mirrored = nil
	}

	ct := resp.Header.Get("Content-Type")
	isHTML, isCSS, isJS, isJSON := rewrite.IsTextRewritable(ct)
	reqOrigin := r.Header.Get("Origin")
	cookieNames := h.jar.CookieNames(upstream)

	if (!isHTML && !isCSS && !isJS && !isJSON) || !rewrite.CanDecodeEncoding(resp.Header.Get("Content-Encoding")) {
		rewrite.ApplyResponseHeaders(w.Header(), resp.Header, upstream, h.reg, mirrored, true, reqOrigin)
		w.WriteHeader(resp.StatusCode)
		contentEnc := resp.Header.Get("Content-Encoding")
		if saveImages && saveImagesDir != "" && resp.StatusCode == http.StatusOK && rewrite.CanDecodeEncoding(contentEnc) {
			if ext, ok := imageExtFromContentType(ct); ok {
				capBuf := &boundedCaptureBuffer{limit: maxSavedImageBytes}
				_, _ = io.Copy(w, io.TeeReader(resp.Body, capBuf))
				if !capBuf.overflow && capBuf.buf.Len() > 0 {
					rawImg := append([]byte(nil), capBuf.buf.Bytes()...)
					enqueueImageSave(saveImagesDir, upstream.Hostname(), ext, contentEnc, saveImagesMinKB, rawImg)
				}
				logger.LogWithCookies(r.Method, upstream.Host, outReq.URL.RequestURI(), resp.StatusCode, rawReqHeaders, rawRespHeaders, nil, ct, cookieNames)
				return
			}
		}
		_, _ = io.Copy(w, resp.Body)
		logger.LogWithCookies(r.Method, upstream.Host, outReq.URL.RequestURI(), resp.StatusCode, rawReqHeaders, rawRespHeaders, nil, ct, cookieNames)
		return
	}

	body, truncated, err := rewrite.ReadBody(resp, rewrite.MaxRewriteBytes)
	if err != nil {
		logger.LogWithCookies(r.Method, upstream.Host, outReq.URL.RequestURI(), http.StatusBadGateway, rawReqHeaders, rawRespHeaders, nil, ct, cookieNames)
		http.Error(w, "read upstream body error: "+err.Error(), http.StatusBadGateway)
		return
	}
	if truncated {
		rewrite.ApplyResponseHeaders(w.Header(), resp.Header, upstream, h.reg, mirrored, false, reqOrigin)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		_, _ = io.Copy(w, resp.Body)
		logger.LogWithCookies(r.Method, upstream.Host, outReq.URL.RequestURI(), resp.StatusCode, rawReqHeaders, rawRespHeaders, nil, ct, cookieNames)
		return
	}

	logger.LogWithCookies(r.Method, upstream.Host, outReq.URL.RequestURI(), resp.StatusCode, rawReqHeaders, rawRespHeaders, body, ct, cookieNames)

	out := body
	switch {
	case isHTML:
		if bytes.HasPrefix(bytes.TrimSpace(body), []byte("<")) {
			if rewritten, err := rewrite.RewriteHTML(body, upstream, h.reg, !noJSHook); err == nil {
				out = rewritten
			}
		}
	case isCSS:
		out = []byte(rewrite.RewriteCSS(string(body), upstream, h.reg))
	case isJS:
		out = []byte(rewrite.RewriteJS(string(body), upstream, h.reg))
	}

	rewrite.ApplyResponseHeaders(w.Header(), resp.Header, upstream, h.reg, mirrored, false, reqOrigin)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, isLocal := h.reg.MatchLocalHost(r.Host); !isLocal {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" && !h.reg.IsLocalURL(orig) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	u, err := domainmap.ValidateTargetOrigin(r.URL.Query().Get("origin"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, localOrigin, _, err := h.reg.RegisterOrigin(u)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	prefix := ""
	if id != "" {
		prefix = domainmap.ExtPrefix + id
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"id":     id,
		"prefix": prefix,
		"origin": localOrigin,
	})
}

func (h *Handler) handleLookup(w http.ResponseWriter, r *http.Request) {
	if _, isLocal := h.reg.MatchLocalHost(r.Host); !isLocal {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		p := h.reg.Primary()
		if p == nil {
			http.Error(w, "no primary origin configured", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"origin": p.Scheme + "://" + p.Host,
		})
		return
	}
	u, ok := h.reg.LookupID(id)
	if !ok {
		http.Error(w, "unknown origin id", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"id":     id,
		"origin": u.Scheme + "://" + u.Host,
	})
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func (h *Handler) handleWebSocket(w http.ResponseWriter, r *http.Request, upstream *url.URL) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	_, dialFn, _, _, _, _, insecure, fingerprint, _, _, _ := h.snapshotRuntime()

	host := upstream.Hostname()
	port := upstream.Port()
	if port == "" {
		if upstream.Scheme == "https" || upstream.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)

	upConn, err := dialFn(r.Context(), "tcp", addr)
	if err != nil {
		http.Error(w, "websocket dial failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	if upstream.Scheme == "https" || upstream.Scheme == "wss" {
		tlsCfg := BuildTLSConfig(insecure, fingerprint, true)
		tlsCfg.ServerName = host
		tlsConn := tls.Client(upConn, tlsCfg)
		if herr := tlsConn.HandshakeContext(r.Context()); herr != nil {
			_ = upConn.Close()
			http.Error(w, "websocket tls failed: "+herr.Error(), http.StatusBadGateway)
			return
		}
		upConn = tlsConn
	}
	defer upConn.Close()

	clientConn, buf, err := hj.Hijack()
	if err != nil {
		http.Error(w, "websocket hijack failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	outReq, err := rewrite.PrepareUpstreamRequest(r, upstream, h.reg)
	if err != nil {
		return
	}
	h.jar.Inject(outReq, upstream)
	if err := outReq.Write(upConn); err != nil {
		return
	}
	if buf.Reader.Buffered() > 0 {
		if b, err := buf.Peek(buf.Reader.Buffered()); err == nil {
			_, _ = upConn.Write(b)
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upConn)
		done <- struct{}{}
	}()
	<-done
	_ = upConn.Close()
	_ = clientConn.Close()
	<-done
}