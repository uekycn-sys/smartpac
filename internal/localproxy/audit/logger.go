package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	reBearer = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`)
	reJWT    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reEmail  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reIPv4   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

type Record struct {
	Timestamp  string              `json:"ts"`
	Method     string              `json:"method"`
	Host       string              `json:"host"`
	Path       string              `json:"path"`
	Status     int                 `json:"status"`
	ReqHeaders  map[string][]string `json:"req_headers,omitempty"`
	ResHeaders  map[string][]string `json:"res_headers,omitempty"`
	JSONSchema      any                 `json:"json_schema,omitempty"`
	BodyPreview     string              `json:"body_preview,omitempty"`
	ContentEncoding string              `json:"content_encoding,omitempty"`
	CookieNames     []string            `json:"cookie_names,omitempty"`
}

type Logger struct {
	file        *os.File
	ch          chan Record
	wg          sync.WaitGroup
	primaryHost string

	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
	hostMap   map[string]string
	extCount  int
}

func New(path, primaryHost string) (*Logger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Logger{
		file:        f,
		ch:          make(chan Record, 1024),
		primaryHost: strings.ToLower(strings.TrimSpace(primaryHost)),
		hostMap:     make(map[string]string),
	}
	l.wg.Add(1)
	go l.loop()
	return l, nil
}

func (l *Logger) loop() {
	defer l.wg.Done()
	enc := json.NewEncoder(l.file)
	for rec := range l.ch {
		_ = enc.Encode(rec)
	}
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	var err error
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		close(l.ch)
		l.mu.Unlock()
		l.wg.Wait()
		if l.file != nil {
			err = l.file.Close()
		}
	})
	return err
}

func (l *Logger) Log(method, host, path string, status int, reqHdr, resHdr http.Header, body []byte, contentType string) {
	l.LogWithCookies(method, host, path, status, reqHdr, resHdr, body, contentType, nil)
}

func (l *Logger) LogWithCookies(method, host, path string, status int, reqHdr, resHdr http.Header, body []byte, contentType string, cookieNames []string) {
	if l == nil {
		return
	}
	var contentEncoding string
	if resHdr != nil {
		contentEncoding = strings.ToLower(strings.TrimSpace(resHdr.Get("Content-Encoding")))
	}
	rec := Record{
		Timestamp:       time.Now().UTC().Format(time.RFC3339Nano),
		Method:          method,
		Host:            l.redactHost(host),
		Path:            l.redactText(path),
		Status:          status,
		ReqHeaders:      l.redactHeaders(reqHdr),
		ResHeaders:      l.redactHeaders(resHdr),
		ContentEncoding: contentEncoding,
		CookieNames:     cookieNames,
	}
	if len(body) > 0 {
		if strings.Contains(strings.ToLower(contentType), "application/json") {
			var parsed any
			if json.Unmarshal(body, &parsed) == nil {
				rec.JSONSchema = extractSchema(parsed)
			}
		} else if len(body) <= 256 && utf8.Valid(body) {
			trimmed := strings.TrimSpace(string(body))
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				var parsed any
				if json.Unmarshal([]byte(trimmed), &parsed) == nil {
					rec.JSONSchema = extractSchema(parsed)
				}
			}
			if rec.JSONSchema == nil && trimmed != "" {
				singleLine := strings.ReplaceAll(strings.ReplaceAll(trimmed, "\r", " "), "\n", " ")
				rec.BodyPreview = l.redactText(singleLine)
			}
		}
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	select {
	case l.ch <- rec:
	default:
		// Drop when buffer is full to never block the proxy hot path
	}
	l.mu.Unlock()
}

func (l *Logger) redactHost(host string) string {
	h := strings.ToLower(host)
	if h == "" {
		return ""
	}
	if h == l.primaryHost {
		return "PRIMARY_HOST"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if alias, ok := l.hostMap[h]; ok {
		return alias
	}
	l.extCount++
	alias := fmt.Sprintf("EXT_HOST_%d", l.extCount)
	l.hostMap[h] = alias
	return alias
}

func (l *Logger) redactHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "set-cookie" || lk == "authorization" || lk == "proxy-authorization" {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		redacted := make([]string, len(vals))
		for i, v := range vals {
			redacted[i] = l.redactText(v)
		}
		out[k] = redacted
	}
	return out
}

func (l *Logger) redactText(s string) string {
	s = reBearer.ReplaceAllString(s, "Bearer [TOKEN]")
	s = reJWT.ReplaceAllString(s, "[JWT]")
	s = reEmail.ReplaceAllString(s, "[EMAIL]")
	s = reIPv4.ReplaceAllString(s, "[IP]")
	if l.primaryHost != "" {
		s = strings.ReplaceAll(s, l.primaryHost, "PRIMARY_HOST")
	}
	l.mu.Lock()
	for h, alias := range l.hostMap {
		s = strings.ReplaceAll(s, h, alias)
	}
	l.mu.Unlock()
	return s
}

func extractSchema(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = extractSchema(val)
		}
		return out
	case []any:
		if len(x) == 0 {
			return []any{}
		}
		return []any{extractSchema(x[0])}
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T", x)
	}
}