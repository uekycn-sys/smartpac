package inbound_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound/httpsproxy"
	"github.com/uekycn-sys/smartpac/internal/inbound/mixed"
)

func directDial(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
}

func startTestTargetHTTP(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "OK:"+r.URL.Path)
	}))
}

func startTestTargetTLS(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "TLS-OK:"+r.URL.Path)
	}))
}

func TestMixedProxy_SOCKS5_HTTP_CONNECT(t *testing.T) {
	targetHTTP := startTestTargetHTTP(t)
	defer targetHTTP.Close()
	targetTLS := startTestTargetTLS(t)
	defer targetTLS.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := mixed.New("127.0.0.1:0", directDial, "", "", nil)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()

	var listenAddr string
	for i := 0; i < 50; i++ {
		addr := srv.ListenAddr()
		if addr != "127.0.0.1:0" {
			listenAddr = addr
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatal("mixed server did not bind in time")
	}
	defer srv.Close()

	// 1. Test HTTP proxy GET via mixed listener
	t.Run("HTTP", func(t *testing.T) {
		proxyURL, _ := url.Parse("http://" + listenAddr)
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			Timeout:   5 * time.Second,
		}
		resp, err := client.Get(targetHTTP.URL + "/hello")
		if err != nil {
			t.Fatalf("HTTP proxy GET failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "OK:/hello" {
			t.Fatalf("got %q, want OK:/hello", string(body))
		}
	})

	// 2. Test HTTPS CONNECT tunnel via mixed listener
	t.Run("HTTPS_CONNECT", func(t *testing.T) {
		proxyURL, _ := url.Parse("http://" + listenAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			Timeout: 5 * time.Second,
		}
		resp, err := client.Get(targetTLS.URL + "/secure")
		if err != nil {
			t.Fatalf("HTTPS CONNECT GET failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "TLS-OK:/secure" {
			t.Fatalf("got %q, want TLS-OK:/secure", string(body))
		}
	})

	// 3. Test SOCKS5 CONNECT via mixed listener
	t.Run("SOCKS5", func(t *testing.T) {
		tu, _ := url.Parse(targetHTTP.URL)
		portNum, _ := strconv.Atoi(tu.Port())

		conn, err := net.DialTimeout("tcp", listenAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		// Greeting: VER=5, NMETHODS=1, NOAUTH=0
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		var greet [2]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil {
			t.Fatal(err)
		}
		if greet != [2]byte{0x05, 0x00} {
			t.Fatalf("unexpected SOCKS5 greeting reply: %x", greet)
		}

		// CONNECT ATYP=0x03 (domain) to test domain handling too
		host := tu.Hostname()
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, host...)
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(portNum))
		req = append(req, pb[:]...)
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}

		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatal(err)
		}
		if rep[0] != 0x05 || rep[1] != 0x00 {
			t.Fatalf("SOCKS5 connect failed: %x", rep)
		}

		fmt.Fprintf(conn, "GET /socks HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", tu.Host)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "OK:/socks" {
			t.Fatalf("got %q, want OK:/socks", string(body))
		}
	})
}

func TestHTTPSProxy_TLSListener(t *testing.T) {
	targetHTTP := startTestTargetHTTP(t)
	defer targetHTTP.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httpsproxy.New("127.0.0.1:0", "", "", directDial, nil)
	go func() {
		_ = srv.Start(ctx)
	}()

	var listenAddr string
	for i := 0; i < 50; i++ {
		addr := srv.ListenAddr()
		if addr != "127.0.0.1:0" {
			listenAddr = addr
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatal("https proxy did not bind in time")
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("https://" + listenAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get(targetHTTP.URL + "/via-https-proxy")
	if err != nil {
		t.Fatalf("HTTPS proxy GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "OK:/via-https-proxy" {
		t.Fatalf("got %q, want OK:/via-https-proxy", string(body))
	}
}
