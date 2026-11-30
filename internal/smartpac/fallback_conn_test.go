package smartpac

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func buildFakeTLSRecord(recordType byte, payloadLen int, fill byte) []byte {
	rec := make([]byte, 5+payloadLen)
	rec[0] = recordType
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	for i := 5; i < len(rec); i++ {
		rec[i] = fill
	}
	return rec
}

func TestTLSFallbackConnDirectSuccess(t *testing.T) {
	directClient, directServer := net.Pipe()
	defer directClient.Close()
	defer directServer.Close()

	hello := buildFakeTLSRecord(0x16, 120, 0xAA)
	serverHello := buildFakeTLSRecord(0x16, 64, 0xBB)

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(directServer, buf); err != nil {
			t.Errorf("direct server read hello: %v", err)
			return
		}
		if !bytes.Equal(buf, hello) {
			t.Errorf("direct server hello mismatch")
			return
		}
		if _, err := directServer.Write(serverHello); err != nil {
			t.Errorf("direct server write ServerHello: %v", err)
			return
		}
		// Verify subsequent fast-path write/read
		ping := make([]byte, 4)
		if _, err := io.ReadFull(directServer, ping); err != nil {
			t.Errorf("direct server read ping: %v", err)
			return
		}
		_, _ = directServer.Write([]byte("pong"))
	}()

	var failCalled atomic.Bool
	var upstreamCalled atomic.Bool
	fc := newTLSFallbackConn(
		directClient,
		"example.com:443",
		time.Second,
		func(_ context.Context, _, _ string) (net.Conn, error) {
			upstreamCalled.Store(true)
			return nil, io.EOF
		},
		func(_ string) {
			failCalled.Store(true)
		},
	)
	defer fc.Close()

	if n, err := fc.Write(hello); err != nil || n != len(hello) {
		t.Fatalf("Write(hello) = (%d, %v)", n, err)
	}
	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(fc, got); err != nil {
		t.Fatalf("Read(ServerHello) = %v", err)
	}
	if !bytes.Equal(got, serverHello) {
		t.Fatalf("ServerHello mismatch")
	}
	if failCalled.Load() || upstreamCalled.Load() {
		t.Fatalf("unexpected fallback on direct TLS success")
	}

	if _, err := fc.Write([]byte("ping")); err != nil {
		t.Fatalf("fast-path Write(ping) = %v", err)
	}
	pong := make([]byte, 4)
	if _, err := io.ReadFull(fc, pong); err != nil || string(pong) != "pong" {
		t.Fatalf("fast-path Read(pong) = (%q, %v)", pong, err)
	}
	<-serverDone
}

func TestTLSFallbackConnResetFallback(t *testing.T) {
	directClient, directServer := net.Pipe()
	defer directClient.Close()
	defer directServer.Close()

	upClient, upServer := net.Pipe()
	defer upClient.Close()
	defer upServer.Close()

	hello := buildFakeTLSRecord(0x16, 90, 0xCC)
	serverHello := buildFakeTLSRecord(0x16, 50, 0xDD)

	// Direct server reads ClientHello and immediately resets/closes without replying
	go func() {
		buf := make([]byte, len(hello))
		_, _ = io.ReadFull(directServer, buf)
		_ = directServer.Close()
	}()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(upServer, buf); err != nil {
			t.Errorf("upstream server read hello: %v", err)
			return
		}
		if !bytes.Equal(buf, hello) {
			t.Errorf("upstream replayed hello mismatch")
			return
		}
		_, _ = upServer.Write(serverHello)
	}()

	var failCalled atomic.Bool
	fc := newTLSFallbackConn(
		directClient,
		"oauth2.googleapis.com:443",
		time.Second,
		func(_ context.Context, _, _ string) (net.Conn, error) {
			return upClient, nil
		},
		func(_ string) {
			failCalled.Store(true)
		},
	)
	defer fc.Close()

	if n, err := fc.Write(hello); err != nil || n != len(hello) {
		t.Fatalf("Write(hello) = (%d, %v)", n, err)
	}
	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(fc, got); err != nil {
		t.Fatalf("Read(ServerHello from upstream) = %v", err)
	}
	if !bytes.Equal(got, serverHello) {
		t.Fatalf("upstream ServerHello mismatch")
	}
	if !failCalled.Load() {
		t.Fatalf("expected onDirectFail to be called on direct reset")
	}
	<-upDone
}

func TestTLSFallbackConnTimeoutFallback(t *testing.T) {
	directClient, directServer := net.Pipe()
	defer directClient.Close()
	defer directServer.Close()

	upClient, upServer := net.Pipe()
	defer upClient.Close()
	defer upServer.Close()

	hello := buildFakeTLSRecord(0x16, 80, 0x11)
	serverHello := buildFakeTLSRecord(0x16, 40, 0x22)

	// Direct server drains ClientHello and stalls forever (simulates GFW blackhole)
	go func() {
		_, _ = io.Copy(io.Discard, directServer)
	}()

	go func() {
		buf := make([]byte, len(hello))
		_, _ = io.ReadFull(upServer, buf)
		_, _ = upServer.Write(serverHello)
	}()

	var failCalled atomic.Bool
	fc := newTLSFallbackConn(
		directClient,
		"blocked.example.com:443",
		80*time.Millisecond,
		func(_ context.Context, _, _ string) (net.Conn, error) {
			return upClient, nil
		},
		func(_ string) {
			failCalled.Store(true)
		},
	)
	defer fc.Close()

	if _, err := fc.Write(hello); err != nil {
		t.Fatalf("Write(hello) = %v", err)
	}
	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(fc, got); err != nil {
		t.Fatalf("Read(ServerHello) = %v", err)
	}
	if !bytes.Equal(got, serverHello) || !failCalled.Load() {
		t.Fatalf("timeout fallback mismatch: failCalled=%v", failCalled.Load())
	}
}

func TestTLSFallbackConnFragmentedClientHello(t *testing.T) {
	directClient, directServer := net.Pipe()
	defer directClient.Close()
	defer directServer.Close()

	upClient, upServer := net.Pipe()
	defer upClient.Close()
	defer upServer.Close()

	// Large post-quantum ClientHello (~1800 bytes) split into 3 Write calls
	hello := buildFakeTLSRecord(0x16, 1800, 0x55)
	serverHello := buildFakeTLSRecord(0x16, 48, 0x66)

	go func() {
		buf := make([]byte, 2048)
		_, _ = directServer.Read(buf)
		_ = directServer.Close()
	}()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(upServer, buf); err != nil {
			t.Errorf("upstream read fragmented hello: %v", err)
			return
		}
		if !bytes.Equal(buf, hello) {
			t.Errorf("replayed fragmented ClientHello mismatch")
			return
		}
		_, _ = upServer.Write(serverHello)
	}()

	var failCalled atomic.Bool
	fc := newTLSFallbackConn(
		directClient,
		"pq.example.com:443",
		time.Second,
		func(_ context.Context, _, _ string) (net.Conn, error) {
			return upClient, nil
		},
		func(_ string) {
			failCalled.Store(true)
		},
	)
	defer fc.Close()

	// Fragment 1: only 3 bytes of TLS header
	if _, err := fc.Write(hello[:3]); err != nil {
		t.Fatalf("Write frag 1: %v", err)
	}
	// Fragment 2: rest of header + half payload
	if _, err := fc.Write(hello[3:900]); err != nil {
		t.Fatalf("Write frag 2: %v", err)
	}
	if failCalled.Load() {
		t.Fatalf("fallback triggered prematurely before full ClientHello")
	}
	// Fragment 3: remainder of record
	if _, err := fc.Write(hello[900:]); err != nil {
		t.Fatalf("Write frag 3: %v", err)
	}

	got := make([]byte, len(serverHello))
	if _, err := io.ReadFull(fc, got); err != nil {
		t.Fatalf("Read(ServerHello): %v", err)
	}
	if !bytes.Equal(got, serverHello) || !failCalled.Load() {
		t.Fatalf("fragmented ClientHello fallback failed")
	}
	<-upDone
}

func TestTLSFallbackConnNonTLSPassthrough(t *testing.T) {
	directClient, directServer := net.Pipe()
	defer directClient.Close()
	defer directServer.Close()

	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	go func() {
		buf := make([]byte, len(payload))
		_, _ = io.ReadFull(directServer, buf)
		_, _ = directServer.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	}()

	var upstreamCalled atomic.Bool
	fc := newTLSFallbackConn(
		directClient,
		"example.com:443",
		time.Second,
		func(_ context.Context, _, _ string) (net.Conn, error) {
			upstreamCalled.Store(true)
			return nil, io.EOF
		},
		nil,
	)
	defer fc.Close()

	if _, err := fc.Write(payload); err != nil {
		t.Fatalf("Write non-TLS: %v", err)
	}
	resp := make([]byte, 19)
	if _, err := io.ReadFull(fc, resp); err != nil || string(resp) != "HTTP/1.1 200 OK\r\n\r\n" {
		t.Fatalf("Read non-TLS = (%q, %v)", resp, err)
	}
	if upstreamCalled.Load() {
		t.Fatalf("non-TLS passthrough should not trigger upstream")
	}
}

func TestTLSFallbackConnCloseBeforeWrite(t *testing.T) {
	directClient, directServer := net.Pipe()
	defer directServer.Close()

	fc := newTLSFallbackConn(directClient, "example.com:443", time.Second, nil, nil)

	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := fc.Read(buf)
		readErrCh <- err
	}()

	time.Sleep(20 * time.Millisecond)
	_ = fc.Close()

	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatalf("expected error from Read after Close")
		}
	case <-time.After(time.Second):
		t.Fatalf("Read blocked after Close (goroutine leak)")
	}
}
