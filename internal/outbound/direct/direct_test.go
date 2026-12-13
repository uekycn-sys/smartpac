package direct

import (
	"context"
	"net"
	"testing"
	"time"
)

func startUDPEchoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(append([]byte("echo:"), buf[:n]...), raddr)
		}
	}()
	return conn.LocalAddr().String(), func() { _ = conn.Close() }
}

func TestDirectOutbound_DialPacketIPv4AndDomain(t *testing.T) {
	echoAddr, stopEcho := startUDPEchoServer(t)
	defer stopEcho()
	_, port, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}

	ob := New("")
	defer ob.Close()

	pc, err := ob.DialPacket(context.Background())
	if err != nil {
		t.Fatalf("DialPacket failed: %v", err)
	}
	defer pc.Close()

	// 1. Direct IPv4 destination
	if _, err := pc.WriteTo([]byte("ping-v4"), echoAddr); err != nil {
		t.Fatalf("WriteTo ipv4 failed: %v", err)
	}
	buf := make([]byte, 128)
	n, src, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom ipv4 failed: %v", err)
	}
	if string(buf[:n]) != "echo:ping-v4" {
		t.Fatalf("got %q, want echo:ping-v4", string(buf[:n]))
	}
	if src == nil || src.String() != echoAddr {
		t.Fatalf("src = %v, want %s", src, echoAddr)
	}

	// 2. Domain destination ("localhost:<port>")
	if _, err := pc.WriteTo([]byte("ping-domain"), net.JoinHostPort("localhost", port)); err != nil {
		t.Fatalf("WriteTo domain failed: %v", err)
	}
	done := make(chan string, 1)
	go func() {
		n, _, rerr := pc.ReadFrom(buf)
		if rerr == nil {
			done <- string(buf[:n])
		}
	}()
	select {
	case got := <-done:
		if got != "echo:ping-domain" {
			t.Fatalf("got %q, want echo:ping-domain", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for domain UDP echo")
	}

	// 3. Invalid destination returns error
	if _, err := pc.WriteTo([]byte("bad"), "missing-port"); err == nil {
		t.Fatalf("expected error for invalid udp address")
	}
}
