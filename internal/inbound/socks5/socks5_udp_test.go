package socks5_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound/socks5"
	"github.com/uekycn-sys/smartpac/internal/outbound"
	"github.com/uekycn-sys/smartpac/internal/outbound/direct"
)

type trackingPacketConn struct {
	outbound.PacketConn
	closed  atomic.Bool
	closeCh chan struct{}
}

func (t *trackingPacketConn) Close() error {
	if t.closed.CompareAndSwap(false, true) {
		close(t.closeCh)
	}
	return t.PacketConn.Close()
}

func startLoopbackUDPEcho(t *testing.T) (string, func()) {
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
			_, _ = conn.WriteToUDP(append([]byte("udp:"), buf[:n]...), raddr)
		}
	}()
	return conn.LocalAddr().String(), func() { _ = conn.Close() }
}

func TestUDPDatagramCodec(t *testing.T) {
	// IPv4 roundtrip
	pkt4, err := socks5.EncodeUDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5353}, []byte("abc"))
	if err != nil {
		t.Fatalf("encode ipv4: %v", err)
	}
	addr, payload, err := socks5.DecodeUDPDatagram(pkt4)
	if err != nil || addr != "1.2.3.4:5353" || string(payload) != "abc" {
		t.Fatalf("decode ipv4 = (%q, %q, %v)", addr, string(payload), err)
	}

	// IPv6 roundtrip
	pkt6, err := socks5.EncodeUDPDatagram(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}, []byte("v6"))
	if err != nil {
		t.Fatalf("encode ipv6: %v", err)
	}
	addr, payload, err = socks5.DecodeUDPDatagram(pkt6)
	if err != nil || addr != "[2001:db8::1]:443" || string(payload) != "v6" {
		t.Fatalf("decode ipv6 = (%q, %q, %v)", addr, string(payload), err)
	}

	// Domain roundtrip
	domAddr := testUDPAddr("dns.google:53")
	pktDom, err := socks5.EncodeUDPDatagram(domAddr, []byte("query"))
	if err != nil {
		t.Fatalf("encode domain: %v", err)
	}
	addr, payload, err = socks5.DecodeUDPDatagram(pktDom)
	if err != nil || addr != "dns.google:53" || string(payload) != "query" {
		t.Fatalf("decode domain = (%q, %q, %v)", addr, string(payload), err)
	}

	// Non-zero FRAG must be rejected
	pkt4[2] = 0x01
	if _, _, err := socks5.DecodeUDPDatagram(pkt4); !errors.Is(err, socks5.ErrFragmentedUDP) {
		t.Fatalf("expected ErrFragmentedUDP, got %v", err)
	}
}

type testUDPAddr string

func (a testUDPAddr) Network() string { return "udp" }
func (a testUDPAddr) String() string  { return string(a) }

func TestSOCKS5_UDPAssociate_EndToEndAndCleanup(t *testing.T) {
	echoAddr, stopEcho := startLoopbackUDPEcho(t)
	defer stopEcho()
	_, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoPort, _ := strconv.Atoi(echoPortStr)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	directOb := direct.New("")
	var upstreamTracked *trackingPacketConn
	handlerDone := make(chan struct{})

	go func() {
		defer close(handlerDone)
		srvConn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		socks5.HandleConnWithUDP(context.Background(), srvConn, directOb.DialContext, func(ctx context.Context) (outbound.PacketConn, error) {
			pc, derr := directOb.DialPacket(ctx)
			if derr != nil {
				return nil, derr
			}
			upstreamTracked = &trackingPacketConn{PacketConn: pc, closeCh: make(chan struct{})}
			return upstreamTracked, nil
		}, nil)
	}()

	tcpConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer tcpConn.Close()

	// 1. Greeting: NOAUTH
	if _, err := tcpConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(tcpConn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("greeting reply = %x, err = %v", greet, err)
	}

	// 2. UDP ASSOCIATE request (0.0.0.0:0)
	if _, err := tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(tcpConn, rep[:]); err != nil {
		t.Fatalf("read udp associate reply: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 || rep[3] != 0x01 {
		t.Fatalf("unexpected udp associate reply: %x", rep)
	}
	relayIP := net.IP(rep[4:8])
	relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
	if relayPort == 0 {
		t.Fatalf("expected non-zero relay port, got 0")
	}
	relayUDPAddr := &net.UDPAddr{IP: relayIP, Port: relayPort}

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	_ = clientUDP.SetDeadline(time.Now().Add(3 * time.Second))

	// 3. Send fragmented datagram (FRAG=1) -> must be dropped silently.
	fragPkt, err := socks5.EncodeUDPDatagram(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echoPort}, []byte("drop-me"))
	if err != nil {
		t.Fatal(err)
	}
	fragPkt[2] = 0x01
	if _, err := clientUDP.WriteToUDP(fragPkt, relayUDPAddr); err != nil {
		t.Fatal(err)
	}

	// 4. Send IPv4 UDP datagram -> expect echo.
	pktV4, err := socks5.EncodeUDPDatagram(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echoPort}, []byte("hello-v4"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientUDP.WriteToUDP(pktV4, relayUDPAddr); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, 2048)
	n, _, err := clientUDP.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("read ipv4 echo: %v", err)
	}
	srcAddr, payload, err := socks5.DecodeUDPDatagram(respBuf[:n])
	if err != nil {
		t.Fatalf("decode ipv4 echo: %v", err)
	}
	if srcAddr != echoAddr || string(payload) != "udp:hello-v4" {
		t.Fatalf("ipv4 echo = (%q, %q), want (%q, udp:hello-v4)", srcAddr, string(payload), echoAddr)
	}

	// 5. Send domain UDP datagram ("localhost:<port>") -> expect echo.
	pktDom, err := socks5.EncodeUDPDatagram(testUDPAddr(net.JoinHostPort("localhost", echoPortStr)), []byte("hello-dom"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientUDP.WriteToUDP(pktDom, relayUDPAddr); err != nil {
		t.Fatal(err)
	}
	n, _, err = clientUDP.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("read domain echo: %v", err)
	}
	_, payload, err = socks5.DecodeUDPDatagram(respBuf[:n])
	if err != nil {
		t.Fatalf("decode domain echo: %v", err)
	}
	if string(payload) != "udp:hello-dom" {
		t.Fatalf("domain echo = %q, want udp:hello-dom", string(payload))
	}

	// 6. Close TCP control connection -> upstream PacketConn & handler goroutines must exit promptly.
	_ = tcpConn.Close()
	select {
	case <-upstreamTracked.closeCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected upstream PacketConn to close when TCP control connection closed")
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected SOCKS5 UDP handler goroutines to exit cleanly")
	}
}
