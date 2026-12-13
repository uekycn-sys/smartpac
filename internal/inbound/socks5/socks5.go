package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
)

const (
	socksVersion    byte = 0x05
	authNone        byte = 0x00
	authUserPass    byte = 0x02
	authNoAccept    byte = 0xFF
	cmdConnect      byte = 0x01
	cmdUDPAssociate byte = 0x03
	atypIPv4        byte = 0x01
	atypDomain      byte = 0x03
	atypIPv6        byte = 0x04
	repSuccess    byte = 0x00
	repGenFail    byte = 0x01
	repNetUnreach byte = 0x03
	repHostUnrch  byte = 0x04
	repConnRefuse byte = 0x05
	repCmdUnsupp  byte = 0x07
	repAtypUnsupp byte = 0x08
)

// Auth holds optional username/password credentials for RFC 1929 SOCKS5 auth.
type Auth struct {
	Username string
	Password string
}

func (a *Auth) enabled() bool {
	return a != nil && (a.Username != "" || a.Password != "")
}

// ErrFragmentedUDP indicates a SOCKS5 UDP datagram with a non-zero FRAG field.
var ErrFragmentedUDP = errors.New("fragmented SOCKS5 UDP datagrams are not supported")

// HandleConn handles a single SOCKS5 TCP CONNECT connection (RFC 1928).
func HandleConn(ctx context.Context, conn net.Conn, dialFn inbound.DialFunc, auth *Auth) {
	HandleConnWithUDP(ctx, conn, dialFn, nil, auth)
}

// HandleConnWithUDP handles a single SOCKS5 connection supporting both CONNECT and UDP ASSOCIATE.
func HandleConnWithUDP(ctx context.Context, conn net.Conn, dialFn inbound.DialFunc, packetDialFn inbound.PacketDialFunc, auth *Auth) {
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := negotiateAuth(conn, auth); err != nil {
		return
	}

	cmd, targetAddr, reqErr := readRequest(conn)
	if reqErr != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case cmdConnect:
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()

		remote, err := dialFn(dialCtx, "tcp", targetAddr)
		if err != nil {
			_ = sendReply(conn, mapDialError(err))
			return
		}
		if err := sendReply(conn, repSuccess); err != nil {
			_ = remote.Close()
			return
		}
		inbound.Relay(conn, remote)

	case cmdUDPAssociate:
		handleUDPAssociate(ctx, conn, packetDialFn)
	}
}

func negotiateAuth(conn net.Conn, auth *Auth) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socksVersion {
		return fmt.Errorf("unsupported socks version %d", hdr[0])
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = conn.Write([]byte{socksVersion, authNoAccept})
		return errors.New("no auth methods")
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	want := authNone
	if auth.enabled() {
		want = authUserPass
	}
	supported := false
	for _, m := range methods {
		if m == want {
			supported = true
			break
		}
	}
	if !supported {
		_, _ = conn.Write([]byte{socksVersion, authNoAccept})
		return errors.New("no acceptable auth method")
	}
	if _, err := conn.Write([]byte{socksVersion, want}); err != nil {
		return err
	}
	if want == authUserPass {
		return verifyUserPass(conn, auth)
	}
	return nil
}

func verifyUserPass(conn net.Conn, auth *Auth) error {
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return err
	}
	if verLen[0] != 0x01 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return errors.New("unsupported userpass version")
	}
	uBuf := make([]byte, int(verLen[1]))
	if _, err := io.ReadFull(conn, uBuf); err != nil {
		return err
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return err
	}
	pBuf := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(conn, pBuf); err != nil {
		return err
	}
	if string(uBuf) != auth.Username || string(pBuf) != auth.Password {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return errors.New("invalid credentials")
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err
}

func readRequest(conn net.Conn) (byte, string, error) {
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return 0, "", err
	}
	if req[0] != socksVersion {
		_ = sendReply(conn, repGenFail)
		return 0, "", errors.New("invalid version")
	}
	if req[1] != cmdConnect && req[1] != cmdUDPAssociate {
		_ = sendReply(conn, repCmdUnsupp)
		return 0, "", fmt.Errorf("unsupported command %d", req[1])
	}

	var host string
	switch req[3] {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return 0, "", err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			return 0, "", err
		}
		domain := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return 0, "", err
		}
		host = string(domain)
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return 0, "", err
		}
		host = net.IP(ip[:]).String()
	default:
		_ = sendReply(conn, repAtypUnsupp)
		return 0, "", fmt.Errorf("unsupported atyp %d", req[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return 0, "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return req[1], net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func sendReply(conn net.Conn, rep byte) error {
	return sendReplyAddr(conn, rep, nil)
}

func sendReplyAddr(conn net.Conn, rep byte, addr *net.UDPAddr) error {
	if addr != nil && addr.IP != nil {
		if ip4 := addr.IP.To4(); ip4 != nil {
			reply := make([]byte, 10)
			reply[0] = socksVersion
			reply[1] = rep
			reply[2] = 0x00
			reply[3] = atypIPv4
			copy(reply[4:8], ip4)
			binary.BigEndian.PutUint16(reply[8:10], uint16(addr.Port))
			_, err := conn.Write(reply)
			return err
		}
		if ip16 := addr.IP.To16(); ip16 != nil {
			reply := make([]byte, 22)
			reply[0] = socksVersion
			reply[1] = rep
			reply[2] = 0x00
			reply[3] = atypIPv6
			copy(reply[4:20], ip16)
			binary.BigEndian.PutUint16(reply[20:22], uint16(addr.Port))
			_, err := conn.Write(reply)
			return err
		}
	}
	reply := []byte{socksVersion, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := conn.Write(reply)
	return err
}

func handleUDPAssociate(ctx context.Context, conn net.Conn, packetDialFn inbound.PacketDialFunc) {
	if packetDialFn == nil {
		_ = sendReply(conn, repCmdUnsupp)
		return
	}

	bindIP := net.IPv4(127, 0, 0, 1)
	if tcpLocal, ok := conn.LocalAddr().(*net.TCPAddr); ok && tcpLocal.IP != nil && !tcpLocal.IP.IsUnspecified() {
		bindIP = tcpLocal.IP
	}
	var tcpPeerIP net.IP
	if tcpRemote, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tcpRemote.IP != nil && !tcpRemote.IP.IsUnspecified() {
		tcpPeerIP = tcpRemote.IP
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = sendReply(conn, repGenFail)
		return
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 20*time.Second)
	upstream, err := packetDialFn(dialCtx)
	dialCancel()
	if err != nil {
		_ = udpConn.Close()
		_ = sendReply(conn, mapDialError(err))
		return
	}

	relayAddr, _ := udpConn.LocalAddr().(*net.UDPAddr)
	if err := sendReplyAddr(conn, repSuccess, relayAddr); err != nil {
		_ = udpConn.Close()
		_ = upstream.Close()
		return
	}

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	var clientAddr atomic.Pointer[net.UDPAddr]
	var wg sync.WaitGroup

	// Tear down UDP relay socket, upstream PacketConn, and TCP control conn on cancellation.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-sessionCtx.Done()
		_ = udpConn.Close()
		_ = upstream.Close()
		_ = conn.Close()
	}()

	// Monitor TCP control connection; RFC 1928 ties UDP association lifetime to it.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer sessionCancel()
		var buf [1]byte
		for {
			if _, rerr := conn.Read(buf[:]); rerr != nil {
				return
			}
		}
	}()

	// Upstream -> Client relay loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer sessionCancel()
		buf := make([]byte, 65535)
		for {
			n, srcAddr, rerr := upstream.ReadFrom(buf)
			if rerr != nil {
				return
			}
			ca := clientAddr.Load()
			if ca == nil {
				continue
			}
			pkt, encErr := EncodeUDPDatagram(srcAddr, buf[:n])
			if encErr != nil {
				continue
			}
			if _, werr := udpConn.WriteToUDP(pkt, ca); werr != nil && sessionCtx.Err() != nil {
				return
			}
		}
	}()

	// Client -> Upstream relay loop.
	buf := make([]byte, 65535)
	for {
		n, raddr, rerr := udpConn.ReadFromUDP(buf)
		if rerr != nil {
			break
		}
		if tcpPeerIP != nil && raddr != nil && !raddr.IP.Equal(tcpPeerIP) {
			continue
		}
		clientAddr.Store(raddr)

		dstAddr, payload, decErr := DecodeUDPDatagram(buf[:n])
		if decErr != nil {
			// Silently drop fragmented (FRAG != 0) or malformed datagrams.
			continue
		}
		if _, werr := upstream.WriteTo(payload, dstAddr); werr != nil && sessionCtx.Err() != nil {
			break
		}
	}

	sessionCancel()
	wg.Wait()
}

// DecodeUDPDatagram decodes a RFC 1928 SOCKS5 UDP request/reply header and returns dstAddr and payload.
func DecodeUDPDatagram(pkt []byte) (string, []byte, error) {
	if len(pkt) < 4 {
		return "", nil, errors.New("socks5 udp datagram too short")
	}
	if pkt[2] != 0x00 {
		return "", nil, ErrFragmentedUDP
	}

	var host string
	var offset int
	switch pkt[3] {
	case atypIPv4:
		if len(pkt) < 10 {
			return "", nil, errors.New("socks5 udp ipv4 header too short")
		}
		host = net.IP(pkt[4:8]).String()
		offset = 8
	case atypDomain:
		if len(pkt) < 5 {
			return "", nil, errors.New("socks5 udp domain header too short")
		}
		dLen := int(pkt[4])
		if len(pkt) < 5+dLen+2 {
			return "", nil, errors.New("socks5 udp domain header truncated")
		}
		host = string(pkt[5 : 5+dLen])
		offset = 5 + dLen
	case atypIPv6:
		if len(pkt) < 22 {
			return "", nil, errors.New("socks5 udp ipv6 header too short")
		}
		host = net.IP(pkt[4:20]).String()
		offset = 20
	default:
		return "", nil, fmt.Errorf("unsupported socks5 udp atyp %d", pkt[3])
	}

	port := binary.BigEndian.Uint16(pkt[offset : offset+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[offset+2:], nil
}

// EncodeUDPDatagram encodes srcAddr and payload into a RFC 1928 SOCKS5 UDP datagram (FRAG=0).
func EncodeUDPDatagram(srcAddr net.Addr, payload []byte) ([]byte, error) {
	var (
		ip   net.IP
		host string
		port int
	)

	if udpAddr, ok := srcAddr.(*net.UDPAddr); ok && udpAddr != nil {
		ip = udpAddr.IP
		port = udpAddr.Port
	} else if srcAddr != nil {
		h, pStr, err := net.SplitHostPort(srcAddr.String())
		if err != nil {
			return nil, fmt.Errorf("invalid udp source addr %q: %w", srcAddr.String(), err)
		}
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p < 0 || p > 65535 {
			return nil, fmt.Errorf("invalid udp source port %q", pStr)
		}
		port = p
		if parsed := net.ParseIP(h); parsed != nil {
			ip = parsed
		} else {
			host = h
		}
	} else {
		ip = net.IPv4zero
	}

	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 10+len(payload))
			out[3] = atypIPv4
			copy(out[4:8], ip4)
			binary.BigEndian.PutUint16(out[8:10], uint16(port))
			copy(out[10:], payload)
			return out, nil
		}
		if ip16 := ip.To16(); ip16 != nil {
			out := make([]byte, 22+len(payload))
			out[3] = atypIPv6
			copy(out[4:20], ip16)
			binary.BigEndian.PutUint16(out[20:22], uint16(port))
			copy(out[22:], payload)
			return out, nil
		}
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid domain length %d for socks5 udp datagram", len(host))
	}
	out := make([]byte, 7+len(host)+len(payload))
	out[3] = atypDomain
	out[4] = byte(len(host))
	copy(out[5:5+len(host)], host)
	binary.BigEndian.PutUint16(out[5+len(host):7+len(host)], uint16(port))
	copy(out[7+len(host):], payload)
	return out, nil
}

func mapDialError(err error) byte {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Timeout() {
			return repHostUnrch
		}
	}
	return repConnRefuse
}
