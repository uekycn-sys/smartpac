package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
)

const (
	socksVersion  byte = 0x05
	authNone      byte = 0x00
	authUserPass  byte = 0x02
	authNoAccept  byte = 0xFF
	cmdConnect    byte = 0x01
	atypIPv4      byte = 0x01
	atypDomain    byte = 0x03
	atypIPv6      byte = 0x04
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

// HandleConn handles a single SOCKS5 connection (RFC 1928) using dialFn for outbound connections.
func HandleConn(ctx context.Context, conn net.Conn, dialFn inbound.DialFunc, auth *Auth) {
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := negotiateAuth(conn, auth); err != nil {
		return
	}

	targetAddr, atypErr := readConnectRequest(conn)
	if atypErr != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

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

func readConnectRequest(conn net.Conn) (string, error) {
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return "", err
	}
	if req[0] != socksVersion {
		_ = sendReply(conn, repGenFail)
		return "", errors.New("invalid version")
	}
	if req[1] != cmdConnect {
		_ = sendReply(conn, repCmdUnsupp)
		return "", fmt.Errorf("unsupported command %d", req[1])
	}

	var host string
	switch req[3] {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			return "", err
		}
		domain := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", err
		}
		host = string(domain)
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		_ = sendReply(conn, repAtypUnsupp)
		return "", fmt.Errorf("unsupported atyp %d", req[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func sendReply(conn net.Conn, rep byte) error {
	reply := []byte{socksVersion, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := conn.Write(reply)
	return err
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
