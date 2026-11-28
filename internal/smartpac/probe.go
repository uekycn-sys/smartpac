package smartpac

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/uekycn-sys/smartpac/internal/inbound"
)

var reHTTPStatusLine = regexp.MustCompile(`(?i)^HTTP/\d\.\d\s+\d{3}\b`)

// ProbeResult holds the outcome and elapsed milliseconds of a single-channel TLS+HTTP probe.
type ProbeResult struct {
	OK    bool
	Ms    *int64
	Error string
}

// Verdict represents the output of EvaluateRoute's judgment and debounce logic.
type Verdict struct {
	Route        string
	PendingRoute *string
	FailStreak   int
	Changed      bool
	DirectMs     *int64
	ProxyMs      *int64
}

func probeTLSOverDial(ctx context.Context, dialFn inbound.DialFunc, targetHost string, timeout time.Duration) ProbeResult {
	start := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := dialFn(probeCtx, "tcp", net.JoinHostPort(targetHost, "443"))
	if err != nil {
		return ProbeResult{OK: false, Error: err.Error()}
	}
	defer rawConn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         targetHost,
		InsecureSkipVerify: false,
	})
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return ProbeResult{OK: false, Error: err.Error()}
	}
	defer tlsConn.Close()

	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: smart-pac-probe/1.0\r\n\r\n", targetHost)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return ProbeResult{OK: false, Error: err.Error()}
	}

	reader := bufio.NewReaderSize(tlsConn, 1024)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return ProbeResult{OK: false, Error: err.Error()}
	}
	line = strings.TrimRight(line, "\r\n")
	if !reHTTPStatusLine.MatchString(line) {
		return ProbeResult{OK: false, Error: "Invalid HTTP response header"}
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ProbeResult{OK: true, Ms: &ms}
}

// ProbeDirectTLS probes targetHost:443 directly over the local network.
func ProbeDirectTLS(ctx context.Context, targetHost string, timeout time.Duration) ProbeResult {
	d := &net.Dialer{Timeout: timeout}
	return probeTLSOverDial(ctx, d.DialContext, targetHost, timeout)
}

// ProbeProxyTLS probes targetHost:443 through the provided proxy DialFunc.
func ProbeProxyTLS(ctx context.Context, dialProxy inbound.DialFunc, targetHost string, timeout time.Duration) ProbeResult {
	if dialProxy == nil {
		return ProbeResult{OK: false, Error: "no proxy dialer configured"}
	}
	return probeTLSOverDial(ctx, dialProxy, targetHost, timeout)
}

// RunDualChannelProbe runs direct and proxy TLS probes concurrently, falling back to rootHost if both fail.
func RunDualChannelProbe(
	ctx context.Context,
	dialProxy inbound.DialFunc,
	probeHost string,
	rootHost string,
	directTimeout time.Duration,
	proxyTimeout time.Duration,
) (directRes ProbeResult, proxyRes ProbeResult) {
	primary := probeHost
	if primary == "" {
		primary = rootHost
	}

	runPair := func(target string) (ProbeResult, ProbeResult) {
		var dRes, pRes ProbeResult
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			dRes = ProbeDirectTLS(ctx, target, directTimeout)
		}()
		go func() {
			defer wg.Done()
			pRes = ProbeProxyTLS(ctx, dialProxy, target, proxyTimeout)
		}()
		wg.Wait()
		return dRes, pRes
	}

	directRes, proxyRes = runPair(primary)
	if !directRes.OK && !proxyRes.OK && rootHost != "" && primary != rootHost {
		directRes, proxyRes = runPair(rootHost)
	}
	return directRes, proxyRes
}

// EvaluateRoute computes the next routing state and debounce transition from dual-channel probe results.
// Matches smart-pac.js evaluateRoute() logic exactly.
func EvaluateRoute(existing *DomainEntry, directRes, proxyRes ProbeResult) Verdict {
	var prevRoute string
	var prevPending string
	prevFailStreak := 0
	if existing != nil {
		if existing.Route != nil {
			prevRoute = *existing.Route
		}
		if existing.PendingRoute != nil {
			prevPending = *existing.PendingRoute
		}
		prevFailStreak = existing.FailStreak
	}

	directOK := directRes.OK && directRes.Ms != nil
	proxyOK := proxyRes.OK && proxyRes.Ms != nil

	var directMs, proxyMs *int64
	if directOK {
		v := *directRes.Ms
		directMs = &v
	}
	if proxyOK {
		v := *proxyRes.Ms
		proxyMs = &v
	}

	// 1. Both failed
	if !directOK && !proxyOK {
		nextRoute := prevRoute
		if nextRoute == "" {
			nextRoute = "PROXY"
		}
		return Verdict{
			Route:        nextRoute,
			PendingRoute: nil,
			FailStreak:   prevFailStreak + 1,
			Changed:      prevRoute != nextRoute,
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}

	// 2. Single-side failure -> immediate switch
	if !directOK && proxyOK {
		return Verdict{
			Route:        "PROXY",
			PendingRoute: nil,
			FailStreak:   0,
			Changed:      prevRoute != "PROXY",
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}
	if directOK && !proxyOK {
		return Verdict{
			Route:        "DIRECT",
			PendingRoute: nil,
			FailStreak:   0,
			Changed:      prevRoute != "DIRECT",
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}

	// 3. Both succeeded -> evaluate latency thresholds & gray zone
	dMs := *directMs
	pMs := *proxyMs
	var candidate string
	if dMs <= 200 && float64(dMs) <= float64(pMs)*1.25 {
		candidate = "DIRECT"
	} else if dMs > 400 && float64(pMs) < float64(dMs)*0.75 {
		candidate = "PROXY"
	} else {
		if prevRoute != "" {
			candidate = prevRoute
		} else if dMs <= pMs {
			candidate = "DIRECT"
		} else {
			candidate = "PROXY"
		}
	}

	// First-ever decision
	if prevRoute == "" {
		return Verdict{
			Route:        candidate,
			PendingRoute: nil,
			FailStreak:   0,
			Changed:      true,
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}

	// Same as existing route -> clear pending flip
	if candidate == prevRoute {
		return Verdict{
			Route:        prevRoute,
			PendingRoute: nil,
			FailStreak:   0,
			Changed:      false,
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}

	// Opposite conclusion on dual-success -> require 2 consecutive opposite results
	if prevPending == candidate {
		return Verdict{
			Route:        candidate,
			PendingRoute: nil,
			FailStreak:   0,
			Changed:      true,
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}

	return Verdict{
		Route:        prevRoute,
		PendingRoute: strPtr(candidate),
		FailStreak:   0,
		Changed:      false,
		DirectMs:     directMs,
		ProxyMs:      proxyMs,
	}
}
