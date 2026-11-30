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

const (
	DefaultDirectFastMs          int64 = 350
	DefaultDirectBorderlineMaxMs int64 = 600
	DefaultDirectSlowProxyMs     int64 = 800
	DefaultStabilityTriggerMs    int64 = 400
	DefaultStabilityExtraSamples       = 2
)

// ProbeResult holds the outcome and elapsed milliseconds of a single-channel TLS+HTTP probe.
type ProbeResult struct {
	OK       bool
	Ms       *int64
	Error    string
	Unstable bool
}

// EvaluateOptions customizes route evaluation thresholds and debounce behavior.
type EvaluateOptions struct {
	ForceImmediate        bool
	DirectSlowThresholdMs int64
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

type singleProber func(ctx context.Context, targetHost string, timeout time.Duration) ProbeResult

// RunDualChannelProbe runs direct and proxy TLS probes concurrently, with multi-sample stability
// and root-host checks for slow direct responses.
func RunDualChannelProbe(
	ctx context.Context,
	dialProxy inbound.DialFunc,
	probeHost string,
	rootHost string,
	directTimeout time.Duration,
	proxyTimeout time.Duration,
) (directRes ProbeResult, proxyRes ProbeResult) {
	return runDualChannelProbeWithProbers(
		ctx,
		probeHost,
		rootHost,
		directTimeout,
		proxyTimeout,
		ProbeDirectTLS,
		func(c context.Context, target string, to time.Duration) ProbeResult {
			return ProbeProxyTLS(c, dialProxy, target, to)
		},
	)
}

func runDualChannelProbeWithProbers(
	ctx context.Context,
	probeHost string,
	rootHost string,
	directTimeout time.Duration,
	proxyTimeout time.Duration,
	directFn singleProber,
	proxyFn singleProber,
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
			dRes = directFn(ctx, target, directTimeout)
		}()
		go func() {
			defer wg.Done()
			pRes = proxyFn(ctx, target, proxyTimeout)
		}()
		wg.Wait()
		return dRes, pRes
	}

	checkedTarget := primary
	directRes, proxyRes = runPair(primary)
	if !directRes.OK && !proxyRes.OK && rootHost != "" && primary != rootHost {
		checkedTarget = rootHost
		directRes, proxyRes = runPair(rootHost)
	}

	// Step B: Multi-sample direct stability verification when direct latency > 400ms.
	if directRes.OK && directRes.Ms != nil && *directRes.Ms > DefaultStabilityTriggerMs {
		worstMs := *directRes.Ms
		for i := 0; i < DefaultStabilityExtraSamples; i++ {
			if ctx.Err() != nil {
				break
			}
			extra := directFn(ctx, checkedTarget, directTimeout)
			if !extra.OK || extra.Ms == nil {
				directRes.Unstable = true
				if extra.Error != "" {
					directRes.Error = extra.Error
				}
				break
			}
			if *extra.Ms > worstMs {
				worstMs = *extra.Ms
			}
		}
		directRes.Ms = &worstMs
	}

	// Step C: Apex and www worst-case verification whenever probing a non-www subdomain
	// succeeds directly, preventing split-CDN subdomains (e.g. clientservices.googleapis.com)
	// from masking a blocked root/www domain regardless of subdomain latency.
	if rootHost != "" && checkedTarget != rootHost && checkedTarget != "www."+rootHost &&
		directRes.OK && !directRes.Unstable && proxyRes.OK && directRes.Ms != nil {
		verifyHost := func(host string) (checkedProxyOK bool) {
			hDirect, hProxy := runPair(host)
			if !hProxy.OK {
				return false
			}
			if !hDirect.OK || hDirect.Ms == nil {
				directRes.Unstable = true
				if hDirect.Error != "" {
					directRes.Error = hDirect.Error
				}
			} else if *hDirect.Ms > *directRes.Ms {
				worst := *hDirect.Ms
				directRes.Ms = &worst
			}
			return true
		}

		if !verifyHost(rootHost) && !directRes.Unstable {
			verifyHost("www." + rootHost)
		}
	}

	return directRes, proxyRes
}

// EvaluateRoute computes the next routing state and debounce transition using default options.
func EvaluateRoute(existing *DomainEntry, directRes, proxyRes ProbeResult) Verdict {
	return EvaluateRouteWithOptions(existing, directRes, proxyRes, EvaluateOptions{})
}

// EvaluateRouteWithOptions computes the next routing state with configurable thresholds and force-immediate mode.
func EvaluateRouteWithOptions(existing *DomainEntry, directRes, proxyRes ProbeResult, opts EvaluateOptions) Verdict {
	slowThreshold := opts.DirectSlowThresholdMs
	if slowThreshold <= 0 {
		slowThreshold = DefaultDirectSlowProxyMs
	}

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
	if directRes.Ms != nil {
		v := *directRes.Ms
		directMs = &v
	}
	if proxyRes.Ms != nil {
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

	// 2. Direct failed or unstable while proxy succeeded -> immediate PROXY
	if (!directOK || directRes.Unstable) && proxyOK {
		return Verdict{
			Route:        "PROXY",
			PendingRoute: nil,
			FailStreak:   0,
			Changed:      prevRoute != "PROXY",
			DirectMs:     directMs,
			ProxyMs:      proxyMs,
		}
	}

	// 3. Direct succeeded & stable while proxy failed -> only allow fast/medium direct; guard slow overseas hosts
	if directOK && !directRes.Unstable && !proxyOK {
		if *directMs <= DefaultDirectBorderlineMaxMs {
			return Verdict{
				Route:        "DIRECT",
				PendingRoute: nil,
				FailStreak:   0,
				Changed:      prevRoute != "DIRECT",
				DirectMs:     directMs,
				ProxyMs:      proxyMs,
			}
		}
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

	// 4. Both succeeded and direct is stable -> evaluate strict-DIRECT / wide-PROXY thresholds
	dMs := *directMs
	pMs := *proxyMs
	var candidate string
	fastToProxy := false

	if dMs >= slowThreshold {
		candidate = "PROXY"
		fastToProxy = true
	} else if dMs <= DefaultDirectFastMs && float64(dMs) <= float64(pMs)*1.25 {
		candidate = "DIRECT"
	} else if dMs <= DefaultDirectBorderlineMaxMs && float64(pMs) >= float64(dMs)*2.0 {
		candidate = "DIRECT"
	} else if dMs > DefaultDirectFastMs && float64(pMs) < float64(dMs)*0.85 {
		candidate = "PROXY"
	} else {
		if prevRoute != "" {
			candidate = prevRoute
		} else if dMs <= DefaultDirectBorderlineMaxMs && dMs <= pMs {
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

	// Asymmetric transition: immediate on force recheck, slow-direct->PROXY, or 2nd consecutive confirmation
	if opts.ForceImmediate || (candidate == "PROXY" && fastToProxy) || prevPending == candidate {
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
