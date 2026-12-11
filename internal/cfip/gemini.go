package cfip

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	defaultGoogleProbeURL    = "https://www.google.com/generate_204"
	defaultGeminiCheckURL    = "https://gemini.google.com/app"
	defaultGeminiCheckRounds = 3
	browserUserAgent         = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var geminiCountryPattern = regexp.MustCompile(`,2,1,200,"([A-Z]{2,3})"`)

// GeminiCheckResult stores the live availability and detected region from gemini.google.com/app.
type GeminiCheckResult struct {
	Status     string `json:"status"` // "available", "unstable", "restricted", "blocked", "unknown"
	Region     string `json:"region,omitempty"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
	LatencyMs  int64  `json:"latencyMs,omitempty"`
}

// GoogleProbeResult stores multi-round proxied Google speed test and Gemini check results.
type GoogleProbeResult struct {
	MedianMs int64             `json:"medianMs"`
	JitterMs int64             `json:"jitterMs"`
	LossRate float64           `json:"lossRate"`
	Attempts int               `json:"attempts"`
	Success  int               `json:"success"`
	Gemini   GeminiCheckResult `json:"gemini"`
}

func newProxiedHTTPClient(dialFn func(ctx context.Context, network, address string) (net.Conn, error), timeout time.Duration, insecureSkipVerify bool) *http.Client {
	transport := &http.Transport{
		DialContext:         dialFn,
		DisableKeepAlives:   true,
		Proxy:               nil,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureSkipVerify,
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// probeGoogleMultiRound runs rounds sequential HTTPS requests to googleURL through dialFn,
// returning median latency (P50), jitter (max-min), loss rate, and success count.
func probeGoogleMultiRound(
	ctx context.Context,
	dialFn func(ctx context.Context, network, address string) (net.Conn, error),
	googleURL string,
	rounds int,
	roundTimeout time.Duration,
	roundDelay time.Duration,
	insecureSkipVerify bool,
) (medianMs, jitterMs int64, lossRate float64, okCount int) {
	if dialFn == nil {
		return 0, 0, 1.0, 0
	}
	if googleURL == "" {
		googleURL = defaultGoogleProbeURL
	}
	if rounds <= 0 {
		rounds = 4
	}
	if roundTimeout <= 0 {
		roundTimeout = 5 * time.Second
	}

	latencies := make([]int64, 0, rounds)
	for i := 0; i < rounds; i++ {
		if ctx.Err() != nil {
			break
		}
		if i > 0 && roundDelay > 0 {
			timer := time.NewTimer(roundDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				goto done
			case <-timer.C:
			}
		}

		reqCtx, cancel := context.WithTimeout(ctx, roundTimeout)
		client := newProxiedHTTPClient(dialFn, roundTimeout, insecureSkipVerify)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, googleURL, nil)
		if err != nil {
			cancel()
			client.CloseIdleConnections()
			continue
		}
		req.Header.Set("User-Agent", browserUserAgent)

		start := time.Now()
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
				ms := time.Since(start).Milliseconds()
				if ms < 1 {
					ms = 1
				}
				latencies = append(latencies, ms)
			}
		}
		client.CloseIdleConnections()
		cancel()
	}

done:
	okCount = len(latencies)
	if okCount == 0 {
		return 0, 0, 1.0, 0
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	if okCount%2 == 1 {
		medianMs = latencies[okCount/2]
	} else {
		medianMs = (latencies[okCount/2-1] + latencies[okCount/2]) / 2
	}
	if okCount >= 4 {
		// Trim the single worst cold-start TCP retransmit outlier during peak congestion.
		jitterMs = latencies[okCount-2] - latencies[0]
	} else if okCount > 1 {
		jitterMs = latencies[okCount-1] - latencies[0]
	}
	lossRate = float64(rounds-okCount) / float64(rounds)
	return medianMs, jitterMs, lossRate, okCount
}

// checkGemini probes gemini.google.com/app across multiple rounds through dialFn to catch
// intermittent egress-IP contamination (e.g., restricted regions mixed into a PoP's egress pool).
func checkGemini(
	ctx context.Context,
	dialFn func(ctx context.Context, network, address string) (net.Conn, error),
	targetURL string,
	insecureSkipVerify bool,
) GeminiCheckResult {
	return checkGeminiMultiRound(ctx, dialFn, targetURL, defaultGeminiCheckRounds, insecureSkipVerify)
}

func checkGeminiMultiRound(
	ctx context.Context,
	dialFn func(ctx context.Context, network, address string) (net.Conn, error),
	targetURL string,
	rounds int,
	insecureSkipVerify bool,
) GeminiCheckResult {
	if dialFn == nil {
		return GeminiCheckResult{Status: "unknown"}
	}
	if rounds <= 0 {
		rounds = defaultGeminiCheckRounds
	}

	var availableCount int
	var sumAvailableLatency int64
	var firstRegion string
	var lastHTTPStatus int
	var lastLatencyMs int64

	for i := 0; i < rounds; i++ {
		if ctx.Err() != nil {
			break
		}
		res := checkGeminiOnce(ctx, dialFn, targetURL, insecureSkipVerify)
		if res.HTTPStatus != 0 {
			lastHTTPStatus = res.HTTPStatus
		}
		if res.LatencyMs > 0 {
			lastLatencyMs = res.LatencyMs
		}
		switch res.Status {
		case "restricted", "blocked":
			return res
		case "available":
			availableCount++
			sumAvailableLatency += res.LatencyMs
			if firstRegion == "" && res.Region != "" {
				firstRegion = res.Region
			}
		}
	}

	minRequired := rounds
	if rounds > 2 {
		minRequired = rounds - 1
	}
	if availableCount >= minRequired {
		avgLat := sumAvailableLatency / int64(availableCount)
		if avgLat < 1 {
			avgLat = 1
		}
		return GeminiCheckResult{
			Status:     "available",
			Region:     firstRegion,
			HTTPStatus: lastHTTPStatus,
			LatencyMs:  avgLat,
		}
	}

	return GeminiCheckResult{
		Status:     "unknown",
		HTTPStatus: lastHTTPStatus,
		LatencyMs:  lastLatencyMs,
	}
}

// checkGeminiOnce probes gemini.google.com/app once through dialFn and parses the server-detected
// region code from WIZ_global_data (`,2,1,200,"<ISO-3166-1-alpha-3>"`) plus redirect/status checks.
func checkGeminiOnce(
	ctx context.Context,
	dialFn func(ctx context.Context, network, address string) (net.Conn, error),
	targetURL string,
	insecureSkipVerify bool,
) GeminiCheckResult {
	if dialFn == nil {
		return GeminiCheckResult{Status: "unknown"}
	}
	if targetURL == "" {
		targetURL = defaultGeminiCheckURL
	}
	const timeout = 8 * time.Second
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := newProxiedHTTPClient(dialFn, timeout, insecureSkipVerify)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return GeminiCheckResult{Status: "unknown"}
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return GeminiCheckResult{Status: "unknown"}
	}
	defer resp.Body.Close()

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}

	res := GeminiCheckResult{
		Status:     "unknown",
		HTTPStatus: resp.StatusCode,
		LatencyMs:  ms,
	}

	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = strings.ToLower(resp.Request.URL.String())
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || strings.Contains(finalURL, "/sorry") {
		res.Status = "blocked"
		return res
	}
	if strings.Contains(finalURL, "/faq") || strings.Contains(finalURL, "/unsupported") {
		res.Status = "restricted"
		return res
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil && len(bodyBytes) == 0 {
		return res
	}
	body := string(bodyBytes)

	if matches := geminiCountryPattern.FindStringSubmatch(body); len(matches) == 2 {
		rawCode := matches[1]
		cc := Alpha3ToAlpha2(rawCode)
		if cc != "" {
			res.Region = cc
			if GeminiSafety(cc) == "restricted" {
				res.Status = "restricted"
			} else {
				res.Status = "available"
			}
		} else {
			res.Region = rawCode
			res.Status = "available"
		}
		return res
	}

	if resp.StatusCode == http.StatusOK {
		lower := strings.ToLower(body)
		if strings.Contains(lower, "isn't currently supported in your country") ||
			strings.Contains(lower, "gemini.google.com/faq") {
			res.Status = "restricted"
			return res
		}
		if strings.Contains(body, "WIZ_global_data") || strings.Contains(body, "BardChatUi") {
			res.Status = "available"
			return res
		}
	}
	return res
}
