package cfip

import (
	"path/filepath"
	"testing"
	"time"
)

func TestShouldEscalatePoolScanOnDegradedPeakResults(t *testing.T) {
	degraded := []IPResult{
		{IP: "104.21.236.6", LatencyMs: 603, GoogleLatencyMs: 1580, ProxyTested: true, GeminiSafe: "safe", GeminiStatus: "available"},
		{IP: "103.31.4.148", LatencyMs: 1047, GoogleLatencyMs: 1522, ProxyTested: true, GeminiSafe: "safe", GeminiStatus: "available"},
		{IP: "104.18.34.242", LatencyMs: 1246, GoogleLatencyMs: 1861, ProxyTested: true, GeminiSafe: "restricted", GeminiStatus: "restricted"},
	}
	if !shouldEscalatePoolScan(degraded) {
		t.Fatalf("expected degraded evening-peak pool results (>450ms edge / >1100ms Google) to trigger full CIDR escalation")
	}

	healthy := []IPResult{
		{IP: "104.16.10.1", LatencyMs: 185, GoogleLatencyMs: 520, ProxyTested: true, GeminiSafe: "safe", GeminiStatus: "available"},
		{IP: "172.64.20.2", LatencyMs: 210, GoogleLatencyMs: 560, ProxyTested: true, GeminiSafe: "safe", GeminiStatus: "available"},
	}
	if shouldEscalatePoolScan(healthy) {
		t.Fatalf("expected healthy pool results not to escalate")
	}
}

func TestUpdatePoolEvictsConfirmedGeminiRestrictedIP(t *testing.T) {
	m := NewManager(Options{
		Enabled:   true,
		CacheFile: filepath.Join(t.TempDir(), "cf.json"),
	})
	now := time.Now().UTC()
	m.currentIP = "104.16.10.1"
	m.pool["104.18.34.242"] = &PoolEntry{
		IP:           "104.18.34.242",
		Score:        600,
		SuccessCount: 3,
		LastGoodAt:   now.Format(time.RFC3339),
	}

	results := []IPResult{
		{
			IP:            "104.18.34.242",
			LatencyMs:     220,
			LossRate:      0,
			ProxyTested:   true,
			ProxyLossRate: 0,
			GeminiChecked: true,
			GeminiSafe:    "restricted",
			GeminiStatus:  "restricted",
			GeminiRegion:  "RU",
		},
	}
	m.updatePoolLocked(results, map[string]bool{"104.18.34.242": true}, now, true)

	if _, exists := m.pool["104.18.34.242"]; exists {
		t.Fatalf("expected confirmed Gemini-restricted non-active IP to be immediately evicted from cache pool")
	}
}
