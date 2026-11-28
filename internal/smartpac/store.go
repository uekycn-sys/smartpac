package smartpac

import (
	"encoding/json"
	"os"
	"time"
)

// DomainEntry stores the learned routing decision and probe metrics for a .com root domain.
// Field names match smart-pac.js (.smart-pac-data.json) for full compatibility.
type DomainEntry struct {
	ProbeHost    string  `json:"probeHost"`
	Route        *string `json:"route"`
	DirectMs     *int64  `json:"directMs"`
	ProxyMs      *int64  `json:"proxyMs"`
	Locked       bool    `json:"locked"`
	FailStreak   int     `json:"failStreak"`
	PendingRoute *string `json:"pendingRoute"`
	LastSeen     *string `json:"lastSeen"`
	LastChecked  *string `json:"lastChecked"`
}

// StoreStats tracks daily request counts into the Smart PAC learner.
type StoreStats struct {
	TodayDate     string `json:"todayDate"`
	TodayRequests int    `json:"todayRequests"`
}

// Store is the persistent state serialized to .smart-pac-data.json.
type Store struct {
	Domains      map[string]*DomainEntry `json:"domains"`
	Stats        StoreStats              `json:"stats"`
	PACUpdatedAt *string                 `json:"pacUpdatedAt"`
}

func localDateKey(now time.Time) string {
	return now.Format("2006-01-02")
}

func newEmptyStore() *Store {
	return &Store{
		Domains: make(map[string]*DomainEntry),
		Stats: StoreStats{
			TodayDate:     localDateKey(time.Now()),
			TodayRequests: 0,
		},
	}
}

// LoadStore loads .smart-pac-data.json from disk, returning an empty store if missing or invalid.
func LoadStore(dataFile string) *Store {
	raw, err := os.ReadFile(dataFile)
	if err != nil {
		return newEmptyStore()
	}
	var parsed Store
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return newEmptyStore()
	}
	if parsed.Domains == nil {
		parsed.Domains = make(map[string]*DomainEntry)
	}
	if parsed.Stats.TodayDate == "" {
		parsed.Stats.TodayDate = localDateKey(time.Now())
	}
	return &parsed
}

// AtomicWriteFile writes content to targetPath via a temporary file and rename.
func AtomicWriteFile(targetPath string, content []byte) error {
	tmpPath := targetPath + ".tmp"
	if err := os.WriteFile(tmpPath, content, 0644); err != nil {
		return err
	}
	return os.Rename(tmpPath, targetPath)
}

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }
