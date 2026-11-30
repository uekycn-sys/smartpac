package smartpac

import (
	"encoding/json"
	"os"
	"time"
)

// CurrentSchemaVersion identifies the exact-host store layout (v2).
const CurrentSchemaVersion = 2

// DomainEntry stores the learned routing decision and probe metrics for an exact host.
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

// StoreStats tracks daily request counts into the Smart PAC router.
type StoreStats struct {
	TodayDate     string `json:"todayDate"`
	TodayRequests int    `json:"todayRequests"`
}

// Store is the persistent state serialized to .smart-pac-data.json.
type Store struct {
	SchemaVersion int                     `json:"schemaVersion,omitempty"`
	Domains       map[string]*DomainEntry `json:"domains"`
	Stats         StoreStats              `json:"stats"`
	PACUpdatedAt  *string                 `json:"pacUpdatedAt"`
}

func localDateKey(now time.Time) string {
	return now.Format("2006-01-02")
}

func newEmptyStore() *Store {
	return &Store{
		SchemaVersion: CurrentSchemaVersion,
		Domains:       make(map[string]*DomainEntry),
		Stats: StoreStats{
			TodayDate:     localDateKey(time.Now()),
			TodayRequests: 0,
		},
	}
}

// LoadStore loads .smart-pac-data.json from disk, migrating v1 root-domain records to v2 exact-host keys.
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
	if parsed.SchemaVersion < CurrentSchemaVersion {
		migrateStoreV1ToV2(&parsed)
	}
	return &parsed
}

func migrateStoreV1ToV2(s *Store) {
	migrated := make(map[string]*DomainEntry, len(s.Domains))
	for oldKey, entry := range s.Domains {
		if entry == nil {
			continue
		}
		host := NormalizeHost(entry.ProbeHost)
		if host == "" {
			host = NormalizeHost(oldKey)
		}
		if host == "" || ClassifyHost(host).Category != "LEARNABLE" {
			continue
		}
		cp := *entry
		cp.ProbeHost = host

		if existing, exists := migrated[host]; exists {
			// On collision, prefer locked entries or PROXY entries for safety.
			if existing.Locked && !cp.Locked {
				continue
			}
			if !cp.Locked && existing.Route != nil && *existing.Route == "PROXY" &&
				(cp.Route == nil || *cp.Route != "PROXY") {
				continue
			}
		}
		migrated[host] = &cp
	}
	s.Domains = migrated
	s.SchemaVersion = CurrentSchemaVersion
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
