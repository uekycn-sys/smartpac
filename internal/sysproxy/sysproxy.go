package sysproxy

// Status describes OS-level PAC system proxy status.
type Status struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	PACURL    string `json:"pacUrl"`
	Current   string `json:"current,omitempty"`
}

// Manager manages the OS system PAC proxy URL setting.
type Manager struct {
	PACURL string
}

// New constructs a system proxy Manager for the given PAC URL.
func New(pacURL string) *Manager {
	return &Manager{PACURL: pacURL}
}
