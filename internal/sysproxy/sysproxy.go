package sysproxy

import (
	"os"
	"os/exec"
)

// Status describes OS-level PAC system proxy status.
type Status struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	PACURL    string `json:"pacUrl"`
	Current   string `json:"current,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// cmdRunner abstracts external OS command execution for offline unit testing.
type cmdRunner interface {
	Run(name string, args ...string) ([]byte, error)
}

type execCmdRunner struct{}

func (execCmdRunner) Run(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// Manager manages the OS system PAC proxy URL setting.
type Manager struct {
	PACURL   string
	runner   cmdRunner
	lookPath func(string) (string, error)
	getenv   func(string) string
}

// New constructs a system proxy Manager for the given PAC URL.
func New(pacURL string) *Manager {
	return &Manager{PACURL: pacURL}
}

func (m *Manager) cmd() cmdRunner {
	if m != nil && m.runner != nil {
		return m.runner
	}
	return execCmdRunner{}
}

func (m *Manager) findBinary(name string) (string, error) {
	if m != nil && m.lookPath != nil {
		return m.lookPath(name)
	}
	return exec.LookPath(name)
}

func (m *Manager) env(key string) string {
	if m != nil && m.getenv != nil {
		return m.getenv(key)
	}
	return os.Getenv(key)
}
