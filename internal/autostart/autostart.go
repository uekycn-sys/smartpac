package autostart

import (
	"os"
	"path/filepath"
)

// Status describes whether OS-level silent autostart is supported and currently enabled.
type Status struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Method    string `json:"method,omitempty"`
	Target    string `json:"target,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Manager manages silent login/boot startup entries for smartpac.
type Manager struct {
	AppName    string
	ExePath    string
	ConfigPath string
}

// New constructs an autostart Manager, resolving ExePath and ConfigPath to absolute paths when possible.
func New(appName, exePath, configPath string) *Manager {
	if appName == "" {
		appName = "SmartPAC"
	}
	if exePath == "" {
		if p, err := os.Executable(); err == nil {
			exePath = p
		}
	}
	if exePath != "" {
		if abs, err := filepath.Abs(exePath); err == nil {
			exePath = abs
		}
	}
	if configPath != "" {
		if abs, err := filepath.Abs(configPath); err == nil {
			configPath = abs
		}
	}
	return &Manager{
		AppName:    appName,
		ExePath:    exePath,
		ConfigPath: configPath,
	}
}
