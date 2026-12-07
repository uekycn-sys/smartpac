//go:build !windows && !darwin && !linux

package autostart

import "fmt"

// Status reports that OS autostart is unsupported on this platform.
func (m *Manager) Status() Status {
	return Status{Supported: false}
}

// SetEnabled returns an unsupported error on this platform.
func (m *Manager) SetEnabled(_ bool) (Status, error) {
	return Status{Supported: false}, fmt.Errorf("autostart is not supported on this platform")
}
