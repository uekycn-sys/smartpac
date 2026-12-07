//go:build !windows

package sysproxy

import "fmt"

// Status returns the PAC URL for manual system configuration on non-Windows platforms.
func (m *Manager) Status() Status {
	return Status{
		Supported: false,
		PACURL:    m.PACURL,
	}
}

// SetEnabled returns an unsupported error on non-Windows platforms.
func (m *Manager) SetEnabled(_ bool) (Status, error) {
	return m.Status(), fmt.Errorf("automatic system proxy toggling is only supported on Windows; please configure PAC URL %s manually", m.PACURL)
}
