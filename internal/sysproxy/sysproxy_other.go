//go:build !windows && !darwin && !linux

package sysproxy

import "fmt"

// Status returns the PAC URL for manual system configuration on unsupported platforms.
func (m *Manager) Status() Status {
	return Status{
		Supported: false,
		PACURL:    m.PACURL,
		Detail:    fmt.Sprintf("automatic system proxy toggling is not supported on this platform; please configure PAC URL %s manually", m.PACURL),
	}
}

// SetEnabled returns an unsupported error on unsupported platforms.
func (m *Manager) SetEnabled(_ bool) (Status, error) {
	return m.Status(), fmt.Errorf("automatic system proxy toggling is not supported on this platform; please configure PAC URL %s manually", m.PACURL)
}
