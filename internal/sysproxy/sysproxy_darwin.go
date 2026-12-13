//go:build darwin

package sysproxy

// Status queries macOS networksetup auto-proxy URL settings across enabled network services.
func (m *Manager) Status() Status {
	return darwinStatus(m)
}

// SetEnabled enables or disables the macOS auto-proxy PAC URL across enabled network services.
func (m *Manager) SetEnabled(enabled bool) (Status, error) {
	return darwinSetEnabled(m, enabled)
}
