//go:build linux

package sysproxy

// Status queries GNOME or KDE system PAC proxy settings, or returns Supported=false on unsupported environments.
func (m *Manager) Status() Status {
	return linuxStatus(m)
}

// SetEnabled configures GNOME or KDE system PAC proxy settings.
func (m *Manager) SetEnabled(enabled bool) (Status, error) {
	return linuxSetEnabled(m, enabled)
}
