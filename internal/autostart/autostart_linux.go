//go:build linux

package autostart

import (
	"fmt"
	"os"
	"path/filepath"
)

func (m *Manager) desktopPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "autostart", "smartpac.desktop"), nil
}

// Status reports whether a Linux XDG autostart desktop entry exists.
func (m *Manager) Status() Status {
	path, err := m.desktopPath()
	st := Status{
		Supported: err == nil,
		Method:    "xdg-autostart",
		Target:    path,
	}
	if err != nil {
		return st
	}
	if _, statErr := os.Stat(path); statErr == nil {
		st.Enabled = true
		st.Detail = path
	}
	return st
}

// SetEnabled creates or removes the Linux XDG autostart entry for silent login startup.
func (m *Manager) SetEnabled(enabled bool) (Status, error) {
	path, err := m.desktopPath()
	if err != nil {
		return Status{Supported: false}, err
	}
	if !enabled {
		if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
			return m.Status(), rerr
		}
		return m.Status(), nil
	}
	if m.ExePath == "" {
		return m.Status(), fmt.Errorf("cannot resolve executable path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return m.Status(), err
	}
	execLine := fmt.Sprintf(`"%s" -silent`, m.ExePath)
	if m.ConfigPath != "" && filepath.Dir(m.ConfigPath) != filepath.Dir(m.ExePath) {
		execLine += fmt.Sprintf(` -c "%s"`, m.ConfigPath)
	}
	content := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=SmartPAC
Exec=%s
Terminal=false
X-GNOME-Autostart-enabled=true
`, execLine)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return m.Status(), err
	}
	return m.Status(), nil
}
