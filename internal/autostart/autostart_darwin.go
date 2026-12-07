//go:build darwin

package autostart

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
)

func (m *Manager) plistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", "com.smartpac.agent.plist"), nil
}

// Status reports whether a macOS LaunchAgent is configured.
func (m *Manager) Status() Status {
	path, err := m.plistPath()
	st := Status{
		Supported: err == nil,
		Method:    "launchd",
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

// SetEnabled creates or removes the macOS LaunchAgent plist for silent login startup.
func (m *Manager) SetEnabled(enabled bool) (Status, error) {
	path, err := m.plistPath()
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

	args := []string{m.ExePath, "-silent"}
	if m.ConfigPath != "" && filepath.Dir(m.ConfigPath) != filepath.Dir(m.ExePath) {
		args = append(args, "-c", m.ConfigPath)
	}
	var argLines strings.Builder
	for _, a := range args {
		argLines.WriteString("\t\t<string>")
		argLines.WriteString(html.EscapeString(a))
		argLines.WriteString("</string>\n")
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.smartpac.agent</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
</dict>
</plist>
`, argLines.String())

	if err := os.WriteFile(path, []byte(plist), 0644); err != nil {
		return m.Status(), err
	}
	return m.Status(), nil
}
