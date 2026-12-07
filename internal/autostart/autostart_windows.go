//go:build windows

package autostart

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

func (m *Manager) commandLine() (string, error) {
	if m.ExePath == "" {
		return "", fmt.Errorf("cannot resolve executable path")
	}
	cmd := fmt.Sprintf(`"%s" -silent`, m.ExePath)
	if m.ConfigPath != "" && !strings.EqualFold(filepath.Dir(m.ConfigPath), filepath.Dir(m.ExePath)) {
		cmd += fmt.Sprintf(` -c "%s"`, m.ConfigPath)
	}
	return cmd, nil
}

// Status reports whether Windows silent autostart is enabled via HKCU Run registry or legacy Scheduled Task.
func (m *Manager) Status() Status {
	cmd, _ := m.commandLine()
	st := Status{
		Supported: true,
		Method:    "registry",
		Target:    cmd,
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err == nil {
		val, _, rerr := k.GetStringValue(m.AppName)
		_ = k.Close()
		if rerr == nil && strings.TrimSpace(val) != "" {
			st.Enabled = true
			st.Target = val
			st.Detail = `HKCU\...\Run\` + m.AppName
			return st
		}
	}

	if hasScheduledTask(m.AppName) {
		st.Enabled = true
		st.Method = "schtasks"
		st.Detail = "Windows 计划任务 (" + m.AppName + ")"
		return st
	}

	return st
}

// SetEnabled enables or disables Windows silent login startup without requiring UAC elevation.
func (m *Manager) SetEnabled(enabled bool) (Status, error) {
	if enabled {
		cmd, err := m.commandLine()
		if err != nil {
			return m.Status(), err
		}
		k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
		if err != nil {
			return m.Status(), fmt.Errorf("open Run registry key: %w", err)
		}
		err = k.SetStringValue(m.AppName, cmd)
		_ = k.Close()
		if err != nil {
			return m.Status(), fmt.Errorf("write Run registry value: %w", err)
		}
		// Remove legacy Scheduled Task if present so SmartPAC is not launched twice on logon.
		_ = deleteScheduledTask(m.AppName)
		return m.Status(), nil
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err == nil {
		derr := k.DeleteValue(m.AppName)
		_ = k.Close()
		if derr != nil && derr != registry.ErrNotExist {
			return m.Status(), fmt.Errorf("delete Run registry value: %w", derr)
		}
	}
	_ = deleteScheduledTask(m.AppName)
	return m.Status(), nil
}

func hasScheduledTask(name string) bool {
	cmd := exec.Command("schtasks", "/Query", "/TN", name)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func deleteScheduledTask(name string) error {
	if !hasScheduledTask(name) {
		return nil
	}
	cmd := exec.Command("schtasks", "/Delete", "/TN", name, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}
