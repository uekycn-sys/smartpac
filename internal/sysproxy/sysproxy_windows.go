//go:build windows

package sysproxy

import (
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

var (
	wininet               = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

func notifyInternetSettingsChanged() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}

// Status reads Windows Internet Settings AutoConfigURL and reports whether it matches m.PACURL.
func (m *Manager) Status() Status {
	st := Status{
		Supported: true,
		PACURL:    m.PACURL,
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return st
	}
	defer k.Close()

	val, _, rerr := k.GetStringValue("AutoConfigURL")
	if rerr == nil {
		st.Current = strings.TrimSpace(val)
		st.Enabled = m.PACURL != "" && strings.EqualFold(st.Current, strings.TrimSpace(m.PACURL))
	}
	return st
}

// SetEnabled sets or clears Windows AutoConfigURL and notifies WinINet so browsers apply immediately.
func (m *Manager) SetEnabled(enabled bool) (Status, error) {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return m.Status(), fmt.Errorf("open Internet Settings key: %w", err)
	}

	if enabled {
		if m.PACURL == "" {
			_ = k.Close()
			return m.Status(), fmt.Errorf("PAC URL is empty")
		}
		if err := k.SetStringValue("AutoConfigURL", m.PACURL); err != nil {
			_ = k.Close()
			return m.Status(), fmt.Errorf("set AutoConfigURL: %w", err)
		}
		_ = k.SetDWordValue("ProxyEnable", 0)
		_ = k.Close()
		notifyInternetSettingsChanged()
		return m.Status(), nil
	}

	derr := k.DeleteValue("AutoConfigURL")
	_ = k.Close()
	if derr != nil && derr != registry.ErrNotExist {
		return m.Status(), fmt.Errorf("delete AutoConfigURL: %w", derr)
	}
	notifyInternetSettingsChanged()
	return m.Status(), nil
}
