package sysproxy

import (
	"fmt"
	"strings"
)

// ---- macOS (networksetup) ----

func parseNetworkServices(output string) []string {
	lines := strings.Split(output, "\n")
	var services []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "an asterisk") || strings.Contains(lower, "denotes that a network service is disabled") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services
}

func parseAutoProxyOutput(output string) (url string, enabled bool) {
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "url":
			if !strings.EqualFold(val, "(null)") {
				url = val
			}
		case "enabled":
			enabled = strings.EqualFold(val, "yes") || strings.EqualFold(val, "on") || val == "1"
		}
	}
	return url, enabled
}

func darwinListActiveServices(m *Manager) ([]string, error) {
	if _, err := m.findBinary("networksetup"); err != nil {
		return nil, fmt.Errorf("networksetup not found: %w", err)
	}
	out, err := m.cmd().Run("networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("networksetup -listallnetworkservices: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return parseNetworkServices(string(out)), nil
}

func darwinStatus(m *Manager) Status {
	st := Status{
		Supported: true,
		PACURL:    m.PACURL,
	}
	services, err := darwinListActiveServices(m)
	if err != nil {
		st.Supported = false
		st.Detail = fmt.Sprintf("unable to query macOS network services (%v); please configure PAC URL %s manually", err, m.PACURL)
		return st
	}
	if len(services) == 0 {
		st.Supported = false
		st.Detail = fmt.Sprintf("no enabled macOS network services found; please configure PAC URL %s manually", m.PACURL)
		return st
	}

	target := strings.TrimSpace(m.PACURL)
	var firstURL string
	for _, svc := range services {
		out, qerr := m.cmd().Run("networksetup", "-getautoproxyurl", svc)
		if qerr != nil {
			continue
		}
		u, on := parseAutoProxyOutput(string(out))
		if u != "" && firstURL == "" {
			firstURL = u
		}
		if on && target != "" && strings.EqualFold(strings.TrimSpace(u), target) {
			st.Enabled = true
			st.Current = u
			return st
		}
	}
	st.Current = firstURL
	return st
}

func darwinSetEnabled(m *Manager, enabled bool) (Status, error) {
	services, err := darwinListActiveServices(m)
	if err != nil {
		return darwinStatus(m), err
	}
	if len(services) == 0 {
		return darwinStatus(m), fmt.Errorf("no enabled macOS network services found")
	}

	target := strings.TrimSpace(m.PACURL)
	if enabled && target == "" {
		return darwinStatus(m), fmt.Errorf("PAC URL is empty")
	}

	var firstErr error
	succeeded := 0
	for _, svc := range services {
		if enabled {
			if out, err := m.cmd().Run("networksetup", "-setautoproxyurl", svc, target); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("networksetup -setautoproxyurl %q: %w (%s)", svc, err, strings.TrimSpace(string(out)))
				}
				continue
			}
			if out, err := m.cmd().Run("networksetup", "-setautoproxystate", svc, "on"); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("networksetup -setautoproxystate %q on: %w (%s)", svc, err, strings.TrimSpace(string(out)))
				}
				continue
			}
		} else {
			if out, err := m.cmd().Run("networksetup", "-setautoproxystate", svc, "off"); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("networksetup -setautoproxystate %q off: %w (%s)", svc, err, strings.TrimSpace(string(out)))
				}
				continue
			}
		}
		succeeded++
	}

	if succeeded == 0 && firstErr != nil {
		return darwinStatus(m), firstErr
	}
	return darwinStatus(m), nil
}

// ---- Linux (GNOME gsettings / KDE kreadconfig+kwriteconfig) ----

type linuxBackendKind string

const (
	linuxBackendNone  linuxBackendKind = ""
	linuxBackendGNOME linuxBackendKind = "gnome"
	linuxBackendKDE6  linuxBackendKind = "kde6"
	linuxBackendKDE5  linuxBackendKind = "kde5"
)

type linuxBackend struct {
	kind      linuxBackendKind
	readBin   string
	writeBin  string
}

func detectLinuxBackend(m *Manager) linuxBackend {
	hasBin := func(name string) bool {
		_, err := m.findBinary(name)
		return err == nil
	}
	hasGNOME := func() (linuxBackend, bool) {
		if hasBin("gsettings") {
			return linuxBackend{kind: linuxBackendGNOME, readBin: "gsettings", writeBin: "gsettings"}, true
		}
		return linuxBackend{}, false
	}
	hasKDE := func() (linuxBackend, bool) {
		if hasBin("kreadconfig6") && hasBin("kwriteconfig6") {
			return linuxBackend{kind: linuxBackendKDE6, readBin: "kreadconfig6", writeBin: "kwriteconfig6"}, true
		}
		if hasBin("kreadconfig5") && hasBin("kwriteconfig5") {
			return linuxBackend{kind: linuxBackendKDE5, readBin: "kreadconfig5", writeBin: "kwriteconfig5"}, true
		}
		return linuxBackend{}, false
	}

	desktop := strings.ToLower(strings.TrimSpace(m.env("XDG_CURRENT_DESKTOP") + " " + m.env("DESKTOP_SESSION")))
	preferKDE := strings.Contains(desktop, "kde") || strings.Contains(desktop, "plasma")
	preferGNOME := strings.Contains(desktop, "gnome") || strings.Contains(desktop, "ubuntu") || strings.Contains(desktop, "cinnamon") || strings.Contains(desktop, "mate") || strings.Contains(desktop, "budgie")

	if preferKDE {
		if b, ok := hasKDE(); ok {
			return b
		}
		if b, ok := hasGNOME(); ok {
			return b
		}
		return linuxBackend{}
	}
	if preferGNOME {
		if b, ok := hasGNOME(); ok {
			return b
		}
		if b, ok := hasKDE(); ok {
			return b
		}
		return linuxBackend{}
	}

	// No explicit desktop hint: probe available desktop proxy tools (GNOME first, then KDE).
	if b, ok := hasGNOME(); ok {
		return b
	}
	if b, ok := hasKDE(); ok {
		return b
	}
	return linuxBackend{}
}

func unquoteGSettings(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

func linuxUnsupportedDetail(pacURL string) string {
	if strings.TrimSpace(pacURL) == "" {
		return "unsupported Linux desktop environment (requires GNOME gsettings or KDE kreadconfig/kwriteconfig); please configure system PAC proxy manually"
	}
	return fmt.Sprintf("unsupported Linux desktop environment (requires GNOME gsettings or KDE kreadconfig/kwriteconfig); please configure PAC URL %s manually", pacURL)
}

func linuxStatus(m *Manager) Status {
	backend := detectLinuxBackend(m)
	st := Status{
		Supported: backend.kind != linuxBackendNone,
		PACURL:    m.PACURL,
	}
	if !st.Supported {
		st.Detail = linuxUnsupportedDetail(m.PACURL)
		return st
	}

	target := strings.TrimSpace(m.PACURL)
	switch backend.kind {
	case linuxBackendGNOME:
		modeOut, err := m.cmd().Run(backend.readBin, "get", "org.gnome.system.proxy", "mode")
		if err != nil {
			return st
		}
		urlOut, _ := m.cmd().Run(backend.readBin, "get", "org.gnome.system.proxy", "autoconfig-url")
		mode := strings.ToLower(unquoteGSettings(string(modeOut)))
		cur := strings.TrimSpace(unquoteGSettings(string(urlOut)))
		st.Current = cur
		st.Enabled = mode == "auto" && target != "" && strings.EqualFold(cur, target)
		return st

	case linuxBackendKDE6, linuxBackendKDE5:
		typeOut, err := m.cmd().Run(backend.readBin, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType")
		if err != nil {
			return st
		}
		urlOut, _ := m.cmd().Run(backend.readBin, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script")
		proxyType := strings.TrimSpace(string(typeOut))
		cur := strings.TrimSpace(string(urlOut))
		st.Current = cur
		st.Enabled = proxyType == "2" && target != "" && strings.EqualFold(cur, target)
		return st
	}
	return st
}

func linuxSetEnabled(m *Manager, enabled bool) (Status, error) {
	backend := detectLinuxBackend(m)
	if backend.kind == linuxBackendNone {
		st := linuxStatus(m)
		return st, fmt.Errorf("%s", st.Detail)
	}

	target := strings.TrimSpace(m.PACURL)
	if enabled && target == "" {
		return linuxStatus(m), fmt.Errorf("PAC URL is empty")
	}

	switch backend.kind {
	case linuxBackendGNOME:
		if enabled {
			if out, err := m.cmd().Run(backend.writeBin, "set", "org.gnome.system.proxy", "autoconfig-url", target); err != nil {
				return linuxStatus(m), fmt.Errorf("gsettings set autoconfig-url: %w (%s)", err, strings.TrimSpace(string(out)))
			}
			if out, err := m.cmd().Run(backend.writeBin, "set", "org.gnome.system.proxy", "mode", "auto"); err != nil {
				return linuxStatus(m), fmt.Errorf("gsettings set mode auto: %w (%s)", err, strings.TrimSpace(string(out)))
			}
		} else {
			if out, err := m.cmd().Run(backend.writeBin, "set", "org.gnome.system.proxy", "mode", "none"); err != nil {
				return linuxStatus(m), fmt.Errorf("gsettings set mode none: %w (%s)", err, strings.TrimSpace(string(out)))
			}
		}
		return linuxStatus(m), nil

	case linuxBackendKDE6, linuxBackendKDE5:
		if enabled {
			if out, err := m.cmd().Run(backend.writeBin, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "Proxy Config Script", target); err != nil {
				return linuxStatus(m), fmt.Errorf("%s set Proxy Config Script: %w (%s)", backend.writeBin, err, strings.TrimSpace(string(out)))
			}
			if out, err := m.cmd().Run(backend.writeBin, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "2"); err != nil {
				return linuxStatus(m), fmt.Errorf("%s set ProxyType 2: %w (%s)", backend.writeBin, err, strings.TrimSpace(string(out)))
			}
		} else {
			if out, err := m.cmd().Run(backend.writeBin, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"); err != nil {
				return linuxStatus(m), fmt.Errorf("%s set ProxyType 0: %w (%s)", backend.writeBin, err, strings.TrimSpace(string(out)))
			}
		}
		// Best-effort KIO scheduler reload signal.
		if _, err := m.findBinary("dbus-send"); err == nil {
			_, _ = m.cmd().Run("dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:")
		}
		return linuxStatus(m), nil
	}

	st := linuxStatus(m)
	return st, fmt.Errorf("%s", st.Detail)
}
