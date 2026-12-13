package sysproxy

import (
	"errors"
	"strings"
	"testing"
)

type recordedCmd struct {
	name string
	args []string
}

type fakeRunner struct {
	handler func(name string, args ...string) ([]byte, error)
	calls   []recordedCmd
}

func (f *fakeRunner) Run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, recordedCmd{name: name, args: append([]string(nil), args...)})
	return f.handler(name, args...)
}

func makeLookPath(bins ...string) func(string) (string, error) {
	set := make(map[string]struct{}, len(bins))
	for _, b := range bins {
		set[b] = struct{}{}
	}
	return func(name string) (string, error) {
		if _, ok := set[name]; ok {
			return "/usr/bin/" + name, nil
		}
		return "", errors.New("not found: " + name)
	}
}

func makeEnv(kv map[string]string) func(string) string {
	return func(k string) string {
		return kv[k]
	}
}

func TestParseNetworkServices(t *testing.T) {
	raw := `An asterisk (*) denotes that a network service is disabled.
Wi-Fi
*Bluetooth PAN
USB 10/100/1000 LAN
*Thunderbolt Bridge
`
	got := parseNetworkServices(raw)
	want := []string{"Wi-Fi", "USB 10/100/1000 LAN"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("service[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDarwinStatusAndToggle(t *testing.T) {
	const pacURL = "http://127.0.0.1:1180/proxy.pac.txt"

	type svcState struct {
		url     string
		enabled bool
	}
	states := map[string]*svcState{
		"Wi-Fi":    {url: "(null)", enabled: false},
		"Ethernet": {url: "(null)", enabled: false},
	}

	fr := &fakeRunner{
		handler: func(name string, args ...string) ([]byte, error) {
			if name != "networksetup" || len(args) == 0 {
				return nil, errors.New("unexpected command")
			}
			switch args[0] {
			case "-listallnetworkservices":
				return []byte("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*DisabledVPN\nEthernet\n"), nil
			case "-getautoproxyurl":
				st := states[args[1]]
				en := "No"
				if st.enabled {
					en = "Yes"
				}
				return []byte("URL: " + st.url + "\nEnabled: " + en + "\n"), nil
			case "-setautoproxyurl":
				states[args[1]].url = args[2]
				return nil, nil
			case "-setautoproxystate":
				states[args[1]].enabled = args[2] == "on"
				return nil, nil
			default:
				return nil, errors.New("unexpected subcommand: " + args[0])
			}
		},
	}

	m := &Manager{
		PACURL:   pacURL,
		runner:   fr,
		lookPath: makeLookPath("networksetup"),
	}

	st := darwinStatus(m)
	if !st.Supported || st.Enabled {
		t.Fatalf("initial status = %+v, want supported=true enabled=false", st)
	}

	st, err := darwinSetEnabled(m, true)
	if err != nil {
		t.Fatalf("darwinSetEnabled(true) failed: %v", err)
	}
	if !st.Supported || !st.Enabled || st.Current != pacURL {
		t.Fatalf("enabled status = %+v, want enabled=true current=%s", st, pacURL)
	}
	if !states["Wi-Fi"].enabled || !states["Ethernet"].enabled {
		t.Fatalf("expected both active services enabled, got %+v", states)
	}

	st, err = darwinSetEnabled(m, false)
	if err != nil {
		t.Fatalf("darwinSetEnabled(false) failed: %v", err)
	}
	if !st.Supported || st.Enabled {
		t.Fatalf("disabled status = %+v, want supported=true enabled=false", st)
	}
	if states["Wi-Fi"].enabled || states["Ethernet"].enabled {
		t.Fatalf("expected both services disabled, got %+v", states)
	}
}

func TestLinuxGNOMEStatusAndToggle(t *testing.T) {
	const pacURL = "http://127.0.0.1:1180/proxy.pac.txt"
	mode := "'none'"
	autoURL := "''"

	fr := &fakeRunner{
		handler: func(name string, args ...string) ([]byte, error) {
			if name != "gsettings" || len(args) < 3 {
				return nil, errors.New("unexpected command")
			}
			switch args[0] {
			case "get":
				if args[2] == "mode" {
					return []byte(mode + "\n"), nil
				}
				if args[2] == "autoconfig-url" {
					return []byte(autoURL + "\n"), nil
				}
			case "set":
				if args[2] == "mode" {
					mode = "'" + args[3] + "'"
					return nil, nil
				}
				if args[2] == "autoconfig-url" {
					autoURL = "'" + args[3] + "'"
					return nil, nil
				}
			}
			return nil, errors.New("unexpected gsettings args")
		},
	}

	m := &Manager{
		PACURL:   pacURL,
		runner:   fr,
		lookPath: makeLookPath("gsettings"),
		getenv:   makeEnv(map[string]string{"XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}),
	}

	st := linuxStatus(m)
	if !st.Supported || st.Enabled {
		t.Fatalf("initial GNOME status = %+v, want supported=true enabled=false", st)
	}

	st, err := linuxSetEnabled(m, true)
	if err != nil {
		t.Fatalf("linuxSetEnabled(true) failed: %v", err)
	}
	if !st.Supported || !st.Enabled || st.Current != pacURL {
		t.Fatalf("enabled GNOME status = %+v, want enabled=true current=%s", st, pacURL)
	}

	st, err = linuxSetEnabled(m, false)
	if err != nil {
		t.Fatalf("linuxSetEnabled(false) failed: %v", err)
	}
	if !st.Supported || st.Enabled {
		t.Fatalf("disabled GNOME status = %+v, want supported=true enabled=false", st)
	}
}

func TestLinuxKDE6AndKDE5StatusAndToggle(t *testing.T) {
	const pacURL = "http://127.0.0.1:1180/proxy.pac.txt"

	cases := []struct {
		name     string
		readBin  string
		writeBin string
	}{
		{name: "KDE6", readBin: "kreadconfig6", writeBin: "kwriteconfig6"},
		{name: "KDE5", readBin: "kreadconfig5", writeBin: "kwriteconfig5"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proxyType := "0"
			pacScript := ""
			dbusReloaded := false

			fr := &fakeRunner{
				handler: func(name string, args ...string) ([]byte, error) {
					if name == "dbus-send" {
						dbusReloaded = true
						return nil, nil
					}
					if name == tc.readBin {
						for i := 0; i < len(args)-1; i++ {
							if args[i] == "--key" {
								switch args[i+1] {
								case "ProxyType":
									return []byte(proxyType + "\n"), nil
								case "Proxy Config Script":
									return []byte(pacScript + "\n"), nil
								}
							}
						}
					}
					if name == tc.writeBin {
						for i := 0; i < len(args)-2; i++ {
							if args[i] == "--key" {
								switch args[i+1] {
								case "ProxyType":
									proxyType = args[i+2]
									return nil, nil
								case "Proxy Config Script":
									pacScript = args[i+2]
									return nil, nil
								}
							}
						}
					}
					return nil, errors.New("unexpected kde command: " + name)
				},
			}

			m := &Manager{
				PACURL:   pacURL,
				runner:   fr,
				lookPath: makeLookPath(tc.readBin, tc.writeBin, "gsettings", "dbus-send"),
				getenv:   makeEnv(map[string]string{"XDG_CURRENT_DESKTOP": "KDE"}),
			}

			st := linuxStatus(m)
			if !st.Supported || st.Enabled {
				t.Fatalf("initial %s status = %+v, want supported=true enabled=false", tc.name, st)
			}

			st, err := linuxSetEnabled(m, true)
			if err != nil {
				t.Fatalf("%s SetEnabled(true) failed: %v", tc.name, err)
			}
			if !st.Supported || !st.Enabled || st.Current != pacURL {
				t.Fatalf("enabled %s status = %+v, want enabled=true current=%s", tc.name, st, pacURL)
			}
			if !dbusReloaded {
				t.Fatalf("expected dbus-send KIO reload signal on %s", tc.name)
			}

			st, err = linuxSetEnabled(m, false)
			if err != nil {
				t.Fatalf("%s SetEnabled(false) failed: %v", tc.name, err)
			}
			if !st.Supported || st.Enabled {
				t.Fatalf("disabled %s status = %+v, want supported=true enabled=false", tc.name, st)
			}
		})
	}
}

func TestLinuxUnsupportedDesktop(t *testing.T) {
	const pacURL = "http://127.0.0.1:1180/proxy.pac.txt"
	m := &Manager{
		PACURL:   pacURL,
		runner:   &fakeRunner{handler: func(string, ...string) ([]byte, error) { return nil, errors.New("should not run") }},
		lookPath: makeLookPath(), // no desktop tools installed
		getenv:   makeEnv(map[string]string{"XDG_CURRENT_DESKTOP": "sway"}),
	}

	st := linuxStatus(m)
	if st.Supported || st.Enabled {
		t.Fatalf("unsupported status = %+v, want supported=false enabled=false", st)
	}
	if !strings.Contains(st.Detail, pacURL) {
		t.Fatalf("expected manual PAC URL hint in Detail, got %q", st.Detail)
	}

	st, err := linuxSetEnabled(m, true)
	if err == nil {
		t.Fatalf("expected error on unsupported desktop")
	}
	if st.Supported {
		t.Fatalf("expected Supported=false on unsupported desktop")
	}
}
