//go:build linux

package boot

import "testing"

func TestParseSettings(t *testing.T) {
	settings, err := ParseSettings("console=ttyS0 karui.ip=203.0.113.7 karui.gw=198.51.100.1\n")
	if err != nil {
		t.Fatalf("ParseSettings: %v", err)
	}
	if settings.Address.String() != "203.0.113.7" || settings.Gateway.String() != "198.51.100.1" || settings.Dev {
		t.Errorf("settings = %+v", settings)
	}
}

func TestParseSettingsDev(t *testing.T) {
	settings, err := ParseSettings("karui.ip=10.0.2.15 karui.gw=10.0.2.2 karui.dev")
	if err != nil {
		t.Fatalf("ParseSettings: %v", err)
	}
	if !settings.Dev {
		t.Error("karui.dev ignored")
	}
}

func TestParseSettingsRejectsUnusableNetwork(t *testing.T) {
	for _, cmdline := range []string{
		"console=ttyS0",
		"karui.ip=203.0.113.7",
		"karui.ip=nonsense karui.gw=198.51.100.1",
		"karui.ip=2001:db8::1 karui.gw=198.51.100.1",
	} {
		if _, err := ParseSettings(cmdline); err == nil {
			t.Errorf("%q: accepted", cmdline)
		}
	}
}
