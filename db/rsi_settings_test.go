package db

import "testing"

func TestRSIModeNormalizers(t *testing.T) {
	dreamer := map[string]string{
		"": "off", "off": "off", " OFF ": "off", "shadow": "shadow", " Shadow ": "shadow",
		"on": "on", " ON ": "on", "bogus": "off", "enabled": "off",
	}
	for in, want := range dreamer {
		if got := NormalizeRSIDreamerMode(in); got != want {
			t.Fatalf("NormalizeRSIDreamerMode(%q) = %q, want %q", in, got, want)
		}
	}
	critic := map[string]string{
		"": "shadow", "shadow": "shadow", " off ": "off", "off": "off", "on": "on",
		"bogus": "shadow", "enabled": "shadow",
	}
	for in, want := range critic {
		if got := NormalizeRSICriticMode(in); got != want {
			t.Fatalf("NormalizeRSICriticMode(%q) = %q, want %q", in, got, want)
		}
	}
	paused := map[string]bool{
		"": false, "false": false, "0": false, "no": false, "off": false,
		"true": true, " TRUE ": true, "1": true, "yes": true, "on": true, "bogus": false,
	}
	for in, want := range paused {
		if got := ParseRSIAutomationPaused(in); got != want {
			t.Fatalf("ParseRSIAutomationPaused(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestRSISettingsKeysPersist(t *testing.T) {
	d := openScratchDB(t, "_rsi_settings_it")
	for _, key := range []string{SettingRSIDreamerMode, SettingRSICriticMode, SettingRSIAutomationPaused} {
		if _, ok, err := d.GetSetting(key); err != nil || ok {
			t.Fatalf("fresh setting %s: ok=%v err=%v", key, ok, err)
		}
		if err := d.SetSetting(key, "value-"+key); err != nil {
			t.Fatalf("set %s: %v", key, err)
		}
		if v, ok, err := d.GetSetting(key); err != nil || !ok || v != "value-"+key {
			t.Fatalf("get %s: v=%q ok=%v err=%v", key, v, ok, err)
		}
	}
}
