package configuration

import (
	"encoding/json"
	"testing"
)

// TestObserveOnly_settings proves the five observe-only settings are off by default and decode from their keys.
func TestObserveOnly_settings(t *testing.T) {
	read := func(cfg *Config) map[string]bool {
		return map[string]bool{
			"bouncerObserveOnly":          cfg.BouncerObserveOnly,
			"bouncerLapiObserveOnly":      cfg.BouncerLapiObserveOnly,
			"bouncerRateLimitObserveOnly": cfg.BouncerRateLimitObserveOnly,
			"bouncerAppsecObserveOnly":    cfg.BouncerAppsecObserveOnly,
			"bouncerModsecObserveOnly":    cfg.BouncerModsecObserveOnly,
		}
	}
	for key, value := range read(New()) {
		if value {
			t.Errorf("%s is on by default", key)
		}
		cfg := New()
		if err := json.Unmarshal([]byte(`{"`+key+`":true}`), cfg); err != nil {
			t.Fatal(err)
		}
		for other, set := range read(cfg) {
			if set != (other == key) {
				t.Errorf("with %s: true, %s=%v", key, other, set)
			}
		}
	}
}
