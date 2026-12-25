package configuration

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// timeoutKeys maps each timeout key's Go field name to a setter on Config.
func timeoutKeys() map[string]func(cfg *Config, raw string) {
	return map[string]func(cfg *Config, raw string){
		"AppsecBodyReadTimeout":        func(cfg *Config, raw string) { cfg.AppsecBodyReadTimeout = raw },
		"AppsecHTTPTimeout":            func(cfg *Config, raw string) { cfg.AppsecHTTPTimeout = raw },
		"BouncerResponseWriteTimeout":  func(cfg *Config, raw string) { cfg.BouncerResponseWriteTimeout = raw },
		"CaptchaSiteverifyHTTPTimeout": func(cfg *Config, raw string) { cfg.CaptchaSiteverifyHTTPTimeout = raw },
		"LapiHTTPTimeout":              func(cfg *Config, raw string) { cfg.LapiHTTPTimeout = raw },
		"LapiStreamTimeout":            func(cfg *Config, raw string) { cfg.LapiStreamTimeout = raw },
		"ModsecBodyReadTimeout":        func(cfg *Config, raw string) { cfg.ModsecBodyReadTimeout = raw },
		"ModsecHTTPTimeout":            func(cfg *Config, raw string) { cfg.ModsecHTTPTimeout = raw },
	}
}

// TestNew_TimeoutDefaults pins the default of every timeout key, as written and as parsed.
func TestNew_TimeoutDefaults(t *testing.T) {
	cfg := New()
	cases := []struct {
		name    string
		raw     string
		written string
		parse   func(*Config) (time.Duration, error)
		want    time.Duration
	}{
		{"appsecHttpTimeout", cfg.AppsecHTTPTimeout, "2s", AppsecHTTPTimeoutDuration, 2 * time.Second},
		{"modsecHttpTimeout", cfg.ModsecHTTPTimeout, "10s", ModsecHTTPTimeoutDuration, 10 * time.Second},
		{"lapiHttpTimeout", cfg.LapiHTTPTimeout, "2s", LapiHTTPTimeoutDuration, 2 * time.Second},
		{"lapiStreamTimeout", cfg.LapiStreamTimeout, "60s", LapiStreamTimeoutDuration, 60 * time.Second},
		{"captchaSiteverifyHttpTimeout", cfg.CaptchaSiteverifyHTTPTimeout, "10s", CaptchaSiteverifyHTTPTimeoutDuration, 10 * time.Second},
		{"bouncerResponseWriteTimeout", cfg.BouncerResponseWriteTimeout, "30s", BouncerResponseWriteTimeoutDuration, 30 * time.Second},
		{"appsecBodyReadTimeout", cfg.AppsecBodyReadTimeout, "30s", AppsecBodyReadTimeoutDuration, 30 * time.Second},
		{"modsecBodyReadTimeout", cfg.ModsecBodyReadTimeout, "30s", ModsecBodyReadTimeoutDuration, 30 * time.Second},
	}
	for _, tc := range cases {
		got, err := tc.parse(cfg)
		if err != nil || got != tc.want {
			t.Errorf("%s default %q parsed to %v (err %v), want %v", tc.name, tc.raw, got, err, tc.want)
		}
		if tc.raw != tc.written {
			t.Errorf("%s default is written %q, want %q", tc.name, tc.raw, tc.written)
		}
	}
	if _, err := ValidateParams(getMinimalConfig(), logger.New("INFO")); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

// TestValidateParams_TimeoutsAcceptSubSecond proves sub-second and fractional values are valid and
// parse to what they say.
func TestValidateParams_TimeoutsAcceptSubSecond(t *testing.T) {
	cfg := getMinimalConfig()
	cfg.AppsecHTTPTimeout = "500ms"
	cfg.LapiHTTPTimeout = " 1.5s "
	if _, err := ValidateParams(cfg, logger.New("INFO")); err != nil {
		t.Fatalf("500ms / 1.5s must be valid: %v", err)
	}
	if got, _ := AppsecHTTPTimeoutDuration(cfg); got != 500*time.Millisecond {
		t.Fatalf("appsecHttpTimeout 500ms parsed to %v", got)
	}
	if got, _ := LapiHTTPTimeoutDuration(cfg); got != 1500*time.Millisecond {
		t.Fatalf("lapiHttpTimeout 1.5s parsed to %v", got)
	}
}

// TestValidateParams_TimeoutsRejectBadValues runs every bad value against every key: the error starts
// with that key's Go field name.
func TestValidateParams_TimeoutsRejectBadValues(t *testing.T) {
	log := logger.New("INFO")
	for field, set := range timeoutKeys() {
		for _, raw := range []string{"0s", "0", "-1s", "2", "soon", ""} {
			cfg := getMinimalConfig()
			set(cfg, raw)
			_, err := ValidateParams(cfg, log)
			if err == nil || !strings.HasPrefix(err.Error(), field+": ") {
				t.Errorf("%s=%q: got %v, want an error starting with %q", field, raw, err, field+": ")
			}
		}
	}
}

// TestTimeouts_oneKeyDoesNotMoveTheOthers decodes one key the way Traefik does and checks every other
// timeout keeps its default.
func TestTimeouts_oneKeyDoesNotMoveTheOthers(t *testing.T) {
	cfg := New()
	if err := json.Unmarshal([]byte(`{"lapiHttpTimeout":"5s"}`), cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.LapiHTTPTimeout != "5s" || cfg.AppsecHTTPTimeout != "2s" || cfg.LapiStreamTimeout != "60s" ||
		cfg.ModsecHTTPTimeout != "10s" || cfg.CaptchaSiteverifyHTTPTimeout != "10s" {
		t.Fatalf("lapi=%q appsec=%q stream=%q modsec=%q captcha=%q, want 5s 2s 60s 10s 10s",
			cfg.LapiHTTPTimeout, cfg.AppsecHTTPTimeout, cfg.LapiStreamTimeout, cfg.ModsecHTTPTimeout, cfg.CaptchaSiteverifyHTTPTimeout)
	}
}
