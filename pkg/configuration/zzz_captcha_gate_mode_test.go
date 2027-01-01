package configuration

import (
	"strings"
	"testing"
)

// TestValidateCaptchaGate proves that captchaGateMode accepts cookie and ip only, and that each mode checks
// its own settings and ignores those of the other.
func TestValidateCaptchaGate(t *testing.T) {
	if cfg := New(); cfg.CaptchaGateMode != CaptchaGateModeCookie || cfg.CaptchaRedisHost != "redis:6379" {
		t.Fatalf("defaults: mode %q, redis host %q", cfg.CaptchaGateMode, cfg.CaptchaRedisHost)
	}
	for _, testCase := range []struct {
		name      string
		change    func(cfg *Config)
		wantError string // the setting the error names; empty when valid
	}{
		{name: "cookie with a secret", change: func(cfg *Config) { cfg.CaptchaGateSecret = "s" }},
		{name: "cookie without a secret", change: func(*Config) {}, wantError: "CaptchaGateSecret"},
		{name: "empty means cookie", change: func(cfg *Config) {
			cfg.CaptchaGateMode = ""
			cfg.CaptchaGateSecret = "s"
		}},
		{name: "empty without a secret", change: func(cfg *Config) { cfg.CaptchaGateMode = "" }, wantError: "CaptchaGateSecret"},
		{name: "cookie ignores redis leftovers", change: func(cfg *Config) {
			cfg.CaptchaGateSecret = "s"
			cfg.CaptchaRedisHost = ""
			cfg.CaptchaRedisPasswordFile = "/does/not/exist"
		}},
		{name: "ip without a secret", change: func(cfg *Config) { cfg.CaptchaGateMode = "ip" }},
		{name: "ip without a host", change: func(cfg *Config) {
			cfg.CaptchaGateMode = "ip"
			cfg.CaptchaRedisHost = " "
		}, wantError: "CaptchaRedisHost"},
		{name: "ip with a missing password file", change: func(cfg *Config) {
			cfg.CaptchaGateMode = "ip"
			cfg.CaptchaRedisPasswordFile = "/does/not/exist"
		}, wantError: "CaptchaRedisPassword"},
		{name: "ip with an unknown failure action", change: func(cfg *Config) {
			cfg.CaptchaGateMode = "ip"
			cfg.CaptchaRedisFailureAction = "allow"
		}, wantError: "CaptchaRedisFailureAction"},
		{name: "ip with an unknown backoff action", change: func(cfg *Config) {
			cfg.CaptchaGateMode = "ip"
			cfg.CaptchaRedisBackOffAction = "allow"
		}, wantError: "CaptchaRedisBackOffAction"},
		{name: "ip with a negative backoff period", change: func(cfg *Config) {
			cfg.CaptchaGateMode = "ip"
			cfg.CaptchaRedisUnhealthyBackOffPeriodSecs = -1
		}, wantError: "CaptchaRedisUnhealthyBackOffPeriodSecs"},
		{name: "unknown mode", change: func(cfg *Config) { cfg.CaptchaGateMode = "redis" }, wantError: "CaptchaGateMode"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := New()
			cfg.CaptchaEnabled = true
			cfg.CaptchaProvider = HcaptchaProvider
			cfg.CaptchaSiteKey = "site"
			cfg.CaptchaSecretKey = "secret"
			testCase.change(cfg)
			err := validateEnabledCaptchaSettings(cfg)
			if testCase.wantError == "" && err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			if testCase.wantError != "" && (err == nil || !strings.HasPrefix(err.Error(), testCase.wantError)) {
				t.Fatalf("got error %v, want one that names %s", err, testCase.wantError)
			}
			cfg.CaptchaEnabled = false
			if err = validateEnabledCaptchaSettings(cfg); err != nil {
				t.Fatalf("a router without its own captcha must not be checked: %v", err)
			}
		})
	}
}
