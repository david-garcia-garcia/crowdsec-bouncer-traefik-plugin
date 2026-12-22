package configuration

import (
	"strings"
	"testing"

	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// TestValidateParams_maxConnections proves every HTTP leg needs at least 1 connection, and that the
// ModSec one is read only on the middleware that owns the sidecar. zzz_rate_limit_test.go has the Redis one.
func TestValidateParams_maxConnections(t *testing.T) {
	log := logger.New("INFO")
	owner := func(change func(*Config)) *Config {
		cfg := getMinimalConfig()
		cfg.ModsecEnabled = true
		cfg.ModsecURL = "http://waf:8080"
		change(cfg)
		return cfg
	}
	for field, set := range map[string]func(cfg *Config, value int64){
		"AppsecMaxConnections": func(cfg *Config, value int64) { cfg.AppsecMaxConnections = value },
		"LapiMaxConnections":   func(cfg *Config, value int64) { cfg.LapiMaxConnections = value },
		"ModsecMaxConnections": func(cfg *Config, value int64) { cfg.ModsecMaxConnections = value },
	} {
		for _, value := range []int64{0, -1} {
			_, err := ValidateParams(owner(func(cfg *Config) { set(cfg, value) }), log)
			if err == nil || !strings.HasPrefix(err.Error(), field+": ") {
				t.Errorf("%s %d: err=%v, want an error that starts with %q", field, value, err, field)
			}
		}
		if _, err := ValidateParams(owner(func(cfg *Config) { set(cfg, 1) }), log); err != nil {
			t.Errorf("%s 1 must be valid: %v", field, err)
		}
	}
	subscriber := getMinimalConfig()
	subscriber.ModsecMaxConnections = 0
	if _, err := ValidateParams(subscriber, log); err != nil {
		t.Errorf("ModsecMaxConnections must be ignored without modsecEnabled: %v", err)
	}
}
