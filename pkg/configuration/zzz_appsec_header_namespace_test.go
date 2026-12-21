package configuration

import (
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
)

// appsecRouterConfigForTest returns a valid config for a router that runs AppSec by appsecEnabled or by appsecInstanceName.
func appsecRouterConfigForTest(byInstanceName bool) *Config {
	cfg := getMinimalConfig()
	cfg.BouncerEnabled = true
	if byInstanceName {
		cfg.AppsecInstanceName = "shared-appsec"
		return cfg
	}
	cfg.AppsecEnabled = true
	cfg.AppsecHost = "crowdsec:7422"
	return cfg
}

// TestIsAppsecHeaderName proves the namespace predicate matches the prefix in any casing and nothing shorter or similar.
func TestIsAppsecHeaderName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "X-Crowdsec-Appsec-Transaction-Id", want: true},
		{name: "x-crowdsec-appsec-request-id", want: true},
		{name: "X-CROWDSEC-APPSEC-FOO", want: true},
		{name: "X-Crowdsec-Appsec-", want: true},
		{name: "X-Crowdsec-Appsec", want: false},
		{name: "X-Crowdsec-Appsecfoo", want: false},
		{name: "X-Request-Id", want: false},
		{name: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsAppsecHeaderName(tt.name); got != tt.want {
				t.Errorf("IsAppsecHeaderName(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

// TestValidateParams_AppsecHeaderNamesRejectedOnAppsecRouter proves each request-header setting in the AppSec
// namespace fails on a router that runs AppSec, by appsecEnabled and by appsecInstanceName, naming the setting.
func TestValidateParams_AppsecHeaderNamesRejectedOnAppsecRouter(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(cfg *Config)
		wantKey string
	}{
		{
			name:    "trace header",
			mutate:  func(cfg *Config) { cfg.BouncerTraceHeadersCustomName = "X-Crowdsec-Appsec-Request-Id" },
			wantKey: "BouncerTraceHeadersCustomName",
		},
		{
			name:    "lower-case trace header",
			mutate:  func(cfg *Config) { cfg.BouncerTraceHeadersCustomName = "x-crowdsec-appsec-request-id" },
			wantKey: "BouncerTraceHeadersCustomName",
		},
		{
			name:    "forwarded header",
			mutate:  func(cfg *Config) { cfg.BouncerForwardedHeadersCustomName = "X-Crowdsec-Appsec-Ip" },
			wantKey: "BouncerForwardedHeadersCustomName",
		},
		{
			name: "decision scope header",
			mutate: func(cfg *Config) {
				cfg.BouncerDecisionScopeHeaders = map[string]string{"Country": "X-Crowdsec-Appsec-Country"}
			},
			wantKey: `BouncerDecisionScopeHeaders: header for "Country"`,
		},
		{
			name: "action rule headers key",
			mutate: func(cfg *Config) {
				cfg.BouncerActionRules = []httprule.ActionRule{{
					Name:   "foo",
					Action: []string{httprule.ActionBypassLapi},
					Rule:   httprule.Rule{Headers: map[string]string{"X-Crowdsec-Appsec-Foo": "bar"}},
				}}
			},
			wantKey: "BouncerActionRules: rule 0: headers",
		},
	}
	for _, byInstanceName := range []bool{false, true} {
		for _, tt := range tests {
			label := tt.name + " (appsecEnabled)"
			if byInstanceName {
				label = tt.name + " (appsecInstanceName)"
			}
			t.Run(label, func(t *testing.T) {
				cfg := appsecRouterConfigForTest(byInstanceName)
				tt.mutate(cfg)
				_, err := ValidateParams(cfg, nil)
				if err == nil {
					t.Fatal("ValidateParams must fail")
				}
				if !strings.Contains(err.Error(), tt.wantKey) || !strings.Contains(err.Error(), AppsecHeaderPrefix) {
					t.Fatalf("error %q must name %q and the namespace", err, tt.wantKey)
				}
			})
		}
	}
}

// TestValidateParams_AppsecHeaderNamesAcceptedOtherwise proves the names pass on a router without AppSec,
// with bouncerEnabled false, and outside the namespace on an AppSec router.
func TestValidateParams_AppsecHeaderNamesAcceptedOtherwise(t *testing.T) {
	inNamespace := func(cfg *Config) {
		cfg.BouncerTraceHeadersCustomName = "X-Crowdsec-Appsec-Request-Id"
		cfg.BouncerForwardedHeadersCustomName = "X-Crowdsec-Appsec-Ip"
		cfg.BouncerDecisionScopeHeaders = map[string]string{"Country": "X-Crowdsec-Appsec-Country"}
		cfg.BouncerActionRules = []httprule.ActionRule{{
			Name:   "foo",
			Action: []string{httprule.ActionBypassLapi},
			Rule:   httprule.Rule{Headers: map[string]string{"X-Crowdsec-Appsec-Foo": "bar"}},
		}}
	}
	t.Run("router without AppSec", func(t *testing.T) {
		cfg := getMinimalConfig()
		cfg.BouncerEnabled = true
		inNamespace(cfg)
		if _, err := ValidateParams(cfg, nil); err != nil {
			t.Fatalf("router without AppSec must accept the names: %v", err)
		}
	})
	t.Run("AppSec owner with bouncer disabled", func(t *testing.T) {
		cfg := appsecRouterConfigForTest(false)
		cfg.BouncerEnabled = false
		inNamespace(cfg)
		if _, err := ValidateParams(cfg, nil); err != nil {
			t.Fatalf("owner-only AppSec router must accept the names: %v", err)
		}
	})
	t.Run("names outside the namespace on an AppSec router", func(t *testing.T) {
		cfg := appsecRouterConfigForTest(false)
		cfg.BouncerTraceHeadersCustomName = "X-Request-Id"
		cfg.BouncerDecisionScopeHeaders = map[string]string{"Country": "X-Country"}
		if _, err := ValidateParams(cfg, nil); err != nil {
			t.Fatalf("names outside the namespace must pass: %v", err)
		}
	})
}
