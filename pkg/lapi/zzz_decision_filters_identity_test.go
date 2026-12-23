package lapi

import (
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
)

// preFilterStreamSession is the streamSession payload without the decision filter fields.
type preFilterStreamSession struct {
	Mode                   string        `json:"mode"`
	Scheme                 string        `json:"scheme"`
	Host                   string        `json:"host"`
	Path                   string        `json:"path"`
	Key                    string        `json:"key"`
	CapiMachineID          string        `json:"capiMachineId"`
	CapiPassword           string        `json:"capiPassword"`
	DefaultDecisionSeconds int64         `json:"defaultDecisionSeconds"`
	StreamScopes           []string      `json:"streamScopes,omitempty"`
	Redis                  *sessionRedis `json:"redis,omitempty"`
	RemediationFallback    string        `json:"remediationFallback,omitempty"`
}

// preFilterOwnership is the ownership payload without the decision filter fields.
type preFilterOwnership struct {
	MiddlewareName               string        `json:"middlewareName"`
	Mode                         string        `json:"mode"`
	Scheme                       string        `json:"scheme"`
	Host                         string        `json:"host"`
	Path                         string        `json:"path"`
	Key                          string        `json:"key"`
	TLSInsecureVerify            bool          `json:"tlsInsecureVerify"`
	TLSCertificateAuthority      string        `json:"tlsCertificateAuthority"`
	TLSClientCertificate         string        `json:"tlsClientCertificate"`
	TLSClientKey                 string        `json:"tlsClientKey"`
	HTTPTimeout                  time.Duration `json:"httpTimeout"`
	StreamTimeout                time.Duration `json:"streamTimeout"`
	MaxConnections               int64         `json:"maxConnections"`
	Redis                        storeParams   `json:"redis"`
	StreamScopes                 []string      `json:"streamScopes"`
	CapiMachineID                string        `json:"capiMachineId"`
	CapiPassword                 string        `json:"capiPassword"`
	UpdateIntervalSeconds        int64         `json:"updateIntervalSeconds"`
	MetricsUpdateIntervalSeconds int64         `json:"metricsUpdateIntervalSeconds"`
	UpdateMaxFailure             int64         `json:"updateMaxFailure"`
	CapiScenarios                []string      `json:"capiScenarios"`
	DefaultDecisionSeconds       int64         `json:"defaultDecisionSeconds"`
	UnhealthyBackOffPeriodSecs   int64         `json:"unhealthyBackOffPeriodSecs"`
	RemediationFallback          string        `json:"remediationFallback,omitempty"`
}

// preFilterSessionHex hashes the test config cfg as SessionHex does without filter fields.
func preFilterSessionHex(cfg *configuration.Config) string {
	session := preFilterStreamSession{
		Mode:                   cfg.LapiMode,
		Scheme:                 cfg.LapiScheme,
		Host:                   cfg.LapiHost,
		Path:                   cfg.LapiPath,
		Key:                    cfg.LapiKey,
		DefaultDecisionSeconds: cfg.LapiDefaultDecisionSeconds,
	}
	if cfg.LapiMode == configuration.StreamMode {
		session.StreamScopes = decisionscope.CanonicalStreamScopes(cfg.LapiStreamScopes)
	}
	return hashJSON(session)
}

// preFilterOwnershipKey hashes the test config cfg as OwnershipKey does without filter fields.
func preFilterOwnershipKey(cfg *configuration.Config, middlewareName string) string {
	return ownerKeyPrefix + hashJSON(preFilterOwnership{
		MiddlewareName:               middlewareName,
		Mode:                         cfg.LapiMode,
		Scheme:                       cfg.LapiScheme,
		Host:                         cfg.LapiHost,
		Path:                         cfg.LapiPath,
		Key:                          cfg.LapiKey,
		TLSInsecureVerify:            cfg.LapiTLSInsecureVerify,
		HTTPTimeout:                  10 * time.Second,
		StreamTimeout:                60 * time.Second,
		StreamScopes:                 decisionscope.CanonicalStreamScopes(cfg.LapiStreamScopes),
		UpdateIntervalSeconds:        cfg.LapiUpdateIntervalSeconds,
		MetricsUpdateIntervalSeconds: cfg.LapiMetricsUpdateIntervalSeconds,
		DefaultDecisionSeconds:       cfg.LapiDefaultDecisionSeconds,
	})
}

// testFilterConfig is a config in mode with the three decision filters.
func testFilterConfig(mode string, origins, containing, notContaining []string) *configuration.Config {
	cfg := testStreamConfig("lapi.example:8080", 1)
	cfg.LapiMode = mode
	cfg.LapiOrigins = origins
	cfg.LapiScenariosContaining = containing
	cfg.LapiScenariosNotContaining = notContaining
	return cfg
}

// TestIdentity_NoFilterKeepsBothKeys proves no filter and blank-only filters hash like a payload without filter fields.
func TestIdentity_NoFilterKeepsBothKeys(t *testing.T) {
	blank := []string{" ", ","}
	for _, mode := range []string{configuration.StreamMode, configuration.LiveMode, configuration.NoneMode, configuration.AloneMode} {
		for name, cfg := range map[string]*configuration.Config{
			"omitted": testFilterConfig(mode, nil, nil, nil),
			"empty":   testFilterConfig(mode, []string{}, []string{}, []string{}),
			"blank":   testFilterConfig(mode, blank, blank, blank),
		} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				if SessionHex(cfg) != preFilterSessionHex(cfg) {
					t.Error("SessionHex differs from the payload without filter fields")
				}
				if OwnershipKey(cfg, "mw") != preFilterOwnershipKey(cfg, "mw") {
					t.Error("OwnershipKey differs from the payload without filter fields")
				}
			})
		}
	}
}

// TestIdentity_EachFilterForksBothKeys proves each filter alone gives its own store and Client.
func TestIdentity_EachFilterForksBothKeys(t *testing.T) {
	words := []string{"cscli"}
	for _, mode := range []string{configuration.StreamMode, configuration.LiveMode, configuration.NoneMode} {
		t.Run(mode, func(t *testing.T) {
			sessions := make(map[string]string)
			owners := make(map[string]string)
			for name, cfg := range map[string]*configuration.Config{
				"none":          testFilterConfig(mode, nil, nil, nil),
				"origins":       testFilterConfig(mode, words, nil, nil),
				"containing":    testFilterConfig(mode, nil, words, nil),
				"notContaining": testFilterConfig(mode, nil, nil, words),
			} {
				if other, taken := sessions[SessionHex(cfg)]; taken {
					t.Errorf("%s and %s share SessionHex", name, other)
				}
				sessions[SessionHex(cfg)] = name
				if other, taken := owners[OwnershipKey(cfg, "mw")]; taken {
					t.Errorf("%s and %s share OwnershipKey", name, other)
				}
				owners[OwnershipKey(cfg, "mw")] = name
			}
		})
	}
}

// TestIdentity_EquivalentFiltersKeepBothKeys proves order, repeats and case do not reopen a connection.
func TestIdentity_EquivalentFiltersKeepBothKeys(t *testing.T) {
	for _, mode := range []string{configuration.StreamMode, configuration.LiveMode, configuration.NoneMode} {
		first := testFilterConfig(mode, []string{"cscli,CAPI"}, []string{"ssh", "http"}, []string{"probing"})
		second := testFilterConfig(mode, []string{"capi", "cscli", "", "cscli"}, []string{"HTTP,SSH"}, []string{" Probing,"})
		if SessionHex(first) != SessionHex(second) {
			t.Errorf("%s: equivalent filters must share SessionHex", mode)
		}
		if OwnershipKey(first, "mw") != OwnershipKey(second, "mw") {
			t.Errorf("%s: equivalent filters must share OwnershipKey", mode)
		}
	}
}

// TestIdentity_AloneIgnoresFilters proves a filter does not reopen an alone connection.
func TestIdentity_AloneIgnoresFilters(t *testing.T) {
	plain := testFilterConfig(configuration.AloneMode, nil, nil, nil)
	filtered := testFilterConfig(configuration.AloneMode, []string{"cscli"}, []string{"http"}, []string{"ssh"})
	if SessionHex(plain) != SessionHex(filtered) {
		t.Error("alone must keep SessionHex")
	}
	if OwnershipKey(plain, "mw") != OwnershipKey(filtered, "mw") {
		t.Error("alone must keep OwnershipKey")
	}
}
