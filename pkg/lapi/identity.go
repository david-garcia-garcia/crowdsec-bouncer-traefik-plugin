package lapi

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
)

const keyPrefix = "lapi:"
const ownerKeyPrefix = "lapi:owner:"

// identity is the live/none remaining-fields payload hashed into IdentityHex.
// Middleware name, timeout, and TLS live on OwnershipKey, not here.
type identity struct {
	Mode                         string      `json:"mode"`
	Scheme                       string      `json:"scheme"`
	Host                         string      `json:"host"`
	Path                         string      `json:"path"`
	Key                          string      `json:"key"`
	CapiMachineID                string      `json:"capiMachineId"`
	CapiPassword                 string      `json:"capiPassword"`
	Redis                        storeParams `json:"redis"`
	MetricsUpdateIntervalSeconds int64       `json:"metricsUpdateIntervalSeconds"`
}

// ownership is the LAPI Open-key payload: middleware name plus client knobs.
type ownership struct {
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
	UnhealthyBackOffPeriodSecs   int64         `json:"unhealthyBackOffPeriodSecs"` // live/none gate cooldown; 0 in stream/alone
	RemediationFallback          string        `json:"remediationFallback,omitempty"`
	Origins                      []string      `json:"origins,omitempty"`
	ScenariosContaining          []string      `json:"scenariosContaining,omitempty"`
	ScenariosNotContaining       []string      `json:"scenariosNotContaining,omitempty"`
}

func identityFrom(cfg *configuration.Config) identity {
	return identity{
		Mode:          cfg.LapiMode,
		Scheme:        cfg.LapiScheme,
		Host:          cfg.LapiHost,
		Path:          cfg.LapiPath,
		Key:           cfg.LapiKey,
		CapiMachineID: cfg.LapiCapiMachineID,
		CapiPassword:  cfg.LapiCapiPassword,
		Redis: storeParams{
			Enabled:   cfg.LapiRedisEnabled,
			Host:      cfg.LapiRedisHost,
			ReadHosts: sortedCopy(cfg.LapiRedisReadHosts),
			Password:  cfg.LapiRedisPassword,
			Database:  cfg.LapiRedisDatabase,
		},
		MetricsUpdateIntervalSeconds: cfg.LapiMetricsUpdateIntervalSeconds,
	}
}

func ownershipFrom(cfg *configuration.Config, middlewareName string) ownership {
	ca, _ := configuration.GetVariable(cfg, "LapiTLSCertificateAuthority")
	cert, _ := configuration.GetVariable(cfg, "LapiTLSClientCertificate")
	certKey, _ := configuration.GetVariable(cfg, "LapiTLSClientKey")
	// Parsed durations, so 2s and 2000ms share an instance; ValidateParams already rejected bad values.
	httpTimeout, _ := configuration.LapiHTTPTimeoutDuration(cfg)
	streamTimeout, _ := configuration.LapiStreamTimeoutDuration(cfg)
	filters := sentDecisionFilters(cfg)
	return ownership{
		MiddlewareName:          middlewareName,
		Mode:                    cfg.LapiMode,
		Scheme:                  cfg.LapiScheme,
		Host:                    cfg.LapiHost,
		Path:                    cfg.LapiPath,
		Key:                     cfg.LapiKey,
		TLSInsecureVerify:       cfg.LapiTLSInsecureVerify,
		TLSCertificateAuthority: ca,
		TLSClientCertificate:    cert,
		TLSClientKey:            certKey,
		HTTPTimeout:             httpTimeout,
		StreamTimeout:           streamTimeout,
		MaxConnections:          cfg.LapiMaxConnections,
		Redis: storeParams{
			Enabled:   cfg.LapiRedisEnabled,
			Host:      cfg.LapiRedisHost,
			ReadHosts: sortedCopy(cfg.LapiRedisReadHosts),
			Password:  cfg.LapiRedisPassword,
			Database:  cfg.LapiRedisDatabase,
		},
		StreamScopes:                 decisionscope.CanonicalStreamScopes(cfg.LapiStreamScopes),
		CapiMachineID:                cfg.LapiCapiMachineID,
		CapiPassword:                 cfg.LapiCapiPassword,
		UpdateIntervalSeconds:        cfg.LapiUpdateIntervalSeconds,
		MetricsUpdateIntervalSeconds: cfg.LapiMetricsUpdateIntervalSeconds,
		UpdateMaxFailure:             cfg.LapiUpdateMaxFailure,
		CapiScenarios:                append([]string(nil), cfg.LapiCapiScenarios...),
		DefaultDecisionSeconds:       cfg.LapiDefaultDecisionSeconds,
		UnhealthyBackOffPeriodSecs:   liveGatePeriodSecs(cfg),
		RemediationFallback:          nonDefaultRemediationFallback(cfg),
		Origins:                      filters.Origins,
		ScenariosContaining:          filters.ScenariosContaining,
		ScenariosNotContaining:       filters.ScenariosNotContaining,
	}
}

// nonDefaultRemediationFallback is the effective lapiRemediationFallback for the store SessionHex and the
// LAPI Open key, or empty when it is the default ban so a config without the setting keeps both.
func nonDefaultRemediationFallback(cfg *configuration.Config) string {
	fallback := configuration.EffectiveLapiRemediationFallback(cfg.LapiRemediationFallback)
	if fallback == configuration.LapiRemediationFallbackBan {
		return ""
	}
	return fallback
}

// liveGatePeriodSecs is the cooldown of the gate lapi.New builds: the configured value in live and
// none, 0 in stream and alone, so a Client does not reopen for a knob its mode ignores.
func liveGatePeriodSecs(cfg *configuration.Config) int64 {
	if cfg.LapiMode != configuration.LiveMode && cfg.LapiMode != configuration.NoneMode {
		return 0
	}
	return cfg.LapiUnhealthyBackOffPeriodSecs
}

// sentDecisionFilters are the canonical decision filters a connection sends: the configured ones in
// stream, live and none, empty in alone, so both identities and the query agree on what is filtered.
func sentDecisionFilters(cfg *configuration.Config) configuration.LapiDecisionFilters {
	switch cfg.LapiMode {
	case configuration.StreamMode, configuration.LiveMode, configuration.NoneMode:
		return configuration.NewLapiDecisionFilters(cfg)
	}
	return configuration.LapiDecisionFilters{}
}

func sortedCopy(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func hashBytes(payload []byte) string {
	hasher := fnv.New64a()
	_, _ = hasher.Write(payload)
	return strconv.FormatUint(hasher.Sum64(), 16)
}

// IdentityHex is the exported hash of the live/none identity payload (not the Open suffix).
func IdentityHex(cfg *configuration.Config) string {
	encoded, err := json.Marshal(identityFrom(cfg))
	if err != nil {
		return fmt.Sprint(cfg)
	}
	return hashBytes(encoded)
}

// OwnershipKey is the LAPI Client reclaim Open key: middleware name plus client knobs.
func OwnershipKey(cfg *configuration.Config, middlewareName string) string {
	return ownerKeyPrefix + hashJSON(ownershipFrom(cfg, middlewareName))
}

// Key is the live/none Open key without middleware name (store-adjacent identity).
func Key(cfg *configuration.Config) string {
	return keyPrefix + SessionHex(cfg) + ":" + hashJSON(identityFrom(cfg))
}
