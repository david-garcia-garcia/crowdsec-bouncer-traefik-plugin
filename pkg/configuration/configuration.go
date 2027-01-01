// Package configuration implements plugin Config, default Config values and validation param functions.
package configuration

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	ip "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ip"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// Enums for crowdsec mode.
const (
	AloneMode                   = "alone"
	StreamMode                  = "stream"
	LiveMode                    = "live"
	NoneMode                    = "none"
	HTTPS                       = "https"
	HTTP                        = "http"
	LogTRACE                    = "TRACE"
	LogDEBUG                    = "DEBUG"
	LogINFO                     = "INFO"
	LogWARN                     = "WARN"
	LogERROR                    = "ERROR"
	ReasonTECH                  = "TECHNICAL_ISSUE"
	ReasonLAPI                  = "LAPI"
	ReasonAPPSEC                = "APPSEC"
	ReasonMODSEC                = "MODSEC"
	ReasonRateLimit             = "RATE_LIMIT"
	HcaptchaProvider            = "hcaptcha"
	RecaptchaProvider           = "recaptcha"
	RecaptchaEnterpriseProvider = "recaptcha-enterprise"
	TurnstileProvider           = "turnstile"
	CustomProvider              = "custom"
	EucaptchaProvider           = "eucaptcha"
	// CaptchaCustomValidateBodyForm is urlencoded siteverify secret+response (same as omit).
	CaptchaCustomValidateBodyForm = "form"
	// CaptchaCustomValidateBodyJSON is POST application/json secret+response (custom only).
	CaptchaCustomValidateBodyJSON = "json"
	// CaptchaEnterpriseKeyTypeCheckbox is a Cloud reCAPTCHA Enterprise checkbox key.
	CaptchaEnterpriseKeyTypeCheckbox = "checkbox"
	// CaptchaEnterpriseKeyTypeScore is a Cloud reCAPTCHA Enterprise score key.
	CaptchaEnterpriseKeyTypeScore = "score"
	// FailureActionPassthrough lets the request continue when LAPI or AppSec is down.
	FailureActionPassthrough = "passthrough"
	// FailureActionBan remediates as a ban when LAPI or AppSec is down.
	FailureActionBan = "ban"
	// FailureActionCaptcha remediates with pkg/captcha when LAPI or AppSec is down.
	FailureActionCaptcha = "captcha"
	// LapiRemediationFallbackBan stores a LAPI decision type that is neither ban nor captcha as a ban.
	LapiRemediationFallbackBan = "ban"
	// LapiRemediationFallbackCaptcha stores a LAPI decision type that is neither ban nor captcha as a captcha.
	LapiRemediationFallbackCaptcha = "captcha"
	// LapiRemediationFallbackIgnore neither stores nor deletes for a LAPI decision type that is neither ban nor captcha.
	LapiRemediationFallbackIgnore = "ignore"
	// DefaultModsecBodyLimit is 8 MiB when modsecBodyLimit is omitted.
	DefaultModsecBodyLimit int64 = 8 * 1024 * 1024
	// DefaultAppsecBodyLimit is 10 MiB when appsecBodyLimit is omitted, 0, or negative.
	DefaultAppsecBodyLimit int64 = 10485760
	// DefaultAppsecUnhealthyBackOffPeriodSecs is the AppSec gate cooldown when omitted.
	DefaultAppsecUnhealthyBackOffPeriodSecs int64 = 10
	// DefaultModsecUnhealthyBackOffPeriodSecs is the ModSec gate cooldown when omitted.
	DefaultModsecUnhealthyBackOffPeriodSecs int64 = 10
	// DefaultLapiUnhealthyBackOffPeriodSecs is the LAPI live/none gate cooldown when omitted.
	DefaultLapiUnhealthyBackOffPeriodSecs int64 = 10
	// DefaultCaptchaRedisUnhealthyBackOffPeriodSecs is the captcha Redis gate cooldown when omitted.
	DefaultCaptchaRedisUnhealthyBackOffPeriodSecs int64 = 10
	// DefaultRateLimitUnhealthyBackOffPeriodSecs is the rate-limit Redis gate cooldown when omitted.
	DefaultRateLimitUnhealthyBackOffPeriodSecs int64 = 10
	// DefaultAppsecMaxConnections is the most connections open to AppSec at once when omitted.
	DefaultAppsecMaxConnections int64 = 128
	// DefaultLapiMaxConnections is the most connections open to LAPI at once when omitted.
	DefaultLapiMaxConnections int64 = 128
	// DefaultModsecMaxConnections is the most connections open to the sidecar at once when omitted.
	DefaultModsecMaxConnections int64 = 128
	// DefaultRateLimitRedisMaxConnections is the most connections open to the rate-limit Redis at once when omitted.
	DefaultRateLimitRedisMaxConnections int64 = 64
	// CaptchaGateModeCookie remembers a solved captcha in a signed cookie of the browser that solved it.
	CaptchaGateModeCookie = "cookie"
	// CaptchaGateModeIP remembers a solved captcha by client IP in Redis (captchaRedis*).
	CaptchaGateModeIP = "ip"
	// RateLimitStoreRedis is the only rate-limit store in this version.
	RateLimitStoreRedis = "redis"
)

// Timeout defaults, as the Go duration strings New writes into Config.
const (
	// DefaultAppsecHTTPTimeout is the default of appsecHttpTimeout.
	DefaultAppsecHTTPTimeout = "2s"
	// DefaultModsecHTTPTimeout is the default of modsecHttpTimeout.
	DefaultModsecHTTPTimeout = "10s"
	// DefaultLapiHTTPTimeout is the default of lapiHttpTimeout (live and none lookups).
	DefaultLapiHTTPTimeout = "2s"
	// DefaultLapiStreamTimeout is the default of lapiStreamTimeout (stream pulls, CAPI, metrics push).
	DefaultLapiStreamTimeout = "60s"
	// DefaultCaptchaSiteverifyHTTPTimeout is the default of captchaSiteverifyHttpTimeout.
	DefaultCaptchaSiteverifyHTTPTimeout = "10s"
	// DefaultBodyReadTimeoutString is the default of appsecBodyReadTimeout and modsecBodyReadTimeout.
	DefaultBodyReadTimeoutString = "30s"
	// DefaultBodyReadTimeout is DefaultBodyReadTimeoutString parsed: the total time a WAF leg waits
	// for a body without Content-Length.
	DefaultBodyReadTimeout = 30 * time.Second
)

const (
	// DefaultCaptchaEnterpriseScoreDelayMilliseconds is the score page's wait before execute.
	DefaultCaptchaEnterpriseScoreDelayMilliseconds = 1000
	// MaxCaptchaEnterpriseScoreDelayMilliseconds caps that wait so a typo cannot stall every visitor.
	MaxCaptchaEnterpriseScoreDelayMilliseconds = 10000
)

// Config the plugin configuration. Fields are alphabetical by json tag so
// appsec / bouncer / captcha / lapi / log / reclaim form one visible block each.
type Config struct {
	AppsecBodyLimit                        int64                        `json:"appsecBodyLimit,omitempty"`
	AppsecBodyReadTimeout                  string                       `json:"appsecBodyReadTimeout,omitempty"`
	AppsecEnabled                          bool                         `json:"appsecEnabled,omitempty"`
	AppsecHost                             string                       `json:"appsecHost,omitempty"`
	AppsecHTTPTimeout                      string                       `json:"appsecHttpTimeout,omitempty"`
	AppsecInstanceName                     string                       `json:"appsecInstanceName,omitempty"`
	AppsecKey                              string                       `json:"appsecKey,omitempty"`
	AppsecKeyFile                          string                       `json:"appsecKeyFile,omitempty"`
	AppsecMaxConnections                   int64                        `json:"appsecMaxConnections,omitempty"`
	AppsecPath                             string                       `json:"appsecPath,omitempty"`
	AppsecQueueEnabled                     bool                         `json:"appsecQueueEnabled,omitempty"`
	AppsecScheme                           string                       `json:"appsecScheme,omitempty"`
	AppsecTLSCertificateAuthority          string                       `json:"appsecTlsCertificateAuthority,omitempty"`
	AppsecTLSCertificateAuthorityFile      string                       `json:"appsecTlsCertificateAuthorityFile,omitempty"`
	AppsecTLSClientCertificate             string                       `json:"appsecTlsClientCertificate,omitempty"`
	AppsecTLSClientCertificateFile         string                       `json:"appsecTlsClientCertificateFile,omitempty"`
	AppsecTLSClientKey                     string                       `json:"appsecTlsClientKey,omitempty"`
	AppsecTLSClientKeyFile                 string                       `json:"appsecTlsClientKeyFile,omitempty"`
	AppsecTLSInsecureVerify                bool                         `json:"appsecTlsInsecureVerify,omitempty"`
	AppsecUnhealthyBackOffPeriodSecs       int64                        `json:"appsecUnhealthyBackOffPeriodSecs,omitempty"`
	BouncerActionRules                     []httprule.ActionRule        `json:"bouncerActionRules,omitempty"`
	BouncerAppsecBackOffAction             string                       `json:"bouncerAppsecBackOffAction,omitempty"`
	BouncerAppsecFailureAction             string                       `json:"bouncerAppsecFailureAction,omitempty"`
	BouncerAppsecObserveOnly               bool                         `json:"bouncerAppsecObserveOnly,omitempty"`
	BouncerBanFilePath                     string                       `json:"bouncerBanFilePath,omitempty"`
	BouncerClientTrustedIPs                []string                     `json:"bouncerClientTrustedIps,omitempty"`
	BouncerDecisionScopeHeaders            map[string]string            `json:"bouncerDecisionScopeHeaders,omitempty"`
	BouncerEnabled                         bool                         `json:"bouncerEnabled,omitempty"`
	BouncerForwardedHeadersCustomName      string                       `json:"bouncerForwardedHeadersCustomName,omitempty"`
	BouncerForwardedHeadersInsecure        bool                         `json:"bouncerForwardedHeadersInsecure,omitempty"`
	BouncerForwardedHeadersTrustedIPs      []string                     `json:"bouncerForwardedHeadersTrustedIps,omitempty"`
	BouncerLapiBackOffAction               string                       `json:"bouncerLapiBackOffAction,omitempty"`
	BouncerLapiFailureAction               string                       `json:"bouncerLapiFailureAction,omitempty"`
	BouncerLapiObserveOnly                 bool                         `json:"bouncerLapiObserveOnly,omitempty"`
	BouncerLapiRedisFailureAction          string                       `json:"bouncerLapiRedisFailureAction,omitempty"`
	BouncerModsecBackOffAction             string                       `json:"bouncerModsecBackOffAction,omitempty"`
	BouncerModsecFailureAction             string                       `json:"bouncerModsecFailureAction,omitempty"`
	BouncerModsecObserveOnly               bool                         `json:"bouncerModsecObserveOnly,omitempty"`
	BouncerObserveOnly                     bool                         `json:"bouncerObserveOnly,omitempty"`
	BouncerOriginBasedDecisionRemap        map[string]map[string]string `json:"bouncerOriginBasedDecisionRemap,omitempty"`
	BouncerRateLimitObserveOnly            bool                         `json:"bouncerRateLimitObserveOnly,omitempty"`
	BouncerRemediationHeadersCustomName    string                       `json:"bouncerRemediationHeadersCustomName,omitempty"`
	BouncerRemediationStatusCode           int                          `json:"bouncerRemediationStatusCode,omitempty"`
	BouncerTraceHeadersCustomName          string                       `json:"bouncerTraceHeadersCustomName,omitempty"`
	CaptchaCustomChallengeURL              string                       `json:"captchaCustomChallengeUrl,omitempty"`
	CaptchaCustomJsURL                     string                       `json:"captchaCustomJsUrl,omitempty"`
	CaptchaCustomKey                       string                       `json:"captchaCustomKey,omitempty"`
	CaptchaCustomResponse                  string                       `json:"captchaCustomResponse,omitempty"`
	CaptchaCustomValidateBody              string                       `json:"captchaCustomValidateBody,omitempty"`
	CaptchaCustomValidateURL               string                       `json:"captchaCustomValidateUrl,omitempty"`
	CaptchaEnabled                         bool                         `json:"captchaEnabled,omitempty"`
	CaptchaEnterpriseAction                string                       `json:"captchaEnterpriseAction,omitempty"`
	CaptchaEnterpriseAPIKey                string                       `json:"captchaEnterpriseApiKey,omitempty"`
	CaptchaEnterpriseAPIKeyFile            string                       `json:"captchaEnterpriseApiKeyFile,omitempty"`
	CaptchaEnterpriseKeyType               string                       `json:"captchaEnterpriseKeyType,omitempty"`
	CaptchaEnterpriseMinScore              string                       `json:"captchaEnterpriseMinScore,omitempty"`
	CaptchaEnterpriseProjectID             string                       `json:"captchaEnterpriseProjectId,omitempty"`
	CaptchaFilePath                        string                       `json:"captchaFilePath,omitempty"`
	CaptchaGateBindIP                      bool                         `json:"captchaGateBindIp,omitempty"`
	CaptchaGateMode                        string                       `json:"captchaGateMode,omitempty"`
	CaptchaGateSecret                      string                       `json:"captchaGateSecret,omitempty"`
	CaptchaGateSecretFile                  string                       `json:"captchaGateSecretFile,omitempty"`
	CaptchaGracePeriodSeconds              int64                        `json:"captchaGracePeriodSeconds,omitempty"`
	CaptchaInstanceName                    string                       `json:"captchaInstanceName,omitempty"`
	CaptchaProvider                        string                       `json:"captchaProvider,omitempty"`
	CaptchaRedisBackOffAction              string                       `json:"captchaRedisBackOffAction,omitempty"`
	CaptchaRedisDatabase                   string                       `json:"captchaRedisDatabase,omitempty"`
	CaptchaRedisFailureAction              string                       `json:"captchaRedisFailureAction,omitempty"`
	CaptchaRedisHost                       string                       `json:"captchaRedisHost,omitempty"`
	CaptchaRedisPassword                   string                       `json:"captchaRedisPassword,omitempty"`
	CaptchaRedisPasswordFile               string                       `json:"captchaRedisPasswordFile,omitempty"`
	CaptchaRedisUnhealthyBackOffPeriodSecs int64                        `json:"captchaRedisUnhealthyBackOffPeriodSecs,omitempty"`
	CaptchaSecretKey                       string                       `json:"captchaSecretKey,omitempty"`
	CaptchaSecretKeyFile                   string                       `json:"captchaSecretKeyFile,omitempty"`
	CaptchaSiteKey                         string                       `json:"captchaSiteKey,omitempty"`
	CaptchaSiteKeyFile                     string                       `json:"captchaSiteKeyFile,omitempty"`
	CaptchaSiteverifyHTTPTimeout           string                       `json:"captchaSiteverifyHttpTimeout,omitempty"`
	LapiCapiMachineID                      string                       `json:"lapiCapiMachineId,omitempty"`
	LapiCapiMachineIDFile                  string                       `json:"lapiCapiMachineIdFile,omitempty"`
	LapiCapiPassword                       string                       `json:"lapiCapiPassword,omitempty"`
	LapiCapiPasswordFile                   string                       `json:"lapiCapiPasswordFile,omitempty"`
	LapiCapiScenarios                      []string                     `json:"lapiCapiScenarios,omitempty"`
	LapiDefaultDecisionSeconds             int64                        `json:"lapiDefaultDecisionSeconds,omitempty"`
	LapiEnabled                            bool                         `json:"lapiEnabled,omitempty"`
	LapiHost                               string                       `json:"lapiHost,omitempty"`
	LapiHTTPTimeout                        string                       `json:"lapiHttpTimeout,omitempty"`
	LapiInstanceName                       string                       `json:"lapiInstanceName,omitempty"`
	LapiKey                                string                       `json:"lapiKey,omitempty"`
	LapiKeyFile                            string                       `json:"lapiKeyFile,omitempty"`
	LapiMaxConnections                     int64                        `json:"lapiMaxConnections,omitempty"`
	LapiMetricsUpdateIntervalSeconds       int64                        `json:"lapiMetricsUpdateIntervalSeconds,omitempty"`
	LapiMode                               string                       `json:"lapiMode,omitempty"`
	LapiOrigins                            []string                     `json:"lapiOrigins,omitempty"`
	LapiPath                               string                       `json:"lapiPath,omitempty"`
	LapiRedisDatabase                      string                       `json:"lapiRedisDatabase,omitempty"`
	LapiRedisEnabled                       bool                         `json:"lapiRedisEnabled,omitempty"`
	LapiRedisHost                          string                       `json:"lapiRedisHost,omitempty"`
	LapiRedisPassword                      string                       `json:"lapiRedisPassword,omitempty"`
	LapiRedisPasswordFile                  string                       `json:"lapiRedisPasswordFile,omitempty"`
	LapiRedisReadHosts                     []string                     `json:"lapiRedisReadHosts,omitempty"`
	LapiRemediationFallback                string                       `json:"lapiRemediationFallback,omitempty"`
	LapiScenariosContaining                []string                     `json:"lapiScenariosContaining,omitempty"`
	LapiScenariosNotContaining             []string                     `json:"lapiScenariosNotContaining,omitempty"`
	LapiScheme                             string                       `json:"lapiScheme,omitempty"`
	LapiStreamScopes                       []string                     `json:"lapiStreamScopes,omitempty"`
	LapiStreamTimeout                      string                       `json:"lapiStreamTimeout,omitempty"`
	LapiTLSCertificateAuthority            string                       `json:"lapiTlsCertificateAuthority,omitempty"`
	LapiTLSCertificateAuthorityFile        string                       `json:"lapiTlsCertificateAuthorityFile,omitempty"`
	LapiTLSClientCertificate               string                       `json:"lapiTlsClientCertificate,omitempty"`
	LapiTLSClientCertificateFile           string                       `json:"lapiTlsClientCertificateFile,omitempty"`
	LapiTLSClientKey                       string                       `json:"lapiTlsClientKey,omitempty"`
	LapiTLSClientKeyFile                   string                       `json:"lapiTlsClientKeyFile,omitempty"`
	LapiTLSInsecureVerify                  bool                         `json:"lapiTlsInsecureVerify,omitempty"`
	LapiUnhealthyBackOffPeriodSecs         int64                        `json:"lapiUnhealthyBackOffPeriodSecs,omitempty"`
	LapiUpdateIntervalSeconds              int64                        `json:"lapiUpdateIntervalSeconds,omitempty"`
	LapiUpdateMaxFailure                   int64                        `json:"lapiUpdateMaxFailure,omitempty"`
	LogFormat                              string                       `json:"logFormat,omitempty"`
	LogLevel                               string                       `json:"logLevel,omitempty"`
	ModsecBodyLimit                        int64                        `json:"modsecBodyLimit,omitempty"`
	ModsecBodyReadTimeout                  string                       `json:"modsecBodyReadTimeout,omitempty"`
	ModsecEnabled                          bool                         `json:"modsecEnabled,omitempty"`
	ModsecHTTPTimeout                      string                       `json:"modsecHttpTimeout,omitempty"`
	ModsecInstanceName                     string                       `json:"modsecInstanceName,omitempty"`
	ModsecMaxConnections                   int64                        `json:"modsecMaxConnections,omitempty"`
	ModsecQueueEnabled                     bool                         `json:"modsecQueueEnabled,omitempty"`
	ModsecUnhealthyBackOffPeriodSecs       int64                        `json:"modsecUnhealthyBackOffPeriodSecs,omitempty"`
	ModsecURL                              string                       `json:"modsecUrl,omitempty"`
	RateLimitAlgorithm                     string                       `json:"rateLimitAlgorithm,omitempty"`
	RateLimitBackOffAction                 string                       `json:"rateLimitBackOffAction,omitempty"`
	RateLimitBuckets                       []ratelimit.BucketRule       `json:"rateLimitBuckets,omitempty"`
	RateLimitEnabled                       bool                         `json:"rateLimitEnabled,omitempty"`
	RateLimitFailureAction                 string                       `json:"rateLimitFailureAction,omitempty"`
	RateLimitInstanceName                  string                       `json:"rateLimitInstanceName,omitempty"`
	RateLimitQuotaHeaders                  bool                         `json:"rateLimitQuotaHeaders,omitempty"`
	RateLimitRedisDatabase                 string                       `json:"rateLimitRedisDatabase,omitempty"`
	RateLimitRedisHost                     string                       `json:"rateLimitRedisHost,omitempty"`
	RateLimitRedisMaxConnections           int64                        `json:"rateLimitRedisMaxConnections,omitempty"`
	RateLimitRedisPassword                 string                       `json:"rateLimitRedisPassword,omitempty"`
	RateLimitRedisPasswordFile             string                       `json:"rateLimitRedisPasswordFile,omitempty"`
	RateLimitResponseHeaders               bool                         `json:"rateLimitResponseHeaders,omitempty"`
	RateLimitStatusCode                    int                          `json:"rateLimitStatusCode,omitempty"`
	RateLimitStore                         string                       `json:"rateLimitStore,omitempty"`
	RateLimitSyncRate                      string                       `json:"rateLimitSyncRate,omitempty"`
	RateLimitUnhealthyBackOffPeriodSecs    int64                        `json:"rateLimitUnhealthyBackOffPeriodSecs,omitempty"`
	ReclaimGraceSeconds                    int64                        `json:"reclaimGraceSeconds,omitempty"`

	// CaptchaEnterpriseScoreDelayMilliseconds is the score page's wait, once Google's script is ready, before execute.
	CaptchaEnterpriseScoreDelayMilliseconds int64 `json:"captchaEnterpriseScoreDelayMilliseconds,omitempty"`
}

func contains(source []string, target string) bool {
	for _, item := range source {
		if item == target {
			return true
		}
	}
	return false
}

// validateFailureAction accepts empty (resolved per leg at runtime by the matching
// Effective* resolver), passthrough, ban, or captcha. It validates both the failure
// action and the backoff action of a leg.
// captcha is legal only when this router has a captcha instance name after owner-fill.
func validateFailureAction(name, action string, captchaInstanceReady bool) error {
	if action == "" {
		return nil
	}
	if !contains([]string{FailureActionPassthrough, FailureActionBan, FailureActionCaptcha}, action) {
		return errors.New(name + ": must be one of 'passthrough', 'ban' or 'captcha'")
	}
	if action == FailureActionCaptcha && !captchaInstanceReady {
		return errors.New(name + ": captcha requires a captcha instance name")
	}
	return nil
}

// validateGatedLegActions validates the failure action and the backoff action of LAPI, AppSec, and
// ModSec with validateFailureAction, in that order. Errors name the Go field.
func validateGatedLegActions(config *Config) error {
	captchaInstanceReady := captchaInstanceNameReadyAfterOwnerFill(config)
	fieldActions := [][2]string{
		{"BouncerLapiFailureAction", config.BouncerLapiFailureAction},
		{"BouncerLapiRedisFailureAction", config.BouncerLapiRedisFailureAction},
		{"BouncerAppsecFailureAction", config.BouncerAppsecFailureAction},
		{"BouncerModsecFailureAction", config.BouncerModsecFailureAction},
		{"BouncerLapiBackOffAction", config.BouncerLapiBackOffAction},
		{"BouncerAppsecBackOffAction", config.BouncerAppsecBackOffAction},
		{"BouncerModsecBackOffAction", config.BouncerModsecBackOffAction},
	}
	for _, fieldAction := range fieldActions {
		if err := validateFailureAction(fieldAction[0], fieldAction[1], captchaInstanceReady); err != nil {
			return err
		}
	}
	return nil
}

// captchaInstanceNameReadyAfterOwnerFill is true when CaptchaInstanceName is set,
// or when CaptchaEnabled will fill an empty name to the Traefik name.
func captchaInstanceNameReadyAfterOwnerFill(config *Config) bool {
	if strings.TrimSpace(config.CaptchaInstanceName) != "" {
		return true
	}
	return config.CaptchaEnabled
}

// EffectiveLapiFailureAction maps empty config to ban: a LAPI outage never lets a
// banned IP through unless the operator asks otherwise.
func EffectiveLapiFailureAction(action string) string {
	if action == "" {
		return FailureActionBan
	}
	return action
}

// EffectiveLapiRemediationFallback maps empty config to ban (plugin default).
func EffectiveLapiRemediationFallback(fallback string) string {
	if fallback == "" {
		return LapiRemediationFallbackBan
	}
	return fallback
}

// EffectiveAppsecBodyLimit is the AppSec body cap: appsecBodyLimit 0 or negative means the
// default 10 MiB, so AppSec never forwards a body without a cap.
func EffectiveAppsecBodyLimit(limit int64) int64 {
	if limit <= 0 {
		return DefaultAppsecBodyLimit
	}
	return limit
}

// EffectiveLapiRedisFailureAction maps empty config to ban: a LAPI Redis cache that cannot be
// read never lets a banned IP through unless the operator asks otherwise.
func EffectiveLapiRedisFailureAction(action string) string {
	if action == "" {
		return FailureActionBan
	}
	return action
}

// EffectiveLapiBackOffAction maps empty config to ban: while the LAPI live/none gate
// backs off, a request is not let through unless the operator asks otherwise.
func EffectiveLapiBackOffAction(action string) string {
	if action == "" {
		return FailureActionBan
	}
	return action
}

// EffectiveAppsecFailureAction maps empty config to passthrough, the CreateConfig default:
// an AppSec outage lets traffic through unless the operator asks otherwise.
func EffectiveAppsecFailureAction(action string) string {
	if action == "" {
		return FailureActionPassthrough
	}
	return action
}

// EffectiveAppsecBackOffAction maps empty config to passthrough: while the AppSec gate
// backs off, the request continues as if AppSec were not configured.
func EffectiveAppsecBackOffAction(action string) string {
	if action == "" {
		return FailureActionPassthrough
	}
	return action
}

// EffectiveModsecFailureAction maps empty config to passthrough: unlike LAPI,
// a ModSec sidecar outage lets traffic through unless the operator asks otherwise.
func EffectiveModsecFailureAction(action string) string {
	if action == "" {
		return FailureActionPassthrough
	}
	return action
}

// EffectiveModsecBackOffAction maps empty config to passthrough: while the ModSec gate
// backs off, the request continues as if ModSec were not configured.
func EffectiveModsecBackOffAction(action string) string {
	if action == "" {
		return FailureActionPassthrough
	}
	return action
}

// EffectiveRateLimitFailureAction maps empty config to passthrough, the CreateConfig default:
// a Redis outage lets traffic through unless the operator asks otherwise.
func EffectiveRateLimitFailureAction(action string) string {
	if action == "" {
		return FailureActionPassthrough
	}
	return action
}

// EffectiveRateLimitBackOffAction maps empty config to passthrough, the CreateConfig default: while the
// rate-limit Redis gate is backing off, traffic goes through unless the operator asks otherwise.
func EffectiveRateLimitBackOffAction(action string) string {
	if action == "" {
		return FailureActionPassthrough
	}
	return action
}

// EffectiveCaptchaRedisAction maps an empty captchaRedisFailureAction or captchaRedisBackOffAction to captcha,
// the CreateConfig default: a visitor whose solve cannot be read solves the captcha again.
func EffectiveCaptchaRedisAction(action string) string {
	if action == "" {
		return FailureActionCaptcha
	}
	return action
}

// ActionSeverity ranks a failure or backoff action: passthrough 0, captcha 1, ban 2.
func ActionSeverity(action string) int {
	switch action {
	case FailureActionBan:
		return 2
	case FailureActionCaptcha:
		return 1
	default:
		return 0
	}
}

// New creates the default plugin configuration.
func New() *Config {
	return &Config{
		AppsecBodyLimit:                     DefaultAppsecBodyLimit,
		AppsecBodyReadTimeout:               DefaultBodyReadTimeoutString,
		AppsecEnabled:                       false,
		AppsecHost:                          "crowdsec:7422",
		AppsecHTTPTimeout:                   DefaultAppsecHTTPTimeout,
		AppsecKey:                           "",
		AppsecMaxConnections:                DefaultAppsecMaxConnections,
		AppsecQueueEnabled:                  false,
		AppsecPath:                          "/",
		AppsecScheme:                        "",
		AppsecTLSInsecureVerify:             false,
		AppsecUnhealthyBackOffPeriodSecs:    DefaultAppsecUnhealthyBackOffPeriodSecs,
		BouncerActionRules:                  []httprule.ActionRule{},
		BouncerAppsecBackOffAction:          FailureActionPassthrough,
		BouncerAppsecFailureAction:          FailureActionPassthrough,
		BouncerAppsecObserveOnly:            false,
		BouncerBanFilePath:                  "",
		BouncerClientTrustedIPs:             []string{},
		BouncerDecisionScopeHeaders:         map[string]string{},
		BouncerEnabled:                      false,
		BouncerForwardedHeadersCustomName:   "X-Forwarded-For",
		BouncerForwardedHeadersInsecure:     false,
		BouncerForwardedHeadersTrustedIPs:   []string{},
		BouncerLapiBackOffAction:            FailureActionBan,
		BouncerLapiFailureAction:            FailureActionBan,
		BouncerLapiObserveOnly:              false,
		BouncerLapiRedisFailureAction:       FailureActionBan,
		BouncerModsecBackOffAction:          FailureActionPassthrough,
		BouncerModsecFailureAction:          FailureActionPassthrough,
		BouncerModsecObserveOnly:            false,
		BouncerObserveOnly:                  false,
		BouncerOriginBasedDecisionRemap:     map[string]map[string]string{},
		BouncerRateLimitObserveOnly:         false,
		BouncerRemediationHeadersCustomName: "",
		BouncerRemediationStatusCode:        http.StatusForbidden,
		BouncerTraceHeadersCustomName:       "",
		CaptchaCustomChallengeURL:           "",
		CaptchaCustomJsURL:                  "",
		CaptchaCustomKey:                    "",
		CaptchaCustomResponse:               "",
		CaptchaCustomValidateBody:           "",
		CaptchaCustomValidateURL:            "",
		CaptchaEnabled:                      false,
		CaptchaEnterpriseAction:             "",
		CaptchaEnterpriseAPIKey:             "",
		CaptchaEnterpriseKeyType:            "",
		CaptchaEnterpriseMinScore:           "",
		CaptchaEnterpriseProjectID:          "",

		CaptchaEnterpriseScoreDelayMilliseconds: DefaultCaptchaEnterpriseScoreDelayMilliseconds,

		CaptchaFilePath:                        "/captcha.html",
		CaptchaGateBindIP:                      true,
		CaptchaGateMode:                        CaptchaGateModeCookie,
		CaptchaGracePeriodSeconds:              86400,
		CaptchaRedisBackOffAction:              FailureActionCaptcha,
		CaptchaRedisFailureAction:              FailureActionCaptcha,
		CaptchaRedisHost:                       "redis:6379",
		CaptchaRedisUnhealthyBackOffPeriodSecs: DefaultCaptchaRedisUnhealthyBackOffPeriodSecs,
		CaptchaInstanceName:                    "",
		CaptchaProvider:                        "",
		CaptchaSecretKey:                       "",
		CaptchaSiteKey:                         "",
		CaptchaSiteverifyHTTPTimeout:           DefaultCaptchaSiteverifyHTTPTimeout,
		LapiDefaultDecisionSeconds:             60,
		LapiHost:                               "crowdsec:8080",
		LapiHTTPTimeout:                        DefaultLapiHTTPTimeout,
		LapiKey:                                "",
		LapiMaxConnections:                     DefaultLapiMaxConnections,
		LapiMetricsUpdateIntervalSeconds:       600,
		LapiMode:                               LiveMode,
		LapiOrigins:                            []string{},
		LapiPath:                               "/",
		LapiRedisDatabase:                      "",
		LapiRedisEnabled:                       false,
		LapiRedisHost:                          "redis:6379",
		LapiRedisPassword:                      "",
		LapiRedisReadHosts:                     []string{},
		LapiRemediationFallback:                LapiRemediationFallbackBan,
		LapiScenariosContaining:                []string{},
		LapiScenariosNotContaining:             []string{},
		LapiScheme:                             HTTP,
		LapiStreamScopes:                       []string{},
		LapiStreamTimeout:                      DefaultLapiStreamTimeout,
		LapiTLSInsecureVerify:                  false,
		LapiUnhealthyBackOffPeriodSecs:         DefaultLapiUnhealthyBackOffPeriodSecs,
		LapiUpdateIntervalSeconds:              60,
		LapiUpdateMaxFailure:                   0,
		LogFormat:                              "common",
		LogLevel:                               LogINFO,
		ModsecBodyLimit:                        DefaultModsecBodyLimit,
		ModsecBodyReadTimeout:                  DefaultBodyReadTimeoutString,
		ModsecEnabled:                          false,
		ModsecHTTPTimeout:                      DefaultModsecHTTPTimeout,
		ModsecMaxConnections:                   DefaultModsecMaxConnections,
		ModsecQueueEnabled:                     false,
		ModsecUnhealthyBackOffPeriodSecs:       DefaultModsecUnhealthyBackOffPeriodSecs,
		RateLimitAlgorithm:                     ratelimit.AlgorithmSlidingWindow,
		RateLimitBackOffAction:                 FailureActionPassthrough,
		RateLimitBuckets:                       []ratelimit.BucketRule{},
		RateLimitEnabled:                       false,
		RateLimitFailureAction:                 FailureActionPassthrough,
		RateLimitInstanceName:                  "",
		RateLimitQuotaHeaders:                  false,
		RateLimitRedisDatabase:                 "",
		RateLimitRedisHost:                     "redis:6379",
		RateLimitRedisMaxConnections:           DefaultRateLimitRedisMaxConnections,
		RateLimitRedisPassword:                 "",
		RateLimitResponseHeaders:               true,
		RateLimitStatusCode:                    http.StatusTooManyRequests,
		RateLimitStore:                         RateLimitStoreRedis,
		RateLimitSyncRate:                      "200ms",
		RateLimitUnhealthyBackOffPeriodSecs:    DefaultRateLimitUnhealthyBackOffPeriodSecs,
		ReclaimGraceSeconds:                    30,
	}
}

// GetVariable get variable from file and after in the variables gave by user.
func GetVariable(config *Config, key string) (string, error) {
	value := ""
	object := reflect.Indirect(reflect.ValueOf(config))
	field := object.FieldByName(key + "File")
	// Here linter say you should simplify this code, but lets not, performance is important not clarity and complexity
	fp := field.String()
	if fp != "" {
		file, err := os.Stat(fp)
		if err != nil {
			return value, fmt.Errorf("%s:%s invalid path %w", key, fp, err)
		}
		if file.IsDir() {
			return value, fmt.Errorf("%s:%s path must be a file", key, fp)
		}
		fileValue, err := os.ReadFile(filepath.Clean(fp))
		if err != nil {
			return value, fmt.Errorf("%s:%s read file path failed %w", key, fp, err)
		}
		value = string(fileValue)
		return strings.TrimSpace(value), nil
	}
	field = object.FieldByName(key)
	value = field.String()
	return strings.TrimSpace(value), nil
}

func getContentTypeFromPath(path string) string {
	if path == "" {
		return ""
	}
	ext := strings.ToLower(filepath.Ext(path))
	contentTypeMap := map[string]string{
		".html": "text/html; charset=utf-8",
		".htm":  "text/html; charset=utf-8",
		".json": "application/json",
		".txt":  "text/plain",
		".xml":  "application/xml",
		".js":   "application/javascript",
		".css":  "text/css",
	}
	if contentType, ok := contentTypeMap[ext]; ok {
		return contentType
	}
	// Default to HTML for backward compatibility
	return "text/html; charset=utf-8"
}

// TemplateUnavailableReason reports empty or unloadable for template load failures.
func TemplateUnavailableReason(path string, _ error) string {
	if path == "" {
		return "empty"
	}
	return "unloadable"
}

// GetTemplate get compiled template with {{ and }} delimiters.
// Uses text/template for all file types to avoid HTML escaping issues.
func GetTemplate(path string) (*template.Template, string, error) {
	if path == "" {
		return nil, "", errors.New("no template file provided")
	}
	contentType := getContentTypeFromPath(path)
	//nolint:gosec
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	content := string(b)
	compiledTemplate, err := template.New(filepath.Base(path)).Delims("{{", "}}").Parse(content)
	if err != nil {
		return nil, "", fmt.Errorf("impossible to compile template %s: %w", path, err)
	}
	return compiledTemplate, contentType, nil
}

// CustomCaptchaResourcePath returns the browser path a configured custom captcha
// resource URL is matched on, or "" when the value names no absolute path.
// Operators may configure either an absolute URL or a bare path; scheme, host, query
// and fragment never take part in the match.
func CustomCaptchaResourcePath(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if !strings.HasPrefix(parsed.Path, "/") {
		return ""
	}
	return parsed.Path
}

// TrustedIPCheckers are the trusted-IP pools of one middleware instance: forwarded-header hops and trusted clients.
type TrustedIPCheckers struct {
	ForwardedHeaders *ip.Checker
	Client           *ip.Checker
}

// newChecker builds one trusted-IP pool; tests swap it to count builds.
//
//nolint:gochecknoglobals // test seam: the build-once test counts calls
var newChecker = ip.NewChecker

// NewTrustedIPCheckers builds each trusted-IP list of config once. An empty list gives an empty pool.
func NewTrustedIPCheckers(config *Config, log *slog.Logger) (TrustedIPCheckers, error) {
	forwardedHeaders, err := newChecker(log, config.BouncerForwardedHeadersTrustedIPs)
	if err != nil {
		return TrustedIPCheckers{}, fmt.Errorf("BouncerForwardedHeadersTrustedIPs must be a list of IP/CIDR: %w", err)
	}
	client, err := newChecker(log, config.BouncerClientTrustedIPs)
	if err != nil {
		return TrustedIPCheckers{}, fmt.Errorf("BouncerClientTrustedIPs must be a list of IP/CIDR: %w", err)
	}
	return TrustedIPCheckers{ForwardedHeaders: forwardedHeaders, Client: client}, nil
}

// ValidateParams validates every param and returns the trusted-IP pools it built, so the
// constructor hands them to bouncer.New instead of building them again.
func ValidateParams(config *Config, log *slog.Logger) (TrustedIPCheckers, error) {
	if err := validateParamsBeforeTrustedIPs(config); err != nil {
		return TrustedIPCheckers{}, err
	}
	trusted, err := NewTrustedIPCheckers(config, log)
	if err != nil {
		return TrustedIPCheckers{}, err
	}
	if err := validateParamsAfterTrustedIPs(config); err != nil {
		return TrustedIPCheckers{}, err
	}
	return trusted, nil
}

// validateParamsBeforeTrustedIPs runs the checks ValidateParams makes before it builds the trusted-IP pools.
func validateParamsBeforeTrustedIPs(config *Config) error {
	if err := validateParamsRequired(config); err != nil {
		return err
	}

	if err := validateDecisionScopeHeaders(config); err != nil {
		return err
	}

	// After the action-rule compile (validateParamsRequired) and the scope-header checks.
	if err := validateAppsecHeaderNames(config); err != nil {
		return err
	}

	if err := validateOriginBasedDecisionRemap(config); err != nil {
		return err
	}

	return validateCaptcha(config)
}

// validateParamsAfterTrustedIPs runs the checks ValidateParams makes after it builds the trusted-IP pools.
func validateParamsAfterTrustedIPs(config *Config) error {
	// Redis password file is unused when Redis is off; skip Stat/read so leftovers do not fail startup.
	if config.LapiRedisEnabled {
		if _, err := GetVariable(config, "LapiRedisPassword"); err != nil {
			return err
		}
	}

	if err := validateCaptchaCredentialsAndTemplates(config); err != nil {
		return err
	}

	if err := validateLapiWhenEnabled(config); err != nil {
		return err
	}

	// AppSec URL, key file, and HTTPS CA only when this router will open AppSec.
	if config.AppsecEnabled {
		if err := validateAppsecURLKeyAndTLS(config); err != nil {
			return err
		}
	}

	if err := validateModsecURL(config); err != nil {
		return err
	}

	if err := validateOpenVsSubscribe(config); err != nil {
		return err
	}

	// Rate-limit settings only on the owner (rateLimitEnabled); a subscriber's leftovers do not fail startup.
	if config.RateLimitEnabled {
		if err := validateRateLimit(config); err != nil {
			return err
		}
	}

	return validateLogging(config)
}

// validateRateLimit checks every rate-limit setting of the owner (rateLimitEnabled): store, Redis host,
// Redis connections, password file, algorithm, sync rate, failure and backoff actions, backoff period, status, and the bucket list (compiled for the
// algorithm, then discarded).
func validateRateLimit(config *Config) error {
	if config.RateLimitStore != RateLimitStoreRedis {
		return fmt.Errorf("RateLimitStore: must be %q (%q is not supported in this version)", RateLimitStoreRedis, config.RateLimitStore)
	}
	if strings.TrimSpace(config.RateLimitRedisHost) == "" {
		return errors.New("RateLimitRedisHost: cannot be empty")
	}
	if config.RateLimitRedisMaxConnections < 1 {
		return errors.New("RateLimitRedisMaxConnections: cannot be less than 1")
	}
	if _, err := GetVariable(config, "RateLimitRedisPassword"); err != nil {
		return err
	}
	if err := ratelimit.ValidateAlgorithm(config.RateLimitAlgorithm); err != nil {
		return fmt.Errorf("RateLimitAlgorithm: %w", err)
	}
	if _, err := RateLimitSyncRateDuration(config); err != nil {
		return err
	}
	// captcha needs no captcha instance here: the subscribing router decides at request time.
	if err := validateFailureAction("RateLimitFailureAction", config.RateLimitFailureAction, true); err != nil {
		return err
	}
	if err := validateFailureAction("RateLimitBackOffAction", config.RateLimitBackOffAction, true); err != nil {
		return err
	}
	if config.RateLimitUnhealthyBackOffPeriodSecs < 0 {
		return errors.New("RateLimitUnhealthyBackOffPeriodSecs: cannot be less than 0")
	}
	if config.RateLimitStatusCode < 100 || config.RateLimitStatusCode >= 600 {
		return errors.New("RateLimitStatusCode: cannot be less than 100 and more than 600")
	}
	if len(config.RateLimitBuckets) == 0 {
		return errors.New("RateLimitBuckets: cannot be empty when RateLimitEnabled is true")
	}
	if _, err := ratelimit.NewBucketSet(config.RateLimitBuckets, config.RateLimitAlgorithm); err != nil {
		return fmt.Errorf("RateLimitBuckets: %w", err)
	}
	return nil
}

// RateLimitSyncRateDuration parses rateLimitSyncRate: a Go duration, 0 or more. It is the one parser
// ValidateParams and New use.
func RateLimitSyncRateDuration(config *Config) (time.Duration, error) {
	syncRate, err := time.ParseDuration(strings.TrimSpace(config.RateLimitSyncRate))
	if err != nil {
		return 0, fmt.Errorf("RateLimitSyncRate: %w", err)
	}
	if syncRate < 0 {
		return 0, errors.New("RateLimitSyncRate: cannot be negative")
	}
	return syncRate, nil
}

// timeoutFields lists the seven timeout keys in json-tag order: Go field name and value.
func timeoutFields(config *Config) [][2]string {
	return [][2]string{
		{"AppsecBodyReadTimeout", config.AppsecBodyReadTimeout},
		{"AppsecHTTPTimeout", config.AppsecHTTPTimeout},
		{"CaptchaSiteverifyHTTPTimeout", config.CaptchaSiteverifyHTTPTimeout},
		{"LapiHTTPTimeout", config.LapiHTTPTimeout},
		{"LapiStreamTimeout", config.LapiStreamTimeout},
		{"ModsecBodyReadTimeout", config.ModsecBodyReadTimeout},
		{"ModsecHTTPTimeout", config.ModsecHTTPTimeout},
	}
}

// validateTimeouts parses every timeout key; the first that fails names its Go field.
func validateTimeouts(config *Config) error {
	for _, field := range timeoutFields(config) {
		if _, err := positiveDuration(field[0], field[1]); err != nil {
			return err
		}
	}
	return nil
}

// positiveDuration is the one timeout parser: trim, time.ParseDuration, then more than 0. Errors start
// with the Go field name. A bare number has no unit and fails.
func positiveDuration(field, raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", field, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s: must be more than 0 (got %q)", field, raw)
	}
	return d, nil
}

// AppsecHTTPTimeoutDuration parses appsecHttpTimeout (AppSec call).
func AppsecHTTPTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("AppsecHTTPTimeout", config.AppsecHTTPTimeout)
}

// ModsecHTTPTimeoutDuration parses modsecHttpTimeout (ModSecurity sidecar call).
func ModsecHTTPTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("ModsecHTTPTimeout", config.ModsecHTTPTimeout)
}

// LapiHTTPTimeoutDuration parses lapiHttpTimeout (LAPI live and none lookups, request path).
func LapiHTTPTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("LapiHTTPTimeout", config.LapiHTTPTimeout)
}

// LapiStreamTimeoutDuration parses lapiStreamTimeout (LAPI stream pulls, CAPI login and downloads,
// usage-metrics push).
func LapiStreamTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("LapiStreamTimeout", config.LapiStreamTimeout)
}

// CaptchaSiteverifyHTTPTimeoutDuration parses captchaSiteverifyHttpTimeout (captcha verification).
func CaptchaSiteverifyHTTPTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("CaptchaSiteverifyHTTPTimeout", config.CaptchaSiteverifyHTTPTimeout)
}

// AppsecBodyReadTimeoutDuration parses appsecBodyReadTimeout (AppSec read of a body without
// Content-Length).
func AppsecBodyReadTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("AppsecBodyReadTimeout", config.AppsecBodyReadTimeout)
}

// ModsecBodyReadTimeoutDuration parses modsecBodyReadTimeout (ModSecurity read of a body without
// Content-Length).
func ModsecBodyReadTimeoutDuration(config *Config) (time.Duration, error) {
	return positiveDuration("ModsecBodyReadTimeout", config.ModsecBodyReadTimeout)
}

// validateOpenVsSubscribe rejects leftover secrets or names when nothing owns or subscribes (E2).
func validateOpenVsSubscribe(config *Config) error {
	if err := validateLegOpenVsSubscribe("LAPI", config.BouncerEnabled, config.LapiEnabled, config.LapiInstanceName, lapiSecretPresent(config)); err != nil {
		return err
	}
	if err := validateLegOpenVsSubscribe("AppSec", config.BouncerEnabled, config.AppsecEnabled, config.AppsecInstanceName, appsecSecretPresent(config)); err != nil {
		return err
	}
	// Captcha E2 is leftover captchaInstanceName only; leftover captcha* is not a secret.
	if err := validateLegOpenVsSubscribe("Captcha", config.BouncerEnabled, config.CaptchaEnabled, config.CaptchaInstanceName, false); err != nil {
		return err
	}
	// ModSec E2 is leftover modsecInstanceName only; leftover owner-read modsec* is not a secret.
	if err := validateLegOpenVsSubscribe("ModSec", config.BouncerEnabled, config.ModsecEnabled, config.ModsecInstanceName, false); err != nil {
		return err
	}
	// Rate-limit E2 is leftover rateLimitInstanceName only; a subscriber ignores owner-read rateLimit*.
	return validateLegOpenVsSubscribe("RateLimit", config.BouncerEnabled, config.RateLimitEnabled, config.RateLimitInstanceName, false)
}

func validateLegOpenVsSubscribe(leg string, bounceEnabled, owned bool, instanceName string, secretPresent bool) error {
	if bounceEnabled || owned {
		return nil
	}
	if strings.TrimSpace(instanceName) == "" && !secretPresent {
		return nil
	}
	return fmt.Errorf("%s: leftover instance name, API key, or client certificate while BouncerEnabled is false and the leg is not owned", leg)
}

func lapiSecretPresent(config *Config) bool {
	key, err := GetVariable(config, "LapiKey")
	if err == nil && strings.TrimSpace(key) != "" {
		return true
	}
	cert, _ := GetVariable(config, "LapiTLSClientCertificate")
	certKey, _ := GetVariable(config, "LapiTLSClientKey")
	return strings.TrimSpace(cert) != "" && strings.TrimSpace(certKey) != ""
}

func appsecSecretPresent(config *Config) bool {
	key, err := GetVariable(config, "AppsecKey")
	if err == nil && strings.TrimSpace(key) != "" {
		return true
	}
	cert, _ := GetVariable(config, "AppsecTLSClientCertificate")
	certKey, _ := GetVariable(config, "AppsecTLSClientKey")
	return strings.TrimSpace(cert) != "" && strings.TrimSpace(certKey) != ""
}

func effectiveAppsecScheme(config *Config) string {
	if config.AppsecScheme != "" {
		return config.AppsecScheme
	}
	return config.LapiScheme
}

// validateCaptchaCredentialsAndTemplates checks captcha credentials and optional HTML templates.
func validateCaptchaCredentialsAndTemplates(config *Config) error {
	if err := validateEnabledCaptchaSettings(config); err != nil {
		return err
	}
	return nil
}

// validateEnabledCaptchaSettings checks provider credentials and the optional custom
// challenge URL when captcha is enabled. validateCaptcha already rejected an empty provider.
func validateEnabledCaptchaSettings(config *Config) error {
	if !config.CaptchaEnabled {
		return nil
	}
	if err := validateCaptchaCredentials(config); err != nil {
		return err
	}
	// Empty is valid; it only leaves the challenge path out of the passthrough match set.
	// A value that names no path would silently never match, so reject it instead.
	if config.CaptchaProvider == CustomProvider && config.CaptchaCustomChallengeURL != "" &&
		CustomCaptchaResourcePath(config.CaptchaCustomChallengeURL) == "" {
		return errors.New("CaptchaCustomChallengeURL: " + config.CaptchaCustomChallengeURL +
			" has no absolute path, so no browser request could ever match it")
	}
	return validateCaptchaGate(config)
}

// validateCaptchaGate checks captchaGateMode (empty means cookie) and only the settings that mode reads: the cookie secret, or
// the Redis settings.
func validateCaptchaGate(config *Config) error {
	switch config.CaptchaGateMode {
	case CaptchaGateModeCookie, "":
		gateSecret, err := GetVariable(config, "CaptchaGateSecret")
		if err != nil {
			return err
		}
		if gateSecret == "" {
			return fmt.Errorf("CaptchaGateSecret: cannot be empty when CaptchaGateMode is %q", CaptchaGateModeCookie)
		}
		return nil
	case CaptchaGateModeIP:
		if strings.TrimSpace(config.CaptchaRedisHost) == "" {
			return fmt.Errorf("CaptchaRedisHost: cannot be empty when CaptchaGateMode is %q", CaptchaGateModeIP)
		}
		if err := validateFailureAction("CaptchaRedisFailureAction", config.CaptchaRedisFailureAction, true); err != nil {
			return err
		}
		if err := validateFailureAction("CaptchaRedisBackOffAction", config.CaptchaRedisBackOffAction, true); err != nil {
			return err
		}
		if config.CaptchaRedisUnhealthyBackOffPeriodSecs < 0 {
			return errors.New("CaptchaRedisUnhealthyBackOffPeriodSecs: cannot be less than 0")
		}
		_, err := GetVariable(config, "CaptchaRedisPassword")
		return err
	default:
		return fmt.Errorf("CaptchaGateMode: must be %q or %q, got %q", CaptchaGateModeCookie, CaptchaGateModeIP, config.CaptchaGateMode)
	}
}

// validateCaptchaCredentials resolves site and secret keys and rejects an empty
// trimmed value for each field independently, site first. Lookup errors stay.
func validateCaptchaCredentials(config *Config) error {
	siteKey, err := GetVariable(config, "CaptchaSiteKey")
	if err != nil {
		return err
	}
	if siteKey == "" {
		return errors.New("CaptchaSiteKey: cannot be empty when CaptchaProvider is set")
	}
	secretKey, err := GetVariable(config, "CaptchaSecretKey")
	if err != nil {
		return err
	}
	if secretKey == "" && config.CaptchaProvider != RecaptchaEnterpriseProvider {
		return errors.New("CaptchaSecretKey: cannot be empty when CaptchaProvider is set")
	}
	return nil
}

func validateLapiWhenEnabled(config *Config) error {
	if !config.LapiEnabled {
		return nil
	}
	if err := validateLapiOrigins(config); err != nil {
		return err
	}
	if config.LapiMode == AloneMode {
		if _, err := GetVariable(config, "LapiCapiMachineID"); err != nil {
			return err
		}
		if _, err := GetVariable(config, "LapiCapiPassword"); err != nil {
			return err
		}
		return nil
	}
	return validateLapiURLAndKeys(config)
}

func validateLapiURLAndKeys(config *Config) error {
	if err := validateURL("Lapi", config.LapiScheme, config.LapiHost, config.LapiPath); err != nil {
		return err
	}

	lapiKey, err := GetVariable(config, "LapiKey")
	if err != nil {
		return err
	}
	clientCertificate, err := GetVariable(config, "LapiTLSClientCertificate")
	if err != nil {
		return err
	}
	clientKey, err := GetVariable(config, "LapiTLSClientKey")
	if err != nil {
		return err
	}

	if lapiKey == "" && (clientCertificate == "" || clientKey == "") {
		return errors.New("LapiKey || (LapiTLSClientCertificate && LapiTLSClientKey): cannot be all empty")
	}
	if lapiKey != "" && (clientCertificate == "" || clientKey == "") {
		lapiKey = strings.TrimSpace(lapiKey)
		if err = validateParamsAPIKey(lapiKey, "LapiKey"); err != nil {
			return err
		}
	}

	if config.LapiScheme == HTTPS && !config.LapiTLSInsecureVerify {
		if err = validateParamsTLS(config, "Lapi"); err != nil {
			return err
		}
	}
	return nil
}

// validateAppsecURLKeyAndTLS checks the AppSec listener URL, optional key, and HTTPS CA.
func validateAppsecURLKeyAndTLS(config *Config) error {
	appsecScheme := effectiveAppsecScheme(config)
	if err := validateURL("Appsec", appsecScheme, config.AppsecHost, config.AppsecPath); err != nil {
		return err
	}

	// AppsecEnabled AppSec needs a listener host. validateURL only asks NewRequest to
	// accept scheme://host/path, so an empty host (http:///) still returns nil.
	if err := rejectMissingEnabledAppsecHost(config, appsecScheme); err != nil {
		return err
	}

	appsecKey, err := GetVariable(config, "AppsecKey")
	if err != nil {
		return err
	}
	if appsecKey != "" {
		appsecKey = strings.TrimSpace(appsecKey)
		if err = validateParamsAPIKey(appsecKey, "AppsecKey"); err != nil {
			return err
		}
	}

	if config.AppsecScheme == HTTPS && !config.AppsecTLSInsecureVerify {
		if err = validateParamsTLS(config, "Appsec"); err != nil {
			return err
		}
	}
	return nil
}

// rejectMissingEnabledAppsecHost fails when AppSec is on and the listener host is missing.
func rejectMissingEnabledAppsecHost(config *Config, appsecScheme string) error {
	if !config.AppsecEnabled {
		return nil
	}
	appsecURL := url.URL{Scheme: appsecScheme, Host: config.AppsecHost, Path: config.AppsecPath}
	appsecReq, err := http.NewRequest(http.MethodGet, appsecURL.String(), nil)
	if err != nil {
		return fmt.Errorf("LapiScheme://AppsecHost: '%v://%v%v' must be a valid URL", appsecScheme, config.AppsecHost, config.AppsecPath)
	}
	if config.AppsecHost == "" || appsecReq.URL.Host == "" {
		return errors.New("AppsecHost: cannot be empty when AppsecEnabled is true")
	}
	return nil
}

// validateLogging rejects an unknown log level.
func validateLogging(config *Config) error {
	if !contains([]string{LogTRACE, LogDEBUG, LogINFO, LogWARN, LogERROR}, strings.ToUpper(config.LogLevel)) {
		return fmt.Errorf("LogLevel should be one of (%s,%s,%s,%s,%s)", LogTRACE, LogDEBUG, LogINFO, LogWARN, LogERROR)
	}
	return nil
}

// validateDecisionScopeHeaders rejects empty names and Ip/Range keys.
func validateDecisionScopeHeaders(config *Config) error {
	for rawScope, rawHeader := range config.BouncerDecisionScopeHeaders {
		scope := strings.TrimSpace(rawScope)
		if scope == "" {
			return errors.New("BouncerDecisionScopeHeaders: scope name cannot be empty")
		}
		switch strings.ToLower(scope) {
		case "ip", "range":
			return fmt.Errorf("BouncerDecisionScopeHeaders: %q cannot be mapped to a header", scope)
		}
		if strings.TrimSpace(rawHeader) == "" {
			return fmt.Errorf("BouncerDecisionScopeHeaders: header for %q cannot be empty", scope)
		}
	}
	return nil
}

func validateURL(variable, scheme, host, path string) error {
	// This only check that the format of the URL scheme://host/path is correct and do not make requests
	testURL := url.URL{Scheme: scheme, Host: host, Path: path}
	if _, err := http.NewRequest(http.MethodGet, testURL.String(), nil); err != nil {
		return fmt.Errorf("LapiScheme://%sHost: '%v://%v%v' must be a valid URL", variable, scheme, host, path)
	}
	return nil
}

// validHeaderFieldByte reports whether b is a valid byte in a header
// field name. RFC 7230 says:
// valid ! # $ % & ' * + - . ^ _ ` | ~ DIGIT ALPHA
// See https://httpwg.github.io/specs/rfc7230.html#rule.token.separators
func validateParamsAPIKey(key string, paramName string) error {
	reg := regexp.MustCompile("^[a-zA-Z0-9 !#$%&'*+-.^_`|~=/]*$")
	if !reg.MatchString(key) {
		return fmt.Errorf("%s doesn't validate this regexp: '/%s/'", paramName, reg.String())
	}
	return nil
}

func validateParamsTLS(config *Config, prefix string) error {
	certAuth, err := GetVariable(config, prefix+"TLSCertificateAuthority")
	if err != nil {
		return err
	}
	if certAuth == "" {
		// No custom CA — runtime will fall back to the system trust store.
		return nil
	}
	tlsConfig := new(tls.Config)
	tlsConfig.RootCAs = x509.NewCertPool()
	if !tlsConfig.RootCAs.AppendCertsFromPEM([]byte(certAuth)) {
		return errors.New("failed parsing pem file")
	}
	return nil
}

// validateCaptcha checks provider, custom-validate body, custom fields, and enterprise knobs when captcha is enabled.
func validateCaptcha(config *Config) error {
	if !config.CaptchaEnabled {
		return nil
	}
	if config.CaptchaProvider == "" {
		return errors.New("CaptchaProvider: cannot be empty when CaptchaEnabled is true")
	}
	if !contains([]string{HcaptchaProvider, RecaptchaProvider, RecaptchaEnterpriseProvider, TurnstileProvider, CustomProvider, EucaptchaProvider}, config.CaptchaProvider) {
		return fmt.Errorf("CaptchaProvider: must be one of '%s', '%s', '%s', '%s', '%s' or '%s'", HcaptchaProvider, RecaptchaProvider, RecaptchaEnterpriseProvider, TurnstileProvider, CustomProvider, EucaptchaProvider)
	}
	// Accept only empty, form, or json after trim; json is custom-only.
	validateBody := strings.TrimSpace(config.CaptchaCustomValidateBody)
	if validateBody != "" && validateBody != CaptchaCustomValidateBodyForm && validateBody != CaptchaCustomValidateBodyJSON {
		return errors.New("CaptchaCustomValidateBody: must be empty, form, or json")
	}
	if validateBody == CaptchaCustomValidateBodyJSON && config.CaptchaProvider != CustomProvider {
		return errors.New("CaptchaCustomValidateBody: json is only valid when CaptchaProvider is custom")
	}
	if config.CaptchaProvider == CustomProvider {
		if config.CaptchaCustomKey == "" || config.CaptchaCustomResponse == "" || config.CaptchaCustomValidateURL == "" || config.CaptchaCustomJsURL == "" {
			return fmt.Errorf(
				"CaptchaProvider: provider is custom, captchaCustom variables must be filled: CaptchaCustomKey:%s, CaptchaCustomResponse:%s, CaptchaCustomValidateURL:%s, CaptchaCustomJsURL:%s",
				config.CaptchaCustomKey,
				config.CaptchaCustomResponse,
				config.CaptchaCustomValidateURL,
				config.CaptchaCustomJsURL,
			)
		}
	}
	if config.CaptchaProvider == RecaptchaEnterpriseProvider {
		return validateEnterpriseCaptcha(config)
	}
	return nil
}

// validateEnterpriseCaptcha requires enterprise knobs only for recaptcha-enterprise.
func validateEnterpriseCaptcha(config *Config) error {
	keyType := strings.TrimSpace(config.CaptchaEnterpriseKeyType)
	if keyType != CaptchaEnterpriseKeyTypeCheckbox && keyType != CaptchaEnterpriseKeyTypeScore {
		return errors.New("CaptchaEnterpriseKeyType: must be checkbox or score")
	}
	if strings.TrimSpace(config.CaptchaEnterpriseProjectID) == "" {
		return errors.New("CaptchaEnterpriseProjectID: cannot be empty")
	}
	apiKey, err := GetVariable(config, "CaptchaEnterpriseAPIKey")
	if err != nil {
		return err
	}
	if apiKey == "" {
		return errors.New("CaptchaEnterpriseAPIKey: cannot be empty")
	}
	action := strings.TrimSpace(config.CaptchaEnterpriseAction)
	minScore := strings.TrimSpace(config.CaptchaEnterpriseMinScore)
	if keyType == CaptchaEnterpriseKeyTypeScore && action == "" {
		return errors.New("CaptchaEnterpriseAction: cannot be empty")
	}
	if keyType == CaptchaEnterpriseKeyTypeScore {
		delay := config.CaptchaEnterpriseScoreDelayMilliseconds
		if delay < 0 || delay > MaxCaptchaEnterpriseScoreDelayMilliseconds {
			return fmt.Errorf("CaptchaEnterpriseScoreDelayMilliseconds: must be between 0 and %d", MaxCaptchaEnterpriseScoreDelayMilliseconds)
		}
	}
	if minScore == "" {
		if keyType == CaptchaEnterpriseKeyTypeScore {
			return errors.New("CaptchaEnterpriseMinScore: cannot be empty")
		}
		return nil
	}
	parsed, err := strconv.ParseFloat(minScore, 64)
	if err != nil || parsed <= 0 || parsed > 1 {
		return errors.New("CaptchaEnterpriseMinScore: must be greater than 0 and at most 1")
	}
	return nil
}

func validateParamsRequired(config *Config) error {
	requiredStrings := map[string]string{
		"LapiScheme": config.LapiScheme,
		"LapiHost":   config.LapiHost,
		"LapiMode":   config.LapiMode,
	}
	for key, val := range requiredStrings {
		if len(val) == 0 {
			return errors.New(key + ": cannot be empty")
		}
	}
	requiredInt0 := map[string]int64{
		"AppsecUnhealthyBackOffPeriodSecs": config.AppsecUnhealthyBackOffPeriodSecs,
		"LapiMetricsUpdateIntervalSeconds": config.LapiMetricsUpdateIntervalSeconds,
		"LapiUnhealthyBackOffPeriodSecs":   config.LapiUnhealthyBackOffPeriodSecs,
		"ModsecUnhealthyBackOffPeriodSecs": config.ModsecUnhealthyBackOffPeriodSecs,
		"ReclaimGraceSeconds":              config.ReclaimGraceSeconds,
	}
	for key, val := range requiredInt0 {
		if val < 0 {
			return errors.New(key + ": cannot be less than 0")
		}
	}
	requiredInt1 := map[string]int64{
		"AppsecMaxConnections":       config.AppsecMaxConnections,
		"LapiMaxConnections":         config.LapiMaxConnections,
		"LapiUpdateIntervalSeconds":  config.LapiUpdateIntervalSeconds,
		"LapiDefaultDecisionSeconds": config.LapiDefaultDecisionSeconds,
		"CaptchaGracePeriodSeconds":  config.CaptchaGracePeriodSeconds,
	}
	for key, val := range requiredInt1 {
		if val < 1 {
			return errors.New(key + ": cannot be less than 1")
		}
	}
	if config.LapiUpdateMaxFailure < -1 {
		return errors.New("LapiUpdateMaxFailure: cannot be less than -1")
	}
	if err := validateTimeouts(config); err != nil {
		return err
	}
	if err := validateGatedLegActions(config); err != nil {
		return err
	}
	if _, err := httprule.NewActionSet(config.BouncerActionRules); err != nil {
		return fmt.Errorf("BouncerActionRules: %w", err)
	}
	if config.BouncerRemediationStatusCode < 100 || config.BouncerRemediationStatusCode >= 600 {
		return errors.New("BouncerRemediationStatusCode: cannot be less than 100 and more than 600")
	}

	if !contains([]string{NoneMode, LiveMode, StreamMode, AloneMode}, config.LapiMode) {
		return errors.New("LapiMode: must be one of 'none', 'live', 'stream' or 'alone'")
	}
	if !contains([]string{"", LapiRemediationFallbackBan, LapiRemediationFallbackCaptcha, LapiRemediationFallbackIgnore}, config.LapiRemediationFallback) {
		return errors.New("LapiRemediationFallback: must be one of 'ban', 'captcha' or 'ignore'")
	}
	if !contains([]string{HTTP, HTTPS}, config.LapiScheme) {
		return errors.New("LapiScheme: must be one of 'http' or 'https'")
	}
	if !contains([]string{HTTP, HTTPS, ""}, config.AppsecScheme) {
		return errors.New("AppsecScheme: must be one of 'http' or 'https'")
	}
	return nil
}

// validateModsecURL rejects, when ModSec is owned, an empty or non-absolute http(s) URL, fewer than 1
// connection, and a body limit below 1 byte: the whole body is held in memory, so there is no unlimited value.
func validateModsecURL(config *Config) error {
	if !config.ModsecEnabled {
		return nil
	}
	if config.ModsecBodyLimit < 1 {
		return errors.New("ModsecBodyLimit: cannot be less than 1")
	}
	if config.ModsecMaxConnections < 1 {
		return errors.New("ModsecMaxConnections: cannot be less than 1")
	}
	raw := strings.TrimSpace(config.ModsecURL)
	if raw == "" {
		return errors.New("ModsecURL: cannot be empty when ModsecEnabled is true")
	}
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || !contains([]string{HTTP, HTTPS}, strings.ToLower(parsed.Scheme)) {
		return errors.New("ModsecURL: must be an absolute http or https URL")
	}
	// The request URI is appended to ModsecURL: a query or fragment would hide the real path from CRS.
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return errors.New("ModsecURL: must not have a query or fragment")
	}
	// The visitor's own Authorization header is copied for CRS to inspect, and it would replace these credentials.
	if parsed.User != nil {
		return errors.New("ModsecURL: must not have a user or password")
	}
	return nil
}

func getTLSConfig(config *Config, log *slog.Logger, prefix, scheme string, insecureVerify bool) (*tls.Config, error) {
	tlsConfig := new(tls.Config)
	if scheme != HTTPS {
		log.Debug("getTLSConfig:Scheme https:no", "prefix", prefix)
		return tlsConfig, nil
	}
	// RootCAs is intentionally left nil unless a custom CA is provided:
	// crypto/tls then falls back to x509.SystemCertPool(), which is what we
	// want when the LAPI is exposed behind a reverse proxy with a publicly
	// trusted certificate (e.g. Let's Encrypt).
	//nolint:nestif
	if insecureVerify {
		tlsConfig.InsecureSkipVerify = true
		log.Debug("getTLSConfig:TLSInsecureVerify", "prefix", prefix, "tlsInsecure", true)
	} else {
		certAuthority, err := GetVariable(config, prefix+"TLSCertificateAuthority")
		if err != nil {
			return nil, err
		}
		if len(certAuthority) > 0 {
			tlsConfig.RootCAs = x509.NewCertPool()
			if !tlsConfig.RootCAs.AppendCertsFromPEM([]byte(certAuthority)) {
				return nil, errors.New("getTLSConfig:" + prefix + " cannot load CA and verify cert is enabled")
			}
			log.Debug("getTLSConfig:TLSCertificateAuthority CA added successfully", "prefix", prefix)
		} else {
			log.Debug("getTLSConfig: no CA provided, using system trust store", "prefix", prefix)
		}
	}
	clientCertificate, err := GetVariable(config, prefix+"TLSClientCertificate")
	if err != nil {
		return nil, err
	}
	clientKey, err := GetVariable(config, prefix+"TLSClientKey")
	if err != nil {
		return nil, err
	}
	if clientCertificate == "" || clientKey == "" {
		return tlsConfig, nil
	}
	clientCertificatePair, err := tls.X509KeyPair([]byte(clientCertificate), []byte(clientKey))
	if err != nil {
		return nil, fmt.Errorf("getTLSClientConfigCrowdsec impossible to generate ClientCert %w", err)
	}
	tlsConfig.Certificates = append(tlsConfig.Certificates, clientCertificatePair)

	return tlsConfig, nil
}

// GetTLSConfigCrowdsec get TLS config from Config.
func GetTLSConfigCrowdsec(config *Config, log *slog.Logger, isAppsec bool) (*tls.Config, error) {
	var prefix string
	if isAppsec && config.AppsecScheme != "" {
		prefix = "Appsec"
		return getTLSConfig(config, log, prefix, config.AppsecScheme, config.AppsecTLSInsecureVerify)
	}
	prefix = "Lapi"
	return getTLSConfig(config, log, prefix, config.LapiScheme, config.LapiTLSInsecureVerify)
}
