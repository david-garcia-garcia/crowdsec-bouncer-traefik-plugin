package captcha

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

func testOwnerConfig(t *testing.T, timeout string) *configuration.Config {
	t.Helper()
	templatePath := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(templatePath, []byte("captcha"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := configuration.New()
	cfg.CaptchaEnabled = true
	cfg.CaptchaProvider = configuration.HcaptchaProvider
	cfg.CaptchaSiteKey = "site"
	cfg.CaptchaSecretKey = "secret"
	cfg.CaptchaGateSecret = "gate-secret"
	cfg.CaptchaFilePath = templatePath
	cfg.CaptchaSiteverifyHTTPTimeout = timeout
	return cfg
}

func TestPrepare_OwnerOmitFillsTraefikName(t *testing.T) {
	cfg := configuration.New()
	cfg.CaptchaEnabled = true
	if err := Prepare(cfg, nil, "cs-owner"); err != nil {
		t.Fatal(err)
	}
	if cfg.CaptchaInstanceName != "cs-owner" {
		t.Fatalf("CaptchaInstanceName = %q want cs-owner", cfg.CaptchaInstanceName)
	}
}

func TestPrepare_SubscriberOmitStaysEmpty(t *testing.T) {
	cfg := configuration.New()
	cfg.CaptchaEnabled = false
	cfg.BouncerEnabled = true
	if err := Prepare(cfg, nil, "cs-bounce"); err != nil {
		t.Fatal(err)
	}
	if cfg.CaptchaInstanceName != "" {
		t.Fatalf("subscriber omit must stay empty, got %q", cfg.CaptchaInstanceName)
	}
}

func TestOpen_SiteverifyTimeoutHonorsOverride(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{{"1s", time.Second}, {"750ms", 750 * time.Millisecond}, {configuration.DefaultCaptchaSiteverifyHTTPTimeout, 10 * time.Second}} {
		t.Run(tc.raw, func(t *testing.T) {
			cfg := testOwnerConfig(t, tc.raw)
			client, err := Open(context.Background(), cfg, logger.New("ERROR"), "cs-owner", "")
			if err != nil {
				t.Fatal(err)
			}
			httpClient := client.HTTPClientForTest()
			if httpClient == nil {
				t.Fatal("siteverify client was not stored")
			}
			if httpClient.Timeout != tc.want {
				t.Fatalf("Timeout = %v want %v", httpClient.Timeout, tc.want)
			}
		})
	}
}

func TestOwnershipKey_ExcludesSlotAndBounce(t *testing.T) {
	left := testOwnerConfig(t, "10s")
	right := *left
	left.CaptchaInstanceName = "shared"
	left.BouncerEnabled = true
	left.BouncerLapiFailureAction = configuration.FailureActionCaptcha
	left.BouncerRemediationHeadersCustomName = "X-Owner"
	right.CaptchaInstanceName = "other"
	right.BouncerEnabled = false
	right.BouncerLapiFailureAction = configuration.FailureActionBan
	right.BouncerRemediationHeadersCustomName = "X-Route"
	if OwnershipKey(left, "mw") != OwnershipKey(&right, "mw") {
		t.Fatal("slot name, bounce, failure, and header must stay off the ownership key")
	}
}

func TestOwnershipKey_EnterpriseKnobChangeReclaims(t *testing.T) {
	left := testOwnerConfig(t, "10s")
	left.CaptchaEnterpriseMinScore = "0.5"
	right := *left
	right.CaptchaEnterpriseMinScore = "0.9"
	if OwnershipKey(left, "mw") == OwnershipKey(&right, "mw") {
		t.Fatal("enterprise knob change must change the ownership key")
	}
}

// TestOwnershipKey_ScoreDelayChangeReclaims proves the score delay is part of the ownership key.
func TestOwnershipKey_ScoreDelayChangeReclaims(t *testing.T) {
	left := testOwnerConfig(t, "10s")
	left.CaptchaEnterpriseScoreDelayMilliseconds = 1000
	right := *left
	right.CaptchaEnterpriseScoreDelayMilliseconds = 0
	if OwnershipKey(left, "mw") == OwnershipKey(&right, "mw") {
		t.Fatal("score delay change must change the ownership key")
	}
}

// TestOwnershipKey_LogConfigChangeReclaims proves OwnershipKey forks when logLevel or logFormat changes.
func TestOwnershipKey_LogConfigChangeReclaims(t *testing.T) {
	left := testOwnerConfig(t, "10s")
	// logLevel-only Config change must change OwnershipKey.
	rightLevel := *left
	rightLevel.LogLevel = "DEBUG"
	if OwnershipKey(left, "mw") == OwnershipKey(&rightLevel, "mw") {
		t.Fatal("logLevel change must change the ownership key")
	}
	// logFormat-only Config change must change OwnershipKey.
	rightFormat := *left
	rightFormat.LogFormat = "json"
	if OwnershipKey(left, "mw") == OwnershipKey(&rightFormat, "mw") {
		t.Fatal("logFormat change must change the ownership key")
	}
}

// TestOwnershipKey_SiteverifyTimeoutIsParsed proves the siteverify timeout is on the ownership key as a
// parsed duration: a different value reclaims, the same value written another way does not.
func TestOwnershipKey_SiteverifyTimeoutIsParsed(t *testing.T) {
	left := testOwnerConfig(t, "2s")
	same := *left
	same.CaptchaSiteverifyHTTPTimeout = "2000ms"
	if OwnershipKey(left, "mw") != OwnershipKey(&same, "mw") {
		t.Fatal("2s and 2000ms must give the same ownership key")
	}
	other := *left
	other.CaptchaSiteverifyHTTPTimeout = "3s"
	if OwnershipKey(left, "mw") == OwnershipKey(&other, "mw") {
		t.Fatal("a siteverify timeout change must change the ownership key")
	}
}

// TestOpen_EmptyProviderKeepsLogger proves a Client built without a provider still holds a logger:
// Open returns it disabled instead of panicking on its first log line.
func TestOpen_EmptyProviderKeepsLogger(t *testing.T) {
	reclaim.ResetForTest()
	t.Cleanup(reclaim.ResetForTest)
	cfg := testOwnerConfig(t, "10s")
	cfg.CaptchaProvider = ""
	client, err := Open(context.Background(), cfg, logger.New("ERROR"), "no-provider", "test")
	if err != nil {
		t.Fatal(err)
	}
	if client.Valid {
		t.Fatal("a Client without a provider must not be Valid")
	}
}
