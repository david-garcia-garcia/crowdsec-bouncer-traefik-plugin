package bouncer

import (
	"net/http"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// trustedIPCheckers builds the trusted-IP pools of cfg the way ValidateParams hands them to New.
func trustedIPCheckers(t *testing.T, cfg *configuration.Config) configuration.TrustedIPCheckers {
	t.Helper()
	trusted, err := configuration.NewTrustedIPCheckers(cfg, logger.New("ERROR"))
	if err != nil {
		t.Fatalf("NewTrustedIPCheckers: %v", err)
	}
	return trusted
}

func TestNew_reusesGivenTrustedIPCheckers(t *testing.T) {
	cfg := configuration.New()
	cfg.BouncerForwardedHeadersTrustedIPs = []string{"10.0.0.0/8"}
	cfg.BouncerClientTrustedIPs = []string{"192.0.2.1"}
	trusted := trustedIPCheckers(t, cfg)

	b, err := New(http.NotFoundHandler(), "router", cfg, trusted, Subscriptions{}, logger.New("ERROR"))
	if err != nil {
		t.Fatal(err)
	}
	if b.trustedHops.Checker != trusted.ForwardedHeaders {
		t.Fatal("New built its own forwarded-headers checker instead of reusing the given one")
	}
	if b.trustedClients.Checker != trusted.Client {
		t.Fatal("New built its own client checker instead of reusing the given one")
	}
}
