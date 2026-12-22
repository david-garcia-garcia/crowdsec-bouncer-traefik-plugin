package configuration

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ip"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// countCheckerBuilds swaps newChecker for a wrapper that records each list it builds and the checker it returned.
func countCheckerBuilds(t *testing.T) (lists *[][]string, built *[]*ip.Checker) {
	t.Helper()
	original := newChecker
	t.Cleanup(func() { newChecker = original })
	lists = &[][]string{}
	built = &[]*ip.Checker{}
	newChecker = func(log *slog.Logger, trustedIPs []string) (*ip.Checker, error) {
		*lists = append(*lists, trustedIPs)
		checker, err := original(log, trustedIPs)
		*built = append(*built, checker)
		return checker, err
	}
	return lists, built
}

func TestValidateParams_buildsEachTrustedListOnce(t *testing.T) {
	lists, built := countCheckerBuilds(t)
	cfg := getMinimalConfig()
	cfg.BouncerForwardedHeadersTrustedIPs = []string{"10.0.0.0/8"}
	cfg.BouncerClientTrustedIPs = []string{"192.0.2.1", "2001:db8::/48"}

	trusted, err := ValidateParams(cfg, logger.New("ERROR"))
	if err != nil {
		t.Fatalf("ValidateParams() error = %v, want nil", err)
	}
	if len(*lists) != 2 {
		t.Fatalf("trusted-IP builds = %d (%v), want 2 (one per list)", len(*lists), *lists)
	}
	forwardedBuilds, clientBuilds := 0, 0
	for _, list := range *lists {
		switch strings.Join(list, ",") {
		case "10.0.0.0/8":
			forwardedBuilds++
		case "192.0.2.1,2001:db8::/48":
			clientBuilds++
		}
	}
	if forwardedBuilds != 1 || clientBuilds != 1 {
		t.Fatalf("builds forwarded=%d client=%d, want 1 each", forwardedBuilds, clientBuilds)
	}
	if trusted.ForwardedHeaders != (*built)[0] || trusted.Client != (*built)[1] {
		t.Fatal("ValidateParams() did not return the checkers it built")
	}
	if !trusted.ForwardedHeaders.ContainsIP([]byte{10, 1, 2, 3}) || !trusted.Client.ContainsIP([]byte{192, 0, 2, 1}) {
		t.Fatal("returned checkers do not hold their lists")
	}
}

func TestValidateParams_emptyTrustedListsGiveEmptyCheckers(t *testing.T) {
	lists, _ := countCheckerBuilds(t)
	trusted, err := ValidateParams(getMinimalConfig(), logger.New("ERROR"))
	if err != nil {
		t.Fatalf("ValidateParams() error = %v, want nil", err)
	}
	if len(*lists) != 2 {
		t.Fatalf("trusted-IP builds = %d, want 2", len(*lists))
	}
	if trusted.ForwardedHeaders == nil || trusted.Client == nil {
		t.Fatal("empty lists gave a nil checker, want an empty one")
	}
	if trusted.ForwardedHeaders.ContainsIP([]byte{10, 0, 0, 1}) || trusted.Client.ContainsIP([]byte{10, 0, 0, 1}) {
		t.Fatal("an empty checker matched an address")
	}
}

func TestValidateParams_invalidTrustedEntryIsNamedOnce(t *testing.T) {
	for _, tc := range []struct {
		key   string
		entry string
		set   func(*Config, []string)
	}{
		{key: "BouncerForwardedHeadersTrustedIPs", entry: "not-a-cidr", set: func(c *Config, l []string) { c.BouncerForwardedHeadersTrustedIPs = l }},
		{key: "BouncerClientTrustedIPs", entry: "192.168.1.0/33", set: func(c *Config, l []string) { c.BouncerClientTrustedIPs = l }},
	} {
		t.Run(tc.key, func(t *testing.T) {
			cfg := getMinimalConfig()
			tc.set(cfg, []string{"10.0.0.0/8", tc.entry})
			_, err := ValidateParams(cfg, logger.New("ERROR"))
			if err == nil {
				t.Fatalf("ValidateParams() = nil, want an error naming %q", tc.entry)
			}
			msg := err.Error()
			if strings.Count(msg, tc.key) != 1 {
				t.Fatalf("error %q names %s %d times, want once", msg, tc.key, strings.Count(msg, tc.key))
			}
			if strings.Count(msg, tc.entry) != 1 {
				t.Fatalf("error %q names %q %d times, want once", msg, tc.entry, strings.Count(msg, tc.entry))
			}
		})
	}
}
