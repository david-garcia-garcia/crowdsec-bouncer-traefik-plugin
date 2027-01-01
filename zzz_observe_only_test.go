package crowdsec_bouncer_traefik_plugin

import (
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
)

// TestObserveOnly_settingsKeepEveryConnection proves the observe-only settings belong to the router: two routers
// that differ only in them share every connection, decision cache, and captcha.
func TestObserveOnly_settingsKeepEveryConnection(t *testing.T) {
	keys := func(cfg *configuration.Config) map[string]string {
		return map[string]string{
			"lapi":    lapi.OwnershipKey(cfg, "m"),
			"session": lapi.SessionKey(cfg),
			"store":   lapi.StoreKey(cfg),
			"appsec":  appsec.Key(cfg, "m"),
			"modsec":  modsecurity.OwnershipKey(cfg, "m"),
			"captcha": captcha.OwnershipKey(cfg, "m"),
		}
	}
	enforcing := keys(configuration.New())
	cfg := configuration.New()
	cfg.BouncerObserveOnly = true
	cfg.BouncerLapiObserveOnly = true
	cfg.BouncerRateLimitObserveOnly = true
	cfg.BouncerAppsecObserveOnly = true
	cfg.BouncerModsecObserveOnly = true
	for name, key := range keys(cfg) {
		if key == "" || key != enforcing[name] {
			t.Errorf("%s key %q want %q", name, key, enforcing[name])
		}
	}
}
