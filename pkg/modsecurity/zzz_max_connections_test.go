package modsecurity

import (
	"fmt"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
)

// TestInspect_maxConnectionsAreCappedAndReused proves modsecMaxConnections caps the connections to the
// sidecar and that all of them are kept between bursts.
func TestInspect_maxConnectionsAreCappedAndReused(t *testing.T) {
	backend := connectiontest.New(t, "OK")
	cfg := testModsecConfig(backend.Server.URL)
	cfg.ModsecMaxConnections = connectiontest.MaxConnections
	client := newTestClient(t, cfg)
	backend.AssertReuse(t, func() error {
		resp, err := client.Inspect(inbound(getRequest("/")), nil)
		if err != nil {
			return err
		}
		if resp != nil {
			_ = resp.Body.Close()
			return fmt.Errorf("status %d, want allow", resp.StatusCode)
		}
		return nil
	})
}
