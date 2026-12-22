package appsec

import (
	"context"
	"fmt"
	"log/slog"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// TestQuery_maxConnectionsAreCappedAndReused proves appsecMaxConnections caps the connections to AppSec
// and that all of them are kept between bursts.
func TestQuery_maxConnectionsAreCappedAndReused(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	backend := connectiontest.New(t, "")
	cfg := testAppsecConfig(backend.Host())
	cfg.AppsecScheme = "http"
	cfg.AppsecHTTPTimeout = "10s"
	cfg.AppsecMaxConnections = connectiontest.MaxConnections
	client, err := Open(context.Background(), cfg, slog.Default(), "bursts", "test")
	if err != nil {
		t.Fatal(err)
	}
	backend.AssertReuse(t, func() error {
		decision, queryErr := client.Query(buildTestRequest(), Policy{FailureAction: "ban"}, nil)
		if queryErr != nil {
			return queryErr
		}
		if decision == nil || decision.Action != ActionAllow {
			return fmt.Errorf("decision=%+v, want allow", decision)
		}
		return nil
	})
}
