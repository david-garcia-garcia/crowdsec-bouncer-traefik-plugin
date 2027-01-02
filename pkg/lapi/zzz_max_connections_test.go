package lapi

import (
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// TestLiveLookup_maxConnectionsAreCappedAndReused proves lapiMaxConnections caps the connections to LAPI
// and that all of them are kept between bursts.
func TestLiveLookup_maxConnectionsAreCappedAndReused(t *testing.T) {
	backend := connectiontest.New(t, "null")
	cfg := testStreamConfig(backend.Host(), 0)
	cfg.LapiHTTPTimeout = "10s"
	cfg.LapiMaxConnections = connectiontest.MaxConnections
	client := newTestLiveClient(t, backend.Server)
	built, err := newTransport(cfg, logger.New("ERROR"))
	if err != nil {
		t.Fatal(err)
	}
	client.transport.Store(built)
	backend.AssertReuse(t, func() error {
		_, queryErr := client.queryLiveDecisions("ip=1.2.3.4")
		return queryErr
	})
}

// TestOwnershipKey_maxConnections proves lapiMaxConnections is on the Open key and not on the store identity.
func TestOwnershipKey_maxConnections(t *testing.T) {
	base := testStreamConfig("lapi.example:8080", 1)
	changed := testStreamConfig("lapi.example:8080", 1)
	changed.LapiMaxConnections = 7
	if OwnershipKey(base, "mw") == OwnershipKey(changed, "mw") {
		t.Fatal("a lapiMaxConnections change must change the ownership key")
	}
	if SessionHex(base) != SessionHex(changed) {
		t.Fatal("a lapiMaxConnections change must not change SessionHex")
	}
}
