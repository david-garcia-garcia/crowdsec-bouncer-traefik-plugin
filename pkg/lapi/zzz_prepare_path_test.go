package lapi

import (
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// testPreparedPathConfig is a config in mode with lapiPath, after Prepare.
func testPreparedPathConfig(t *testing.T, mode, lapiPath string) *configuration.Config {
	t.Helper()
	cfg := testStreamConfig("lapi.example:8080", 1)
	cfg.LapiMode = mode
	cfg.LapiPath = lapiPath
	if err := Prepare(cfg, nil, "router"); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestPrepare_LapiPathSpellingsShareIdentity proves lapiPath with and without the trailing slash
// (and empty versus root) gives one path, one store, and one Client key in every LAPI mode.
func TestPrepare_LapiPathSpellingsShareIdentity(t *testing.T) {
	for _, mode := range []string{configuration.LiveMode, configuration.NoneMode, configuration.StreamMode} {
		for _, spelling := range []struct{ short, full string }{{"/lapi", "/lapi/"}, {"", "/"}} {
			short := testPreparedPathConfig(t, mode, spelling.short)
			full := testPreparedPathConfig(t, mode, spelling.full)
			if short.LapiPath != spelling.full || full.LapiPath != spelling.full {
				t.Fatalf("%s: LapiPath %q and %q, want %q", mode, short.LapiPath, full.LapiPath, spelling.full)
			}
			if SessionHex(short) != SessionHex(full) {
				t.Fatalf("%s: SessionHex differs between %q and %q", mode, spelling.short, spelling.full)
			}
			if OwnershipKey(short, "router") != OwnershipKey(full, "router") {
				t.Fatalf("%s: OwnershipKey differs between %q and %q", mode, spelling.short, spelling.full)
			}
			if Key(short) != Key(full) {
				t.Fatalf("%s: Key differs between %q and %q", mode, spelling.short, spelling.full)
			}
		}
	}
}

// TestPrepare_AloneIgnoresLapiPath proves alone mode replaces any lapiPath with the CAPI root.
func TestPrepare_AloneIgnoresLapiPath(t *testing.T) {
	if got := testPreparedPathConfig(t, configuration.AloneMode, "/lapi").LapiPath; got != "/" {
		t.Fatalf("LapiPath = %q, want /", got)
	}
}
