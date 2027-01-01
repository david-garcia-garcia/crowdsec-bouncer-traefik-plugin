package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// countConnectionLines is how many lines of logFilePath carry msg at level for router traefikName, leg, and
// instance instanceName.
func countConnectionLines(t *testing.T, logFilePath, msg, level, traefikName, leg, instanceName string) int {
	t.Helper()
	total := 0
	for _, entry := range readLogEntries(t, logFilePath, msg) {
		// fmt.Sprint, not comma-ok assertions: yaegi runs this file.
		if fmt.Sprint(entry["level"]) == level && fmt.Sprint(entry["traefikName"]) == traefikName &&
			fmt.Sprint(entry["leg"]) == leg && fmt.Sprint(entry["instanceName"]) == instanceName {
			total++
		}
	}
	return total
}

// TestNew_UnpublishedConnectionWarnsOnce proves, through New and the real Watch, that a router naming a LAPI,
// AppSec or ModSec instance no middleware publishes (a typo) logs WARN "crowdsec bouncer connection unavailable"
// once per build while every request gets the default failure action of that leg: a ban for LAPI, a pass for the WAFs.
// Compiled Go's Watch delivers nothing for that name and Yaegi's delivers the typed nil; both log one WARN, never
// two. A reload that rebuilds the router warns again, and no INFO follows while the name stays unpublished.
func TestNew_UnpublishedConnectionWarnsOnce(t *testing.T) {
	const warnMsg = "crowdsec bouncer connection unavailable"
	const infoMsg = "crowdsec bouncer connection available"
	testCases := []struct {
		leg        string
		subscribe  func(cfg *configuration.Config)
		wantStatus int
	}{
		{leg: "lapi", subscribe: func(cfg *configuration.Config) { cfg.LapiInstanceName = "shraed" }, wantStatus: http.StatusForbidden},
		{leg: "appsec", subscribe: func(cfg *configuration.Config) { cfg.AppsecInstanceName = "shraed" }, wantStatus: http.StatusOK},
		{leg: "modsec", subscribe: func(cfg *configuration.Config) { cfg.ModsecInstanceName = "shraed" }, wantStatus: http.StatusOK},
	}
	for _, testCase := range testCases {
		t.Run(testCase.leg, func(t *testing.T) {
			logPath := newTestLogFile(t)

			cfg := cfgNoLegs(true)
			cfg.BouncerEnabled = true
			cfg.BouncerAppsecFailureAction = configuration.New().BouncerAppsecFailureAction // getTestConfig sets ban
			cfg.LogLevel = "INFO"
			cfg.LogFormat = "json"
			testCase.subscribe(cfg)
			handler, err := New(context.Background(), testNextOK(), cfg, "app-a")
			if err != nil {
				t.Fatal(err)
			}
			if got := countConnectionLines(t, logPath, warnMsg, "WARN", "app-a", testCase.leg, "shraed"); got != 1 {
				t.Errorf("router on an unpublished name: WARN lines=%d want 1", got)
			}
			if status := serveTestRequests(handler, "203.0.113.80", 3); status != testCase.wantStatus {
				t.Errorf("unpublished name: status %d, want the default failure action's %d", status, testCase.wantStatus)
			}

			// A reload rebuilds app-a while the name is still unpublished: the new build warns too.
			if _, err := New(context.Background(), testNextOK(), cfg, "app-a"); err != nil {
				t.Fatal(err)
			}
			if got := countConnectionLines(t, logPath, warnMsg, "WARN", "app-a", testCase.leg, "shraed"); got != 2 {
				t.Errorf("app-a rebuilt: WARN lines=%d want 2", got)
			}
			if got := countConnectionLines(t, logPath, infoMsg, "INFO", "app-a", testCase.leg, "shraed"); got != 0 {
				t.Errorf("no owner ever published: INFO lines=%d want 0", got)
			}
		})
	}
}
