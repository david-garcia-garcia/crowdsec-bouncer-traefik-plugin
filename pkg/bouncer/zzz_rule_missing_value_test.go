package bouncer

import (
	"log/slog"
	"net/http"
	"testing"

	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
)

// TestNew_warnsOnRuleThatMatchesAMissingHeader proves the router names the action rule at startup.
func TestNew_warnsOnRuleThatMatchesAMissingHeader(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelWarn)
	cfg := configuration.New()
	cfg.BouncerActionRules = []httprule.ActionRule{
		{Name: "loose", Action: []string{httprule.ActionBypass}, Rule: httprule.Rule{Headers: map[string]string{"X-Internal": ".*"}}},
		{Name: "present", Action: []string{httprule.ActionBypass}, Rule: httprule.Rule{Headers: map[string]string{"X-Internal": ""}}},
	}
	if _, err := New(http.NotFoundHandler(), "test", cfg, trustedIPCheckers(t, cfg), Subscriptions{}, log); err != nil {
		t.Fatal(err)
	}
	logged := sink.String()
	if got := countLogLines(logged, `"msg":"`+httprule.MsgMatchesMissingValue+`"`); got != 1 {
		t.Fatalf("%d WARN lines, want 1\n%s", got, logged)
	}
	if got := countLogLines(logged, `"setting":"bouncerActionRules"`, `"name":"loose"`, `"key":"X-Internal"`); got != 1 {
		t.Fatalf("the WARN must name the rule and header\n%s", logged)
	}
}
