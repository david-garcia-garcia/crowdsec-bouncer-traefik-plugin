package lapi

import (
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
)

// allowFallbackCase is one lapiRemediationFallback and the stored kind an allow decision gets under it.
type allowFallbackCase struct {
	fallback string
	want     string
}

// allowFallbackCases lists every lapiRemediationFallback, empty included, with the kind allow gets.
func allowFallbackCases() []allowFallbackCase {
	return []allowFallbackCase{
		{"", decisionscope.BannedValue},
		{configuration.LapiRemediationFallbackBan, decisionscope.BannedValue},
		{configuration.LapiRemediationFallbackCaptcha, decisionscope.CaptchaValue},
		{configuration.LapiRemediationFallbackIgnore, ""},
	}
}

// TestStreamNewAllowTypeFollowsFallback proves a stream New Ip decision of type allow is an
// ordinary unknown type: ban, captcha, or not stored, as lapiRemediationFallback says.
func TestStreamNewAllowTypeFollowsFallback(t *testing.T) {
	const newAllow = `{"new":[` +
		`{"id":1,"origin":"cscli","type":"allow","scope":"Ip","value":"203.0.113.9","duration":"1h","scenario":"s"}` +
		`],"deleted":[]}`
	for _, tc := range allowFallbackCases() {
		t.Run("fallback="+tc.fallback, func(t *testing.T) {
			client := newTestFallbackStreamPoller(t, testStreamPollsLAPI(t, newAllow), tc.fallback)
			if err := client.handleStreamCache(); err != nil {
				t.Fatalf("poll: %v", err)
			}
			if kind := lookupKindForTest(client, "203.0.113.9", nil); kind != tc.want {
				t.Fatalf("allow stored as %q, want %q", kind, tc.want)
			}
		})
	}
}

// TestStreamDeletedAllowTypeFollowsFallback proves a later Deleted allow row keeps the Ip ban
// under ignore and clears the slot under ban and captcha, as for any unknown type.
func TestStreamDeletedAllowTypeFollowsFallback(t *testing.T) {
	const newBan = `{"new":[` +
		`{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.9","duration":"1h","scenario":"s"}` +
		`],"deleted":[]}`
	const deletedAllow = `{"new":[],"deleted":[` +
		`{"id":2,"origin":"cscli","type":"allow","scope":"Ip","value":"203.0.113.9","duration":"0s","scenario":"s"}` +
		`]}`
	for _, tc := range []struct {
		fallback string
		want     string
	}{
		{configuration.LapiRemediationFallbackIgnore, decisionscope.BannedValue},
		{configuration.LapiRemediationFallbackBan, ""},
		{configuration.LapiRemediationFallbackCaptcha, ""},
	} {
		t.Run("fallback="+tc.fallback, func(t *testing.T) {
			client := newTestFallbackStreamPoller(t, testStreamPollsLAPI(t, newBan, deletedAllow), tc.fallback)
			if err := client.handleStreamCache(); err != nil {
				t.Fatalf("first poll: %v", err)
			}
			if err := client.handleStreamCache(); err != nil {
				t.Fatalf("second poll: %v", err)
			}
			if kind := lookupKindForTest(client, "203.0.113.9", nil); kind != tc.want {
				t.Fatalf("after a Deleted allow row the Ip slot is %q, want %q", kind, tc.want)
			}
		})
	}
}

// TestStrongestLiveDecisionAllowTypeFollowsFallback proves an allow-only live list is picked as
// the fallback stores it, and not picked under ignore.
func TestStrongestLiveDecisionAllowTypeFollowsFallback(t *testing.T) {
	for _, tc := range allowFallbackCases() {
		t.Run("fallback="+tc.fallback, func(t *testing.T) {
			client := &Client{remediationFallback: tc.fallback}
			picked := client.strongestLiveDecision([]Decision{{Type: "allow", Origin: "cscli", Duration: "1h"}})
			kind := ""
			if picked != nil {
				kind = client.ingestRemediationKind(picked.Type)
			}
			if kind != tc.want {
				t.Fatalf("allow picked as %q, want %q", kind, tc.want)
			}
		})
	}
}
