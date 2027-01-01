package httprule

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewActionSet_stage(t *testing.T) {
	cases := []struct {
		name, action, stage, wantErr string
	}{
		{name: "omitted", action: ActionBan},
		{name: "beforeLapi", action: ActionBan, stage: StageBeforeLapi},
		{name: "afterLapi", action: ActionBan, stage: StageAfterLapi},
		{name: "unknown", action: ActionBan, stage: "afterlapi", wantErr: `stage: unknown "afterlapi"`},
		{name: "on captcha", action: ActionCaptcha, stage: StageAfterLapi, wantErr: "stage: only applies to ban"},
		{name: "on bypass", action: ActionBypass, stage: StageBeforeLapi, wantErr: "stage: only applies to ban"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewActionSet([]ActionRule{{Name: "x", Action: []string{tc.action}, Stage: tc.stage, Rule: Rule{Path: "^/x$"}}})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "rule 0: "+tc.wantErr) {
				t.Fatalf("err=%v want %q", err, tc.wantErr)
			}
		})
	}
}

func TestActionSet_foldBanStages(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "lapi", Action: []string{ActionBypassLapi}, Rule: Rule{Path: "^/a"}},
		{Name: "late", Action: []string{ActionBan}, Stage: StageAfterLapi, Rule: Rule{Path: "^/a"}},
		{Name: "late-too", Action: []string{ActionBan}, Stage: StageAfterLapi, Rule: Rule{Path: "^/a"}},
		{Name: "early", Action: []string{ActionBan}, Stage: StageBeforeLapi, Rule: Rule{Path: "^/ab"}},
	})
	// A late ban leaves the other rules in force: they apply before it.
	got := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/a", nil)))
	if want := (ActionMatch{BanAfterLapiName: "late", RuleNames: "lapi:late:late-too", SkipLapi: true}); got != want {
		t.Fatalf("Fold=%+v want %+v", got, want)
	}
	// A ban before LAPI wins whatever the list order, and is named alone.
	got = set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/ab", nil)))
	if got.BanName != "early" || got.RuleNames != "early" {
		t.Fatalf("Fold=%+v want the early ban alone", got)
	}
}
