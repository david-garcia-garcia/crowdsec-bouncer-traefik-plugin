package configuration

import (
	"reflect"
	"strings"
	"testing"

	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// TestNew_LapiDecisionFiltersDefaultToEmpty proves the three settings default to an empty list.
func TestNew_LapiDecisionFiltersDefaultToEmpty(t *testing.T) {
	cfg := New()
	for name, got := range map[string][]string{
		"LapiOrigins":                cfg.LapiOrigins,
		"LapiScenariosContaining":    cfg.LapiScenariosContaining,
		"LapiScenariosNotContaining": cfg.LapiScenariosNotContaining,
	} {
		if got == nil || len(got) != 0 {
			t.Errorf("New %s = %#v, want an empty list", name, got)
		}
	}
	if !NewLapiDecisionFilters(cfg).Empty() {
		t.Error("the default config must have no decision filter")
	}
}

// TestNewLapiDecisionFilters_Origins proves split, trim, blank, case, de-duplication and sort of origins.
func TestNewLapiDecisionFilters_Origins(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured []string
		want       []string
		unknown    []string
	}{
		{name: "nil"},
		{name: "only blanks", configured: []string{" ", ",", "", " , "}},
		{name: "known origins in another case", configured: []string{"capi", "CSCLI "}, want: []string{"CAPI", "cscli"}},
		{
			name:       "every known origin",
			configured: []string{"CROWDSEC,Console,CSCLI-Import,LISTS,Capi,Remediation_Sync,CsCli"},
			want:       []string{"CAPI", "console", "crowdsec", "cscli", "cscli-import", "lists", "remediation_sync"},
		},
		{name: "comma and duplicates", configured: []string{"capi", "cscli", "", "cscli,CAPI"}, want: []string{"CAPI", "cscli"}},
		{name: "unknown kept as written", configured: []string{"cscli", "foo", "Bar"}, want: []string{"Bar", "cscli", "foo"}, unknown: []string{"Bar", "foo"}},
		{name: "profile origin", configured: []string{"crowdsec/my-Profile"}, want: []string{"crowdsec/my-Profile"}},
		{name: "profile prefix without a name", configured: []string{"crowdsec/ "}, want: []string{"crowdsec/"}, unknown: []string{"crowdsec/"}},
		{name: "profile prefix in another case", configured: []string{"CrowdSec/x"}, want: []string{"CrowdSec/x"}, unknown: []string{"CrowdSec/x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filters := NewLapiDecisionFilters(&Config{LapiOrigins: tc.configured})
			if !reflect.DeepEqual(filters.Origins, tc.want) {
				t.Errorf("Origins = %q, want %q", filters.Origins, tc.want)
			}
			if got := filters.UnknownOrigins(); strings.Join(got, "|") != strings.Join(tc.unknown, "|") {
				t.Errorf("UnknownOrigins = %q, want %q", got, tc.unknown)
			}
			if filters.Empty() != (len(tc.want) == 0) {
				t.Errorf("Empty = %t with origins %q", filters.Empty(), filters.Origins)
			}
		})
	}
}

// TestNewLapiDecisionFilters_Scenarios proves both scenario lists are lowercased and normalized alike.
func TestNewLapiDecisionFilters_Scenarios(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured []string
		want       []string
	}{
		{name: "only blanks", configured: []string{" ", ","}},
		{name: "trailing comma", configured: []string{"http,"}, want: []string{"http"}},
		{name: "lowercase, duplicates and sort", configured: []string{"SSH-bf, http", "HTTP"}, want: []string{"http", "ssh-bf"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			containing := NewLapiDecisionFilters(&Config{LapiScenariosContaining: tc.configured})
			if !reflect.DeepEqual(containing.ScenariosContaining, tc.want) || len(containing.ScenariosNotContaining) != 0 {
				t.Errorf("containing: %+v, want only ScenariosContaining %q", containing, tc.want)
			}
			notContaining := NewLapiDecisionFilters(&Config{LapiScenariosNotContaining: tc.configured})
			if !reflect.DeepEqual(notContaining.ScenariosNotContaining, tc.want) || len(notContaining.ScenariosContaining) != 0 {
				t.Errorf("not containing: %+v, want only ScenariosNotContaining %q", notContaining, tc.want)
			}
			if containing.Empty() != (len(tc.want) == 0) || notContaining.Empty() != (len(tc.want) == 0) {
				t.Errorf("Empty = %t and %t, want %t", containing.Empty(), notContaining.Empty(), len(tc.want) == 0)
			}
		})
	}
}

// TestNewLapiDecisionFilters_KeepsConfig proves the configured slices are not modified.
func TestNewLapiDecisionFilters_KeepsConfig(t *testing.T) {
	cfg := &Config{
		LapiOrigins:                []string{"cscli", "capi"},
		LapiScenariosContaining:    []string{"SSH", "HTTP"},
		LapiScenariosNotContaining: []string{"z", "A"},
	}
	_ = NewLapiDecisionFilters(cfg)
	want := &Config{
		LapiOrigins:                []string{"cscli", "capi"},
		LapiScenariosContaining:    []string{"SSH", "HTTP"},
		LapiScenariosNotContaining: []string{"z", "A"},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("config changed to %q %q %q", cfg.LapiOrigins, cfg.LapiScenariosContaining, cfg.LapiScenariosNotContaining)
	}
}

// TestValidateParams_LapiOriginsRejectsBlocklistName proves lists:<name> stops an owner in every mode.
func TestValidateParams_LapiOriginsRejectsBlocklistName(t *testing.T) {
	log := logger.New("ERROR")
	for _, mode := range []string{StreamMode, LiveMode, NoneMode, AloneMode} {
		for _, tc := range []struct {
			name     string
			disabled bool
			origins  []string
			wantWord string
		}{
			{name: "blocklist name", origins: []string{"lists:firehol_level1"}, wantWord: "lists:firehol_level1"},
			{name: "another case after a comma", origins: []string{"cscli,Lists:firehol_level1"}, wantWord: "Lists:firehol_level1"},
			{name: "plain lists", origins: []string{"lists"}},
			{name: "unknown origin", origins: []string{"foo"}},
			{name: "middleware that does not connect", disabled: true, origins: []string{"lists:firehol_level1"}},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				cfg := getMinimalConfig()
				cfg.LapiMode = mode
				cfg.LapiCapiMachineID = "machine"
				cfg.LapiCapiPassword = "secret"
				cfg.LapiOrigins = tc.origins
				if tc.disabled {
					cfg.LapiEnabled = false
					cfg.BouncerEnabled = true
					cfg.LapiKey = ""
					cfg.LapiInstanceName = "shared"
				}
				_, err := ValidateParams(cfg, log)
				if tc.wantWord == "" {
					if err != nil {
						t.Fatalf("ValidateParams: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatal("ValidateParams accepted a blocklist name")
				}
				for _, part := range []string{"lapiOrigins", `"` + tc.wantWord + `"`, `"lists"`, "lapiScenariosContaining", "lists:<name>", "bouncerOriginBasedDecisionRemap"} {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("error %q does not contain %s", err, part)
					}
				}
			})
		}
	}
}
