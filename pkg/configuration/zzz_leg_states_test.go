package configuration

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

// TestBouncerRemediationHeadersLegStates proves the setting is off by default, decodes under its name, and
// validates without a header name and without a log line about it.
func TestBouncerRemediationHeadersLegStates(t *testing.T) {
	if New().BouncerRemediationHeadersLegStates {
		t.Fatal("the leg states must be off by default")
	}
	cfg := New()
	if err := json.Unmarshal([]byte(`{"bouncerRemediationHeadersLegStates":true}`), cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.BouncerRemediationHeadersLegStates {
		t.Fatal("bouncerRemediationHeadersLegStates did not decode")
	}
	cfg.BouncerEnabled = true
	cfg.LapiKey = "test-key"
	var logged bytes.Buffer
	if _, err := ValidateParams(cfg, slog.New(slog.NewTextHandler(&logged, nil))); err != nil {
		t.Fatalf("on without a header name: %v", err)
	}
	if strings.Contains(logged.String(), "RemediationHeaders") {
		t.Fatalf("on without a header name logged %s", logged.String())
	}
}
