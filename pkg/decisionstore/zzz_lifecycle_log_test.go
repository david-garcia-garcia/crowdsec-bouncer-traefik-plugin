package decisionstore

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// TestStoreLifecycleLogs proves started and closed are INFO, sleeping and waking are DEBUG,
// and each line carries storeKey, engine, and reason.
func TestStoreLifecycleLogs(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	store := NewMemory(log)
	store.bindLifecycle(log, "decisionstore:test")
	store.Sleep()
	store.Wake()
	store.Close()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	wants := []struct{ level, reason string }{
		{"INFO", "started"},
		{"DEBUG", "sleeping"},
		{"DEBUG", "waking"},
		{"INFO", "closed"},
	}
	if len(lines) != len(wants) {
		t.Fatalf("want %d lines, got %d:\n%s", len(wants), len(lines), buf.String())
	}
	for i, want := range wants {
		for _, field := range []string{
			`"level":"` + want.level + `"`,
			`"msg":"crowdsec decision store ` + want.reason + `"`,
			`"storeKey":"decisionstore:test"`,
			`"engine":"memory"`,
			`"reason":"` + want.reason + `"`,
		} {
			if !strings.Contains(lines[i], field) {
				t.Fatalf("missing %q in %s", field, lines[i])
			}
		}
	}
}

// TestStoreLifecycleLogsStayOffDefaultDebug proves NewMemory without Open does not INFO-spam Close.
func TestNewMemoryCloseIsSilentWithoutLifecycle(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	store := NewMemory(log)
	store.Close()
	if got := buf.String(); got != "" {
		t.Fatalf("NewMemory Close must not log without bindLifecycle, got %s", got)
	}
}

// TestOpenDecisionStoreLogsStartedAtInfo proves reclaim create emits started at INFO, not only reclaim_put.
func TestOpenLogsStartedAtInfo(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := &configuration.Config{
		LapiHost:   "lapi.example:8080",
		LapiKey:    "test-key",
		LapiMode:   configuration.StreamMode,
		LapiPath:   "/",
		LapiScheme: "http",
	}
	store, err := Open(context.Background(), "decisionstore:open-started", "prefix", cfg, log, "test")
	if err != nil {
		t.Fatal(err)
	}
	if store == nil {
		t.Fatal("Open returned nil store")
	}
	logged := buf.String()
	if !strings.Contains(logged, "crowdsec decision store started") {
		t.Fatalf("missing started:\n%s", logged)
	}
	if !strings.Contains(logged, `"storeKey":"decisionstore:open-started"`) {
		t.Fatalf("missing storeKey:\n%s", logged)
	}
	if strings.Contains(logged, "reclaim_put") {
		t.Fatalf("reclaim_put must stay DEBUG:\n%s", logged)
	}
}

func TestStore_StreamPollCAS(t *testing.T) {
	store := NewMemory(nil)
	if !store.TryBeginStreamPoll() {
		t.Fatal("first enter")
	}
	if store.TryBeginStreamPoll() {
		t.Fatal("second enter must skip")
	}
	store.EndStreamPoll()
	if !store.TryBeginStreamPoll() {
		t.Fatal("reenter")
	}
}
