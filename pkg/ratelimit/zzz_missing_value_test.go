package ratelimit

import (
	"context"
	"log/slog"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// TestOpen_warnsOnBucketThatMatchesAMissingHeader proves the owner logs it once at creation.
func TestOpen_warnsOnBucketThatMatchesAMissingHeader(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	sink := &lockedLogSink{}
	settings := deadRedisTestSettings(0)
	settings.Buckets[0].Headers = map[string]string{"X-Client": ".*"}
	client, err := Open(context.Background(), "edge", settings, slog.New(slog.NewJSONHandler(sink, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if got := countTestLogLines(t, sink.String(), "WARN", httprule.MsgMatchesMissingValue); got != 1 {
		t.Fatalf("%d WARN lines, want 1\n%s", got, sink.String())
	}
}
