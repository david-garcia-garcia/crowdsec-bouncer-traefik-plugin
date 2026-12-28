package lapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestStreamLoaded proves the accessor is false until one stream poll finished, and stays true after a later
// poll fails.
func TestStreamLoaded(t *testing.T) {
	var polls int64
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		// Only the second poll succeeds.
		if atomic.AddInt64(&polls, 1) != 2 {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string][]Decision{"new": {}, "deleted": {}})
	}))
	t.Cleanup(server.Close)
	client := newTestStreamPoller(t, server)
	if client.StreamLoaded() {
		t.Fatal("a new client has loaded nothing")
	}
	for poll, want := range []struct{ failed, loaded bool }{{true, false}, {false, true}, {true, true}} {
		err := client.handleStreamCache()
		if (err != nil) != want.failed || client.StreamLoaded() != want.loaded {
			t.Fatalf("poll %d: err=%v StreamLoaded=%v want failed=%v loaded=%v", poll+1, err, client.StreamLoaded(), want.failed, want.loaded)
		}
	}
	if (&Client{}).StreamLoaded() {
		t.Fatal("a client without a store has loaded nothing")
	}
}
