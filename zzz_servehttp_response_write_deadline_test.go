package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// writeDeadlineTestTimeout is bouncerResponseWriteTimeout for TestServeHTTP_ResponseWriteDeadline.
const writeDeadlineTestTimeout = time.Second

// writeDeadlineTestPageSize is more than the TCP buffers and the HTTP/2 stream window of a Go client hold.
const writeDeadlineTestPageSize = 32 << 20

// writeDeadlineTestWAF blocks /blocked-big with a large page and /blocked-small with a short one, and allows the rest.
func writeDeadlineTestWAF(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/blocked-big":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(make([]byte, writeDeadlineTestPageSize))
		case "/blocked-small":
			http.Error(w, "blocked", http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	// Closure: Yaegi v0.16 types httptest.Server.Close as a method value with a receiver.
	t.Cleanup(func() { srv.Close() })
	return srv
}

// TestServeHTTP_ResponseWriteDeadline proves through CreateConfig, New and ServeHTTP, natively and under
// Yaegi, over HTTP/1.1 and HTTP/2, that a client that stops reading a response of the plugin is released
// at bouncerResponseWriteTimeout, that the same connection still works once that time has passed, and that
// a response of next that takes longer arrives whole.
func TestServeHTTP_ResponseWriteDeadline(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	wafURL := writeDeadlineTestWAF(t).URL

	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			cfg := CreateConfig()
			cfg.BouncerEnabled = true
			cfg.BouncerResponseWriteTimeout = writeDeadlineTestTimeout.String()
			cfg.LogLevel = "ERROR"
			cfg.ModsecEnabled = true
			cfg.ModsecURL = wafURL
			cfg.ModsecInstanceName = "write-deadline-" + proto

			next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(rw, "first ")
				_ = http.NewResponseController(rw).Flush()
				time.Sleep(writeDeadlineTestTimeout + 300*time.Millisecond)
				_, _ = io.WriteString(rw, "last")
			})
			plugin, err := New(context.Background(), next, cfg, cfg.ModsecInstanceName)
			if err != nil {
				t.Fatal(err)
			}
			held := make(chan time.Duration, 4)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				start := time.Now()
				plugin.ServeHTTP(rw, req)
				held <- time.Since(start)
			}))
			srv.EnableHTTP2 = proto == "HTTP/2.0"
			srv.StartTLS()
			t.Cleanup(func() { srv.Close() })
			client := srv.Client()

			// Same connection, second request after the deadline of the first one.
			assertWriteDeadlineAnswer(t, client, srv.URL+"/blocked-small", proto, http.StatusForbidden, "blocked")
			<-held
			time.Sleep(writeDeadlineTestTimeout + 200*time.Millisecond)
			assertWriteDeadlineAnswer(t, client, srv.URL+"/app", proto, http.StatusOK, "first last")
			if got := <-held; got < writeDeadlineTestTimeout {
				t.Fatalf("next took %v, want more than the deadline", got)
			}

			// A client that gets the header and reads nothing else.
			resp, err := client.Get(srv.URL + "/blocked-big")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			select {
			case got := <-held:
				if got < writeDeadlineTestTimeout-100*time.Millisecond {
					t.Fatalf("released after %v, before the deadline: the client was not stalled", got)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("a client that stopped reading still holds the request")
			}
		})
	}
}

// assertWriteDeadlineAnswer reads one whole answer.
func assertWriteDeadlineAnswer(t *testing.T, client *http.Client, url, proto string, wantStatus int, wantBody string) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: read after %q: %v", url, body, err)
	}
	if resp.Proto != proto || resp.StatusCode != wantStatus || strings.TrimSpace(string(body)) != wantBody {
		t.Fatalf("%s: got %s %d %q, want %s %d %q", url, resp.Proto, resp.StatusCode, body, proto, wantStatus, wantBody)
	}
}
