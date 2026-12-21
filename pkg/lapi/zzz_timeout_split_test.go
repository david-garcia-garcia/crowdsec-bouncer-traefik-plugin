package lapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// slowLAPIDelay is how long slowLAPI waits before answering: above lapiHttpTimeout, below lapiStreamTimeout.
const slowLAPIDelay = time.Second

// slowLAPI answers every request after slowLAPIDelay: an empty stream delta on a stream GET, 201 on the
// usage-metrics POST, "null" on a live lookup.
func slowLAPI(t *testing.T) (*httptest.Server, *url.URL) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		select {
		case <-time.After(slowLAPIDelay):
		case <-req.Context().Done():
			return
		}
		switch req.URL.Path {
		case "/" + crowdsecLapiStreamRoute:
			_ = json.NewEncoder(rw).Encode(Stream{})
		case "/v1/usage-metrics":
			rw.WriteHeader(http.StatusCreated)
		default:
			_, _ = rw.Write([]byte("null"))
		}
	}))
	t.Cleanup(server.Close)
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return server, parsed
}

// splitTimeoutTransport is the transport newTransport builds for lapiHttpTimeout 200ms and
// lapiStreamTimeout 5s.
func splitTimeoutTransport(t *testing.T, host string) *transport {
	t.Helper()
	cfg := testStreamConfig(host, 0)
	cfg.LapiHTTPTimeout = "200ms"
	cfg.LapiStreamTimeout = "5s"
	built, err := newTransport(cfg, logger.New("ERROR"))
	if err != nil {
		t.Fatal(err)
	}
	if built.liveClient.Transport != built.backgroundClient.Transport {
		t.Fatal("live and background clients must share one *http.Transport")
	}
	return built
}

// TestTimeoutSplit_liveLookupUsesLapiHTTPTimeout proves a none/live lookup gives up after
// lapiHttpTimeout, not after lapiStreamTimeout.
func TestTimeoutSplit_liveLookupUsesLapiHTTPTimeout(t *testing.T) {
	server, parsed := slowLAPI(t)
	client := newTestLiveClient(t, server)
	client.transport.Store(splitTimeoutTransport(t, parsed.Host))
	started := time.Now()
	_, err := client.queryLiveDecisions("ip=1.2.3.4")
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("a lookup slower than lapiHttpTimeout must fail")
	}
	if elapsed >= 900*time.Millisecond {
		t.Fatalf("lookup took %v, want about 200ms (lapiHttpTimeout)", elapsed)
	}
}

// TestTimeoutSplit_streamPullUsesLapiStreamTimeout proves a stream pull waits past lapiHttpTimeout,
// up to lapiStreamTimeout.
func TestTimeoutSplit_streamPullUsesLapiStreamTimeout(t *testing.T) {
	server, parsed := slowLAPI(t)
	client := newTestStreamTickClient(t, logger.New("ERROR"), parsed.Host, server.Client())
	client.transport.Store(splitTimeoutTransport(t, parsed.Host))
	if _, _, err := client.fetchAndApplyStreamDecisions(); err != nil {
		t.Fatalf("a stream pull within lapiStreamTimeout must succeed: %v", err)
	}
}

// TestTimeoutSplit_metricsPushUsesLapiStreamTimeout proves the usage-metrics push waits past
// lapiHttpTimeout, up to lapiStreamTimeout.
func TestTimeoutSplit_metricsPushUsesLapiStreamTimeout(t *testing.T) {
	_, parsed := slowLAPI(t)
	started := time.Unix(1_700_000_000, 0).UTC()
	client := &Client{
		crowdsecScheme: parsed.Scheme,
		crowdsecHost:   parsed.Host,
		crowdsecPath:   "/",
		log:            logger.New("ERROR"),
		pluginVersion:  "test",
	}
	client.transport.Store(splitTimeoutTransport(t, parsed.Host))
	attachTestMetricsReporter(client, started)
	client.IncProcessed("ipv4")
	if err := client.reportMetrics(); err != nil {
		t.Fatalf("a metrics push within lapiStreamTimeout must succeed: %v", err)
	}
}

// TestAdoptTransport_streamTimeoutChangeIsReplacedAndLogged proves a lapiStreamTimeout-only change is a
// transport replace, and the INFO line carries both timeouts as Go duration strings.
func TestAdoptTransport_streamTimeoutChangeIsReplacedAndLogged(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelInfo)
	client, _ := NewTestClient(log)
	first := testStreamConfig("lapi.example:8080", 0)
	first.LapiHTTPTimeout = "2s"
	built, err := newTransport(first, log)
	if err != nil {
		t.Fatal(err)
	}
	client.transport.Store(built)
	second := testStreamConfig("lapi.example:8080", 0)
	second.LapiHTTPTimeout = "2s"
	second.LapiStreamTimeout = "90s"
	replaced, err := client.AdoptTransport(second)
	if err != nil {
		t.Fatal(err)
	}
	if !replaced {
		t.Fatal("a lapiStreamTimeout change must replace the transport")
	}
	logged := sink.String()
	for _, attr := range []string{`"msg":"lapi transport replaced"`, `"httpTimeout":"2s"`, `"streamTimeout":"1m30s"`} {
		if !strings.Contains(logged, attr) {
			t.Fatalf("transport replaced log missing %s\n%s", attr, logged)
		}
	}
}
