package crowdsec_bouncer_traefik_plugin

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// fullDuplexTestAppsecLimit is appsecBodyLimit for TestServeHTTP_AppsecFullDuplex.
const fullDuplexTestAppsecLimit = int64(1) << 20

// fullDuplexTestRuns is how many times each row is sent. A body just over the AppSec limit lost bytes
// on every run without the full-duplex call, so a few runs make that failure certain.
const fullDuplexTestRuns = 5

// appsecFullDuplexCase is one row of TestServeHTTP_AppsecFullDuplex: the body size, whether the client
// sends it chunked instead of with Content-Length, and whether ModSec also runs.
type appsecFullDuplexCase struct {
	name    string
	size    int64
	chunked bool
	modsec  bool
}

// streamingEchoOrigin answers at once and echoes the request body while it still reads it, like an
// upload endpoint that streams its reply. It enables full duplex itself: without that, its own Go server
// would discard part of a chunked body the proxy sends it, with or without the plugin in front.
func streamingEchoOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctrl := http.NewResponseController(w)
		_ = ctrl.EnableFullDuplex()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_ = ctrl.Flush()
		_, _ = io.Copy(w, r.Body)
	}))
	// Closure: Yaegi v0.16 types httptest.Server.Close as a method value with a receiver.
	t.Cleanup(func() { srv.Close() })
	return srv
}

// TestServeHTTP_AppsecFullDuplex proves through CreateConfig, New and ServeHTTP, natively and under
// Yaegi, that an HTTP/1.1 body over appsecBodyLimit reaches an origin that answers while it reads whole,
// behind a reverse proxy, with Content-Length and chunked, and with or without ModSec reading the rest.
// AppSec still gets only the first appsecBodyLimit bytes.
func TestServeHTTP_AppsecFullDuplex(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	var lapiHits int64
	lapiSrv := liveLAPI(t, map[string]bool{}, &lapiHits)
	t.Cleanup(func() { lapiSrv.Close() })
	lapiURL, err := url.Parse(lapiSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var appsecReceived, modsecReceived int64
	appsecURL, err := url.Parse(drainingWAF(t, &appsecReceived).URL)
	if err != nil {
		t.Fatal(err)
	}
	modsecSrv := drainingWAF(t, &modsecReceived)
	originURL, err := url.Parse(streamingEchoOrigin(t).URL)
	if err != nil {
		t.Fatal(err)
	}

	limit := fullDuplexTestAppsecLimit
	cases := []appsecFullDuplexCase{
		{name: "length-half-limit", size: limit / 2},
		{name: "length-at-limit", size: limit},
		{name: "length-limit-plus-100k", size: limit + 100<<10},
		{name: "length-3x-limit", size: 3 * limit},
		{name: "chunked-limit-plus-100k", size: limit + 100<<10, chunked: true},
		{name: "chunked-3x-limit", size: 3 * limit, chunked: true},
		{name: "length-limit-plus-100k-modsec", size: limit + 100<<10, modsec: true},
	}
	for i := range cases {
		fullDuplexCase := cases[i]
		t.Run(fullDuplexCase.name, func(t *testing.T) {
			cfg := fullDuplexTestConfig(fullDuplexCase, lapiURL.Host, appsecURL.Host, modsecSrv.URL)
			handler, err := New(context.Background(), httputil.NewSingleHostReverseProxy(originURL), cfg, "full-duplex-"+fullDuplexCase.name)
			if err != nil {
				t.Fatal(err)
			}
			front := connectiontest.NewServer(handler)
			t.Cleanup(func() { front.Close() })
			client := &http.Client{Timeout: 30 * time.Second}

			body := make([]byte, fullDuplexCase.size)
			for j := range body {
				body[j] = byte(j % 251)
			}
			wantAppsec := fullDuplexCase.size
			if wantAppsec > limit {
				wantAppsec = limit
			}
			for run := 1; run <= fullDuplexTestRuns; run++ {
				atomic.StoreInt64(&appsecReceived, -1)
				echoed, err := postForEcho(client, front.URL, body, fullDuplexCase.chunked)
				if err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
				if !bytes.Equal(echoed, body) {
					t.Fatalf("run %d: origin echoed %d of %d bytes, want the whole body", run, len(echoed), len(body))
				}
				if got := atomic.LoadInt64(&appsecReceived); got != wantAppsec {
					t.Fatalf("run %d: AppSec received %d bytes, want %d", run, got, wantAppsec)
				}
			}
		})
	}
}

// fullDuplexTestConfig starts from CreateConfig with LAPI live, AppSec at fullDuplexTestAppsecLimit, and
// ModSec at 4 MiB when fullDuplexCase asks for it.
func fullDuplexTestConfig(fullDuplexCase appsecFullDuplexCase, lapiHost, appsecHost, modsecURL string) *configuration.Config {
	cfg := CreateConfig()
	cfg.BouncerEnabled = true
	cfg.LapiHost = lapiHost
	cfg.LapiScheme = "http"
	cfg.LapiPath = "/"
	cfg.LapiKey = "test-key"
	cfg.LapiMode = "live"
	cfg.LapiMetricsUpdateIntervalSeconds = 0
	cfg.LogLevel = "ERROR"
	cfg.BouncerForwardedHeadersTrustedIPs = []string{"127.0.0.1/32"}
	cfg.BouncerForwardedHeadersCustomName = "X-Forwarded-For"
	cfg.AppsecEnabled = true
	cfg.AppsecScheme = "http"
	cfg.AppsecHost = appsecHost
	cfg.AppsecPath = "/"
	cfg.AppsecKey = "test-key"
	cfg.AppsecBodyLimit = fullDuplexTestAppsecLimit
	if fullDuplexCase.modsec {
		cfg.ModsecEnabled = true
		cfg.ModsecURL = modsecURL
		cfg.ModsecInstanceName = "full-duplex-" + fullDuplexCase.name
		cfg.ModsecBodyLimit = 4 << 20
	}
	return cfg
}

// postForEcho POSTs body to target, with Content-Length or chunked, and returns the response body.
func postForEcho(client *http.Client, target string, body []byte, chunked bool) ([]byte, error) {
	var reader io.Reader = bytes.NewReader(body)
	if chunked {
		// A reader http.NewRequest does not know has no length, so the client sends it chunked.
		reader = io.MultiReader(bytes.NewReader(body))
	}
	req, err := http.NewRequest(http.MethodPost, target, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Forwarded-For", "203.0.113.62")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	echoed, err := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d after %d echoed bytes", res.StatusCode, len(echoed))
	}
	if err != nil {
		return nil, fmt.Errorf("read echo after %d bytes: %w", len(echoed), err)
	}
	return echoed, nil
}
