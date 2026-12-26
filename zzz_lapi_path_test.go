package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// testLapiPathRecorder is a mock LAPI that keeps the path of every request it answers.
type testLapiPathRecorder struct {
	mu    sync.Mutex
	paths []string
}

// ServeHTTP records the path and answers an empty decision set for the route.
func (r *testLapiPathRecorder) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.paths = append(r.paths, req.URL.Path)
	r.mu.Unlock()
	if strings.HasSuffix(req.URL.Path, "/stream") {
		_, _ = rw.Write([]byte(`{"new":[],"deleted":[]}`))
		return
	}
	_, _ = rw.Write([]byte("null"))
}

// recorded is a copy of the paths received so far.
func (r *testLapiPathRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// waitForPath fails after five seconds without a request to want.
func (r *testLapiPathRecorder) waitForPath(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		paths := r.recorded()
		for _, path := range paths {
			if path == want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("LAPI paths %q, want %q", paths, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestNew_LapiPathTrailingSlashIsOptional proves the live, stream, and metrics requests go to the
// same URL whether or not lapiPath ends with a slash, and that an empty lapiPath is the root.
func TestNew_LapiPathTrailingSlashIsOptional(t *testing.T) {
	cases := []struct {
		name     string
		lapiPath string
		prefix   string
	}{
		{name: "empty", lapiPath: "", prefix: "/"},
		{name: "root", lapiPath: "/", prefix: "/"},
		{name: "no-slash", lapiPath: "/lapi", prefix: "/lapi/"},
		{name: "slash", lapiPath: "/lapi/", prefix: "/lapi/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reclaim.ResetForTestWith(0)
			t.Cleanup(func() { reclaim.ResetForTest() })
			recorder := &testLapiPathRecorder{}
			server := connectiontest.NewServer(recorder)
			t.Cleanup(func() { server.Close() })
			serverURL, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(func() { cancel() })

			// Stream mode polls the stream route and pushes metrics from startup.
			streamCfg := cfgStreamAt(serverURL.Host, 60)
			streamCfg.LapiPath = tc.lapiPath
			streamCfg.LapiMetricsUpdateIntervalSeconds = 1
			if _, err = New(ctx, testNextOK(), streamCfg, "path-stream-"+tc.name); err != nil {
				t.Fatal(err)
			}
			recorder.waitForPath(t, tc.prefix+"v1/decisions/stream")
			recorder.waitForPath(t, tc.prefix+"v1/usage-metrics")

			// Live mode asks for one IP while the request waits.
			liveCfg := cfgLiveAt(serverURL.Host)
			liveCfg.LapiPath = tc.lapiPath
			handler, err := New(ctx, testNextOK(), liveCfg, "path-live-"+tc.name)
			if err != nil {
				t.Fatal(err)
			}
			handler.ServeHTTP(httptest.NewRecorder(), reqForIP("192.0.2.10"))
			recorder.waitForPath(t, tc.prefix+"v1/decisions")

			// No request may leave the configured prefix.
			for _, path := range recorder.recorded() {
				if !strings.HasPrefix(path, tc.prefix+"v1/") {
					t.Fatalf("LAPI path %q is outside %q", path, tc.prefix)
				}
			}
		})
	}
}

// TestNew_CaptchaProviderRequiredOnlyWhenEnabled proves an enabled captcha without a provider fails
// with an error that names the setting, and a disabled one still loads.
func TestNew_CaptchaProviderRequiredOnlyWhenEnabled(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	enabled := CreateConfig()
	enabled.CaptchaEnabled = true
	handler, err := New(context.Background(), testNextOK(), enabled, "captcha-no-provider")
	if err == nil || err.Error() != "CaptchaProvider: cannot be empty when CaptchaEnabled is true" {
		t.Fatalf("err = %v, want the empty CaptchaProvider error", err)
	}
	if handler != nil {
		t.Fatal("New must return a nil handler")
	}

	disabled := CreateConfig()
	disabled.CaptchaProvider = ""
	disabled.LogLevel = configuration.LogERROR
	if _, err = New(context.Background(), testNextOK(), disabled, "captcha-off"); err != nil {
		t.Fatalf("disabled captcha without a provider must load: %v", err)
	}
}
