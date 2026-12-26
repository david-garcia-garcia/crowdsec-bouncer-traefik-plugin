package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

const boundTestTwoGiB = int64(2) << 30

// countingBody hands out total bytes lazily from one fixed chunk and counts what was read. It never
// allocates the total, so a 2 GiB body costs no memory and only the bytes the plugin reads cost time.
type countingBody struct {
	chunk []byte
	total int64
	read  int64
}

// Read copies the next bytes of the body from chunk, counts them, and returns io.EOF after total.
func (b *countingBody) Read(p []byte) (int, error) {
	if b.read >= b.total {
		return 0, io.EOF
	}
	n := int64(len(p))
	if rem := b.total - b.read; n > rem {
		n = rem
	}
	if n > int64(len(b.chunk)) {
		n = int64(len(b.chunk))
	}
	copy(p[:n], b.chunk[:n])
	b.read += n
	return int(n), nil
}

// Close is a no-op: the body holds no resource.
func (b *countingBody) Close() error { return nil }

// drainingWAF answers 200 after reading the whole forwarded body, and stores the byte count it got.
func drainingWAF(t *testing.T, received *int64) *httptest.Server {
	t.Helper()
	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		atomic.StoreInt64(received, n)
		w.WriteHeader(http.StatusOK)
	}))
	// Closure: Yaegi v0.16 types httptest.Server.Close as a method value with a receiver.
	t.Cleanup(func() { srv.Close() })
	return srv
}

// bodyReadBoundCase is one row of TestServeHTTP_BodyReadBound: the legs and body settings, the request
// shape, and the expected answer.
type bodyReadBoundCase struct {
	name string
	// appsec / modsec turn the leg on; setAppsecLimit sets appsecBodyLimit, otherwise it keeps the
	// CreateConfig value, which is what Traefik decodes an omitted key onto.
	appsec         bool
	setAppsecLimit bool
	appsecLimit    int64
	modsec         bool
	total          int64
	contentLength  int64
	protoMajor     int
	wantStatus     int
	wantNext       bool
}

// boundTestMax returns the larger of a and b.
func boundTestMax(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// boundTestMin returns the smaller of a and b.
func boundTestMin(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// TestServeHTTP_BodyReadBound proves through CreateConfig, New and ServeHTTP, natively and under
// Yaegi, that the plugin reads at most the largest effective WAF body limit plus one byte of a client
// body, whatever the Content-Length, transfer encoding or HTTP version, when no body setting widens it.
func TestServeHTTP_BodyReadBound(t *testing.T) {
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
	appsecSrv := drainingWAF(t, &appsecReceived)
	appsecURL, err := url.Parse(appsecSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	modsecSrv := drainingWAF(t, &modsecReceived)

	chunk := make([]byte, 64<<10)
	for i := range chunk {
		chunk[i] = 'a'
	}
	cases := []bodyReadBoundCase{
		{name: "appsec-omitted-length", appsec: true, total: boundTestTwoGiB, contentLength: boundTestTwoGiB, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-omitted-http1-chunked", appsec: true, total: boundTestTwoGiB, contentLength: -1, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-omitted-http2", appsec: true, total: boundTestTwoGiB, contentLength: -1, protoMajor: 2, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-zero-length", appsec: true, setAppsecLimit: true, appsecLimit: 0, total: boundTestTwoGiB, contentLength: boundTestTwoGiB, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-zero-http1-chunked", appsec: true, setAppsecLimit: true, appsecLimit: 0, total: boundTestTwoGiB, contentLength: -1, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-zero-http2", appsec: true, setAppsecLimit: true, appsecLimit: 0, total: boundTestTwoGiB, contentLength: -1, protoMajor: 2, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-negative-length", appsec: true, setAppsecLimit: true, appsecLimit: -1, total: boundTestTwoGiB, contentLength: boundTestTwoGiB, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-negative-http1-chunked", appsec: true, setAppsecLimit: true, appsecLimit: -1, total: boundTestTwoGiB, contentLength: -1, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
		{name: "appsec-negative-http2", appsec: true, setAppsecLimit: true, appsecLimit: -1, total: boundTestTwoGiB, contentLength: -1, protoMajor: 2, wantStatus: http.StatusOK, wantNext: true},
		{name: "modsec-omitted-http2", modsec: true, total: boundTestTwoGiB, contentLength: -1, protoMajor: 2, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "modsec-omitted-length", modsec: true, total: boundTestTwoGiB, contentLength: boundTestTwoGiB, protoMajor: 1, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "both-omitted-http2", appsec: true, modsec: true, total: boundTestTwoGiB, contentLength: -1, protoMajor: 2, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "both-appsec-1mib-http2", appsec: true, setAppsecLimit: true, appsecLimit: 1 << 20, modsec: true, total: boundTestTwoGiB, contentLength: -1, protoMajor: 2, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "control-appsec-64mib-body-32mib", appsec: true, setAppsecLimit: true, appsecLimit: 64 << 20, total: 32 << 20, contentLength: 32 << 20, protoMajor: 1, wantStatus: http.StatusOK, wantNext: true},
	}

	for i := range cases {
		boundCase := cases[i]
		t.Run(boundCase.name, func(t *testing.T) {
			cfg, limit, appsecEffective := boundTestConfig(boundCase, lapiURL.Host, appsecURL.Host, modsecSrv.URL)
			body := &countingBody{chunk: chunk, total: boundCase.total}
			atNext := int64(-1)
			// Named parameters: Yaegi v0.16.1 stores a captured variable in the slot of an unnamed
			// parameter, and panics assigning the ResponseWriter to atNext.
			next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				atNext = body.read
			})
			handler, err := New(context.Background(), next, cfg, "bound-"+boundCase.name)
			if err != nil {
				t.Fatal(err)
			}
			atomic.StoreInt64(&appsecReceived, -1)

			req := reqForIP("203.0.113.61")
			req.Method = http.MethodPost
			req.Body = body
			req.ContentLength = boundCase.contentLength
			req.ProtoMajor = boundCase.protoMajor
			req.ProtoMinor = 0
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)

			if rw.Code != boundCase.wantStatus {
				t.Fatalf("status=%d X-Remediation=%q, want %d", rw.Code, rw.Header().Get("X-Remediation"), boundCase.wantStatus)
			}
			assertBodyReadBound(t, boundCase, limit, atNext, body.read)
			if boundCase.appsec {
				want := boundTestMin(appsecEffective, boundCase.total)
				if got := atomic.LoadInt64(&appsecReceived); got != want {
					t.Fatalf("AppSec received %d bytes, want %d (its effective limit)", got, want)
				}
			}
		})
	}
}

// boundTestConfig starts from CreateConfig and sets only the keys of boundCase. It returns the largest
// effective body limit among the legs boundCase runs, and the effective AppSec limit.
func boundTestConfig(boundCase bodyReadBoundCase, lapiHost, appsecHost, modsecURL string) (cfg *configuration.Config, limit, appsecEffective int64) {
	cfg = CreateConfig()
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
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"

	appsecEffective = configuration.DefaultAppsecBodyLimit
	if boundCase.appsec {
		cfg.AppsecEnabled = true
		cfg.AppsecScheme = "http"
		cfg.AppsecHost = appsecHost
		cfg.AppsecPath = "/"
		cfg.AppsecKey = "test-key"
		if boundCase.setAppsecLimit {
			cfg.AppsecBodyLimit = boundCase.appsecLimit
			if boundCase.appsecLimit > 0 {
				appsecEffective = boundCase.appsecLimit
			}
		}
		limit = boundTestMax(limit, appsecEffective)
	}
	if boundCase.modsec {
		cfg.ModsecEnabled = true
		cfg.ModsecURL = modsecURL
		cfg.ModsecInstanceName = "bound-" + boundCase.name
		limit = boundTestMax(limit, configuration.DefaultModsecBodyLimit)
	}
	return cfg, limit, appsecEffective
}

// assertBodyReadBound checks the counter at next (-1 when next did not run) and after ServeHTTP
// against limit+1, and that a body no longer than limit is read whole.
func assertBodyReadBound(t *testing.T, boundCase bodyReadBoundCase, limit, atNext, read int64) {
	t.Helper()
	bound := boundTestMin(limit+1, boundCase.total)
	switch {
	case boundCase.wantNext && atNext < 0:
		t.Fatal("next was not called")
	case boundCase.wantNext && atNext > bound:
		t.Fatalf("read %d bytes before next, want at most %d", atNext, bound)
	case !boundCase.wantNext && atNext >= 0:
		t.Fatalf("next was called after reading %d bytes, want no call", atNext)
	}
	if read > bound {
		t.Fatalf("read %d bytes by the end of ServeHTTP, want at most %d", read, bound)
	}
	if boundCase.total <= limit && read != boundCase.total {
		t.Fatalf("read %d bytes of a %d-byte body under a %d-byte limit, want the whole body", read, boundCase.total, limit)
	}
}
