package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// testAppsecIPRecorder is a fake AppSec listener that allows every request and records
// the X-Crowdsec-Appsec-Ip value of each call.
type testAppsecIPRecorder struct {
	mu  sync.Mutex
	ips []string
}

func (r *testAppsecIPRecorder) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.ips = append(r.ips, req.Header.Get("X-Crowdsec-Appsec-Ip"))
	r.mu.Unlock()
	rw.WriteHeader(http.StatusOK)
}

func (r *testAppsecIPRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ips...)
}

// TestServeHTTP_AppsecZonedIPv6ClientIP covers upstream crowdsec PR #4860 from the bouncer side:
// whatever path picks a client address that carries an IPv6 zone (the socket peer, or a forwarded
// hop behind a trusted proxy), AppSec gets X-Crowdsec-Appsec-Ip as the bare address, with no zone
// and no port. Each forwarded case uses a client distinct from the peer, so a fallback to the peer
// address cannot pass.
func TestServeHTTP_AppsecZonedIPv6ClientIP(t *testing.T) {
	cases := []struct {
		name       string
		trusted    []string
		insecure   bool
		remoteAddr string
		xff        string
		want       string
	}{
		{
			name:       "direct zoned peer, no forwarded header",
			remoteAddr: "[fe80::1%eth0]:1234",
			want:       "fe80::1",
		},
		{
			name:       "zoned forwarded client behind trusted IPv4 peer",
			remoteAddr: "127.0.0.1:9",
			xff:        "fe80::beef%eth1",
			want:       "fe80::beef",
		},
		{
			name:       "zoned forwarded client behind trusted zoned peer",
			trusted:    []string{"fe80::a/128"},
			remoteAddr: "[fe80::a%eth0]:443",
			xff:        "fe80::beef%eth1",
			want:       "fe80::beef",
		},
		{
			name:       "zoned forwarded client left of a trusted zoned hop",
			trusted:    []string{"fe80::a/128"},
			remoteAddr: "[fe80::a%eth0]:443",
			xff:        "fe80::beef%eth1, fe80::a%eth2",
			want:       "fe80::beef",
		},
		{
			name:       "zoned forwarded client in insecure mode",
			insecure:   true,
			remoteAddr: "[fe80::a%eth0]:443",
			xff:        "fe80::beef%eth1",
			want:       "fe80::beef",
		},
		{
			// Control: the forwarded hop is ignored when the peer is not trusted.
			name:       "zoned forwarded client behind untrusted zoned peer",
			remoteAddr: "[fe80::a%eth0]:443",
			xff:        "fe80::beef%eth1",
			want:       "fe80::a",
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reclaim.ResetForTestWith(0)
			t.Cleanup(func() { reclaim.ResetForTest() })

			var lapiHits int64
			lapiSrv := liveLAPI(t, map[string]bool{}, &lapiHits)
			t.Cleanup(func() { lapiSrv.Close() })
			lapiURL, err := url.Parse(lapiSrv.URL)
			if err != nil {
				t.Fatal(err)
			}
			appsecRec := &testAppsecIPRecorder{}
			appsecSrv := httptest.NewServer(appsecRec)
			t.Cleanup(func() { appsecSrv.Close() })
			appsecURL, err := url.Parse(appsecSrv.URL)
			if err != nil {
				t.Fatal(err)
			}

			cfg := cfgLiveAt(lapiURL.Host)
			cfg.LogLevel = "ERROR"
			cfg.AppsecEnabled = true
			cfg.AppsecScheme = "http"
			cfg.AppsecHost = appsecURL.Host
			cfg.AppsecPath = "/"
			cfg.AppsecKey = "test-key"
			cfg.BouncerRemediationHeadersCustomName = "X-Remediation"
			if tc.trusted != nil {
				cfg.BouncerForwardedHeadersTrustedIPs = tc.trusted
			}
			cfg.BouncerForwardedHeadersInsecure = tc.insecure
			if tc.insecure {
				// Insecure mode reads X-Forwarded-For as X-Real-Ip; name the header explicitly instead.
				cfg.BouncerForwardedHeadersCustomName = "X-Real-Client"
			}
			handler, err := New(context.Background(), testNextOK(), cfg, "appsec-zoned-ipv6-"+strconv.Itoa(i))
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodGet, "http://example.com/foo", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set(cfg.BouncerForwardedHeadersCustomName, tc.xff)
			}
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)

			if rw.Code != http.StatusOK || rw.Body.String() != "OK" {
				t.Fatalf("status=%d body=%q X-Remediation=%q, want origin OK",
					rw.Code, rw.Body.String(), testVerdict(rw.Header().Get("X-Remediation")))
			}
			got := appsecRec.recorded()
			if len(got) != 1 {
				t.Fatalf("AppSec received %d requests (%q), want exactly 1", len(got), got)
			}
			if got[0] != tc.want {
				t.Fatalf("X-Crowdsec-Appsec-Ip=%q, want %q (no zone, no port)", got[0], tc.want)
			}
		})
	}
}
