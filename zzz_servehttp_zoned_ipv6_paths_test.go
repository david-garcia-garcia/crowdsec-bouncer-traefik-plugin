package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// zonedReq is a GET whose socket peer is remoteAddr and, when xff is set, whose X-Forwarded-For is xff.
func zonedReq(remoteAddr, xff string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/foo", nil)
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	return req
}

// TestServeHTTP_ZonedIPv6StreamDecisions proves that in stream mode the decision store is read with the
// zone-free address: an Ip decision matches a zoned client on any interface, a Range decision matches a
// zoned client inside the range, and an IPv4-mapped zoned peer matches the IPv4 Ip decision.
func TestServeHTTP_ZonedIPv6StreamDecisions(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	var liveQueries int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "stream") {
			_ = json.NewEncoder(w).Encode(map[string][]lapi.Decision{
				"new": {
					{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "fe80::1", Duration: "1h"},
					{ID: 2, Origin: "crowdsec", Type: "ban", Scope: "Range", Value: "2001:db8:1::/64", Duration: "1h"},
					{ID: 3, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "192.0.2.7", Duration: "1h"},
				},
				"deleted": {},
			})
			return
		}
		if strings.Contains(r.URL.Path, "decisions") {
			atomic.AddInt64(&liveQueries, 1)
			_, _ = w.Write([]byte("null"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := cfgStreamAt(parsed.Host, 1)
	cfg.LogLevel = "ERROR"
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	handler, err := New(context.Background(), testNextOK(), cfg, "zoned-ipv6-stream")
	if err != nil {
		t.Fatal(err)
	}
	// Polls run one after another, so a second fetch means the first one was applied to the store.
	lapiClient := testRoute(t, handler).LapiClient()
	waitFor(t, 10*time.Second, func() bool { return lapiClient.StreamFetches() >= 2 && lapiClient.StreamHealthy() })

	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		wantBan    bool
	}{
		{name: "Ip ban, zoned peer eth0", remoteAddr: "[fe80::1%eth0]:1234", wantBan: true},
		{name: "Ip ban, zoned peer eth1", remoteAddr: "[fe80::1%eth1]:1234", wantBan: true},
		{name: "Ip ban, zoned forwarded hop", remoteAddr: "127.0.0.1:9", xff: "fe80::1%eth2", wantBan: true},
		{name: "Range ban, zoned global peer", remoteAddr: "[2001:db8:1::5%eth0]:1234", wantBan: true},
		{name: "Range ban, zoned forwarded hop", remoteAddr: "127.0.0.1:9", xff: "2001:db8:1::ffff%eth0", wantBan: true},
		{name: "IPv4 Ip ban, zoned IPv4-mapped peer", remoteAddr: "[::ffff:192.0.2.7%eth0]:1234", wantBan: true},
		{name: "control: other link-local zoned peer", remoteAddr: "[fe80::2%eth0]:1234"},
		{name: "control: zoned peer outside the range", remoteAddr: "[2001:db8:2::5%eth0]:1234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, zonedReq(tc.remoteAddr, tc.xff))
			remediation := testVerdict(rw.Header().Get("X-Remediation"))
			if tc.wantBan {
				if rw.Code != http.StatusForbidden || !strings.HasPrefix(remediation, "a=ban,r=lapi") {
					t.Fatalf("status=%d X-Remediation=%q, want 403 a=ban,r=lapi", rw.Code, remediation)
				}
				return
			}
			if rw.Code != http.StatusOK || rw.Body.String() != "OK" {
				t.Fatalf("status=%d body=%q X-Remediation=%q, want origin OK", rw.Code, rw.Body.String(), remediation)
			}
		})
	}
	if got := atomic.LoadInt64(&liveQueries); got != 0 {
		t.Fatalf("stream mode sent %d live decision queries, want 0", got)
	}
}

// TestServeHTTP_ZonedIPv6RateLimitKey proves that the rate-limit ip key is the zone-free address: the
// same address on several interfaces (socket peer or forwarded hop) charges one bucket, and ipv6Prefix
// groups zoned addresses of one /64. The counter is the buffered local count (Redis is dead), limit 5.
func TestServeHTTP_ZonedIPv6RateLimitKey(t *testing.T) {
	cases := []struct {
		name       string
		ipv6Prefix int
		charges    []*http.Request // five requests that must share one bucket
		sixth      *http.Request   // must be limited
		other      *http.Request   // a different key, must pass
	}{
		{
			name: "one address across zones",
			charges: []*http.Request{
				zonedReq("[fe80::1%eth0]:1000", ""),
				zonedReq("[fe80::1%eth1]:1001", ""),
				zonedReq("127.0.0.1:9", "fe80::1%eth2"),
				zonedReq("127.0.0.1:9", "fe80::1"),
				zonedReq("[fe80::1%eth0]:1002", ""),
			},
			sixth: zonedReq("[fe80::1%wlan0]:1003", ""),
			other: zonedReq("[fe80::2%eth0]:1000", ""),
		},
		{
			name:       "ipv6Prefix 64 groups zoned addresses of one network",
			ipv6Prefix: 64,
			charges: []*http.Request{
				zonedReq("[2001:db8:1::1%eth0]:1000", ""),
				zonedReq("[2001:db8:1::2%eth1]:1000", ""),
				zonedReq("127.0.0.1:9", "2001:db8:1::3%eth2"),
				zonedReq("127.0.0.1:9", "2001:db8:1::4"),
				zonedReq("[2001:db8:1::5%eth0]:1000", ""),
			},
			sixth: zonedReq("[2001:db8:1::6%eth3]:1000", ""),
			other: zonedReq("[2001:db8:2::1%eth0]:1000", ""),
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reclaim.ResetForTestWith(0)
			t.Cleanup(func() { reclaim.ResetForTest() })

			cfg := cfgRateLimitDeadRedis()
			cfg.LogLevel = "ERROR"
			cfg.BouncerForwardedHeadersTrustedIPs = []string{"127.0.0.1/32"}
			cfg.BouncerForwardedHeadersCustomName = "X-Forwarded-For"
			cfg.RateLimitBuckets = []ratelimit.BucketRule{{
				Name: "per-ip", Requests: 5, Window: "1m",
				Key: []ratelimit.KeyPart{{From: ratelimit.KeyFromIP, IPv6Prefix: tc.ipv6Prefix}},
			}}
			handler, err := New(context.Background(), testNextOK(), cfg, "rl-zoned-"+strconv.Itoa(i))
			if err != nil {
				t.Fatal(err)
			}
			for n, req := range tc.charges {
				rw := httptest.NewRecorder()
				handler.ServeHTTP(rw, req)
				if rw.Code != http.StatusOK || testVerdict(rw.Header().Get("X-Remediation")) != "a=pass" {
					t.Fatalf("charge %d (%s xff=%q): status=%d X-Remediation=%q, want 200 within the limit",
						n+1, req.RemoteAddr, req.Header.Get("X-Forwarded-For"), rw.Code, testVerdict(rw.Header().Get("X-Remediation")))
				}
			}
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, tc.sixth)
			if rw.Code != http.StatusTooManyRequests || testVerdict(rw.Header().Get("X-Remediation")) != "a=ban,r=ratelimit,b=per-ip" {
				t.Fatalf("sixth (%s): status=%d X-Remediation=%q, want 429 a=ban,r=ratelimit,b=per-ip (zones must share the key)",
					tc.sixth.RemoteAddr, rw.Code, testVerdict(rw.Header().Get("X-Remediation")))
			}
			other := httptest.NewRecorder()
			handler.ServeHTTP(other, tc.other)
			if other.Code != http.StatusOK {
				t.Fatalf("other key (%s): status=%d X-Remediation=%q, want 200 on its own bucket",
					tc.other.RemoteAddr, other.Code, testVerdict(other.Header().Get("X-Remediation")))
			}
		})
	}
}

// TestServeHTTP_ZonedIPv6TrustedClient proves bouncerClientTrustedIps matches a zoned client by its
// zone-free address (bare entry and CIDR entry), so the request passes as trusted without any LAPI query.
func TestServeHTTP_ZonedIPv6TrustedClient(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	var hits int64
	srv := liveLAPI(t, map[string]bool{"fe80::1": true, "2001:db8:2::9": true, "fe80::3": true}, &hits)
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := cfgLiveAt(parsed.Host)
	cfg.LogLevel = "ERROR"
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	// The a=pass,r=trusted header needs leg states on.
	cfg.BouncerClientTrustedIPs = []string{"fe80::1", "2001:db8:2::/64"}
	handler, err := New(context.Background(), testNextOK(), cfg, "zoned-ipv6-trusted")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		remoteAddr string
		xff        string
	}{
		{name: "bare entry, zoned peer", remoteAddr: "[fe80::1%eth0]:1234"},
		{name: "bare entry, zoned forwarded hop", remoteAddr: "127.0.0.1:9", xff: "fe80::1%eth1"},
		{name: "CIDR entry, zoned peer", remoteAddr: "[2001:db8:2::9%eth0]:1234"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := atomic.LoadInt64(&hits)
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, zonedReq(tc.remoteAddr, tc.xff))
			if rw.Code != http.StatusOK || testVerdict(rw.Header().Get("X-Remediation")) != "a=pass,r=trusted" {
				t.Fatalf("status=%d X-Remediation=%q, want 200 a=pass,r=trusted", rw.Code, testVerdict(rw.Header().Get("X-Remediation")))
			}
			if atomic.LoadInt64(&hits) != before {
				t.Fatal("a trusted client must not reach LAPI")
			}
		})
	}

	// Control: a zoned client that is not trusted is still checked (and banned) by LAPI.
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, zonedReq("[fe80::3%eth0]:1234", ""))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("untrusted banned zoned client status=%d X-Remediation=%q, want 403", rw.Code, testVerdict(rw.Header().Get("X-Remediation")))
	}
}

// TestServeHTTP_ZonedIPv6UnparseableClientFailsClosed proves a forwarded client that GetRemoteIP cannot
// parse (the bracketed zoned form, a zoned IPv4) is answered 502 client-address: the origin, LAPI and
// the trusted-client list never see it.
func TestServeHTTP_ZonedIPv6UnparseableClientFailsClosed(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	var hits int64
	srv := liveLAPI(t, map[string]bool{}, &hits)
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := cfgLiveAt(parsed.Host)
	cfg.LogLevel = "ERROR"
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	// The a=error,r=client-address header needs leg states on.
	// Trust everything as a client: a parse that fell back to any address would pass as trusted.
	cfg.BouncerClientTrustedIPs = []string{"::/0", "0.0.0.0/0"}
	var originHits int64
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&originHits, 1)
		w.WriteHeader(http.StatusOK)
	})
	handler, err := New(context.Background(), next, cfg, "zoned-ipv6-unparseable")
	if err != nil {
		t.Fatal(err)
	}

	for _, xff := range []string{"[fe80::1%eth0]", "[fe80::1%eth0]:443", "192.0.2.1%eth0", "fe80::1%eth0, [fe80::2%eth1]"} {
		t.Run(xff, func(t *testing.T) {
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, zonedReq("127.0.0.1:9", xff))
			if rw.Code != http.StatusBadGateway || testVerdict(rw.Header().Get("X-Remediation")) != "a=error,r=client-address" {
				t.Fatalf("status=%d X-Remediation=%q, want 502 a=error,r=client-address", rw.Code, testVerdict(rw.Header().Get("X-Remediation")))
			}
		})
	}
	if atomic.LoadInt64(&originHits) != 0 || atomic.LoadInt64(&hits) != 0 {
		t.Fatalf("origin hits=%d LAPI hits=%d, want 0 and 0", atomic.LoadInt64(&originHits), atomic.LoadInt64(&hits))
	}
}
