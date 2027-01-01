package bouncer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
)

// bodyDigest is the size and hash of a request body, which the next handler of these tests answers.
func bodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%d %s", len(body), hex.EncodeToString(sum[:]))
}

// observingWafRouter is a router that observes everything, over an AppSec and a ModSec that are both the server at wafURL.
// modsecBodyLimit is the ModSec limit. Its next answers the digest of the body it read.
func observingWafRouter(t *testing.T, legs Subscriptions, wafURL string, modsecBodyLimit int64, rules []httprule.ActionRule) *Bouncer {
	t.Helper()
	cfg := configuration.New()
	cfg.BouncerEnabled = true
	cfg.BouncerObserveOnly = true
	cfg.BouncerActionRules = rules
	cfg.BouncerRemediationHeadersCustomName = legStatesHeader
	cfg.AppsecEnabled = true
	cfg.AppsecScheme = "http"
	cfg.AppsecHost = strings.TrimPrefix(wafURL, "http://")
	cfg.ModsecEnabled = true
	cfg.ModsecURL = wafURL
	cfg.ModsecBodyLimit = modsecBodyLimit
	log := logger.New("ERROR")
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusTeapot)
			return
		}
		_, _ = rw.Write([]byte(bodyDigest(body)))
	})
	b, err := New(next, "router", cfg, trustedIPCheckers(t, cfg), legs, log)
	if err != nil {
		t.Fatal(err)
	}
	if legs.AppSec {
		client, err := appsec.New(cfg, log, "test", "n", "k")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		b.appsecLeg.bound.Store(client)
	}
	if legs.ModSec {
		client, err := modsecurity.New(cfg, log, "test", "n", "k")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		b.modsecLeg.bound.Store(client)
	}
	return b
}

// postObservedBody posts body to server and checks that next answered its digest and that the verdict is wantHeader.
func postObservedBody(t *testing.T, label string, server *httptest.Server, body []byte, contentLength int64, wantHeader string) {
	t.Helper()
	// A reader of no known type, so the client sends the length it is told.
	req, err := http.NewRequest(http.MethodPost, server.URL, io.MultiReader(bytes.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = contentLength
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != bodyDigest(body) {
		t.Fatalf("%s: status=%d next read %s want %s", label, resp.StatusCode, got, bodyDigest(body))
	}
	if header := resp.Header.Get(legStatesHeader); header != wantHeader {
		t.Fatalf("%s: header=%q want %q", label, header, wantHeader)
	}
	if (resp.ProtoMajor == 2) != server.EnableHTTP2 {
		t.Fatalf("%s: ran on %s", label, resp.Proto)
	}
}

// TestObserveOnly_bodyReachesNextWhole proves next reads every byte of a large body after an observed AppSec
// verdict, ModSec verdict, or body over the ModSec limit, with and without Content-Length, on HTTP/1.1 and HTTP/2.
// The WAF blocks after it read the body, and before.
func TestObserveOnly_bodyReachesNextWhole(t *testing.T) {
	const eightMiB = 8 << 20
	body := make([]byte, eightMiB)
	for i := range body {
		body[i] = byte(i % 251) // a prime period, so a lost or repeated block changes the digest
	}
	block := func(rw http.ResponseWriter, readBody io.Reader) {
		_, _ = io.Copy(io.Discard, readBody)
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"action":"ban","http_status":403}`))
	}
	readingWaf := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) { block(rw, req.Body) }))
	t.Cleanup(readingWaf.Close)
	earlyWaf := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { block(rw, http.NoBody) }))
	t.Cleanup(earlyWaf.Close)
	for _, testCase := range []struct {
		name       string
		legs       Subscriptions
		limit      int64
		wantHeader string
	}{
		{"AppSec ban", Subscriptions{AppSec: true}, eightMiB, "a=ban,r=appsec,l=off,rl=off,as=block,ms=off,m=observe"},
		{"ModSec block", Subscriptions{ModSec: true}, eightMiB, "a=ban,r=modsec,l=off,rl=off,as=off,ms=block,m=observe"},
		{"AppSec and ModSec blocks", Subscriptions{AppSec: true, ModSec: true}, eightMiB, "a=ban,r=appsec,l=off,rl=off,as=block,ms=block,m=observe"},
		{"over the ModSec limit", Subscriptions{ModSec: true}, 1 << 20, "a=error,r=body-too-large,l=off,rl=off,as=off,m=observe"},
	} {
		for wafName, waf := range map[string]*httptest.Server{"WAF reads the body": readingWaf, "WAF answers early": earlyWaf} {
			router := observingWafRouter(t, testCase.legs, waf.URL, testCase.limit, nil)
			for _, http2 := range []bool{false, true} {
				server := httptest.NewUnstartedServer(router)
				server.EnableHTTP2 = http2
				server.StartTLS()
				t.Cleanup(server.Close)
				for _, contentLength := range []int64{eightMiB, -1} {
					label := fmt.Sprintf("%s, %s, HTTP/2 %v, Content-Length %d", testCase.name, wafName, http2, contentLength)
					postObservedBody(t, label, server, body, contentLength, testCase.wantHeader)
				}
			}
		}
	}
}

// TestObserveOnly_bodyOverTheLimitOfARouterWithACaptcha proves the look for a leftover captcha form leaves whole a
// body over the ModSec limit, read for the form (up to 64 KiB) or not, with and without Content-Length, on
// HTTP/1.1 and HTTP/2.
func TestObserveOnly_bodyOverTheLimitOfARouterWithACaptcha(t *testing.T) {
	waf := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(waf.Close)
	router := observingWafRouter(t, Subscriptions{ModSec: true}, waf.URL, 1<<10, nil)
	bindTestCaptcha(router, testSiteverifyCaptchaClient(t))
	for _, http2 := range []bool{false, true} {
		server := httptest.NewUnstartedServer(router)
		server.EnableHTTP2 = http2
		server.StartTLS()
		t.Cleanup(server.Close)
		for _, size := range []int{10 << 10, 1 << 20} {
			body := bytes.Repeat([]byte("0123456789abcdef"), size/16)
			for _, contentLength := range []int64{int64(size), -1} {
				label := fmt.Sprintf("%d bytes, HTTP/2 %v, Content-Length %d", size, http2, contentLength)
				postObservedBody(t, label, server, body, contentLength, "a=error,r=body-too-large,l=off,rl=off,as=off,m=observe")
			}
		}
	}
}

// TestObserveOnly_bodyReachesNextWholeAfterACaptchaRule is the same for an observed captcha action rule next to an
// observed ModSec block.
func TestObserveOnly_bodyReachesNextWholeAfterACaptchaRule(t *testing.T) {
	waf := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusForbidden) }))
	defer waf.Close()
	router := observingWafRouter(t, Subscriptions{ModSec: true}, waf.URL, 8<<20, matchAllRule("gate", httprule.ActionCaptcha))
	bindTestCaptcha(router, testSiteverifyCaptchaClient(t))
	body := bytes.Repeat([]byte("0123456789"), 100_000)
	rw := httptest.NewRecorder()
	router.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(body)))
	if rw.Code != http.StatusOK || rw.Body.String() != bodyDigest(body) {
		t.Fatalf("status=%d next read %s want %s", rw.Code, rw.Body, bodyDigest(body))
	}
	if got, want := rw.Header().Get(legStatesHeader), "a=captcha,r=rules,rules=gate,l=off,rl=off,as=off,ms=block,m=observe"; got != want {
		t.Fatalf("header=%q want %q", got, want)
	}
}

// TestObserveOnly_sidecarConnectionIsReused proves an observed ModSec block gives its connection back.
func TestObserveOnly_sidecarConnectionIsReused(t *testing.T) {
	sidecar := connectiontest.New(t, "")
	sidecar.Server.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		time.Sleep(5 * time.Millisecond)
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write(bytes.Repeat([]byte("x"), 16<<10))
	})
	cfg := configuration.New()
	cfg.ModsecEnabled = true
	cfg.ModsecURL = sidecar.Server.URL
	cfg.ModsecMaxConnections = connectiontest.MaxConnections
	client, err := modsecurity.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	router := observingWafRouter(t, Subscriptions{ModSec: true}, sidecar.Server.URL, 8<<20, nil)
	router.modsecLeg.bound.Store(client)
	sidecar.AssertReuse(t, func() error {
		rw := httptest.NewRecorder()
		router.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		if got := rw.Header().Get(legStatesHeader); rw.Code != http.StatusOK || !strings.HasSuffix(got, "ms=block,m=observe") {
			return errors.New("not an observed block: " + got)
		}
		return nil
	})
}
