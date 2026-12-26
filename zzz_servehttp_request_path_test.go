package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

func TestServeHTTP_LiveFailureAction(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	var hits int64
	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ip") != "" {
			atomic.AddInt64(&hits, 1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	banCfg := cfgLiveAt(parsed.Host)
	banCfg.LogLevel = "ERROR"
	banCfg.BouncerLapiFailureAction = configuration.FailureActionBan
	banHandler, err := New(context.Background(), testNextOK(), banCfg, "live-fail-ban")
	if err != nil {
		t.Fatal(err)
	}
	banRW := httptest.NewRecorder()
	banHandler.ServeHTTP(banRW, reqForIP("203.0.113.10"))
	if banRW.Code != http.StatusForbidden {
		t.Fatalf("live LAPI 500 ban status = %d", banRW.Code)
	}

	passCfg := cfgLiveAt(parsed.Host)
	passCfg.LogLevel = "ERROR"
	passCfg.LapiKey = "other-key"
	passCfg.BouncerLapiFailureAction = configuration.FailureActionPassthrough
	passHandler, err := New(context.Background(), testNextOK(), passCfg, "live-fail-pass")
	if err != nil {
		t.Fatal(err)
	}
	passRW := httptest.NewRecorder()
	passHandler.ServeHTTP(passRW, reqForIP("203.0.113.11"))
	if passRW.Code != http.StatusOK || passRW.Body.String() != "OK" {
		t.Fatalf("live LAPI 500 passthrough status=%d body=%q", passRW.Code, passRW.Body.String())
	}
	if atomic.LoadInt64(&hits) < 2 {
		t.Fatalf("both failure-action requests must query LAPI, hits=%d", hits)
	}
}

func TestServeHTTP_LiveBanOutranksScopeError(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("scope") == "country" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode([]lapi.Decision{{
			Value: query.Get("ip"), Type: "ban", Duration: "1h", Origin: "CAPI", Scope: "ip",
		}})
	}))
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := cfgLiveAt(parsed.Host)
	cfg.LogLevel = "ERROR"
	cfg.BouncerLapiFailureAction = configuration.FailureActionPassthrough
	cfg.BouncerDecisionScopeHeaders = map[string]string{"country": "CF-IPCountry"}
	handler, err := New(context.Background(), testNextOK(), cfg, "live-ban-scope")
	if err != nil {
		t.Fatal(err)
	}
	req := reqForIP("203.0.113.20")
	req.Header.Set("Cf-Ipcountry", "FR")
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("active ban must not become passthrough, status=%d body=%q", rw.Code, rw.Body.String())
	}
}

func TestServeHTTP_NoneModeQueriesEveryRequest(t *testing.T) {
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
	cfg.LapiMode = configuration.NoneMode
	handler, err := New(context.Background(), testNextOK(), cfg, "none-every")
	if err != nil {
		t.Fatal(err)
	}
	// Yaegi v0.16.1 panics while typing "for range <integer>".
	allowNone := func() {
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, reqForIP("203.0.113.30"))
		if rw.Code != http.StatusOK {
			t.Fatalf("none-mode allow status = %d", rw.Code)
		}
	}
	allowNone()
	allowNone()
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("none mode hits = %d, want 2 (no live memo)", got)
	}

	banSrv := liveLAPI(t, map[string]bool{"203.0.113.31": true}, &hits)
	t.Cleanup(func() { banSrv.Close() })
	banParsed, err := url.Parse(banSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	banCfg := cfgLiveAt(banParsed.Host)
	banCfg.LogLevel = "ERROR"
	banCfg.LapiMode = configuration.NoneMode
	banCfg.LapiKey = "none-ban-key"
	banHandler, err := New(context.Background(), testNextOK(), banCfg, "none-ban")
	if err != nil {
		t.Fatal(err)
	}
	banRW := httptest.NewRecorder()
	banHandler.ServeHTTP(banRW, reqForIP("203.0.113.31"))
	if banRW.Code != http.StatusForbidden {
		t.Fatalf("none-mode ban status = %d", banRW.Code)
	}
}

func TestServeHTTP_RedisUnreachableFailureAction(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	redisAddr := listener.Addr().String()
	if closeErr := listener.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	var hits int64
	srv := liveLAPI(t, map[string]bool{"203.0.113.40": true}, &hits)
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	passCfg := cfgLiveAt(parsed.Host)
	passCfg.LogLevel = "ERROR"
	passCfg.LapiRedisEnabled = true
	passCfg.LapiRedisHost = redisAddr
	passCfg.BouncerLapiRedisFailureAction = configuration.FailureActionPassthrough
	passHandler, err := New(context.Background(), testNextOK(), passCfg, "redis-pass")
	if err != nil {
		t.Fatal(err)
	}
	before := atomic.LoadInt64(&hits)
	passRW := httptest.NewRecorder()
	passHandler.ServeHTTP(passRW, reqForIP("203.0.113.40"))
	if passRW.Code != http.StatusOK {
		t.Fatalf("redis unreachable passthrough status = %d", passRW.Code)
	}
	if atomic.LoadInt64(&hits) != before {
		t.Fatal("redis unreachable must not fall through to LiveLookup")
	}

	blockCfg := cfgLiveAt(parsed.Host)
	blockCfg.LogLevel = "ERROR"
	blockCfg.LapiKey = "redis-block-key"
	blockCfg.LapiRedisEnabled = true
	blockCfg.LapiRedisHost = redisAddr
	blockCfg.BouncerLapiRedisFailureAction = configuration.FailureActionBan
	blockCfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	blockHandler, err := New(context.Background(), testNextOK(), blockCfg, "redis-block")
	if err != nil {
		t.Fatal(err)
	}
	blockRW := httptest.NewRecorder()
	blockHandler.ServeHTTP(blockRW, reqForIP("203.0.113.41"))
	if blockRW.Code != http.StatusForbidden {
		t.Fatalf("redis unreachable block status = %d", blockRW.Code)
	}
	if got := blockRW.Header().Get("X-Remediation"); got != "a=ban,r=cache-fail" {
		t.Fatalf("remediation %q want a=ban,r=cache-fail", got)
	}
}

// startSilentRedis accepts connections and reads them without ever answering, so every
// command runs into the decision cache's 1 s CommandTimeout (redis:timeout).
func startSilentRedis(t *testing.T) string {
	t.Helper()
	return startScriptedRedis(t, "")
}

// startScriptedRedis accepts connections and answers every read with reply. An empty reply never answers.
func startScriptedRedis(t *testing.T, reply string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 4096)
				for {
					if _, readErr := conn.Read(buf); readErr != nil {
						return
					}
					if reply == "" {
						continue
					}
					if _, writeErr := conn.Write([]byte(reply)); writeErr != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return listener.Addr().String()
}

// TestServeHTTP_RedisTimeoutFailureAction is a Redis that does not answer in time: bouncerLapiRedisFailureAction
// decides between passing the LAPI leg and cache-fail, as for an unreachable Redis.
func TestServeHTTP_RedisTimeoutFailureAction(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	redisAddr := startSilentRedis(t)
	var hits int64
	srv := liveLAPI(t, map[string]bool{"203.0.113.42": true, "203.0.113.43": true}, &hits)
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	passCfg := cfgLiveAt(parsed.Host)
	passCfg.LogLevel = "ERROR"
	passCfg.LapiRedisEnabled = true
	passCfg.LapiRedisHost = redisAddr
	passCfg.BouncerLapiRedisFailureAction = configuration.FailureActionPassthrough
	passHandler, err := New(context.Background(), testNextOK(), passCfg, "redis-timeout-pass")
	if err != nil {
		t.Fatal(err)
	}
	before := atomic.LoadInt64(&hits)
	passRW := httptest.NewRecorder()
	passHandler.ServeHTTP(passRW, reqForIP("203.0.113.42"))
	if passRW.Code != http.StatusOK {
		t.Fatalf("redis timeout passthrough status = %d", passRW.Code)
	}
	if atomic.LoadInt64(&hits) != before {
		t.Fatal("redis timeout must not fall through to LiveLookup")
	}

	blockCfg := cfgLiveAt(parsed.Host)
	blockCfg.LogLevel = "ERROR"
	blockCfg.LapiKey = "redis-timeout-block-key"
	blockCfg.LapiRedisEnabled = true
	blockCfg.LapiRedisHost = redisAddr
	blockCfg.BouncerLapiRedisFailureAction = configuration.FailureActionBan
	blockCfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	blockHandler, err := New(context.Background(), testNextOK(), blockCfg, "redis-timeout-block")
	if err != nil {
		t.Fatal(err)
	}
	blockRW := httptest.NewRecorder()
	blockHandler.ServeHTTP(blockRW, reqForIP("203.0.113.43"))
	if blockRW.Code != http.StatusForbidden {
		t.Fatalf("redis timeout block status = %d", blockRW.Code)
	}
	if got := blockRW.Header().Get("X-Remediation"); got != "a=ban,r=cache-fail" {
		t.Fatalf("remediation %q want a=ban,r=cache-fail", got)
	}
}

// TestServeHTTP_RedisErrorReplyFailureAction is a Redis that answers with an error (NOAUTH): every Redis
// failure, auth included, follows bouncerLapiRedisFailureAction.
func TestServeHTTP_RedisErrorReplyFailureAction(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	redisAddr := startScriptedRedis(t, "-NOAUTH Authentication required.\r\n")
	var hits int64
	srv := liveLAPI(t, map[string]bool{"203.0.113.44": true, "203.0.113.45": true}, &hits)
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	passCfg := cfgLiveAt(parsed.Host)
	passCfg.LogLevel = "ERROR"
	passCfg.LapiRedisEnabled = true
	passCfg.LapiRedisHost = redisAddr
	passCfg.BouncerLapiRedisFailureAction = configuration.FailureActionPassthrough
	passHandler, err := New(context.Background(), testNextOK(), passCfg, "redis-noauth-pass")
	if err != nil {
		t.Fatal(err)
	}
	before := atomic.LoadInt64(&hits)
	passRW := httptest.NewRecorder()
	passHandler.ServeHTTP(passRW, reqForIP("203.0.113.44"))
	if passRW.Code != http.StatusOK {
		t.Fatalf("redis NOAUTH passthrough status = %d", passRW.Code)
	}
	if atomic.LoadInt64(&hits) != before {
		t.Fatal("redis NOAUTH must not fall through to LiveLookup")
	}

	captchaCfg := cfgLiveAt(parsed.Host)
	captchaCfg.LogLevel = "ERROR"
	captchaCfg.LapiKey = "redis-noauth-captcha-key"
	captchaCfg.LapiRedisEnabled = true
	captchaCfg.LapiRedisHost = redisAddr
	captchaCfg.BouncerLapiRedisFailureAction = configuration.FailureActionCaptcha
	captchaCfg.CaptchaEnabled = true
	captchaCfg.CaptchaProvider = configuration.CustomProvider
	captchaCfg.CaptchaCustomJsURL = "/captcha.js"
	captchaCfg.CaptchaCustomKey = "dummy-captcha"
	captchaCfg.CaptchaCustomResponse = "dummy-captcha-response"
	captchaCfg.CaptchaCustomValidateURL = "http://127.0.0.1/siteverify"
	captchaCfg.CaptchaSiteKey = "site"
	captchaCfg.CaptchaSecretKey = "secret"
	captchaCfg.CaptchaGateSecret = "gate-secret"
	captchaCfg.CaptchaFilePath = writeTestFile(t, "captcha.html", "CAPTCHA_CHALLENGE_PAGE")
	captchaCfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	called := false
	captchaHandler, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}), captchaCfg, "redis-noauth-captcha")
	if err != nil {
		t.Fatal(err)
	}
	captchaRW := httptest.NewRecorder()
	captchaHandler.ServeHTTP(captchaRW, reqForIP("203.0.113.45"))
	if called {
		t.Fatal("captcha on a Redis NOAUTH must not call next")
	}
	if got := captchaRW.Header().Get("X-Remediation"); got != "a=captcha,r=cache-fail" {
		t.Fatalf("remediation %q want a=captcha,r=cache-fail, body: %s", got, captchaRW.Body.String())
	}
	if !strings.Contains(captchaRW.Body.String(), "CAPTCHA_CHALLENGE_PAGE") {
		t.Fatalf("captcha challenge not served, body: %s", captchaRW.Body.String())
	}
}

// waitStreamUnhealthy waits until the constructor's stream poll has failed and flipped healthy off.
func waitStreamUnhealthy(t *testing.T, handler http.Handler) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		client := testRoute(t, handler).LapiClient()
		if client != nil && client.StreamFetches() >= 1 && !client.StreamHealthy() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("stream poll did not mark the client unhealthy")
}

func TestServeHTTP_StreamPollFailureAction(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("passthrough", func(t *testing.T) {
		called := false
		cfg := cfgStreamAt(parsed.Host, 60)
		cfg.LogLevel = "ERROR"
		cfg.LapiKey = "stream-pass-key"
		cfg.BouncerLapiFailureAction = configuration.FailureActionPassthrough
		handler, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		}), cfg, "stream-fail-pass")
		if err != nil {
			t.Fatal(err)
		}
		waitStreamUnhealthy(t, handler)
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, reqForIP("203.0.113.50"))
		if !called || rw.Code != http.StatusOK || rw.Body.String() != "OK" {
			t.Fatalf("stream 500 passthrough called=%v status=%d body=%q", called, rw.Code, rw.Body.String())
		}
	})

	t.Run("ban", func(t *testing.T) {
		called := false
		cfg := cfgStreamAt(parsed.Host, 60)
		cfg.LogLevel = "ERROR"
		cfg.LapiKey = "stream-ban-key"
		cfg.BouncerLapiFailureAction = configuration.FailureActionBan
		handler, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			called = true
		}), cfg, "stream-fail-ban")
		if err != nil {
			t.Fatal(err)
		}
		waitStreamUnhealthy(t, handler)
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, reqForIP("203.0.113.51"))
		if called || rw.Code != http.StatusForbidden {
			t.Fatalf("stream 500 ban called=%v status=%d", called, rw.Code)
		}
	})
}

func TestServeHTTP_LiveCaptchaFailureAction(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := cfgLiveAt(parsed.Host)
	cfg.LogLevel = "ERROR"
	cfg.LapiKey = "live-captcha-key"
	cfg.BouncerLapiFailureAction = configuration.FailureActionCaptcha
	cfg.CaptchaEnabled = true
	cfg.CaptchaProvider = configuration.CustomProvider
	cfg.CaptchaCustomJsURL = "/captcha.js"
	cfg.CaptchaCustomKey = "dummy-captcha"
	cfg.CaptchaCustomResponse = "dummy-captcha-response"
	cfg.CaptchaCustomValidateURL = "http://127.0.0.1/siteverify"
	cfg.CaptchaSiteKey = "site"
	cfg.CaptchaSecretKey = "secret"
	cfg.CaptchaGateSecret = "gate-secret"
	cfg.CaptchaFilePath = writeTestFile(t, "captcha.html", "CAPTCHA_CHALLENGE_PAGE")
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"

	called := false
	handler, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}), cfg, "live-fail-captcha")
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, reqForIP("203.0.113.60"))
	if called {
		t.Fatal("captcha on live LAPI 500 must not call next")
	}
	if got := rw.Header().Get("X-Remediation"); got != "a=captcha,r=lapi-failure" {
		t.Fatalf("remediation %q want a=captcha,r=lapi-failure, body: %s", got, rw.Body.String())
	}
	if !strings.Contains(rw.Body.String(), "CAPTCHA_CHALLENGE_PAGE") {
		t.Fatalf("captcha challenge not served, body: %s", rw.Body.String())
	}
}
