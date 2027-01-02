package captcha

import (
	"fmt"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/yaegitest"
)

// TestYaegi_IPGate_solveThenPass solves a captcha in gate mode ip inside the interpreter Traefik uses, and
// proves the IP then passes without a cookie.
func TestYaegi_IPGate_solveThenPass(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	runYaegiIPGateSolve(t, testIPGateConfig(t, redis.Addr()))
	if len(redis.Entries()) != 1 {
		t.Fatalf("want one stored solve, got %v", redis.Entries())
	}
}

// runYaegiIPGateSolve runs an interpreted program that opens the captcha of cfg, solves it from one IP, and
// fails unless that IP passes only after the solve.
func runYaegiIPGateSolve(t *testing.T, cfg *configuration.Config) {
	t.Helper()
	yaegitest.Run(t, yaegitest.GoPath(t), fmt.Sprintf(`package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	captcha %q
	clientrequest %q
	configuration %q
	logger %q
)

func fail(reason string) {
	fmt.Fprintln(os.Stderr, reason)
	os.Exit(1)
}

func main() {
	cfg := configuration.New()
	cfg.CaptchaEnabled = true
	cfg.CaptchaProvider = "custom"
	cfg.CaptchaSiteKey = %q
	cfg.CaptchaSecretKey = "secret"
	cfg.CaptchaFilePath = %q
	cfg.CaptchaCustomJsURL = "/fast.js"
	cfg.CaptchaCustomKey = "dummy"
	cfg.CaptchaCustomResponse = "token"
	cfg.CaptchaCustomValidateURL = %q
	cfg.CaptchaGateMode = "ip"
	cfg.CaptchaRedisHost = %q
	client, err := captcha.Open(context.Background(), cfg, logger.New("ERROR"), "crowdsec", "test")
	if err != nil {
		fail(err.Error())
	}
	visit := clientrequest.New(httptest.NewRequest("GET", "/", nil), "203.0.113.5", nil)
	if client.Check(visit).Passed {
		fail("passed before the solve")
	}
	solve := httptest.NewRequest("POST", "/", strings.NewReader("token=ok"))
	solve.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw := httptest.NewRecorder()
	client.ServeHTTP(rw, clientrequest.New(solve, "203.0.113.5", nil), "", "", "")
	if rw.Code != http.StatusFound {
		fail(fmt.Sprint("solve status ", rw.Code))
	}
	if !client.Check(visit).Passed {
		fail("did not pass after the solve")
	}
}
`, yaegitest.ModulePath+"/pkg/captcha", yaegitest.ModulePath+"/pkg/clientrequest",
		yaegitest.ModulePath+"/pkg/configuration", yaegitest.ModulePath+"/pkg/logger",
		cfg.CaptchaSiteKey, cfg.CaptchaFilePath, cfg.CaptchaCustomValidateURL, cfg.CaptchaRedisHost))
}
