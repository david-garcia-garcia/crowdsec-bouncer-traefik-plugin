package captcha

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// Test_Check_anyPresentedGateCookiePasses proves Check accepts the first valid gate cookie in request
// order among the first 10, and that cookies with another name do not use up that limit.
func Test_Check_anyPresentedGateCookiePasses(t *testing.T) {
	const clientIP = "10.0.0.2"
	secret := []byte("check")
	client := &Client{
		Valid:              true,
		gateSecret:         secret,
		gateBindIP:         true,
		gracePeriodSeconds: 3600,
		log:                slog.Default(),
	}
	valid := mintGateValue(secret, true, clientIP, time.Now())
	// An older solve from another address: well formed and signed, but not for this client.
	stale := mintGateValue(secret, true, "10.0.0.9", time.Now())

	cases := []struct {
		name         string
		otherCookies int
		staleCookies int
		validCookies int
		want         bool
	}{
		{name: "no cookie", want: false},
		{name: "invalid first, valid second", staleCookies: 1, validCookies: 1, want: true},
		{name: "all invalid", staleCookies: 3, want: false},
		{name: "tenth cookie is still checked", staleCookies: 9, validCookies: 1, want: true},
		{name: "eleventh cookie is not checked", staleCookies: 10, validCookies: 1, want: false},
		{name: "other cookies do not count", otherCookies: 20, validCookies: 1, want: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for index := range testCase.otherCookies {
				req.AddCookie(&http.Cookie{Name: "other" + strconv.Itoa(index), Value: valid})
			}
			for range testCase.staleCookies {
				req.AddCookie(&http.Cookie{Name: gateCookieName, Value: stale})
			}
			for range testCase.validCookies {
				req.AddCookie(&http.Cookie{Name: gateCookieName, Value: valid})
			}
			if got := client.Check(testCaptchaRequest(req, clientIP)); got != testCase.want {
				t.Fatalf("Check = %v, want %v", got, testCase.want)
			}
		})
	}
}
