package configuration

import (
	"reflect"
	"strings"
	"testing"

	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// TestNew_BouncerCaptchaGateCookieDomainsDefaultEmpty proves the default list is empty and normalizes to nil.
func TestNew_BouncerCaptchaGateCookieDomainsDefaultEmpty(t *testing.T) {
	cfg := New()
	if len(cfg.BouncerCaptchaGateCookieDomains) != 0 {
		t.Fatalf("New must default BouncerCaptchaGateCookieDomains empty, got %v", cfg.BouncerCaptchaGateCookieDomains)
	}
	domains, err := BouncerCaptchaGateCookieDomainList(cfg)
	if err != nil || domains != nil {
		t.Fatalf("default list = %v, %v; want nil, nil", domains, err)
	}
}

// TestBouncerCaptchaGateCookieDomainList_normalizes covers trim, case, duplicates and order, and that the
// configured slice stays as written.
func TestBouncerCaptchaGateCookieDomainList_normalizes(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
		want    []string
	}{
		{name: "nil", entries: nil, want: nil},
		{name: "empty", entries: []string{}, want: nil},
		{name: "case and spaces", entries: []string{"example.com", " App.Example.ORG "}, want: []string{"app.example.org", "example.com"}},
		{name: "duplicates and order", entries: []string{"Example.ORG", "example.com", "example.com"}, want: []string{"example.com", "example.org"}},
		{name: "punycode", entries: []string{"xn--espaa-rta.example"}, want: []string{"xn--espaa-rta.example"}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := New()
			cfg.BouncerCaptchaGateCookieDomains = testCase.entries
			written := append([]string(nil), testCase.entries...)
			got, err := BouncerCaptchaGateCookieDomainList(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, testCase.want) {
				t.Fatalf("got %#v, want %#v", got, testCase.want)
			}
			if strings.Join(cfg.BouncerCaptchaGateCookieDomains, "|") != strings.Join(written, "|") {
				t.Fatalf("the configured list changed to %v, want %v", cfg.BouncerCaptchaGateCookieDomains, written)
			}
		})
	}
}

// TestValidateParams_BouncerCaptchaGateCookieDomains proves entries that are not bare domains are rejected with an
// error naming the setting, also on a router that uses the captcha of another middleware.
func TestValidateParams_BouncerCaptchaGateCookieDomains(t *testing.T) {
	cases := []struct {
		name       string
		entries    []string
		subscriber bool
		wantErr    bool
	}{
		{name: "omitted", entries: nil},
		{name: "empty", entries: []string{}},
		{name: "valid list", entries: []string{"example.com", " App.Example.ORG "}},
		{name: "empty entry", entries: []string{""}, wantErr: true},
		{name: "blank entry", entries: []string{"  "}, wantErr: true},
		{name: "no dot", entries: []string{"localhost"}, wantErr: true},
		{name: "leading dot", entries: []string{".example.com"}, wantErr: true},
		{name: "trailing dot", entries: []string{"example.com."}, wantErr: true},
		{name: "IPv4", entries: []string{"192.0.2.1"}, wantErr: true},
		{name: "IPv6", entries: []string{"2001:db8::1"}, wantErr: true},
		{name: "scheme", entries: []string{"https://example.com"}, wantErr: true},
		{name: "port", entries: []string{"example.com:443"}, wantErr: true},
		{name: "path", entries: []string{"example.com/app"}, wantErr: true},
		{name: "wildcard", entries: []string{"*.example.com"}, wantErr: true},
		{name: "comma", entries: []string{"example.com,example.org"}, wantErr: true},
		{name: "underscore", entries: []string{"my_app.example.com"}, wantErr: true},
		{name: "non-ASCII", entries: []string{"españa.example"}, wantErr: true},
		{name: "bad entry after a good one", entries: []string{"example.com", "localhost"}, wantErr: true},
		{name: "subscriber, valid", entries: []string{"example.com"}, subscriber: true},
		{name: "subscriber, no dot", entries: []string{"localhost"}, subscriber: true, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := newBuiltinValidateBodyConfig(t, HcaptchaProvider, "")
			cfg.CaptchaEnabled = !testCase.subscriber
			cfg.BouncerCaptchaGateCookieDomains = testCase.entries
			_, err := ValidateParams(cfg, logger.New("INFO"))
			if !testCase.wantErr {
				if err != nil {
					t.Fatalf("got error %v, want none", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "BouncerCaptchaGateCookieDomains") {
				t.Fatalf("error = %v, want one that names BouncerCaptchaGateCookieDomains", err)
			}
		})
	}
}
