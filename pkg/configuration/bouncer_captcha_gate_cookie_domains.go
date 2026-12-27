package configuration

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
)

// BouncerCaptchaGateCookieDomainList is bouncerCaptchaGateCookieDomains trimmed, in lower case, without duplicates and
// sorted. It is nil when the setting is empty, and an error names the first entry that is not a bare domain.
func BouncerCaptchaGateCookieDomainList(config *Config) ([]string, error) {
	var domains []string
	seen := make(map[string]struct{}, len(config.BouncerCaptchaGateCookieDomains))
	for _, entry := range config.BouncerCaptchaGateCookieDomains {
		domain := strings.ToLower(strings.TrimSpace(entry))
		if err := validateGateCookieDomain(domain); err != nil {
			return nil, fmt.Errorf("BouncerCaptchaGateCookieDomains: %q %w", entry, err)
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains, nil
}

// validateGateCookieDomain rejects a normalized entry that is not a bare domain with at least one dot.
func validateGateCookieDomain(domain string) error {
	// Checked here because Valid lets a blank, dotless, dot-edged or IPv4 domain through.
	// A leading dot would work in a browser; it is rejected so that a domain has one spelling.
	if domain == "" {
		return errors.New("is empty")
	}
	if net.ParseIP(domain) != nil {
		return errors.New("is an IP address, not a domain")
	}
	if !strings.Contains(domain, ".") {
		return errors.New("has no dot")
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return errors.New("starts or ends with a dot")
	}
	// The same check http.SetCookie applies: it silently drops a Domain that fails it.
	//nolint:gosec // never sent: it only carries the domain to Valid
	cookie := http.Cookie{Name: "gate", Domain: domain}
	if err := cookie.Valid(); err != nil {
		return errors.New("must be a bare domain such as example.com, without scheme, port, path or wildcard")
	}
	return nil
}
