package configuration

import (
	"fmt"
	"strings"
)

// AppsecHeaderPrefix is the CrowdSec AppSec control header namespace. A router with AppSec removes every
// client header in it from each request, and the AppSec request carries only the ones the plugin sets.
const AppsecHeaderPrefix = "X-Crowdsec-Appsec-"

// IsAppsecHeaderName reports whether name is in the AppSec control header namespace, in any casing.
func IsAppsecHeaderName(name string) bool {
	if len(name) < len(AppsecHeaderPrefix) {
		return false
	}
	return strings.EqualFold(name[:len(AppsecHeaderPrefix)], AppsecHeaderPrefix)
}

// routerRunsAppsec reports whether this router bounces against AppSec: it is on and either owns AppSec
// (Prepare fills an empty instance name) or names an instance to subscribe to.
func routerRunsAppsec(config *Config) bool {
	return config.BouncerEnabled && (config.AppsecEnabled || strings.TrimSpace(config.AppsecInstanceName) != "")
}

// validateAppsecHeaderNames rejects, on a router with AppSec, a request-header setting that names a header in
// the AppSec namespace: the router removes those headers before it reads them, so the setting would never match.
func validateAppsecHeaderNames(config *Config) error {
	if !routerRunsAppsec(config) {
		return nil
	}
	// Single-header settings.
	if IsAppsecHeaderName(config.BouncerTraceHeadersCustomName) {
		return appsecHeaderNameError("BouncerTraceHeadersCustomName", config.BouncerTraceHeadersCustomName)
	}
	if IsAppsecHeaderName(config.BouncerForwardedHeadersCustomName) {
		return appsecHeaderNameError("BouncerForwardedHeadersCustomName", config.BouncerForwardedHeadersCustomName)
	}
	// Decision-scope headers, one per scope.
	for scope, headerName := range config.BouncerDecisionScopeHeaders {
		if IsAppsecHeaderName(strings.TrimSpace(headerName)) {
			return appsecHeaderNameError(fmt.Sprintf("BouncerDecisionScopeHeaders: header for %q", strings.TrimSpace(scope)), strings.TrimSpace(headerName))
		}
	}
	// Action-rule header predicates, by rule index.
	for index, rule := range config.BouncerActionRules {
		for headerName := range rule.Headers {
			if IsAppsecHeaderName(strings.TrimSpace(headerName)) {
				return appsecHeaderNameError(fmt.Sprintf("BouncerActionRules: rule %d: headers", index), strings.TrimSpace(headerName))
			}
		}
	}
	return nil
}

// appsecHeaderNameError is the startup error for a setting that names a header in the AppSec namespace.
func appsecHeaderNameError(setting, headerName string) error {
	return fmt.Errorf("%s: %q is in the %s namespace, which a router with AppSec removes from every request", setting, headerName, AppsecHeaderPrefix)
}
