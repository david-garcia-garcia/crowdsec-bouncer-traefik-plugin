package bouncer

import configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"

// msgObserveOnly is the startup WARN of a router that evaluates something without answering it.
const msgObserveOnly = "crowdsec bouncer observe only"

// noteObservedNotReported completes msgObserveOnly on a router with no header name.
const noteObservedNotReported = "bouncerRemediationHeadersCustomName is empty: observed verdicts are not reported anywhere"

// observedSteps says which steps of this router evaluate a request without answering it. A leg the router
// does not use never observes.
type observedSteps struct {
	global    bool // bouncerObserveOnly: the ban and captcha action rules, the unreadable client address, and every leg
	lapi      bool
	rateLimit bool
	appsec    bool
	modsec    bool
}

// newObservedSteps resolves the five observe-only settings against the legs this router uses.
func newObservedSteps(config *configuration.Config, subscriptions Subscriptions) observedSteps {
	if !config.BouncerEnabled {
		return observedSteps{}
	}
	global := config.BouncerObserveOnly
	return observedSteps{
		global:    global,
		lapi:      subscriptions.LAPI && (global || config.BouncerLapiObserveOnly),
		rateLimit: subscriptions.RateLimit && (global || config.BouncerRateLimitObserveOnly),
		appsec:    subscriptions.AppSec && (global || config.BouncerAppsecObserveOnly),
		modsec:    subscriptions.ModSec && (global || config.BouncerModsecObserveOnly),
	}
}

// any reports whether something observes.
func (o observedSteps) any() bool {
	return o.global || o.lapi || o.rateLimit || o.appsec || o.modsec
}

// warnObserveOnly logs one WARN with what this router observes, so nobody leaves it on unnoticed. A setting
// on a leg the router does not use is named apart. It logs nothing when the five settings are off or the
// bouncer is disabled.
func (b *Bouncer) warnObserveOnly(config *configuration.Config, subscriptions Subscriptions) {
	if !config.BouncerEnabled {
		return
	}
	// JSON slog prints a nil []string as null; an empty list stays a list.
	observed := []string{}
	var notInUse []string
	if b.observed.global {
		observed = append(observed, "rules")
	}
	for _, leg := range []struct {
		name               string
		used, set, observe bool
	}{
		{b.lapiLeg.leg, subscriptions.LAPI, config.BouncerLapiObserveOnly, b.observed.lapi},
		{b.rateLimitLeg.leg, subscriptions.RateLimit, config.BouncerRateLimitObserveOnly, b.observed.rateLimit},
		{b.appsecLeg.leg, subscriptions.AppSec, config.BouncerAppsecObserveOnly, b.observed.appsec},
		{b.modsecLeg.leg, subscriptions.ModSec, config.BouncerModsecObserveOnly, b.observed.modsec},
	} {
		if leg.observe {
			observed = append(observed, leg.name)
		}
		if leg.set && !leg.used {
			notInUse = append(notInUse, leg.name)
		}
	}
	if len(observed) == 0 && len(notInUse) == 0 {
		return
	}

	attrs := []any{"observed", observed}
	if len(notInUse) > 0 {
		attrs = append(attrs, "notInUse", notInUse)
	}
	if b.remediationCustomHeader == "" {
		attrs = append(attrs, "note", noteObservedNotReported)
	}
	b.log.Warn(msgObserveOnly, attrs...)
}
