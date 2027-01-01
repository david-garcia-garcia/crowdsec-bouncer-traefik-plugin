package bouncer

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	captcha "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/failurecause"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

const (
	// msgRateLimitExceeded is the INFO line for a log bucket over its limit.
	msgRateLimitExceeded = "crowdsec bouncer rate limit exceeded"
	// msgRateLimitCaptchaUnavailable is the ERROR line for a rate-limit captcha answer (a captcha bucket or
	// the failure action captcha) that this router can only give without a captcha.
	msgRateLimitCaptchaUnavailable = "crowdsec bouncer rate limit captcha unavailable"
	// msgRateLimitCaptchaDowngrade is the DEBUG line of each request whose rate-limit captcha answer was downgraded.
	msgRateLimitCaptchaDowngrade = "rateLimitCaptchaDowngrade"
	// The quota headers of a counted request, sent when the owner's policy says so (writeQuotaHeaders).
	// X-RateLimit-* in Go's canonical spelling, which is the one HTTP/1.1 clients receive.
	headerQuotaLimit     = "X-Ratelimit-Limit"
	headerQuotaPeriod    = "X-Ratelimit-Period"
	headerQuotaRemaining = "X-Ratelimit-Remaining"
	headerQuotaReset     = "X-Ratelimit-Reset"
	// rateLimitCaptchaUnusableInterval is how often the ERROR for a subscribed but unusable captcha may repeat.
	rateLimitCaptchaUnusableInterval = 5 * time.Second
)

// serveRateLimit charges req to the buckets of the rate-limit client this route subscribes to, under this
// route's own name, and answers with that client's policy. True means the response was written: a
// ratelimit bucket over its limit, a captcha bucket over its limit, the failure action when the counter
// could not answer, or the backoff action while the owner's Redis gate backs off; HTTP 499 when the client
// left before the counter answered; or this router's captcha gate answering a challenge-form POST
// (isRateLimitChallengeFormAnswer).
// False means the request continues to the AppSec step: no subscription or an unpublished owner, a
// bypassRateLimit rule, a widget asset of this router's captcha page, no bucket that answers, a failure or
// backoff action passthrough, or a captcha answer that a cleared gate or a bypassCaptcha rule let through.
func (b *Bouncer) serveRateLimit(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if b.rateLimitLeg.skips(states, match.SkipRateLimit) {
		return false
	}
	rateLimitClient := b.loadedRateLimit()
	if rateLimitClient == nil {
		// No owner behind the instance this route names.
		states.setFailure(&b.rateLimitLeg, failurecause.NoInstance)
		return false
	}
	// The captcha page's own requests are not charged: widget assets continue, and a challenge-form POST
	// that this router's captcha gate answers for the rate limit goes to that gate. Any other marker POST
	// is charged below like any other request.
	captchaClient := b.usableCaptcha()
	if captchaClient != nil && captchaClient.IsCustomResourceRequest(req.Request) {
		logger.Trace(b.log, "serveRateLimit", "ip", req.IPAddrString(), "captchaPage", true)
		states.set(&b.rateLimitLeg, legStateBypass)
		return false
	}
	if b.isRateLimitChallengeFormAnswer(req, match, captchaClient, rateLimitClient) {
		logger.Trace(b.log, "serveRateLimit", "ip", req.IPAddrString(), "captchaForm", true)
		states.set(&b.rateLimitLeg, legStateBypass)
		return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonRateLimit, headerReasonRateLimit, lapi.OriginPluginRateLimitChallengeForm)
	}
	buckets := rateLimitClient.Buckets()
	policy := rateLimitClient.Policy()
	// A client holding this router's valid gate cookie is not counted by captcha buckets. A solve remembered by
	// IP is in Redis: it is read only when a captcha bucket answers, not on every request.
	gateCleared := captchaClient != nil && buckets.HasCaptchaBucket() && captchaClient.CheckCookie(req)

	// One budget for every bucket and every Redis command of this request.
	ctx, cancel := context.WithTimeout(req.Context(), ratelimit.StepBudget)
	defer cancel()
	verdict := buckets.Charge(ctx, rateLimitClient, b.name, req, gateCleared, policy.QuotaHeaders)

	// Log buckets over their limit: the dry run exists to be read.
	for _, exceeded := range verdict.Exceeded {
		b.log.Info(msgRateLimitExceeded, "ip", req.IPAddrString(), "bucket", exceeded.Name,
			"requests", exceeded.Requests, "window", exceeded.Window.String())
	}

	// A client that left is not a counter failure: no failure action, no drop, and nobody reads an answer from next.
	if verdict.Err != nil && wafhop.IsInboundCanceled(req.Request, verdict.Err) {
		b.handleClientDisconnectedServeHTTP(rw, req, states, "ratelimit")
		return true
	}

	// Answer by precedence: the counter error (a gate skip first), then a ratelimit bucket, then a captcha bucket.
	if errors.Is(verdict.Err, ratelimit.ErrGateSkip) {
		logger.Trace(b.log, "serveRateLimit", "ip", req.IPAddrString(), "gateSkip", true)
		states.set(&b.rateLimitLeg, legStateBackoff)
		return b.applyRateLimitAction(rw, req, states, match, policy.BackOffAction, headerReasonRateLimitBackoff, captchaClient)
	}
	if verdict.Err != nil {
		b.log.Debug("serveRateLimit", "ip", req.IPAddrString(), "error", verdict.Err)
		states.setFailure(&b.rateLimitLeg, failurecause.Redis)
		return b.applyRateLimitAction(rw, req, states, match, policy.FailureAction, headerReasonRateLimitFailure, captchaClient)
	}
	// Set before any answer, so whatever answers the counted request (this step, a later leg, the backend) sends them.
	// Charge fills the quota only when the owner's policy sends the headers.
	if verdict.Quota.Limit > 0 {
		writeQuotaHeaders(rw.Header(), verdict.Quota)
	}
	if verdict.RateLimit.Name != "" {
		logger.Trace(b.log, "serveRateLimit", "ip", req.IPAddrString(), "bucket", verdict.RateLimit.Name)
		states.set(&b.rateLimitLeg, legStateBlock)
		b.answerRateLimit(rw, req, states, match, verdict.RateLimit, policy)
		return true
	}
	if verdict.Captcha.Name != "" {
		logger.Trace(b.log, "serveRateLimit", "ip", req.IPAddrString(), "captchaBucket", verdict.Captcha.Name)
		states.set(&b.rateLimitLeg, legStateBlock)
		return b.answerCaptchaBucket(rw, req, states, match, verdict.Captcha, policy, captchaClient)
	}
	states.set(&b.rateLimitLeg, legStateOK)
	return false
}

// writeQuotaHeaders sets the four quota headers on header: requests, and whole seconds for Period and Reset.
func writeQuotaHeaders(header http.Header, quota ratelimit.Quota) {
	header.Set(headerQuotaLimit, strconv.FormatInt(quota.Limit, 10))
	header.Set(headerQuotaRemaining, strconv.FormatInt(quota.Remaining, 10))
	header.Set(headerQuotaPeriod, strconv.FormatInt(int64(quota.Period/time.Second), 10))
	header.Set(headerQuotaReset, strconv.FormatInt(int64(quota.Reset/time.Second), 10))
}

// isRateLimitChallengeFormAnswer reports whether req is a challenge-form POST that this router's captcha
// gate answers for the rate-limit step, so no bucket charges it: captchaClient (the usable captcha) is set,
// rateLimitClient's policy can answer with a captcha (a captcha bucket or failure action captcha), no
// bypassCaptcha rule matched, and the body carries the marker. The gate then validates the POST as AppSec
// does for a form it let through: the solved redirect, or the challenge page again
// with header a=captcha,r=ratelimit and drop origin plugin:ratelimit (no bucket answered).
// The body is read for the marker only after the other checks pass.
func (b *Bouncer) isRateLimitChallengeFormAnswer(req clientrequest.Request, match httprule.ActionMatch, captchaClient *captcha.Client, rateLimitClient *ratelimit.Client) bool {
	if captchaClient == nil || !rateLimitAnswersWithCaptcha(rateLimitClient) || match.BypassCaptchaName != "" {
		return false
	}
	return captchaClient.HasChallengeMarker(req.Request)
}

// answerRateLimit is the ratelimit answer for bucket: the ban page with the owner's status code,
// Retry-After when its policy says so, and header a=ban,r=ratelimit,b=<bucket>. When a captcha action rule also
// matched, it warns that the rule lost.
func (b *Bouncer) answerRateLimit(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, bucket ratelimit.AnsweringBucket, policy ratelimit.Policy) {
	b.warnCaptchaSuperseded(req, match)
	if policy.ResponseHeaders {
		rw.Header().Set("Retry-After", strconv.FormatInt(int64(bucket.RetryAfter/time.Second), 10))
	}
	b.handleBanStatusServeHTTP(rw, req, states, configuration.ReasonRateLimit, headerReasonRateLimit,
		lapi.OriginPluginRateLimit(bucket.Name), policy.StatusCode)
}

// answerCaptchaBucket answers for a captcha bucket over its limit with this router's challenge page
// (header a=captcha,r=ratelimit,b=<bucket>). It gives the ratelimit answer instead when a bypassCaptcha rule
// matched, so the limit does not become unlimited, or when captchaClient is nil (no usable captcha).
// False means the captcha gate did not write, and the request continues.
func (b *Bouncer) answerCaptchaBucket(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, bucket ratelimit.AnsweringBucket, policy ratelimit.Policy, captchaClient *captcha.Client) bool {
	origin := lapi.OriginPluginRateLimit(bucket.Name)
	if b.bypassesCaptcha(req, match) {
		b.answerRateLimit(rw, req, states, match, bucket, policy)
		return true
	}
	if captchaClient == nil {
		b.logRateLimitCaptchaDowngrade(req, origin)
		b.answerRateLimit(rw, req, states, match, bucket, policy)
		return true
	}
	return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonRateLimit, headerReasonRateLimit, origin)
}

// applyRateLimitAction applies the owner's action on this router when the counter gave no verdict: the
// failure action for a counter error (headerReason ratelimit-failure), or the backoff action while the
// owner's Redis gate backs off (ratelimit-backoff). Both count under the origin plugin:ratelimit_failure.
// captchaClient is this router's usable captcha, or nil.
// False means the response was not written, and the request continues to the AppSec step.
func (b *Bouncer) applyRateLimitAction(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, action, headerReason string, captchaClient *captcha.Client) bool {
	switch action {
	case configuration.FailureActionPassthrough:
		return false
	case configuration.FailureActionCaptcha:
		return b.captchaRateLimitAction(rw, req, states, match, headerReason, captchaClient)
	default:
		b.banWarnCaptchaRule(rw, req, states, match, configuration.ReasonRateLimit, headerReason, lapi.OriginPluginRateLimitFailure)
		return true
	}
}

// captchaRateLimitAction serves the captcha gate for the rate-limit failure or backoff action, with
// headerReason. Without a usable captcha (captchaClient nil) it logs the downgrade like a captcha bucket
// does and writes the ban page with a=ban,r=captcha-downgrade.
// False means a cleared gate or a bypassCaptcha rule, and the caller continues.
func (b *Bouncer) captchaRateLimitAction(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, headerReason string, captchaClient *captcha.Client) bool {
	if b.bypassesCaptcha(req, match) {
		return false
	}
	if captchaClient == nil {
		b.logRateLimitCaptchaDowngrade(req, lapi.OriginPluginRateLimitFailure)
		b.handleBanServeHTTP(rw, req, states, configuration.ReasonRateLimit, headerReasonCaptchaDowngrade, lapi.OriginPluginRateLimitFailure)
		return true
	}
	return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonRateLimit, headerReason, lapi.OriginPluginRateLimitFailure)
}

// logRateLimitCaptchaDowngrade logs a rate-limit captcha answer this router gives without a captcha:
// DEBUG on every such request, plus an ERROR at most every 5s when the router subscribes to a captcha
// that is unpublished or not valid. A router without a captcha subscription logged its ERROR once, when
// the rate-limit client bound (logRateLimitCaptchaUnsubscribed). It never warns msgCaptchaUnsubscribed.
func (b *Bouncer) logRateLimitCaptchaDowngrade(req clientrequest.Request, origin string) {
	reason := "unsubscribed"
	if b.captchaLeg.subscribed {
		reason = "unusable"
		logger.Debounced(b.log, slog.LevelError, rateLimitCaptchaUnusableInterval, msgRateLimitCaptchaUnavailable,
			"reason", reason, "instanceName", b.rateLimitLeg.instanceName,
			"captchaInstanceName", b.captchaLeg.instanceName)
	}
	b.log.Debug(msgRateLimitCaptchaDowngrade, "ip", req.IPAddrString(), "origin", origin, "reason", reason)
}
