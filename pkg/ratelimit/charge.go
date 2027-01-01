package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

// ExceededBucket is a log bucket that was over its limit for one request.
type ExceededBucket struct {
	Name     string
	Requests int64
	Window   time.Duration
}

// AnsweringBucket is a bucket over its limit that answers the request, and the counter's RetryAfter for
// that hit rounded up to whole seconds (at least 1s): when one more request from the same key is admitted
// if the client sends nothing else meanwhile. An empty Name means no such bucket.
type AnsweringBucket struct {
	Name       string
	RetryAfter time.Duration
}

// Quota is what one counted bucket has left for the request's key after this request (see Status), with
// Period and Reset rounded up to whole seconds. Limit 0 means no bucket supplied it.
type Quota struct {
	Limit     int64
	Period    time.Duration
	Remaining int64
	Reset     time.Duration
}

// Verdict is what charging one request decided. The caller reads Err first, then RateLimit, then Captcha:
// Err is the first counter error, the walk stopped there and the failure action applies even when a
// captcha bucket was kept; RateLimit is the ratelimit bucket that stopped the walk; Captcha is the first
// captcha bucket over its limit, which answers only when no ratelimit bucket did.
// Exceeded lists the log buckets over their limit, in list order, whatever else the verdict holds.
// Quota is that of the bucket that answers, or of the counted ratelimit or captcha bucket with the fewest
// requests left (the first in list order on a tie) when none does. It is empty beside Err, when only
// log buckets counted the request, and when Charge was not asked for it.
type Verdict struct {
	Captcha   AnsweringBucket
	Err       error
	Exceeded  []ExceededBucket
	Quota     Quota
	RateLimit AnsweringBucket
}

// Charge walks the buckets that match req in list order and counts one hit on each bucket whose
// key has a value. A ratelimit bucket over its limit stops the walk; the first captcha bucket over its
// limit is kept and the walk goes on; a log bucket over its limit is recorded and the walk goes on; a
// matching final bucket stops the walk after it; the first counter error stops the walk and is returned.
// skipCaptchaBuckets (the caller's client solved its captcha) skips every captcha bucket: it is not
// charged, cannot answer, and its final does not apply, as for a bucket whose key has no value.
// withQuota fills Verdict.Quota; without it the walk does no quota work.
// The ip key part reads req.IPAddr(), the address GetRemoteIP resolved. A nil set or counter charges nothing.
func (set *BucketSet) Charge(ctx context.Context, counter Counter, middlewareName string, req clientrequest.Request, skipCaptchaBuckets, withQuota bool) Verdict {
	var verdict Verdict
	if set == nil || counter == nil {
		return verdict
	}
	source := newKeySource(req)
	for _, i := range set.predicates.Matching(req) {
		bucket := &set.buckets[i]
		// A solved client is not counted by captcha buckets.
		if skipCaptchaBuckets && bucket.action == ActionCaptcha {
			continue
		}
		// A part without a value skips this bucket, its final included.
		key, found := bucket.counterKey(middlewareName, source)
		if !found {
			continue
		}
		// Count, then compare. The sliding window counts an answered hit too, so a client that keeps
		// sending stays limited; the token bucket takes no token for it.
		status, err := counter.Take(ctx, key, bucket.limit())
		if err != nil {
			verdict.Err = fmt.Errorf("bucket %s: %w", bucket.name, err)
			verdict.Quota = Quota{}
			return verdict
		}
		if withQuota && verdict.takesQuotaFrom(bucket.action, status) {
			verdict.Quota = quotaOf(status)
		}
		// Over the limit: ratelimit answers at once, the first captcha is kept, log is recorded.
		if !status.Allowed {
			switch bucket.action {
			case ActionRateLimit:
				verdict.RateLimit = AnsweringBucket{Name: bucket.name, RetryAfter: wholeSecondsAtLeastOne(status.RetryAfter)}
				return verdict
			case ActionCaptcha:
				if verdict.Captcha.Name == "" {
					verdict.Captcha = AnsweringBucket{Name: bucket.name, RetryAfter: wholeSecondsAtLeastOne(status.RetryAfter)}
				}
			case ActionLog:
				verdict.Exceeded = append(verdict.Exceeded, ExceededBucket{Name: bucket.name, Requests: bucket.requests, Window: bucket.window})
			}
		}
		if bucket.final {
			return verdict
		}
	}
	return verdict
}

// takesQuotaFrom reports whether the bucket with action that just returned status supplies the quota instead of
// the bucket that supplied it so far: over the limit, a ratelimit bucket and the first captcha bucket, which
// answer; within the limit, a bucket with fewer requests left. A log bucket never does. Call it before
// status is folded into the verdict.
func (verdict *Verdict) takesQuotaFrom(action string, status Status) bool {
	if action == ActionLog {
		return false
	}
	if !status.Allowed {
		return action == ActionRateLimit || verdict.Captcha.Name == ""
	}
	// A kept captcha bucket has 0 left, so no later bucket within its limit replaces it.
	return verdict.Quota.Limit == 0 || status.Remaining < verdict.Quota.Remaining
}

// wholeSecondsAtLeastOne rounds retryAfter up to whole seconds, at least 1s: Retry-After is whole seconds, and
// rounding down would send the client back before the counter admits it.
func wholeSecondsAtLeastOne(retryAfter time.Duration) time.Duration {
	if retryAfter <= time.Second {
		return time.Second
	}
	return wholeSecondsRoundedUp(retryAfter)
}

// wholeSecondsRoundedUp rounds duration up to whole seconds.
func wholeSecondsRoundedUp(duration time.Duration) time.Duration {
	return (duration + time.Second - 1).Truncate(time.Second)
}

// quotaOf is the Quota of the bucket that returned status. Period and Reset are rounded up: rounding down
// would announce a reset that has not happened yet.
func quotaOf(status Status) Quota {
	return Quota{
		Limit:     status.Limit,
		Period:    wholeSecondsRoundedUp(status.Period),
		Remaining: status.Remaining,
		Reset:     wholeSecondsRoundedUp(status.Reset),
	}
}
