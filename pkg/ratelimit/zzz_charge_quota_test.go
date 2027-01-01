package ratelimit

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

// scriptedTestCounter is a Counter that answers every Take on a bucket with the Status scripted under the
// bucket's name. A bucket without a scripted Status returns an error.
type scriptedTestCounter map[string]Status

// Take returns the Status scripted for limit.Bucket.
func (counter scriptedTestCounter) Take(_ context.Context, _ string, limit Limit) (Status, error) {
	status, scripted := counter[limit.Bucket]
	if !scripted {
		return Status{}, errors.New("redis: unreachable")
	}
	return status, nil
}

// quotaTestStatus is a Status with remaining of limit requests left, allowed or over the limit. Period and
// Reset follow limit, so two buckets with different limits never share a value.
func quotaTestStatus(allowed bool, limit, remaining int64) Status {
	return Status{
		Allowed:    allowed,
		Limit:      limit,
		Period:     time.Duration(limit) * time.Minute,
		Remaining:  remaining,
		Reset:      time.Duration(limit) * time.Second,
		RetryAfter: 7 * time.Second,
	}
}

// quotaTestBucket is a per-ip bucket name with action.
func quotaTestBucket(name, action string) BucketRule {
	return BucketRule{Name: name, Action: action, Requests: 5, Window: "1m", Key: []KeyPart{{From: KeyFromIP}}}
}

// TestCharge_oneBucketSuppliesTheQuota proves which bucket supplies all four quota values: the one that
// answers, else the counted ratelimit or captcha bucket with the fewest requests left, first in list order
// on a tie; never a log bucket, a skipped bucket, or a walk that ended in a counter error.
func TestCharge_oneBucketSuppliesTheQuota(t *testing.T) {
	headerKeyedBucket := quotaTestBucket("skipped", ActionRateLimit)
	headerKeyedBucket.Key = []KeyPart{{From: KeyFromHeader, Name: "X-Api-Key"}}
	for _, tc := range []struct {
		name        string
		buckets     []BucketRule
		counter     scriptedTestCounter
		gateCleared bool
		wantLimit   int64
		wantRemains int64
		wantErr     bool
	}{
		{
			name:    "fewest requests left, not the lowest share of the limit",
			buckets: []BucketRule{quotaTestBucket("per-hour", ActionRateLimit), quotaTestBucket("per-second", ActionRateLimit)},
			counter: scriptedTestCounter{"per-hour": quotaTestStatus(true, 1000, 5), "per-second": quotaTestStatus(true, 5, 3)}, wantLimit: 5, wantRemains: 3,
		},
		{
			name:    "fewest requests left in the first bucket",
			buckets: []BucketRule{quotaTestBucket("per-second", ActionRateLimit), quotaTestBucket("per-hour", ActionRateLimit)},
			counter: scriptedTestCounter{"per-hour": quotaTestStatus(true, 1000, 5), "per-second": quotaTestStatus(true, 5, 3)}, wantLimit: 5, wantRemains: 3,
		},
		{
			name:    "tie goes to the first bucket",
			buckets: []BucketRule{quotaTestBucket("first", ActionCaptcha), quotaTestBucket("second", ActionRateLimit)},
			counter: scriptedTestCounter{"first": quotaTestStatus(true, 10, 2), "second": quotaTestStatus(true, 20, 2)}, wantLimit: 10, wantRemains: 2,
		},
		{
			name:    "answering ratelimit bucket after a counted bucket with 0 left",
			buckets: []BucketRule{quotaTestBucket("counted", ActionRateLimit), quotaTestBucket("answers", ActionRateLimit)},
			counter: scriptedTestCounter{"counted": quotaTestStatus(true, 10, 0), "answers": quotaTestStatus(false, 20, 0)}, wantLimit: 20,
		},
		{
			name:    "answering ratelimit bucket after a kept captcha bucket",
			buckets: []BucketRule{quotaTestBucket("soft", ActionCaptcha), quotaTestBucket("hard", ActionRateLimit)},
			counter: scriptedTestCounter{"soft": quotaTestStatus(false, 10, 0), "hard": quotaTestStatus(false, 20, 0)}, wantLimit: 20,
		},
		{
			name:    "kept captcha bucket after a counted bucket with 0 left",
			buckets: []BucketRule{quotaTestBucket("counted", ActionRateLimit), quotaTestBucket("soft", ActionCaptcha)},
			counter: scriptedTestCounter{"counted": quotaTestStatus(true, 20, 0), "soft": quotaTestStatus(false, 10, 0)}, wantLimit: 10,
		},
		{
			name:    "kept captcha bucket before later buckets",
			buckets: []BucketRule{quotaTestBucket("soft", ActionCaptcha), quotaTestBucket("softer", ActionCaptcha), quotaTestBucket("hard", ActionRateLimit)},
			counter: scriptedTestCounter{"soft": quotaTestStatus(false, 10, 0), "softer": quotaTestStatus(false, 20, 0), "hard": quotaTestStatus(true, 30, 0)}, wantLimit: 10,
		},
		{
			name:    "log bucket never supplies",
			buckets: []BucketRule{quotaTestBucket("dry-run", ActionLog), quotaTestBucket("per-ip", ActionRateLimit), quotaTestBucket("dry-run-over", ActionLog)},
			counter: scriptedTestCounter{"dry-run": quotaTestStatus(true, 10, 0), "per-ip": quotaTestStatus(true, 20, 9), "dry-run-over": quotaTestStatus(false, 30, 0)}, wantLimit: 20, wantRemains: 9,
		},
		{
			name:    "only log buckets",
			buckets: []BucketRule{quotaTestBucket("dry-run", ActionLog)},
			counter: scriptedTestCounter{"dry-run": quotaTestStatus(true, 10, 4)},
		},
		{
			name:    "bucket skipped for a missing key value",
			buckets: []BucketRule{headerKeyedBucket, quotaTestBucket("per-ip", ActionRateLimit)},
			counter: scriptedTestCounter{"skipped": quotaTestStatus(true, 10, 1), "per-ip": quotaTestStatus(true, 20, 9)}, wantLimit: 20, wantRemains: 9,
		},
		{
			name:        "captcha bucket skipped for a cleared gate",
			buckets:     []BucketRule{quotaTestBucket("soft", ActionCaptcha), quotaTestBucket("hard", ActionRateLimit)},
			counter:     scriptedTestCounter{"soft": quotaTestStatus(true, 10, 1), "hard": quotaTestStatus(true, 20, 9)},
			gateCleared: true, wantLimit: 20, wantRemains: 9,
		},
		{
			name:    "counter error after a counted bucket",
			buckets: []BucketRule{quotaTestBucket("counted", ActionRateLimit), quotaTestBucket("fails", ActionRateLimit)},
			counter: scriptedTestCounter{"counted": quotaTestStatus(true, 10, 4)}, wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict := chargeTestWithGate(mustNewTestBucketSet(t, tc.buckets), tc.counter, http.MethodGet, "/", "198.51.100.90", tc.gateCleared)
			if (verdict.Err != nil) != tc.wantErr {
				t.Fatalf("err=%v want error %v", verdict.Err, tc.wantErr)
			}
			want := Quota{Limit: tc.wantLimit, Period: time.Duration(tc.wantLimit) * time.Minute, Remaining: tc.wantRemains, Reset: time.Duration(tc.wantLimit) * time.Second}
			if verdict.Quota != want {
				t.Fatalf("quota=%+v want %+v", verdict.Quota, want)
			}
		})
	}
}

// TestCharge_quotaRoundsPeriodAndResetUp proves Period and Reset are whole seconds, rounded up, on an
// allowed hit and on a hit the bucket answers.
func TestCharge_quotaRoundsPeriodAndResetUp(t *testing.T) {
	for _, tc := range []struct{ unrounded, want time.Duration }{
		{7*time.Second + 300*time.Millisecond, 8 * time.Second},
		{time.Microsecond, time.Second},
		{15 * time.Second, 15 * time.Second},
	} {
		for _, allowed := range []bool{true, false} {
			set := mustNewTestBucketSet(t, []BucketRule{quotaTestBucket("per-ip", ActionRateLimit)})
			counter := scriptedTestCounter{"per-ip": {Allowed: allowed, Limit: 5, Period: tc.unrounded, Reset: tc.unrounded}}
			verdict := chargeTest(set, counter, http.MethodGet, "/", "198.51.100.91")
			if verdict.Quota.Period != tc.want || verdict.Quota.Reset != tc.want {
				t.Fatalf("unrounded %s allowed=%v: Period=%s Reset=%s want %s", tc.unrounded, allowed, verdict.Quota.Period, verdict.Quota.Reset, tc.want)
			}
		}
	}
}

// TestCharge_withoutQuotaLeavesItEmpty proves a caller that does not ask for the quota gets none, allowed or denied.
func TestCharge_withoutQuotaLeavesItEmpty(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		set := mustNewTestBucketSet(t, []BucketRule{quotaTestBucket("per-ip", ActionRateLimit)})
		request := clientrequest.New(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), "198.51.100.92", net.ParseIP("198.51.100.92"))
		verdict := set.Charge(context.Background(), scriptedTestCounter{"per-ip": quotaTestStatus(allowed, 5, 0)}, "edge", request, false, false)
		if verdict.Quota != (Quota{}) || (verdict.RateLimit.Name == "") != allowed {
			t.Fatalf("allowed=%v: verdict=%+v, want no quota", allowed, verdict)
		}
	}
}

// assertQuotaTestStatus fails unless status holds limit, remaining, and period, and a Reset above 0 and at most maxReset.
func assertQuotaTestStatus(t *testing.T, step string, status Status, limit, remaining int64, period, maxReset time.Duration) {
	t.Helper()
	if status.Limit != limit || status.Remaining != remaining || status.Period.Round(time.Millisecond) != period {
		t.Fatalf("%s: status=%+v, want limit %d remaining %d period %s", step, status, limit, remaining, period)
	}
	if status.Reset <= 0 || status.Reset > maxReset {
		t.Fatalf("%s: reset=%s, want above 0 and at most %s", step, status.Reset, maxReset)
	}
}
