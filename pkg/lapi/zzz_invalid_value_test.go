package lapi

import (
	"net"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// TestStreamInvalidValueIsSkippedAtTrace proves Ip values that are not addresses and Range values
// that are not CIDRs are neither stored, deleted, nor counted, and each leaves a TRACE record.
func TestStreamInvalidValueIsSkippedAtTrace(t *testing.T) {
	const stem = "handleStreamCache:invalidValue"
	server := testStreamPollsLAPI(t,
		`{"new":[{"id":1,"origin":"crowdsec","type":"ban","scope":"Range","value":"10.0.0.0/8","duration":"1h","scenario":"s"}],"deleted":[]}`,
		`{"new":[`+
			`{"id":2,"origin":"crowdsec","type":"captcha","scope":"Ip","value":"range-index","duration":"1h","scenario":"s"},`+
			`{"id":3,"origin":"crowdsec","type":"ban","scope":"Ip","value":"not-an-address","duration":"1h","scenario":"s"},`+
			`{"id":4,"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.0/24","duration":"1h","scenario":"s"},`+
			`{"id":5,"origin":"crowdsec","type":"ban","scope":"Range","value":"not-a-cidr","duration":"1h","scenario":"s"}`+
			`],"deleted":[`+
			`{"id":6,"origin":"crowdsec","type":"ban","scope":"Ip","value":"range-index","duration":"0s","scenario":"s"}`+
			`]}`,
	)
	log, sink := newTestLogSink(logger.LevelTrace)
	client := newTestStreamPoller(t, server)
	client.log = log
	if newCount, deletedCount, err := client.fetchAndApplyStreamDecisions(); err != nil || newCount != 1 || deletedCount != 0 {
		t.Fatalf("seed poll: new %d deleted %d err %v", newCount, deletedCount, err)
	}
	newCount, deletedCount, err := client.fetchAndApplyStreamDecisions()
	if err != nil {
		t.Fatal(err)
	}
	if newCount != 0 || deletedCount != 0 {
		t.Fatalf("invalid rows counted: new %d deleted %d, want 0 and 0", newCount, deletedCount)
	}
	index, err := client.decisionStore.RangeIndex()
	if err != nil || index != "10.0.0.0/8="+decisionscope.BannedValue+"\ncrowdsec" {
		t.Fatalf("range-index %q err %v", index, err)
	}
	client.decisionStore.HydrateRange()
	kind, _, _, err := client.LookupRemediation("10.1.2.3", net.ParseIP("10.1.2.3"), nil)
	if err != nil || kind != decisionscope.BannedValue {
		t.Fatalf("Range ban after invalid rows: kind %q err %v", kind, err)
	}
	logged := sink.String()
	for _, value := range []string{"range-index", "not-an-address", "192.0.2.0/24", "not-a-cidr"} {
		if !strings.Contains(logged, `"value":"`+value+`"`) {
			t.Fatalf("no %s record for %q:\n%s", stem, value, logged)
		}
	}
	if got := strings.Count(logged, stem); got != 5 {
		t.Fatalf("%s records %d, want 5 (4 New, 1 Deleted):\n%s", stem, got, logged)
	}
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if strings.Contains(line, stem) && !strings.Contains(line, `"level":"DEBUG-4"`) {
			t.Fatalf("%s must be TRACE, got %s", stem, line)
		}
	}
}
