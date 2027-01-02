package crowdsec_bouncer_traefik_plugin

import "strings"

// testVerdict is the part of a verdict header value that says what was done, for tests whose subject is not the
// state of the legs: the a, r, o, b, and m members, joined as in the header.
func testVerdict(value string) string {
	var kept []string
	for _, member := range strings.Split(value, ",") {
		switch key, _, _ := strings.Cut(member, "="); key {
		case "a", "r", "o", "b", "m":
			kept = append(kept, member)
		}
	}
	return strings.Join(kept, ",")
}
