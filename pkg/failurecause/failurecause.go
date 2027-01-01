// Package failurecause names why a check gave no verdict. The names are public: the verdict header carries
// them as l-r, rl-r, as-r, and ms-r (bouncerRemediationHeadersCustomName).
package failurecause

import "strconv"

const (
	// NoInstance means that no loaded middleware shares the instance the router names.
	NoInstance = "no-instance"
	// Down means that the backend did not answer, or not in time.
	Down = "down"
	// BadReply means that the backend answered and the answer could not be read.
	BadReply = "bad-reply"
	// Redis means that Redis did not answer the LAPI cache read or the rate-limit counter.
	Redis = "redis"
	// Stale means that the decision list has no decision for the client and its refreshes fail.
	Stale = "stale"
	// Loading means that no decision list has loaded yet.
	Loading = "loading"
)

// Status is the cause of a backend that answered with an HTTP status that is no verdict: http-<code>.
func Status(code int) string {
	return "http-" + strconv.Itoa(code)
}
