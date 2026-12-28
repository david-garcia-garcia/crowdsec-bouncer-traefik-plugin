// Package failurecause names why a check gave no verdict. The names are public: the verdict header carries
// them as l-r, rl-r, as-r, and ms-r (bouncerRemediationHeadersLegStates).
package failurecause

import "strconv"

const (
	// NoConnection means that no loaded middleware shares the instance the router names.
	NoConnection = "no-connection"
	// Unreachable means that the backend did not answer, or not in time.
	Unreachable = "unreachable"
	// BadResponse means that the backend answered and the answer could not be read.
	BadResponse = "bad-response"
	// RedisFail means that Redis did not answer the LAPI cache read or the rate-limit counter.
	RedisFail = "redis-fail"
	// StreamUnhealthy means that the decision list has no decision for the client and its refreshes fail.
	StreamUnhealthy = "stream-unhealthy"
	// StreamNotLoaded means that no decision list has loaded yet.
	StreamNotLoaded = "stream-not-loaded"
)

// Status is the cause of a backend that answered with an HTTP status that is no verdict: status-<code>.
func Status(code int) string {
	return "status-" + strconv.Itoa(code)
}
