package captcha

// Verifier classifies a posted solver token with the provider.
type Verifier interface {
	// Pass reports whether the provider accepted token for remoteIP, and why not when it did not.
	// remoteIP is the address already chosen for this request; empty omits it
	// on siteverify and reCAPTCHA Enterprise, and is a local reject on eucaptcha.
	// userAgent is r.UserAgent() on the challenge request; siteverify and
	// reCAPTCHA Enterprise ignore it.
	// On error the Verdict still carries a Reason for the challenge page.
	Pass(token, remoteIP, userAgent string) (Verdict, error)
}

// Verdict is what a verifier decided about one token.
// Reason is empty on a pass and one of the Reason* constants otherwise.
// LogArgs are extra slog key/value pairs for the reject log line (score, action, provider codes).
type Verdict struct {
	Passed  bool
	Reason  string
	LogArgs []any
}

// Reasons the challenge page shows when a token is refused or cannot be checked.
// They reach the page as the template's .Status, so each is a fixed upper-case
// token: never a provider-supplied string.
const (
	// ReasonLowScore is a valid reCAPTCHA Enterprise token whose score is under captchaEnterpriseMinScore.
	ReasonLowScore = "LOW_SCORE"
	// ReasonActionMismatch is a valid token minted for another action than captchaEnterpriseAction.
	ReasonActionMismatch = "ACTION_MISMATCH"
	// ReasonExpired is a token that is too old, or that the provider reports as expired or already used.
	ReasonExpired = "EXPIRED"
	// ReasonDupe is a token the provider already verified once.
	ReasonDupe = "DUPE"
	// ReasonInvalidToken is a malformed, missing, or otherwise invalid token.
	ReasonInvalidToken = "INVALID_TOKEN"
	// ReasonBrowserError is a token Google flags as minted by a browser that failed to run the check.
	ReasonBrowserError = "BROWSER_ERROR"
	// ReasonKeyMismatch is a token minted with another site key, or a site key that does not match the secret.
	ReasonKeyMismatch = "KEY_MISMATCH"
	// ReasonDomainMismatch is a token minted on a domain the site key does not allow.
	ReasonDomainMismatch = "DOMAIN_MISMATCH"
	// ReasonSecretInvalid is a siteverify secret the provider does not accept.
	ReasonSecretInvalid = "SECRET_INVALID"
	// ReasonVerifierConfig is the provider refusing the bouncer's own request (API key, project, parameters).
	ReasonVerifierConfig = "VERIFIER_CONFIG"
	// ReasonVerifierUnavailable is the provider unreachable, failing, or answering something unreadable.
	ReasonVerifierUnavailable = "VERIFIER_UNAVAILABLE"
	// ReasonRejected is a refusal with no more specific reason.
	ReasonRejected = "REJECTED"
)

// passVerdict is the Verdict of an accepted token.
func passVerdict() Verdict {
	return Verdict{Passed: true}
}

// rejectVerdict is a refusal for reason with optional log args.
func rejectVerdict(reason string, logArgs ...any) Verdict {
	return Verdict{Reason: reason, LogArgs: logArgs}
}

// failVerdict is the Verdict that goes with a verifier error: not a pass, and why the page cannot decide.
func failVerdict(reason string) Verdict {
	return Verdict{Reason: reason}
}
