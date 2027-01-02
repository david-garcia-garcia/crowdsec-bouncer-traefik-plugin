package bouncer

import (
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
)

func TestFormatRemediationHeader(t *testing.T) {
	tests := []struct {
		name   string
		kind   string
		reason string
		origin string
		want   string
	}{
		{name: "empty origin omits o", kind: headerKindBan, reason: headerReasonLAPI, origin: "", want: "a=ban,r=lapi"},
		{name: "crowdsec origin", kind: headerKindBan, reason: headerReasonLAPI, origin: "crowdsec", want: "a=ban,r=lapi,o=crowdsec"},
		{name: "lists origin keeps its colon as a token", kind: headerKindBan, reason: headerReasonLAPI, origin: "lists:firehol_level1", want: "a=ban,r=lapi,o=lists:firehol_level1"},
		{name: "CR LF TAB stripped from origin", kind: headerKindBan, reason: headerReasonLAPI, origin: "crowd\rsec\n:\tkeep", want: "a=ban,r=lapi,o=crowdsec:keep"},
		{name: "colon in non-lists origin stays a token", kind: headerKindBan, reason: headerReasonLAPI, origin: "custom:origin", want: "a=ban,r=lapi,o=custom:origin"},
		{name: "origin that is not a token is quoted and escaped", kind: headerKindBan, reason: headerReasonLAPI, origin: `my origin, "x"\y`, want: `a=ban,r=lapi,o="my origin, \"x\"\\y"`},
		{name: "origin starting with a digit is quoted", kind: headerKindBan, reason: headerReasonLAPI, origin: "1st", want: `a=ban,r=lapi,o="1st"`},
		{name: "non-ASCII bytes dropped from origin", kind: headerKindBan, reason: headerReasonLAPI, origin: "cs\u00e9cli", want: "a=ban,r=lapi,o=cscli"},
		{name: "origin of only spaces and controls omits o", kind: headerKindBan, reason: headerReasonLAPI, origin: " \r\n ", want: "a=ban,r=lapi"},
		{name: "closed reason never takes origin", kind: headerKindBan, reason: headerReasonCacheFail, origin: "plugin:tech_cachefail", want: "a=ban,r=cache-fail"},
		{name: "empty kind does not invent allow pass", kind: "", reason: headerReasonLAPI, origin: "crowdsec", want: ""},
		{name: "empty reason does not invent allow pass", kind: headerKindBan, reason: "", origin: "crowdsec", want: ""},
		{name: "disconnect exact", kind: headerKindError, reason: headerReasonClientDisconnected, origin: "", want: "a=error,r=client-disconnected"},
		{name: "server read timeout exact", kind: headerKindError, reason: headerReasonServerReadTimeout, origin: "", want: "a=error,r=server-read-timeout"},
		{name: "client body read exact", kind: headerKindError, reason: headerReasonClientBodyRead, origin: "", want: "a=error,r=client-body-read"},
		{name: "captcha lapi origin", kind: headerKindCaptcha, reason: headerReasonLAPI, origin: "cscli", want: "a=captcha,r=lapi,o=cscli"},
		{name: "rate-limit ratelimit answer carries the bucket name", kind: headerKindBan, reason: headerReasonRateLimit, origin: lapi.OriginPluginRateLimit("login"), want: "a=ban,r=ratelimit,b=login"},
		{name: "rate-limit captcha bucket challenge carries the bucket name", kind: headerKindCaptcha, reason: headerReasonRateLimit, origin: lapi.OriginPluginRateLimit("per-ip-soft"), want: "a=captcha,r=ratelimit,b=per-ip-soft"},
		{name: "rate-limit bucket name is stripped of CR LF TAB", kind: headerKindBan, reason: headerReasonRateLimit, origin: lapi.OriginPluginRateLimit("lo\r\ngin\t"), want: "a=ban,r=ratelimit,b=login"},
		{name: "rate-limit bucket starting with a digit is quoted", kind: headerKindBan, reason: headerReasonRateLimit, origin: lapi.OriginPluginRateLimit("10rps"), want: `a=ban,r=ratelimit,b="10rps"`},
		{name: "rate-limit challenge form without a bucket has no b", kind: headerKindCaptcha, reason: headerReasonRateLimit, origin: lapi.OriginPluginRateLimitChallengeForm, want: "a=captcha,r=ratelimit"},
		{name: "rate-limit failure ban is closed", kind: headerKindBan, reason: headerReasonRateLimitFailure, origin: lapi.OriginPluginRateLimitFailure, want: "a=ban,r=ratelimit-failure"},
		{name: "rate-limit failure captcha is closed", kind: headerKindCaptcha, reason: headerReasonRateLimitFailure, origin: lapi.OriginPluginRateLimitFailure, want: "a=captcha,r=ratelimit-failure"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := formatRemediationHeader(tt.kind, tt.reason, tt.origin)
			if got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestHeaderReasonFromOrigin(t *testing.T) {
	tests := []struct {
		origin string
		want   string
	}{
		{origin: lapi.OriginPluginRules("decision-ban"), want: headerReasonRules},
		{origin: lapi.OriginPluginLapiFailure, want: headerReasonLAPIFailure},
		{origin: lapi.OriginPluginTechStreamFail, want: headerReasonStreamUnhealthy},
		{origin: lapi.OriginPluginAppsecFailure, want: headerReasonAppsecFailure},
		{origin: lapi.OriginPluginRateLimit("login"), want: headerReasonRateLimit},
		{origin: lapi.OriginPluginRateLimitChallengeForm, want: headerReasonRateLimit},
		{origin: lapi.OriginPluginRateLimitFailure, want: headerReasonRateLimitFailure},
		{origin: lapi.OriginPluginModsecFailure, want: headerReasonModsecFailure},
		{origin: "crowdsec", want: headerReasonLAPI},
		{origin: "lists:firehol_level1", want: headerReasonLAPI},
		{origin: "", want: headerReasonLAPI},
	}
	for _, tt := range tests {
		t.Run(tt.origin, func(t *testing.T) {
			got := headerReasonFromOrigin(tt.origin)
			if got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestAppsecRelayVerdict(t *testing.T) {
	tests := []struct {
		name   string
		action string
		want   string
	}{
		{name: "captcha", action: "captcha", want: "a=captcha,r=appsec"},
		{name: "challenge", action: "challenge", want: "a=captcha,r=challenge"},
		{name: "unknown action with a colon stays a token", action: "foo:bar", want: "a=foo:bar,r=appsec"},
		{name: "unknown action that is not a token is quoted", action: "foo bar", want: `a="foo bar",r=appsec`},
		{name: "unknown trimmed and ctl stripped", action: "  foo\r:\nbar\t  ", want: "a=foo:bar,r=appsec"},
		{name: "blank unknown action", action: " \t ", want: "a=unknown,r=appsec"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, reason := appsecRelayVerdict(tt.action)
			got := formatRemediationHeader(kind, reason, "")
			if got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}
