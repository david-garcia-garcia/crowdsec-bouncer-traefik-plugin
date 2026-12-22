---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/appsec/request.go
title: pkg/appsec/request.go at v1.8.3 (URI parse and protocol errors)
fetched: 2026-12-20
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/appsec/request.go
---

URIHeaderName = "X-Crowdsec-Appsec-Uri".

ProtocolErrorKind values (comment: "what operators pass to AllowProtocolError, so they must never change"):
- ProtocolErrorMalformedURI = "malformed_uri": the request URI could not be parsed as a request target.
- ProtocolErrorTooManyArgs = "too_many_args": detected during WAF evaluation, after pre_eval; never in ProtocolErrors.

ProtocolError doc comment: "The runner drops requests carrying one unless a pre_eval hook allows its kind with AllowProtocolError."

NewParsedRequestFromRequest (lines 606-623):
- Comment: "ParseRequestURI, not Parse: the URI is a request target, so \"//host/path\" is a path and '#' is not a fragment delimiter. This matches what net/http and coraza do."
- parsedURL, err := url.ParseRequestURI(clientURI)
- err != nil -> ProtocolError{Kind: ProtocolErrorMalformedURI, Detail: err.Error()}; best-effort URL{Path, RawQuery} from cutting clientURI at "?".
- parsedURL.Scheme != "" -> ProtocolError{Kind: ProtocolErrorMalformedURI, Detail: fmt.Sprintf("unexpected scheme %q", parsedURL.Scheme)}.
- originalHTTPRequest.RequestURI = clientURI.
