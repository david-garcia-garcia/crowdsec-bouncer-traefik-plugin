---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/appsec/challenge/challenge.go
title: pkg/appsec/challenge/challenge.go at v1.8.3 (challenge cookie Secure)
fetched: 2026-12-20
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/appsec/challenge/challenge.go
---

newChallengeCookie (lines 948-959): cookie __crowdsec_challenge with HttpOnly, Path=/, SameSite (Lax by default, None when cookieSameSiteNone), expiry, value.
- cookieSameSiteNone -> Secure and Partitioned, "regardless of request.URL.Scheme: behind a bouncer the scheme seen here is often http even when the browser is on https".
- else Secure only when request.URL.Scheme == "https".

Both the solved cookie (line 914) and the grant/allowlist cookie (line 938) are built by newChallengeCookie. This is the only read of request.URL.Scheme in challenge.go, request.go, and appsec_runner.go at this tag.
