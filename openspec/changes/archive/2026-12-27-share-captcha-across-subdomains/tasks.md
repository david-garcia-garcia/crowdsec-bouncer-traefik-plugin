# Tasks

## 1. Setting and validation

- [x] 1.1 Add `CaptchaGateCookieDomains []string` to `Config` and `New` in `pkg/configuration/configuration.go` (JSON `captchaGateCookieDomains`, `omitempty`, empty by default); verify the default with a unit test
- [x] 1.2 Add `CaptchaGateCookieDomainList` as in design.md and call it from `validateEnabledCaptchaSettings`; verify with table tests for every scenario of the config-validation delta, for the normalized result (case, spaces, duplicates, order, nil when empty), for the setting name in each error, and that the input slice is not modified
- [x] 1.3 Document `captchaGateCookieDomains` in `docs/configuration.md`, in the sample YAML and next to `captchaGateBindIp`: what an entry looks like, which entry is used, what an empty list means, which entries stop the middleware, and a link to the captcha page. Add it to the captcha row of "What lives where" in `docs/middleware-architecture.md`, and update `knowledge/devdocs/core_plugin_middleware_config-validation.md`; verify each statement against a spec scenario

## 2. Identity

- [x] 2.1 Add the normalized list to `ownership` in `pkg/captcha/session.go` with `omitempty`; verify that adding a domain changes `OwnershipKey`, that equivalent lists share it, and that with an empty list it equals the hash of a test payload without the field

## 3. Cookie domain

- [x] 3.1 Set the list on `Client` in `newOwnerClient` after `Client.New`, whose signature stays, add the matching helper in `pkg/captcha/gate.go`, and write its result in `setGateCookie`; verify with table tests for every scenario of requirement "Gate cookie Domain comes from the configured list", plus an IP host, and with a test through `ServeHTTP` on a client that `Open` built
- [x] 3.2 Guard the empty list: verify that the whole `Set-Cookie` header equals the present one (`Path=/; Max-Age=…; HttpOnly; SameSite=Lax`, plus `Secure` on `https`)

## 4. Several gate cookies

- [x] 4.1 Replace `gateCookieValue` with the bounded loop in `Check`; verify with tests for every scenario of requirement "Any presented gate cookie can pass within a limit", and see the "invalid first, valid second" test fail on the code before the change

## 5. End to end and operator docs

- [x] 5.1 In `tests/e2e/mock/scenarios/captcha`, set `captchaGateCookieDomains: [example.com]` in `dynamic.yml` and add a two-host check to `run.sh` with curl `--resolve` and a cookie jar: solve on `app.example.com` and see `Domain=example.com`; reach the backend on `api.example.com` with the jar; get the challenge on `apiexample.com` with the jar; reach the backend with an invalid gate cookie sent before the valid one; and see no `Domain` on the existing `127.0.0.1` solve. Keep the checks inside the 10-second grace period. Verify by running the scenario in a Linux container, with `experimental.defaultRuntimeVersion: v2` in any other local Traefik run; if it cannot run locally, say so and rely on CI
- [x] 5.2 Update `docs/captcha.md`: the host-name bullet, and how to share a solve across subdomains. State that every host needs the same `captchaGateSecret`, and that hosts with different secrets under one listed domain overwrite each other's cookie; that unrelated domains cannot share; that the browser sends the cookie to every subdomain, also those not behind the plugin, with the client IP in it when `captchaGateBindIp` is true; that browsers drop the cookie for a public suffix such as `co.uk`, so the visitor is challenged again; that all the hosts should use HTTPS; that a cross-origin `fetch` needs `credentials: 'include'`; and that a request with a CORS preflight still fails while the visitor is subject to a captcha, because the preflight carries no cookie. Verify each statement against the specs or the research packets
- [x] 5.3 Run the two preflight workarounds from `explore.md` against a local Traefik: a `headers` middleware with CORS settings listed before the plugin, and a `bouncerActionRules` rule with `method: "^OPTIONS$"` and `bypassCaptcha`. Document in `docs/captcha.md` only one that was seen to let the preflight pass while the real request without a cookie is still challenged; leave the others out
- [x] 5.4 Update `knowledge/devdocs/core_plugin_middleware_captcha-gate.md`: the setting, the domain helper, the limit of 10, and the trailing-dot case; verify with `validate-artifact-names`

## 6. Integration check

- [x] 6.1 Run `go vet` and `go test` on `./pkg/configuration/... ./pkg/captcha/...` and the root package, and `openspec validate share-captcha-across-subdomains --strict`; verify that all pass. The full suite runs once, at the end of code review

## Workflow follow-up

- Put the rollback behaviour from the design's Migration Plan in the PR text, not in the docs.
