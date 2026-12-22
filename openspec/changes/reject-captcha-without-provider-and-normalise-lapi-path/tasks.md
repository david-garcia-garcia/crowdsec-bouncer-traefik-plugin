# Tasks

## 1. Captcha provider

- [ ] 1.1 Reject an empty `CaptchaProvider` in `validateCaptcha` when `CaptchaEnabled` is true (D1). Verify: `go test ./pkg/configuration`.
- [ ] 1.2 Store the logger first in `captcha.Client.New` (D2). Verify: `go test ./pkg/captcha`.

## 2. LAPI path

- [ ] 2.1 Append the missing trailing slash in `lapi.Prepare` (D3). Verify: `go test ./pkg/lapi`.
- [ ] 2.2 Root test: decisions, stream, and metrics request paths for empty, `/`, `/lapi`, and `/lapi/`. Verify: `go test -run TestNew_LapiPath .`, natively and under Yaegi.

## 3. Docs

- [ ] 3.1 Update `captchaProvider` and `lapiPath` in `docs/configuration.md`.
