# Tasks

## 1. Redirect target

- [x] 1.1 Add the helper in `pkg/captcha/captcha.go`, use it in `ServeHTTP` and `WriteSolvedRedirect`, and pass `clientrequest.Request` from `pkg/bouncer/bouncer_serve_captcha.go`; verify with `go vet`
- [x] 1.2 Test both redirects with `//evil.example/`, `///evil.example/`, `/\evil.example/`, an absolute-form target, and an ordinary path with an encoded slash and a query; verify that the test fails with the previous code

## 2. Records

- [x] 2.1 Update the usage docs that name `req.URL.String()` or the old parameter, and delete `knowledge/debt/2026-11-14-captcha-redirect-same-origin-path.md`; verify that no reference to that file remains outside the run records
