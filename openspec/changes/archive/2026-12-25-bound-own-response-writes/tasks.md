# Tasks

## 1. Setting

- [x] 1.1 Add `BouncerResponseWriteTimeout` (`bouncerResponseWriteTimeout`, `5s`) to `Config`, `New`, `timeoutFields`, and an exported parser; verify with the configuration tests
- [x] 1.2 Test the default, a valid value, and `0s`, `-1s`, `2`, `soon`

## 2. Writer

- [x] 2.1 Add `pkg/answerwriter`; test the deadline choice, the flush, the cleared deadline, `Content-Length`, and a writer without deadlines
- [x] 2.2 Use it in `Bouncer.ServeHTTP`, read the original writer for the request-body controllers, and mark a cut response in the verdict header; verify with the bouncer tests
- [x] 2.3 Test through `New` and `ServeHTTP`, natively and under Yaegi, over HTTP/1.1 and HTTP/2: a stalled client is released, a kept-alive connection works after the deadline, a response of `next` longer than the deadline is not cut
- [x] 2.4 Run the plugin in Traefik v3.8.3 against stalled clients, with and without Traefik `writeTimeout`

## 3. Docs

- [x] 3.1 Document the setting, its limits, Traefik `writeTimeout`, and a concurrency limit in `docs/configuration.md` and `docs/failure-modes.md`
