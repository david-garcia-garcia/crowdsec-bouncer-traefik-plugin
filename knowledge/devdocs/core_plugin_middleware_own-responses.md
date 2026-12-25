# Own responses

## Language

**Own response**:
A response the plugin writes itself instead of calling `next`: ban page, captcha page or redirect, relayed AppSec envelope, ModSec block, plain-text error. It is bounded by `bouncerResponseWriteTimeout`.
_Avoid_: remediation response (an error is not one), the response of `next`, block page

## Overview

`Bouncer.ServeHTTP` builds one `answerwriter.Writer` over the client writer and gives it to every step in `answerRequest`. When a step returns true, `finishOwnAnswer` sends what is held, flushes inside the write deadline, clears the deadline, and adds `w=timeout` or `w=closed` to the verdict header of a response that was cut. The client already has its headers, so only the access log shows it. `next` gets the original writer. Spec: `core_plugin_middleware_bouncer`. Traefik and `net/http` facts: `knowledge/research/ext_traefik_plugins_response-write-deadline/`.

## How to use

- Add a new step to `answerRequest`. Return true when it wrote, false when the request may continue.
- Pass the original `rw` to `next` and to `enableFullDuplexForUnreadClientBody`, never the Writer.
- Build a response controller inside a step with `answerwriter.Controller(rw)`, not `http.NewResponseController(rw)`: under Yaegi `net/http` does not see an `Unwrap` method of an interpreted type.
- Do not look for a client write error at the write site: `Write` never fails, and `Finish` reports the cut.
- Set headers before the body. The first 4096 bytes are held, so a small body gets its `Content-Length`; do not set it by hand.

## Pattern snippet

```go
answer := answerwriter.New(rw, httpReq, b.responseWriteTimeout)
if b.answerRequest(answer, req) {
	b.finishOwnAnswer(answer)
	return
}
b.next.ServeHTTP(rw, req.Request)
```

## Key files

- `pkg/answerwriter/writer.go`
- `pkg/bouncer/bouncer.go` (`ServeHTTP`, `answerRequest`)
- `pkg/bouncer/remediation_header.go` (`finishOwnAnswer`)
- `zzz_servehttp_response_write_deadline_test.go` (native and Yaegi, HTTP/1.1 and HTTP/2)

## Gotchas

- Set the deadline after `WriteHeader`: a Traefik router `writeTimeout` arms its own there and replaces an earlier one.
- Clear it only after a flush: `net/http` sends a small response after the handler returns. Leave it after a failed write.
- HTTP/2 reports an expired deadline as a closed stream, so `Finish` follows the clock, not the error.
- On HTTP/1.1, `net/http` reads the rest of a request body of up to 256 KiB before it sends the response. The write deadline does not end that read, and a read that ends after it loses the response.
- `httptest.ResponseRecorder` has no write deadline: the response is written without one and without a flush.
