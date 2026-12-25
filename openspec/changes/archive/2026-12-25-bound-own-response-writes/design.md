# Design

## Context

`Bouncer.ServeHTTP` runs the steps in order; a step that returns true wrote the response, otherwise the request goes to `next`. `http.ResponseController` reaches the client connection from a Yaegi plugin on Traefik v3.7.17 and later. Measurements are in `knowledge/research/ext_traefik_plugins_response-write-deadline/`.

## Decisions

- **One writer around the steps.** `answerwriter.Writer` implements `http.ResponseWriter` over the client writer. `ServeHTTP` hands it to the steps and calls `Finish` when one of them answered. A step that writes nothing (a client that left during its upload) stays without a response. `next` gets the original writer, so nothing the application sends is bounded.
- **The deadline starts with the response.** It is set when the status line is sent, not when the request arrives.
- **Set after `WriteHeader`.** Traefik's router `writeTimeout` arms its own deadline on the first `WriteHeader`; a deadline set before it is lost.
- **One limit.** The deadline is `bouncerResponseWriteTimeout` from the start of the response, and it replaces a `writeTimeout` of Traefik for that response. Following a shorter one needs the request context and the `*http.Server`, for a gain of less than the 5 seconds of the default.
- **Flush, then clear.** `net/http` sends a small response after the handler returns, so `Finish` flushes inside the deadline. It then clears the deadline, or the next request of a kept-alive connection inherits it. After a failed write the deadline stays: that connection or stream is not reused.
- **No `Content-Length`.** A flush before the end of the handler turns a small HTTP/1.1 response into a chunked one. Holding the body to set the length would copy every page.
- **Original writer for the request body.** Under Yaegi, `net/http` does not see an `Unwrap` method of an interpreted type. `answerwriter.Controller` returns the controller of the original writer, for the two legs that cut a stalled request body.
- **No support, no deadline.** When the client writer has no write deadline, the response is written as before.
- **The access log, not the log.** `Finish` returns whether the deadline had passed or the client left, and the bouncer adds it to the verdict header as `w`. Traefik reads the response headers after the plugin returns, so every cut request shows it with its client and path. HTTP/2 reports an expired deadline as a closed stream, so the clock decides, not the error. `Write` never fails, so no write site handles a client error.

## Risks

- HTTP/2 with a blocked TCP connection is not cut: the stream reset waits for the same connection. Traefik's entrypoint `writeTimeout` has the same limit. Documented.
- A burst of responses still needs the memory of all of them at once. The docs recommend a concurrency limit.
- A page that a slow client needs more than 5 seconds to download is cut. The setting can be raised.
- On HTTP/1.1, `net/http` reads the rest of a small request body (up to 256 KiB) before it sends the response, inside the write deadline. A client that finishes its upload after the deadline loses the page it would have received; the request ends at the same moment as without the deadline. Reading that body in the plugin first would change how `Expect: 100-continue` requests are answered, so this is documented instead.
- `compress` in front of the plugin compresses pages under its minimum size, because of the flush.
