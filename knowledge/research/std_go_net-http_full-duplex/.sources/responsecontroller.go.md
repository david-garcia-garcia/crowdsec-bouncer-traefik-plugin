---
url: https://github.com/golang/go/blob/go1.25.6/src/net/http/responsecontroller.go
title: net/http ResponseController.EnableFullDuplex
fetched: 2026-12-21
authority: source
ref: golang/go@go1.25.6:src/net/http/responsecontroller.go
---

Doc (L119-128): "EnableFullDuplex indicates that the request handler will interleave reads from Request.Body with writes to the ResponseWriter. For HTTP/1 requests, the Go HTTP server by default consumes any unread portion of the request body before beginning to write the response, preventing handlers from concurrently reading from the request and writing the response. Calling EnableFullDuplex disables this behavior and permits handlers to continue to read from the request while concurrently writing the response. For HTTP/2 requests, the Go HTTP server always permits concurrent reads and responses."

Body (L129-141): walks `Unwrap() ResponseWriter` until a writer has `EnableFullDuplex() error`; otherwise returns `errNotSupported()` (matches `ErrNotSupported`).
