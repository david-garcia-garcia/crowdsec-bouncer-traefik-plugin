# Design

## Context

`clientrequest.Request.OriginFormURI()` already holds the escaped path plus query, without scheme or host. For the target `//evil.example/x` it is `//evil.example/x`, because AppSec must see what the client sent.

## Decisions

- One helper in `pkg/captcha` turns that value into the `Location`: one `/`, then the value without its leading slashes. `ServeHTTP` and `WriteSolvedRedirect` both use it.
- `WriteSolvedRedirect` takes `clientrequest.Request` instead of `*http.Request`.
- Backslashes need no handling: `EscapedPath` writes them as `%5C`.

## Risks

- A route whose real path starts with `//` is redirected to the same path with one slash. The current value sends that visitor to another host, so nothing that works today is lost.
