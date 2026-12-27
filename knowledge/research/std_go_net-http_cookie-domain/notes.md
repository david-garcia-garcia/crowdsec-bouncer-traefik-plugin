# Go net/http Cookie.Domain

Which `Domain` values `http.SetCookie` writes. Pin: Go 1.25.6.

- An invalid `Cookie.Domain` is not an error: `Cookie.String` drops the attribute, logs through the standard logger, and the cookie becomes host-only. (`go@1.25.6:src/net/http/cookie.go`, extract `.sources/cookie.go.md`)
- `Cookie.Valid` returns an error for the same values, from the same check.
- Accepted although a caller may not want them: a leading dot (written without it), a trailing dot, a name without a dot, an IPv4 address.
- Rejected: surrounding space, `_`, `*`, `:`, `/`, `,`, `;`, non-ASCII, an empty label, a label that starts or ends with `-`, a label over 63 bytes, a value over 255 bytes, a value without a letter.
- `Cookie.String` and `Cookie.Valid` give the same results under Yaegi v0.16.3 as compiled, for 25 probe values. (`authority: inference`, local probe)
