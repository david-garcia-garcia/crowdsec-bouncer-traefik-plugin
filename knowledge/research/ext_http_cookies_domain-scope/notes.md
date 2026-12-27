# HTTP cookies: Domain scope and same-name order

What a user agent does with a cookie that carries `Domain`, and with two cookies of one name.

Fetched: 2026-12-27.

## Same name, two scopes

- A host-only cookie and a `Domain` cookie of the same name are both sent. The user agent SHOULD list longer paths first, then earlier creation times. Servers SHOULD NOT rely on that order. ([RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.txt) sections 5.4 and 4.2.2, extract `.sources/rfc6265.md`)
- Measured on headless Microsoft Edge on Windows: a host-only cookie set first and a `Domain=example.com` cookie set second arrive as `g=OLDhost; g=NEWdomain`. (`authority: inference`, local probe)

## When the browser drops the cookie

- `Domain` set to a public suffix (`co.uk` from `a.co.uk`): not stored. Measured on Edge and on curl 8.17.0 with libpsl 0.21.5. (`authority: inference`, local probe)
- Page host written with a trailing dot (`app.example.com.`) and `Domain=example.com`: not stored. A host-only cookie on the same page is stored. Measured on Edge. (`authority: inference`, local probe)
- A cookie without `Secure`, set over plain HTTP, is ignored when the store holds a `Secure` cookie of the same name whose domain domain-matches it in either direction and whose path matches. ([draft-ietf-httpbis-rfc6265bis-22](https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.txt) section 5.7 step 16, extract `.sources/rfc6265bis-22.md`)

## Cross-origin fetch inside one site

Measured on Edge, page on `app.example.com`, `SameSite=Lax` cookie with `Domain=example.com` (`authority: inference`, local probe):

- `fetch` to `api.example.com` without `credentials: 'include'` sends no cookie; with it, the cookie is sent.
- A preflight (`OPTIONS`) carries no cookie. When the server answers it with an HTML page and no CORS headers, the `fetch` fails before the real request.
