[Documentation](../README.md) › [How-to](README.md) › Remediate the visitor, not the proxy

# Remediate the visitor, not the proxy

Behind Cloudflare, a load balancer, or another reverse proxy, every connection comes from the proxy. Unless you tell the plugin to trust the proxy, every visitor is treated as the proxy's IP: bans for a visitor's address never match, and one ban or rate limit on the proxy's address hits everyone.

List the proxy's addresses in [`bouncerForwardedHeadersTrustedIps`](../configuration.md#bouncerforwardedheaderstrustedips) and set [`bouncerForwardedHeadersCustomName`](../configuration.md#bouncerforwardedheaderscustomname) to the header that proxy sends with the real client IP (`CF-Connecting-IP`, `X-Forwarded-For`, or `X-Real-Ip`). Set both on every middleware with `bouncerEnabled: true`: they are not shared between middlewares.

Behind Cloudflare:

```yaml
bouncerForwardedHeadersCustomName: CF-Connecting-IP
bouncerForwardedHeadersTrustedIps: # the current list is at https://www.cloudflare.com/ips/
  - 173.245.48.0/20
  - 103.21.244.0/22
  # … every other range of the list, IPv6 included
```

Behind a load balancer that sends `X-Forwarded-For`, the default header name:

```yaml
bouncerForwardedHeadersTrustedIps:
  - 10.0.0.5/32 # the address the load balancer connects from
```

Traefik also has to trust the proxy when the header is `X-Forwarded-For` or `X-Real-Ip`: it removes those from connections it does not trust, before the plugin runs. `CF-Connecting-IP` is not affected.

```yaml
# Traefik static configuration
entryPoints:
  websecure:
    address: ":443"
    forwardedHeaders:
      trustedIPs:
        - 10.0.0.5/32
```

How the address is chosen:

- A connection from an address outside the trusted list uses the connecting address. The header is ignored, so a visitor who reaches Traefik directly cannot fake one.
- From a trusted proxy, the header is read from right to left and the first address that is not in the trusted list is the visitor. List every proxy in the chain, or an inner proxy is taken for the visitor.
- When the header arrives as several lines, all lines are read in order as if joined with commas, then walked from right to left. A proxy in front may append to the existing `X-Forwarded-For` line or add a new line.
- When the header is missing, or all its addresses are trusted, the connecting address is used.
- When the chosen text is not an IP address (for example `203.0.113.7:51234`, with a port), the request gets HTTP 502 and Traefik logs `ServeHTTP:getRemoteIp` at ERROR.

To check it, add a ban for your public address ([Test with a real decision](test-ban-or-captcha.md#test-with-a-real-decision)): you get the ban page, and a visitor from another address does not. A runnable setup is in [examples/behind-proxy](../../examples/behind-proxy/README.md).
