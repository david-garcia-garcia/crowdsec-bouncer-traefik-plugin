[Documentation](../README.md) › [How-to](README.md) › Let a LAN or VPN through

# Let a LAN or VPN through

`bouncerClientTrustedIps` lets these client addresses skip all checks, including LAPI, the rate limit, AppSec, and ModSec. See [examples/trusted-ips](../../examples/trusted-ips/README.md).

```yaml
bouncerClientTrustedIps:
  - 192.168.1.0/24
```

Use it for addresses you control, such as an office, a VPN, or a monitoring server, that must never be banned or challenged. Entries are single IPs or CIDR ranges, IPv4 or IPv6; an entry that is neither fails at startup. Set the list on the middleware of each router that needs it: it is not shared between middlewares.

A trusted client goes straight to your application, even with a CrowdSec ban, and `ban` and `captcha` action rules do not apply to it either. To skip only some checks, use a [`bouncerActionRules`](../configuration.md#bounceractionrules) rule instead; it matches on the request (path, host, headers), not on the address.

The address checked is the [real client IP](behind-proxy.md), not the proxy's, when a trusted proxy is configured.

> [!WARNING]
> Behind a proxy that is not in `bouncerForwardedHeadersTrustedIps`, every visitor has the proxy's address. If that address is inside a range you list here (for example a load balancer in `10.0.0.0/8`), every visitor skips every check. Configure the proxy first.

To check it, add a ban for a listed address ([Test with a real decision](test-ban-or-captcha.md#test-with-a-real-decision)): requests from it still reach your application, while a banned address outside the list gets the ban page.
