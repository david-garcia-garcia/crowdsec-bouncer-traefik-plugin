[Documentation](../README.md) › [How-to](README.md) › Match a country or an ASN

# Match a country or an ASN

CrowdSec can hold a decision for a whole country or for a network operator (its ASN, autonomous system number) instead of an IP. To enforce those decisions, the plugin has to know the country or ASN of each visitor.

`bouncerDecisionScopeHeaders` reads it from a request header you trust; the plugin does not geolocate. The header must be set before this middleware runs, by a CDN, a proxy, or an earlier Traefik middleware such as [traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock), and visitors must not be able to set it themselves. In `stream` mode, `lapiStreamScopes` asks LAPI to include those decisions in the stream:

```yaml
bouncerDecisionScopeHeaders:
  Country: CF-IPCountry
  AS: CF-ASN
lapiStreamScopes:
  - country
  - as
```

`CF-IPCountry` and `CF-ASN` are examples: use the names your CDN or proxy sends.

- `lapiStreamScopes` goes on the middleware that connects to LAPI (`lapiEnabled: true`). In `stream` it is required: without it, country and ASN decisions are not downloaded and never match. `live` and `none` do not need it: they ask LAPI for each mapped header, one more lookup per header. `alone` ignores it.
- `bouncerDecisionScopeHeaders` goes on every middleware that protects a router. Put it in a file provider: Docker labels do not decode this kind of nested setting reliably.
- A request without the header, or with a value that is not a two-letter country code or an ASN number, is checked by IP only.

How each scope is compared is described in [Decisions](../decisions.md#what-a-decision-is).

## Check it

Add a decision for a country or an ASN. Write the country as two capital letters and the ASN as digits only:

```bash
docker exec crowdsec cscli decisions add --scope Country --value FR -d 10m --type ban
docker exec crowdsec cscli decisions add --scope AS --value 13335 -d 10m --type ban
```

In `stream`, wait for the next refresh (`lapiUpdateIntervalSeconds`, 60 seconds by default). A WARN `crowdsec bouncer stream scopes missing` at startup names each mapped scope that `lapiStreamScopes` does not include. A request from that country or network then gets the ban page. Remove the decisions when done:

```bash
docker exec crowdsec cscli decisions delete --scope Country --value FR
docker exec crowdsec cscli decisions delete --scope AS --value 13335
```

A runnable setup, with a middleware that looks up the country, is in [examples/geoenrich-decisions](../../examples/geoenrich-decisions/README.md).
