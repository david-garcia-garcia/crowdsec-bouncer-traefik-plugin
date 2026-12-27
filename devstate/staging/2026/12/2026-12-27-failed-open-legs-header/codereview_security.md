# Security

1. [judgement] Client-controlled trust — `docs/how-to/verdict-in-access-logs.md:196` — the log-only setup promises that `drop-client-verdict` removes a client value, but a request that matches no router keeps it
   Note:
   ```
   Path: client header `cs-remediation: a=pass,appsec=failure` on an unknown host -> access log field request_Cs-Remediation.
   Traefik v3.8.3 prepends entry point middlewares to each router (pkg/server/aggregator.go applyModel).
   The default 404 handler gets the access log chain but no middleware (pkg/server/router/router.go
   buildEntryPointHandler). Read in the source, not run. The field is the same one that holds the real verdict, so
   a client can add false verdicts or false outage signals to a search on it. The 404 entry has no RouterName.
   ```
   Fix: Add one limit to the setup: requests that match no router do not run entry point middlewares, so ignore the field on entries without `RouterName`
   Status: done
   Argument: Limit added to the setup. Reproduced on Traefik v3.8.3: the unmatched request kept the client value and its line has no `RouterName`; the matched one lost it.
2. [judgement] Client-controlled trust — `pkg/bouncer/remediation_header.go:151` — an AppSec action named `pass` that carries a page is relayed as `a=pass`, the value this diff reserves for a request that reached the application
   Note:
   ```
   Input: AppSec 403 {"action":"pass","http_status":403,"user_body_content":"page"}, leg states on, AppSec only.
   Measured: status 403, page served, header a=pass,r=appsec,appsec=blocked.
   The docs say a=pass means "No check answered", and that blocked with a=pass is a captcha that was let through.
   Only the operator's own CrowdSec configuration can cause it (custom SetRemediation), not a client. r=appsec
   still tells it apart. With leg states off the value is the same as on origin/master.
   ```
   Fix: With leg states on, write a relayed action `pass` as `a=unknown,r=appsec`, or state in the docs that a real pass never has `r`
   Status: done
   Argument: Stated in the docs: `a=pass` with an `r` is a page AppSec served.
3. [judgement] Client-controlled trust — `docs/how-to/verdict-in-access-logs.md:132` — `appsec=ok` also covers an HTTP 200 the plugin cannot read, and the list of states that need a second look does not say so
   Note:
   ```
   Input: the AppSec address answers 200 with `<html>login</html>` (wrong host or a proxy in between).
   Measured: the request passes with a=pass,appsec=ok. An HTTP 200 over 1 MiB takes the same path
   (pkg/appsec/query.go interpretAppsecBody, readCappedAppsecBody). The allow itself is not new, and explore.md
   chose `ok` for it, but the docs define `ok` as "Gave a verdict: allow", so an operator reads an
   uninspected request as inspected.
   ```
   Fix: Add to that list that `appsec=ok` includes an HTTP 200 without a readable action
   Status: done
   Argument: Added to the list of states that need a second look.
