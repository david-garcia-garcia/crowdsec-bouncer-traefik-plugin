# Proposal

## Why

The plugin writes its own responses (ban page, captcha page and redirects, relayed AppSec page, ModSecurity block, plain-text errors) without a time limit, and Traefik sets none by default. A client that stops reading keeps the request, its goroutine and the page in memory until the operating system gives the connection up, or with no limit while it keeps acknowledging a closed window.

## What Changes

- Every response the plugin writes itself gets a write deadline, `bouncerResponseWriteTimeout`, `30s` by default.
- A shorter Traefik `writeTimeout`, on the entrypoint or on the router, still applies.
- An expired deadline is logged at WARN, at most once per 5 seconds. A client that closed the connection is logged at DEBUG.
- Requests passed to the application are not touched.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_bouncer`: own responses are bounded by a write deadline and logged once.
- `core_plugin_middleware_config-validation`: the new setting is a positive Go duration.

## Impact

- Code: a new package `pkg/answerwriter`, `pkg/bouncer`, `pkg/configuration`, one log condition in `pkg/captcha`.
- Docs: configuration reference, failure modes.
- The deadline needs Traefik v3.7.17 or later. On earlier versions responses are written as before.

## Out of scope

- How AppSec and ModSecurity responses are read, capped, or relayed.
- Responses of the application behind the plugin, and the number of responses written at the same time.
