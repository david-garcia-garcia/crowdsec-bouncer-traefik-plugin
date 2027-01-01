# ext / traefik

## Catalog plugins
priority: normal
local: ext_traefik_plugins_catalog/
description: How Traefik downloads experimental.plugins by moduleName and version, and how the alias distinguishes two plugins.

## Local plugins
priority: normal
local: ext_traefik_plugins_localplugins/
description: How Traefik loads a plugin from a bind-mounted module path instead of the catalog.

## Yaegi middleware constructor
priority: normal
local: ext_traefik_plugins_yaegi-constructor/
description: Where Traefik Yaegi looks up CreateConfig and New, how often New runs, and whether Config and subpackages must live in the root package.

## Plugin config decode
priority: normal
local: ext_traefik_plugins_config-decode/
description: How Traefik mapstructure-decodes a Yaegi plugin middleware config map into CreateConfig's result, including unused keys.

## Plugin manifest useUnsafe
priority: normal
local: ext_traefik_plugins_useunsafe/
description: What the useUnsafe manifest flag unlocks in the Yaegi plugin host, and the matching operator opt-in a Traefik installation must also set.

## Entrypoint X-Forwarded-Proto
priority: normal
local: ext_traefik_forwardedheaders_x-forwarded-proto/
description: How Traefik's entrypoint XForwarded sanitizes X-Forwarded-Proto before plugin middleware runs.

## Entrypoint request path
priority: normal
local: ext_traefik_entrypoints_request-path/
description: How the Traefik entry point normalizes, sanitizes, and filters the request path before a plugin middleware and the backend see it.

## Plugin request body read deadline
priority: normal
local: ext_traefik_plugins_body-read-deadline/
description: Whether a plugin's ResponseController read deadline reaches the client connection through Traefik's writer chain per protocol, the read deadlines Traefik sets itself, and the HTTP/1.1 cut measured per Traefik version.

## Plugin response header before next
priority: normal
local: ext_traefik_plugins_response-header/
description: What the visitor and the access log get when a plugin sets a response header before next, with a backend that sends the same name, a 1xx answer, a WebSocket upgrade, or a headers middleware in front.

## Backend and middleware response header merge
priority: normal
local: ext_traefik_proxy_response-header-merge/
description: What the client receives when a plugin and the backend set the same response header, measured per Traefik version.

## Distributed RateLimit response headers
priority: normal
local: ext_traefik_ratelimit_response-headers/
description: What Traefik documents about the X-RateLimit-* headers of its Distributed RateLimit middleware, and what it leaves open.
