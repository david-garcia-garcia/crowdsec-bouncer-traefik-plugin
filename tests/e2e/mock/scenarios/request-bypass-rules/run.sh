#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../lib/common.sh
source "$HERE/../../lib/common.sh"

SCENARIO=request-bypass-rules

body() {
  echo "[$SCENARIO] adding ban decision for 1.2.3.4"
  lapi_add_decision 1.2.3.4 ban 5m

  echo "[$SCENARIO] banned IP on a non-matching path must be blocked (HTTP 403)"
  wait_for_status "http://127.0.0.1:${WEB_PORT}/foo" 403 45 -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] banned IP on a LAPI-matching path must reach origin (HTTP 200)"
  assert_status "http://127.0.0.1:${WEB_PORT}/healthz" 200 -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] banned IP on a host-matching request must reach origin (HTTP 200)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo" 200 -H "X-Forwarded-For: 1.2.3.4" -H "Host: probe.example"

  echo "[$SCENARIO] AppSec 403 URI must be blocked when no AppSec rule matches (HTTP 403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/403" 403 -H "X-Forwarded-For: 5.6.7.8"

  echo "[$SCENARIO] AppSec 403 URI must be skipped on an AppSec-matching path (HTTP 200)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/403-skip" 200 -H "X-Forwarded-For: 5.6.7.8"

  echo "[$SCENARIO] AppSec prefix rule must skip a plain path under it (HTTP 200)"
  assert_status "http://127.0.0.1:${WEB_PORT}/skipzone/403" 200 -H "X-Forwarded-For: 5.6.7.8"

  # From Traefik v3.7.18 these leave the prefix before the plugin runs: Traefik resolves ..; like ..
  # and the request is /403, which no router serves. Earlier versions forwarded them unchanged.
  echo "[$SCENARIO] Traefik must resolve a ..; segment out of the AppSec prefix (HTTP 404)"
  assert_status "http://127.0.0.1:${WEB_PORT}/skipzone/..;/403" 404 --path-as-is -H "X-Forwarded-For: 5.6.7.8"
  assert_status "http://127.0.0.1:${WEB_PORT}/skipzone/%2E%2E;/403" 404 --path-as-is -H "X-Forwarded-For: 5.6.7.8"

  # Traefik forwards this one unchanged; an IIS backend reads \ as /.
  echo "[$SCENARIO] AppSec prefix rule must not skip a path with more than one reading (HTTP 403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/skipzone/..%5C403" 403 --path-as-is -H "X-Forwarded-For: 5.6.7.8"

  echo "[$SCENARIO] LAPI match must not skip AppSec (HTTP 403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/lapi-skip/403" 403 -H "X-Forwarded-For: 5.6.7.8"

  echo "[$SCENARIO] AppSec match must not skip LAPI (HTTP 403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/403-skip" 403 -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] ban action rule must block a clean IP (HTTP 403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo" 403 -H "X-Forwarded-For: 5.6.7.8" -H "X-Crowdsec-Decision: b"

  echo "[$SCENARIO] negated header rule must ban other values and a missing header, not a listed value"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/geo" 403 -H "X-Forwarded-For: 5.6.7.8" -H "X-Country: CN"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/geo" 403 -H "X-Forwarded-For: 5.6.7.8"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/geo" 200 -H "X-Forwarded-For: 5.6.7.8" -H "X-Country: ES"

  echo "[$SCENARIO] ban rule answers before LAPI, and with stage afterLapi only when LAPI has no decision"
  assert_header "http://127.0.0.1:${WEB_PORT}/foo/geo" X-Remediation "a=ban,r=rules" -H "X-Forwarded-For: 1.2.3.4" -H "X-Country: CN"
  assert_header "http://127.0.0.1:${WEB_PORT}/foo/geo-after" X-Remediation "a=ban,r=lapi,o=crowdsec" -H "X-Forwarded-For: 1.2.3.4" -H "X-Country: CN"
  assert_header "http://127.0.0.1:${WEB_PORT}/foo/geo-after" X-Remediation "a=ban,r=rules" -H "X-Forwarded-For: 5.6.7.8" -H "X-Country: CN"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/geo-after" 403 -H "X-Forwarded-For: 5.6.7.8" -H "X-Country: CN"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo/geo-after" 200 -H "X-Forwarded-For: 5.6.7.8" -H "X-Country: ES"
}

run_scenario "$SCENARIO" "$HERE" body
