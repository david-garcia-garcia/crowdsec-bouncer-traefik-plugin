#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../lib/common.sh
source "$HERE/../../lib/common.sh"

SCENARIO=stream-startup-wait
# LAPI rejects the first polls. With the normal retry of 60 s, the next sync would come too late
# for the first requests below, which are not retried.
export MOCK_EXTRA_ARGS="--stream-fail-first 3 --seed-ban-ip 1.2.3.4"

body() {
  echo "[$SCENARIO] the first request of a banned IP is already blocked (HTTP 403)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo" 403 -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] the first request of a clean IP passes: the stream is synced and healthy (HTTP 200)"
  assert_status "http://127.0.0.1:${WEB_PORT}/foo" 200 -H "X-Forwarded-For: 5.6.7.8"
}

run_scenario "$SCENARIO" "$HERE" body
