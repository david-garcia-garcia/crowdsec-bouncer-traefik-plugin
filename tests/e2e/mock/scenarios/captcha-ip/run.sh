#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../lib/common.sh
source "$HERE/../../lib/common.sh"

SCENARIO=captcha-ip

# captchaGateMode ip: a solve is kept by client IP in the Redis stand-in, and no cookie is set.
body() {
  local url="http://127.0.0.1:${WEB_PORT}/foo"
  local solve_headers="$WORKDIR/solve.headers" solve_status

  echo "[$SCENARIO] both IPs with a captcha decision get the captcha page"
  lapi_add_decision 1.2.3.10 captcha 5m
  lapi_add_decision 9.8.7.6 captcha 5m
  wait_for_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" 60 -H "X-Forwarded-For: 1.2.3.10"
  wait_for_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" 60 -H "X-Forwarded-For: 9.8.7.6"

  echo "[$SCENARIO] the solve answers 302 without a gate cookie"
  solve_status=$(curl -sS -D "$solve_headers" -o /dev/null -w '%{http_code}' \
    -X POST --data-urlencode "dummy-captcha-response=ok" \
    -H "X-Forwarded-For: 1.2.3.10" "$url")
  if [[ "$solve_status" != "302" ]] || grep -qi '^set-cookie:' "$solve_headers"; then
    echo "[$SCENARIO] want 302 without a cookie, got $solve_status: $(cat "$solve_headers")" | tee "$WORKDIR/failure.txt" >&2
    return 1
  fi

  echo "[$SCENARIO] the IP that solved it reaches the backend without a cookie"
  assert_body_contains "$url" "E2E_BACKEND_OK" -H "X-Forwarded-For: 1.2.3.10"

  echo "[$SCENARIO] another IP is still challenged"
  assert_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" -H "X-Forwarded-For: 9.8.7.6"
}

run_scenario "$SCENARIO" "$HERE" body
