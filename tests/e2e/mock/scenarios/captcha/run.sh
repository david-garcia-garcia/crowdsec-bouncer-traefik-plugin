#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../lib/common.sh
source "$HERE/../../lib/common.sh"

SCENARIO=captcha

# Solve POST: dummy form field → mocklapi /siteverify → 302 + gate cookie.
# Status stays 200 for captcha page vs backend, so later GETs gate on the body.
body() {
  check_solve_on_unlisted_host
  check_solve_shared_across_subdomains
}

# gate_set_cookie HEADERS_FILE: the Set-Cookie value of the gate cookie in a curl header dump, or nothing.
gate_set_cookie() {
  tr -d '\r' <"$1" | grep -i -m1 '^set-cookie:[[:space:]]*crowdsec_captcha_gate=' \
    | sed 's/^[^:]*:[[:space:]]*//' || true
}

# 127.0.0.1 matches no bouncerCaptchaGateCookieDomains entry, so this covers the host-only cookie.
check_solve_on_unlisted_host() {
  local url="http://127.0.0.1:${WEB_PORT}/foo"
  local solve_headers="$WORKDIR/solve.headers"

  echo "[$SCENARIO] adding captcha decisions for 1.2.3.4 (solve) and 9.8.7.6 (bind-IP)"
  lapi_add_decision 1.2.3.4 captcha 5m
  lapi_add_decision 9.8.7.6 captcha 5m

  echo "[$SCENARIO] captcha page must be served once the decision is polled (200 + marker)"
  wait_for_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" 60 -H "X-Forwarded-For: 1.2.3.4"
  wait_for_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" 60 -H "X-Forwarded-For: 9.8.7.6"

  echo "[$SCENARIO] captcha response Content-Type is HTML"
  assert_header "$url" Content-Type "text/html; charset=utf-8" -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] captcha response is HTTP 200 (the captcha page itself, not a 403)"
  assert_status "$url" 200 -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] non-flagged IP must still pass through to the backend"
  assert_status "$url" 200 -H "X-Forwarded-For: 5.6.7.8"

  echo "[$SCENARIO] POST without dummy field still serves the captcha page"
  assert_status "$url" 200 -X POST -H "X-Forwarded-For: 1.2.3.4"
  assert_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" -X POST -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] POST dummy-captcha-response issues 302 and crowdsec_captcha_gate"
  local solve_status solve_body="$WORKDIR/solve.body" set_cookie="" cookie=""
  # Token in query and body: Yaegi FormValue often misses the POST body.
  solve_status=$(curl -sS -D "$solve_headers" -o "$solve_body" -w '%{http_code}' \
    -X POST --data-urlencode "dummy-captcha-response=ok" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -H "X-Forwarded-For: 1.2.3.4" \
    "${url}?dummy-captcha-response=ok")
  set_cookie=$(gate_set_cookie "$solve_headers")
  cookie="${set_cookie%%;*}"
  if [[ "$solve_status" != "302" || -z "$cookie" ]]; then
    {
      echo "[$SCENARIO] solve expected 302 + crowdsec_captcha_gate, got $solve_status cookie='$cookie'"
      cat "$solve_headers" || true
      cat "$solve_body" || true
    } | tee "$WORKDIR/failure.txt" >&2
    return 1
  fi
  if [[ "${set_cookie,,}" == *"domain="* ]]; then
    echo "[$SCENARIO] a solve on 127.0.0.1 expected no Domain, got '$set_cookie'" | tee "$WORKDIR/failure.txt" >&2
    return 1
  fi

  echo "[$SCENARIO] GET with gate cookie and same IP reaches the backend"
  assert_body_contains "$url" "E2E_BACKEND_OK" -H "Cookie: $cookie" -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] GET without cookie still serves the captcha page"
  assert_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" -H "X-Forwarded-For: 1.2.3.4"

  echo "[$SCENARIO] GET with gate cookie and another captcha IP is still challenged (bind-IP)"
  assert_body_contains "$url" "E2E_CAPTCHA_PAGE_MARKER" -H "Cookie: $cookie" -H "X-Forwarded-For: 9.8.7.6"
}

# bouncerCaptchaGateCookieDomains: [example.com]. curl's cookie jar plays the browser: it decides which host gets the cookie.
# The solve is new, so every GET below runs well inside the 10-second grace period.
check_solve_shared_across_subdomains() {
  local solve_headers="$WORKDIR/solve.headers" solve_body="$WORKDIR/solve.body" jar="$WORKDIR/cookies.jar"
  local app="http://app.example.com:${WEB_PORT}/foo"
  local api="http://api.example.com:${WEB_PORT}/foo"
  local unrelated="http://apiexample.com:${WEB_PORT}/foo"
  local browser=(
    --resolve "app.example.com:${WEB_PORT}:127.0.0.1"
    --resolve "api.example.com:${WEB_PORT}:127.0.0.1"
    --resolve "apiexample.com:${WEB_PORT}:127.0.0.1"
    -H "X-Forwarded-For: 1.2.3.4"
  )

  echo "[$SCENARIO] api.example.com is challenged before any solve"
  assert_body_contains "$api" "E2E_CAPTCHA_PAGE_MARKER" "${browser[@]}"

  echo "[$SCENARIO] solve on app.example.com sets a gate cookie with Domain=example.com"
  local solve_status set_cookie=""
  solve_status=$(curl -sS -D "$solve_headers" -o "$solve_body" -w '%{http_code}' "${browser[@]}" -c "$jar" \
    -X POST --data-urlencode "dummy-captcha-response=ok" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    "${app}?dummy-captcha-response=ok")
  set_cookie=$(gate_set_cookie "$solve_headers")
  if [[ "$solve_status" != "302" || "$set_cookie" != *"; Domain=example.com;"* ]]; then
    echo "[$SCENARIO] solve expected 302 + Domain=example.com, got $solve_status '$set_cookie'" \
      | tee "$WORKDIR/failure.txt" >&2
    return 1
  fi

  echo "[$SCENARIO] apiexample.com does not get the cookie and is still challenged"
  assert_body_contains "$unrelated" "E2E_CAPTCHA_PAGE_MARKER" "${browser[@]}" -b "$jar"

  echo "[$SCENARIO] an invalid gate cookie sent first does not hide the valid one"
  assert_body_contains "$api" "E2E_BACKEND_OK" "${browser[@]}" \
    -H "Cookie: crowdsec_captcha_gate=v1.1.1.1.2.3.4.invalid; ${set_cookie%%;*}"

  # Last, so a pass here also proves the cookie had not expired during the checks above.
  echo "[$SCENARIO] api.example.com gets the cookie and reaches the backend"
  assert_body_contains "$api" "E2E_BACKEND_OK" "${browser[@]}" -b "$jar"
}

run_scenario "$SCENARIO" "$HERE" body
