# Example

Read the [captcha example](../captcha/README.md) before this, to better understand what is done here.

### Traefik configuration

The minimal configuration is defined below to implement custom captcha.  
This documentation use https://github.com/a-ve/wicketkeeper, a self-hosted captcha provider with an API similar to the big providers.

Minimal API requirement:

- the JS file URL to load the captcha on the served `captcha.html`
- the HTML className to tell to the JS where to display the challenge
- the verify URL endpoint that receives `secret`, `response` and `remoteip`, as a form or as JSON (`captchaCustomValidateBody: json`), and answers `Content-Type: application/json` with a `success` field
- the name of the field when you POST the resolved captcha to Traefik
- the challenge URL the widget fetches from the browser, when the provider has one

- a JS file that honours `data-callback` on the div that contains the captcha, if you use the template of this example

The browser must reach the JS file and the challenge URL while the captcha is still unsolved. Here
wicketkeeper has its own router (`captcha.localhost`), without the middleware, so nothing blocks them.
If you serve them on a protected router instead, `captchaCustomJsUrl` and `captchaCustomChallengeUrl`
let those two exact paths through to the origin. Banned clients never get that passthrough.

```yaml
  whoami-foo:
    ...
    labels:
      # Choose captcha provider
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaEnabled=true"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaProvider=custom"
      # Define captcha grace period seconds
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaGracePeriodSeconds=86400"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomJsUrl=http://captcha.localhost:8000/fast.js"
      # The widget fetches this from the browser, so it is rendered in captcha.html and passed through to the origin
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomChallengeUrl=http://captcha.localhost:8000/v0/challenge"
      # The plugin calls this from inside the Traefik container, so it uses the wicketkeeper service name, not captcha.localhost
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomValidateUrl=http://wicketkeeper:8080/v0/siteverify"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomKey=wicketkeeper"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomResponse=wicketkeeper_solution"
      # Required for every provider, even if yours does not use them: any non-empty value
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaSiteKey=wicketkeeper"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaSecretKey=wicketkeeper"
      # Secret that signs the cookie of a solved captcha: a long random value
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaGateSecret=FIXME"
      # Define captcha HTML file path
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaFilePath=/captcha.html"
```

```yaml
wicketkeeper:
  image: ghcr.io/a-ve/wicketkeeper:v0.1.4
  user: root
  labels:
    - "traefik.enable=true"
    - "traefik.http.routers.router-wicketkeeper.rule=Host(`captcha.localhost`)"
    - "traefik.http.routers.router-wicketkeeper.entrypoints=web"
    - "traefik.http.services.service-wicketkeeper.loadbalancer.server.port=8080"
  environment:
    - LISTEN_PORT=8080
    - REDIS_ADDR=redis:6379
    - DIFFICULTY=4
    - ALLOWED_ORIGINS=*
    - PRIVATE_KEY_PATH=/data/wicketkeeper.key
  volumes:
    - ./data:/data
  depends_on:
    - redis
redis:
  image: redis/redis-stack-server:7.4.0-v8
```

`data-challenge-url` comes from `captchaCustomChallengeUrl`, so the endpoint is configured once
on the middleware instead of being hard-coded in the template:

```html
<div id="captcha" class="{{ .FrontendKey }}" data-sitekey="{{ .SiteKey }}" data-callback="captchaCallback" data-challenge-url="{{ .ChallengeURL }}">
```

## Example navigation

You need Docker with Compose, `make`, and free ports 8000 and 8080. From the repository root:

```bash
make run_custom_captcha
```

Send a normal request to the whoami server:

```bash
curl -i http://localhost:8000/foo
```

You should get a 200. On the first start, CrowdSec needs some time to download its collection, and requests get a 403 until it answers. `X-Real-Ip` in the response is your IP as the plugin sees it. With Docker it is usually the address of the Docker network gateway.

Add a captcha decision for your own IP (replace `10.0.0.20`):

```bash
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 10m --type captcha
```

Open http://localhost:8000/foo in a browser: the captcha page is served at once, because this example uses `lapiMode=none` (no cache). Once solved, the browser goes back to whoami. The compose file sets a grace period of 20 seconds; after that the captcha is asked again.

Stop the demo environment:

```bash
docker compose -f examples/custom-captcha/docker-compose.yml down -v
```
