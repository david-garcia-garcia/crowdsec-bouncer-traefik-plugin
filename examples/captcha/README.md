# Example
## Enabling captcha response from crowdsec

With a `captcha` decision, a suspicious visitor can prove they are human instead of being blocked.  
This plugin applies the `ban` and `captcha` remediations. Any other decision type, such as `throttle`, is applied as a ban by default ([`lapiRemediationFallback`](../../docs/configuration.md#lapiremediationfallback)).  

### Traefik configuration

The minimal configuration is defined below.  
This example works with any of these providers. Create a site key and a secret key with one of them, valid for the host you open in the browser:  
 - [hcaptcha](https://www.hcaptcha.com/)
 - [recaptcha](https://www.google.com/recaptcha/about/)
 - [turnstile](https://www.cloudflare.com/products/turnstile/)

All supported providers are listed in [Remediation](../../docs/concepts.md#remediation). For a self-hosted one, see [examples/custom-captcha](../custom-captcha/README.md).

```yaml
  labels:
      # Choose captcha provider
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaEnabled=true"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaProvider=hcaptcha"
      # Define captcha site key
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaSiteKey=FIXME"
      # Define captcha secret key
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaSecretKey=FIXME"
      # Secret that signs the cookie of a solved captcha: a long random value, not the provider's key
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaGateSecret=FIXME"
      # Define captcha grace period seconds
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaGracePeriodSeconds=86400"
      # Define captcha HTML file path
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaFilePath=/captcha.html"
```

The two keys and `captchaGateSecret` are required: with an empty one the middleware does not start. The `docker-compose.yml` of this example uses a grace period of 20 seconds, so that you can see the captcha again quickly.

The captcha HTML file must be present in the Traefik container (bind mounted or added during a custom build).  
It is not directly accessible from Traefik even when importing the plugin, so [download](https://raw.githubusercontent.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/master/captcha.html) it locally to expose it to Traefik.

```yaml 
  ...
  traefik:
    image: "traefik:v3.8.3"
    volumes:
      - './captcha.html:/captcha.html'
  ...
```
### Crowdsec configuration

Crowdsec by default will take the ban action on suspicious activity detected in logs.  
To instruct Crowdsec to use captcha remediation, change the `/etc/crowdsec/profiles.yaml`.   

2 modes are supported:
- Always return a captcha decision
- Return a captcha decision the first X times and then a ban decision.

The second mode could be used to prevent repeated malicious activity.
More information is available on configuring Crowdsec in the [official documentation](https://docs.crowdsec.net/docs/next/local_api/profiles/captcha_profile/).

```yaml
  ...
  crowdsec:
    image: crowdsecurity/crowdsec:v1.7.8
    volumes:
      # For captcha and ban mixed decision
      - './profiles.yaml:/etc/crowdsec/profiles.yaml:ro' 
      # For captcha only remediation
      # - './profiles_captcha_only.yaml:/etc/crowdsec/profiles.yaml:ro'
  ...
```
## Example navigation

You need Docker with Compose, `make`, and free ports 8000 and 8080. In `docker-compose.yml`, set `captchaProvider` and replace the three `FIXME` values. Then run, from the repository root:
```bash
make run_captcha
```

Send a normal request to the whoami server:
```bash
curl -i http://localhost:8000/foo
```

You should get a 200. On the first start, CrowdSec needs some time to download its collection, and requests get a 403 until it answers. `X-Real-Ip` in the response is your IP as the plugin sees it. With Docker it is usually the address of the Docker network gateway.

Add a captcha decision for your own IP (replace `10.0.0.20`):

```bash
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 4h --type captcha
```

![image decision captcha](image_decision_captcha.png)

Open http://localhost:8000/foo in a browser to see the captcha validation page. It can take up to 60 seconds, because in `live` mode the plugin keeps the previous answer for `lapiDefaultDecisionSeconds`.

![image captcha validation](image_captcha_validation.png)

Once solved, the browser goes back to the page. The captcha returns when the grace period ends, as long as the decision exists.

If you get a 403 instead of the captcha page, look for `crowdsec captcha template unavailable` in `docker logs traefik`: the plugin cannot read the file in `captchaFilePath`.

> Note, if your IP has a "ban" decision from crowdsec a captcha will not be asked and you will have to wait for the decision to expire or remove it manually.  

```bash
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 10m --type ban
docker exec crowdsec cscli decisions delete --ip 10.0.0.20
```

Stop the demo environment:
```bash
docker compose -f examples/captcha/docker-compose.yml down -v
```

## Captcha Workflow

> Context: The user has no decision attached to his IP

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the user IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

> Context: The user has a captcha decision attached to his IP. The solved captcha is remembered in a signed cookie, for captchaGracePeriodSeconds

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a Crowdsec Decision ?
    PluginCache-->>TraefikPlugin: Yes a Captcha Decision
    TraefikPlugin->>User: Please complete this captcha
    User->>TraefikPlugin: Fine, done!
    create participant ProviderCaptcha
    TraefikPlugin-->>ProviderCaptcha: Is the validation OK ?
    destroy ProviderCaptcha    
    ProviderCaptcha-->>TraefikPlugin: Yes
    TraefikPlugin->>User: Redirect to the same webpage, with the signed cookie
    User->>TraefikPlugin: Can I access that webpage (with the cookie)
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

> Context: The user has a ban decision attached to his IP

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a Crowdsec Decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Yes a ban Decision
    TraefikPlugin->>User: No, HTTP 403
```

## Captcha Configuration:

- Recaptcha

Choose v2 (challenge) and configure the domain to protect:  
![Recaptcha image](image_recaptcha.png)

- Turnstile

Create a widget in the Cloudflare dashboard, add the domain to protect, and copy its site key and secret key. Set `captchaProvider=turnstile`.

- Hcaptcha

Create a site in the hCaptcha dashboard, add the domain to protect, and copy its site key and your account secret. Set `captchaProvider=hcaptcha`.
