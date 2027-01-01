[Documentation](README.md) › reCAPTCHA Enterprise

# reCAPTCHA Enterprise

How to serve the captcha page with a reCAPTCHA key from the Google Cloud console, and how the plugin checks the answer. The provider value is `captchaProvider: recaptcha-enterprise`.

## Which provider to use

Google has two ways to validate a reCAPTCHA token, and the key decides which one applies:

| Your key | `captchaProvider` | How the plugin validates |
| --- | --- | --- |
| Classic v2 checkbox key with a secret key, including one that Google migrated into a Cloud project | `recaptcha` | `siteverify`, with `captchaSecretKey` |
| Key created in the Google Cloud console | `recaptcha-enterprise` | An assessment in your Cloud project, with an API key |

The `custom` provider cannot replace `recaptcha-enterprise`: it only speaks the `siteverify` format.

A Cloud key has one of two types, and `captchaEnterpriseKeyType` must match it:

- **`checkbox`**: the visitor ticks a box, and may get a puzzle.
- **`score`**: there is nothing to click. The page runs the check on its own and Google returns a score from 0 (likely a bot) to 1 (likely a person). A visitor under your minimum is refused and has no puzzle to solve instead.

## Set it up

**1. In Google Cloud.** In the project that will hold the key, enable the reCAPTCHA Enterprise API, [create a website key](https://cloud.google.com/recaptcha/docs/create-key-website) of the type you want that allows your domain, and create an API key that may call the reCAPTCHA Enterprise API.

**2. In Traefik.** Mount [captcha.html](../captcha.html) in the Traefik container at `/captcha.html` (the default [`captchaFilePath`](configuration.md#captchafilepath)). Traefik must be able to reach `https://recaptchaenterprise.googleapis.com` directly: this call does not use `HTTP_PROXY` or `HTTPS_PROXY`.

**3. The middleware.** A `checkbox` key, added to a middleware that already uses LAPI or AppSec:

```yaml
http:
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          bouncerEnabled: true
          captchaEnabled: true
          captchaProvider: recaptcha-enterprise
          captchaSiteKey: FIXME # the key id from Google Cloud
          captchaGateSecret: FIXME # a long random value of your own
          captchaEnterpriseKeyType: checkbox
          captchaEnterpriseProjectId: my-project
          captchaEnterpriseApiKey: FIXME # or captchaEnterpriseApiKeyFile
```

For a `score` key, the action and the minimum score are required:

```yaml
captchaEnterpriseKeyType: score
captchaEnterpriseAction: login
captchaEnterpriseMinScore: "0.5"
```

**4. Check it.** Force a captcha as in [Test a ban or a captcha](how-to/test-ban-or-captcha.md) and open the page in a browser. After the check, the browser is redirected to the page you asked for. When the check fails, the page shows a code: see [When the check fails](#when-the-check-fails).

## Config

| Setting | `checkbox` | `score` |
| --- | --- | --- |
| [`captchaEnterpriseKeyType`](configuration.md#captchaenterprisekeytype) | required | required |
| [`captchaEnterpriseProjectId`](configuration.md#captchaenterpriseprojectid) | required | required |
| [`captchaEnterpriseApiKey`](configuration.md#captchaenterpriseapikey) (or `captchaEnterpriseApiKeyFile`) | required | required |
| [`captchaEnterpriseAction`](configuration.md#captchaenterpriseaction) | optional; when empty, the action is not checked | required |
| [`captchaEnterpriseMinScore`](configuration.md#captchaenterpriseminscore) | optional; when empty, the score is not checked | required, more than `0` and at most `1` |
| [`captchaEnterpriseScoreDelayMilliseconds`](configuration.md#captchaenterprisescoredelaymilliseconds) | not used | optional, `0` to `10000`, default `1000` |

`captchaSiteKey` is required as for every provider, and so is `captchaGateSecret` unless [`captchaGateMode`](configuration.md#captchagatemode) is `ip`. `captchaSecretKey` is not used. A missing or invalid value stops the middleware at startup with an error that names the setting. All of them are read only on the middleware with `captchaEnabled: true`; other routers reuse the captcha with [`captchaInstanceName`](configuration.md#captchainstancename).

## Request path

1. A request that must solve a captcha gets the captcha page with HTTP 200.
2. The browser loads Google's script and gets a token: after the tick for `checkbox`; for `score`, on its own, once the script has loaded and `captchaEnterpriseScoreDelayMilliseconds` has passed.
3. The page posts the token to the URL the visitor asked for. The plugin answers that POST itself; it does not reach your application.
4. The plugin validates the token with Google (see [Verifiers](#verifiers)) and answers:

| Result | Answer |
| --- | --- |
| Passed | HTTP 302 to the same URL, with the signed `crowdsec_captcha_gate` cookie (none with `captchaGateMode: ip`) and the verdict header `a=captcha,r=solved`. The visitor is not asked again for `captchaGracePeriodSeconds`. |
| No token, or not a POST | The captcha page, as on the first visit. |
| Refused by Google, or by your action or minimum score | The captcha page with the reason. |
| Google could not be reached, refused the plugin's own request, or answered something unreadable | The captcha page with the reason. The visitor does not get through. |

After a refusal or an error, a `checkbox` page shows the box again. A `score` page does not run the check again on its own, so a visitor who keeps failing does not loop: the page shows the reason and a **Try again** button.

## Verifiers

For `recaptcha-enterprise`, the plugin sends one `POST` to `https://recaptchaenterprise.googleapis.com/v1/projects/<project>/assessments`, with the API key in the `X-Goog-Api-Key` header and [`captchaSiteverifyHttpTimeout`](configuration.md#captchasiteverifyhttptimeout) as timeout. It sends the token, the site key, the visitor's IP (the one the [trusted proxy settings](how-to/behind-proxy.md) resolve), and the expected action when one is set.

The token passes when all of these hold, checked in this order:

1. Google says the token is valid.
2. The token's action equals `captchaEnterpriseAction`, ignoring case, when an action is set.
3. The score is at least `captchaEnterpriseMinScore`, when a minimum is set.

A `checkbox` key with no action and no minimum score passes on the first condition alone.

## When the check fails

The page shows a code, and the plugin logs it at most once every 5 seconds: `captcha:ServeHTTP:rejected:<code>` when the token was refused, WARN `captcha:ServeHTTP:validate` when Google could not decide. Every code is listed under [`captchaFilePath`](configuration.md#captchafilepath). The usual setup mistakes:

| Code | Page | Likely cause |
| --- | --- | --- |
| `SCRIPT_LOAD_FAILED` | both | The network or an extension blocks Google's script. On a `score` page, also a site key that is a `checkbox` key. |
| `EXECUTE_FAILED` | `score` | The site key does not exist, or does not allow this domain. |
| `WIDGET_ERROR` | `checkbox` | The site key is a `score` key, or does not allow this domain. |
| `VERIFIER_CONFIG` | both | Google refused the assessment with a 4xx: wrong API key, or a project the key does not belong to. |
| `KEY_MISMATCH` | both | The token was issued for another site key. |
| `ACTION_MISMATCH` | both | The page asked for another action than `captchaEnterpriseAction`, for example a custom template with a fixed action. |
| `LOW_SCORE` | both | The score is under the minimum. The INFO log line carries `score` and `minScore`: use it to choose the value. |

The first three are seen only in the browser: the plugin gets no request and logs nothing.

If every captcha is served as a ban instead (`a=ban,r=captcha-downgrade`), the page could not be loaded: see [`captchaFilePath`](configuration.md#captchafilepath).

## Widgets

The stock `captcha.html` works with both key types. A custom template needs more for a `score` key than for a `checkbox` key:

| | `checkbox` | `score` |
| --- | --- | --- |
| Script (`{{ .FrontendJS }}`) | `https://www.google.com/recaptcha/enterprise.js` | the same with `?render=<site key>` |
| `{{ .FrontendKey }}`, the class of the widget | `g-recaptcha` | empty |
| `{{ .DrawCheckbox }}` | not empty | empty |
| `{{ .BootScript }}` | empty | the script that runs the check and submits the form; empty after a refusal or an error |
| Token field | added to the form by Google's script | a hidden input with id and name `g-recaptcha-response`, in a form with id `captcha-form` |

A `score` template must print `{{ .BootScript }}` inside a `<script>` element placed after the form. Any template also needs the hidden `crowdsec_captcha_challenge` field described under [`captchaFilePath`](configuration.md#captchafilepath). The other values are `{{ .SiteKey }}`, `{{ .Action }}`, `{{ .Status }}` (the code; empty on a first visit), and `{{ .Domain }}`.

## Out of scope

- Service account or OAuth authentication for the assessment call: only an API key works.
- Policy-based challenge keys as a third key type.
- A minimum score for hCaptcha, Turnstile, or classic reCAPTCHA.
