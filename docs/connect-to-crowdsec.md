[Documentation](README.md) › Connect to CrowdSec

# Connect to CrowdSec

How the plugin authenticates to LAPI and AppSec, and how to encrypt those connections. The settings are listed in [Configuration › LAPI](configuration.md#lapi) and [Configuration › AppSec](configuration.md#appsec).

You can authenticate to LAPI either with `lapiKey` or with client certificates. Both options are described below.

## Generate a LAPI key

CrowdSec calls a program that enforces its decisions a *bouncer*. This plugin is one, and LAPI only answers a bouncer whose key it knows.

**With a CrowdSec that is already running**, create the key there, as described in the [CrowdSec documentation](https://docs.crowdsec.net/docs/user_guides/lapi_mgmt). The command prints the key once; set it as `lapiKey` in the middleware:

```bash
cscli bouncers add traefik
# CrowdSec in a container named crowdsec:
docker exec crowdsec cscli bouncers add traefik
```

**With the `docker-compose.yml` of this repository**, choose the key yourself. The CrowdSec image registers the value of `BOUNCER_KEY_TRAEFIK` as a key when it starts. Generate a long random value, for example with `openssl rand -hex 32`, and replace `FIXME-LAPI-KEY-1=` with it in both places:

```yaml
services:
  whoami2:
    labels:
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.lapiKey=FIXME-LAPI-KEY-1="
  crowdsec:
    environment:
      BOUNCER_KEY_TRAEFIK: FIXME-LAPI-KEY-1=
```

Then start all the containers:

```bash
docker compose up -d
```

To change the key later, first run `docker exec crowdsec cscli bouncers delete TRAEFIK`: the image does not update a key that is already registered.

**Check it.** `cscli bouncers list` shows the last time each key was used. LAPI rejects a wrong key, and the plugin treats that as a failure: by default, visitors without a known decision are banned (see [When a dependency is down](failure-modes.md#lapi)).

To keep the key out of the configuration, use `lapiKeyFile` (see [Read a value from a file](configuration.md#read-a-value-from-a-file)).

## Use certificates to authenticate with CrowdSec

With a client certificate, LAPI recognises the plugin by the certificate instead of a key. LAPI must be reached over HTTPS (next section). Set both the certificate and its private key:

```yaml
lapiScheme: https
lapiTlsCertificateAuthorityFile: /etc/traefik/crowdsec-certs/inter.pem
lapiTlsClientCertificateFile: /etc/traefik/crowdsec-certs/bouncer.pem
lapiTlsClientKeyFile: /etc/traefik/crowdsec-certs/bouncer-key.pem
```

The files must exist inside the Traefik container. CrowdSec must trust the authority that signed the certificate and allow its organizational unit (OU); in the CrowdSec image, `CACERT_FILE` and `BOUNCERS_ALLOWED_OU` set that.

[examples/tls-auth](../examples/tls-auth/README.md) is a full setup. Its `gencert` container runs `gencerts.sh`, which reads the certificate requests in `examples/tls-auth/in` and writes the certificates to a volume that Traefik and CrowdSec share.

If AppSec is on, it still needs a key: see [the AppSec key](#the-appsec-key).

## The AppSec key

AppSec accepts the same keys as LAPI. Leave `appsecKey` empty to send `lapiKey`, or set it to use another one. If LAPI uses client certificates and no `lapiKey` is set, set `appsecKey`. Without a valid key AppSec answers 401: the log shows `Remediation component is not authenticated.`, and with the default `bouncerAppsecFailureAction: passthrough` requests go through **uninspected**.

## Use HTTPS to communicate with LAPI

Set `lapiScheme` to `https`. The plugin then verifies CrowdSec's server certificate in one of three ways:

- **Publicly trusted certificate** (e.g. Let's Encrypt behind a reverse proxy): leave `lapiTlsCertificateAuthority` empty and `lapiTlsInsecureVerify` `false`. The system trust store is used (the `traefik` image ships `ca-certificates`).
- **Private or self-signed CA**: set `lapiTlsCertificateAuthority` (or `lapiTlsCertificateAuthorityFile`) to the PEM CA that signed CrowdSec's certificate.
- **No verification** (not for production): set `lapiTlsInsecureVerify` to `true`.

CrowdSec must be listening on HTTPS. See the [tls-auth example](../examples/tls-auth/README.md) or the [CrowdSec documentation](https://docs.crowdsec.net/docs/local_api/tls_auth/).

## Use HTTPS to communicate with AppSec

Set `appsecScheme` to `https` (if left empty, it follows `lapiScheme`, or is `https` when `lapiMode` is `alone`). AppSec uses its own `appsecTls…` settings, with the same three options as LAPI: system trust store, a private CA in `appsecTlsCertificateAuthority`, or `appsecTlsInsecureVerify: true`. The `lapiTls…` settings are not reused: with a private CA, set it for both.

To present a client certificate, set `appsecTlsClientCertificate` and `appsecTlsClientKey` (or their `File` variants). CrowdSec must be configured to accept it.
