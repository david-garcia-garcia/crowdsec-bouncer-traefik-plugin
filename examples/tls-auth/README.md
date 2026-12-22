# Example

## Using https communication and tls authentication with Crowdsec

##### Summary

This example demonstrates the use of https between the Traefik plugin and the Crowdsec LAPI.

It is possible to communicate with the LAPI in https and still authenticate with API key.
You can add the client TLS certificate generated to authenticate without any Token in the plugin.

However, note that it is not possible to authenticate with TLS client certificate without https setup for the LAPI.

##### Details

Simple HTTPS communication: It is possible to talk to Crowdsec LAPI which is configured with a self-signed certificate
In that case, either provide its Certificate Authority or set **lapiTlsInsecureVerify** to true, which disables the verification (not for production).

It is recommended to validate the certificate presented by Crowdsec LAPI using the Certificate Authority which created it.

You can provide the Certificate Authority using:

- A file path readable by Traefik

```yaml
http:
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          lapiTlsCertificateAuthorityFile: /etc/traefik/certs/crowdsecCA.pem
```

- The PEM encoded certificate as a text variable

In a dynamic configuration file of Traefik

```yaml
http:
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          lapiTlsCertificateAuthority: |-
            -----BEGIN CERTIFICATE-----
            MIIEBzCCAu+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwgZQxCzAJBgNVBAYTAlVT
            MRAwDgYDVQQHDAdTZWF0dGxlMRMwEQYDVQQIDApXYXNoaW5ndG9uMSIwIAYDVQQK
            ...
            C6qNieSwcvWL7C03ri0DefTQMY54r5wP33QU5hJ71JoaZI3YTeT0Nf+NRL4hM++w
            Q0veeNzBQXg1f/JxfeA39IDIX1kiCf71tGlT
            -----END CERTIFICATE-----
```

With the docker provider, as a label

```yaml
services:
  whoami-foo:
    image: traefik/whoami
    labels:
      - |
        traefik.http.middlewares.crowdsec-foo.plugin.bouncer.lapiTlsCertificateAuthority=
        -----BEGIN CERTIFICATE-----
        MIIEBzCCAu+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwgZQxCzAJBgNVBAYTAlVT
        MRAwDgYDVQQHDAdTZWF0dGxlMRMwEQYDVQQIDApXYXNoaW5ndG9uMSIwIAYDVQQK
        ...
        C6qNieSwcvWL7C03ri0DefTQMY54r5wP33QU5hJ71JoaZI3YTeT0Nf+NRL4hM++w
        Q0veeNzBQXg1f/JxfeA39IDIX1kiCf71tGlT
        -----END CERTIFICATE-----
```

At startup, certificates are created in a shared docker volume by a sidecar container (`gencert`) which exits after. Traefik and CrowdSec wait for it to finish.

The plugin, inside Traefik, uses the client and CA certificates.
CrowdSec uses the server and CA certificates.

The service `whoami-bar` authenticates to LAPI with a **client certificate** signed by the CA. It also sets `lapiKey`, because AppSec authenticates with an API key and reuses `lapiKey` when `appsecKey` is empty.

The service `whoami-foo` authenticates with an **API key** over HTTPS after verifying the server certificate with the CA. Its middleware has its own name, `crowdsec-foo`, because Traefik drops a middleware that two containers define with different settings.

##### Run it

You need Docker with Compose, `make`, and free ports 8000 and 8080. The first run builds the `gencert` image, which downloads `cfssl` from GitHub. From the repository root:

```bash
make run_tlsauth
```

Access to a route that communicates via https and authenticates with a client certificate:

```bash
curl -i http://localhost:8000/bar
```

You should get a 200. On the first start, CrowdSec needs some time to download its collections, and requests get a 403 until it answers. If you get a 404, the middleware did not load: look for `New:validateParams` in `docker logs traefik`.

Check that the bouncer authenticated with its certificate. Its `Auth Type` is `tls`:

```bash
docker exec crowdsec cscli bouncers list
```

This route authenticates with the API key:

```bash
curl -i http://localhost:8000/foo
```

The Traefik dashboard is on http://localhost:8080/dashboard/

Note:

> Traefik and CrowdSec need to be restarted if the certificates are regenerated after they start

Stop it, and delete the certificates:

```bash
docker compose -f examples/tls-auth/docker-compose.yml down -v
```

## Separate LAPI and Appsec HTTP/S config

To separate TLS config for LAPI and Appsec, use the `appsecTls...` counterpart of each `lapiTls...` setting.
The `lapiTls...` settings never apply to AppSec: with a private CA, set it for both.
Set `appsecScheme` to `http` or `https` (lowercase). When it is empty, AppSec uses the scheme of LAPI, but still its own `appsecTls...` settings.
