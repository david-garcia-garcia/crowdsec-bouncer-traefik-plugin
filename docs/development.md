[Documentation](README.md) › Development

# Development

Run the tests and load the plugin from a checkout.

## Testing

Unit tests and lint (need Go 1.22 or later and [golangci-lint v2](https://golangci-lint.run/)):

```bash
make test
make lint
```

Traefik interprets the plugin with Yaegi v2, which does not support everything the Go compiler does. The `TestYaegi_` tests run parts of the plugin through the interpreter, and are skipped when the `yaegi` command is missing. Install the version that Traefik ships:

```bash
go install github.com/traefik/yaegi/v2/cmd/yaegi@v2.0.2
```

The end-to-end tests load the whole plugin with Yaegi v2 in Traefik.

Redis tests against a real server (need Docker):

```bash
make test_realredis
```

Mock end-to-end tests: a Traefik binary, which the script downloads, and a mock LAPI, no CrowdSec. See [their README](../tests/e2e/mock/README.md) for the tools they need and how to run one scenario:

```bash
make e2e_mock
```

Real-stack end-to-end tests: Traefik and CrowdSec in Docker, driven by Pester. They need Docker, Git and PowerShell 7; the script installs Pester if it is missing:

```bash
pwsh -File ./tests/e2e/real/Test-Integration.ps1
# or
make e2e_pester
```

`make test` also checks this documentation: every setting of the plugin must have its own heading in [configuration.md](configuration.md), and every relative link must point to an existing file and heading.

## Local mode

Traefik's local plugin mode loads a plugin from disk instead of the plugin catalog.
The Traefik static configuration declares the module name (see [Declare the plugin](configuration.md#declare-the-plugin)), and the sources go in a `./plugins-local` directory inside the working directory of the Traefik process:

```
./plugins-local/
    └── src
        └── github.com
            └── david-garcia-garcia
                └── crowdsec-bouncer-traefik-plugin
                    ├── plugin.go
                    ├── go.mod
                    ├── LICENSE
                    ├── Makefile
                    ├── README.md
                    └── vendor/*
```

For local development, `docker-compose.local.yml` reproduces this layout: it mounts the checkout into the Traefik container. It comes with a LAPI key for development, so it needs no setup:

```bash
docker compose -f docker-compose.local.yml up -d
```

Equivalent to

```bash
make run_local
```

The protected routes are `/foo`, `/bar`, `/bar2` and `/bar3` on <http://localhost:8000>. They answer 403 until CrowdSec has started and the plugin has downloaded the decisions. After changing the code, restart Traefik to load it: `make restart_local`.

## Documentation site

The pages under `docs/` are also published as a site on GitHub Pages, built with [Zensical](https://zensical.org/). Write them for GitHub as usual: `docs-site/site.py` stages a copy for the site, rewrites links (anything outside `docs/` points to GitHub), drops the breadcrumb line, and turns GitHub alerts into admonitions. The root `README.md` is not part of the site: keep it short, with the details in `docs/`. A new page also goes in the `nav` of `docs-site/mkdocs.yml`.

Preview it with live reload on <http://localhost:8000> (needs [uv](https://docs.astral.sh/uv/)):

```bash
uv run --no-project --with-requirements docs-site/requirements.txt python docs-site/site.py serve
```

`site.py build` builds the site into `docs-site/.site/` and fails on a link to a page or anchor that does not exist; the `Docs` workflow runs it on pull requests and publishes the site when a release lands on master.

The charts have their data in `.assets/charts/*.json`. After changing it, run `python docs-site/charts.py` to redraw the SVG files; the site build fails if one does not match its data.

The animated diagrams (`.assets/diagrams/*.svg`), such as the one of [Architecture](architecture.md), are drawn by `docs-site/diagrams.py`. After changing the boxes, connections or scenes of one, run `python docs-site/diagrams.py`; the site build fails if an SVG in `.assets/diagrams/` does not match it.

## Design notes

- [LAPI modes](decisions.md#lapi-modes): an animated diagram for each `lapiMode`.
- [traefikemulator](traefikemulator.md): the test helper that reproduces Traefik's router construction.
