# OpenAPI documentation

This folder houses the hand-written OpenAPI spec that documents the HTTP API
surfaced by the Go services under `internal/`.

## Layout

```
root.yaml                # Main entry point referenced by tooling
components/
  schemas/               # JSON Schema fragments (requests, responses, entities)
  responses/             # Reusable HTTP response definitions
  security/              # Security schemes (bearer auth, API keys, ...)
paths/                   # Path items grouped by feature domain
```

Each YAML file describes one tree node (a schema, a response map, etc.) so that
the spec remains readable even as new endpoints are added. Use `$ref` with
relative paths to wire things together from `root.yaml`.

## Tooling

The Make targets now shell into the long-lived `openapi-tooling` Docker service,
which runs the official `redocly/cli` image with `docs/openapi` mounted at
`/spec`. Start it (and the rest of the dev tooling) once via `make
docker-run-dev`, then you can invoke the CLI directly if desired:

```
docker compose run --rm openapi-tooling lint root.yaml
docker compose run --rm openapi-tooling bundle root.yaml --output dist/openapi.yaml
```

Those commands are wrapped in the Makefile so you can lint or bundle the
multi-file spec with a single target:

```
make openapi-bundle
```

`make openapi-bundle` now does two things:

1. Bundles the multi-file YAML tree into `dist/openapi.yaml` (consumed by the
   Scalar container).
2. Generates a static HTML reference (Redocly’s `build-docs`) at
   `dist/reference/index.html` for quick sharing or publishing.

The generated bundle lands in `dist/openapi.yaml`, which is ignored by Git but
can be published to monitors, client generators, or shared with partners.

## Scalar preview

`docker-compose.yml` now exposes a `scalar-docs` service powered by the
`scalarapi/api-reference` image. The container watches `/docs` for OpenAPI files,
so the bundled artifact from `dist/openapi.yaml` is picked up automatically once
you mount that directory.

```
make openapi-bundle
docker compose up scalar-docs
```

Scalar serves an interactive “Try it” experience on <http://localhost:8081>.
Every time you re-run the bundle command the mounted `dist/openapi.yaml`
updates, so you only need to refresh the browser. Tweak the
`API_REFERENCE_CONFIG` environment variable in `docker-compose.yml` if you want
to adjust themes, layouts, default servers, or other UI options.
