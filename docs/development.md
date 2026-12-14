# Development

```bash
go vet ./... && go test ./...
```

The tests run fake gNMI devices and the proxy in-process; no device needed.
They cover rewrites, rules, conversions (steps, maps, copies, reverse, reuse,
YANG types), sensitive values, live reload with clients connected, shared-port
routing, chains of proxies, the loop guard, jumps through in-process SSH, SOCKS5
and HTTP CONNECT servers, the admin endpoint, call limits,
masking that fails closed, template and number limits, and that every example
config loads.

## Source layout

| File | What's in it |
|---|---|
| `main.go` | flags, start-up, signals, `-check` |
| `config.go` | the YAML types, loading and compiling a config, validation |
| `reload.go` | the config store: file watch, reload, change summaries |
| `manager.go` | listeners per address, routing by name, certificates, draining |
| `chain.go` | `dial` (name upstream, TLS checks), loop guard, jumps (SSH, SOCKS5, HTTP CONNECT) |
| `proxy.go` | the gNMI RPCs for one target |
| `limits.go` | call limits: deadlines, slots, the reply byte budget, cached metric series |
| `rewrite.go` | rewrites, path strings, JSON helpers, filters |
| `convert.go` | conversions: steps, maps, reuse, leaf walking, reverse |
| `sensitive.go` | masking and the Set guard |
| `schema.go` | YANG models: list keys and leaf types |
| `template.go` | parsing config templates with limits (`respond`, `format`, `dial` names) |
| `admin.go` | the admin config |
| `adminserver.go` | the admin HTTP endpoint (health, metrics) |
| `metrics.go` | Prometheus metrics, version |
| `cert.go` | the self-signed certificate |

## CI

`.github/workflows/ci.yml` runs vet, tests and a build on Linux, macOS and
Windows; on Linux it also runs the tests with the race detector, checks every example config with `-check`, renders
the kustomize base and builds the image. `.github/workflows/image.yml` publishes
the image on `v*` tags.

## Windows

`go build` and `go vet` work natively. If endpoint protection blocks freshly
built test binaries, run the tests in WSL or cross-compile them
(`GOOS=linux go test -c`) and run them on a Linux host.
