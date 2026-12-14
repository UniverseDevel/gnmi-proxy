# gnmi-proxy documentation

| Page | What's in it |
|---|---|
| [Getting started](getting-started.md) | install, the first config, running, command-line flags, how each RPC is handled |
| [Configuration reference](configuration.md) | every field of the YAML file, relative paths, validation, YAML pitfalls |
| [Rewrites and rules](rewrites-and-rules.md) | renaming strings both ways; answering, filtering and failing requests |
| [Conversions](conversions.md) | changing leaf values: steps, maps, copies next to the leaf, converting back on Set, reuse, list keys, YANG types |
| [Sensitive values](sensitive-values.md) | masking secrets in replies and guarding Set requests |
| [Sharing a port](shared-port.md) | many targets on one address, picked by name; per-name certificates |
| [Chaining](chaining.md) | proxy to proxy by name, verified TLS, loop guard; devices through SSH, SOCKS5 or HTTP CONNECT jumps |
| [Reloading](reloading.md) | what applies live and how, draining, signals |
| [Admin endpoint and config API](admin.md) | health, readiness, Prometheus metrics; reading, checking and pushing the config over HTTP |
| [Security](security.md) | TLS, device credentials, what the proxy logs, hardening the config API |
| [Deployment](deployment.md) | binary, `deploy.sh` (systemd or Docker), container image, containerlab, Kubernetes |
| [Development](development.md) | tests, source layout, CI, releases |

Examples to start from are in [`../examples/`](../examples) and
[`../deploy/kubernetes/`](../deploy/kubernetes).
