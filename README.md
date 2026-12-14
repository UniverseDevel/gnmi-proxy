# gnmi-proxy

A small gNMI proxy that sits between a gNMI client and network devices and
changes what the client sees, per device, from a YAML file you can edit while it
runs.

```
gNMI client ──gNMI/TLS──► gnmi-proxy ──gNMI/TLS──► device
```

It needs no changes on the client or the device: point the client at the
proxy's port instead of the device.

## Features

- **Make a virtual device look like the real one.** Rename what differs (port
  names, models) both ways and answer paths the device lacks, so a client written
  for real routers runs unchanged against a lab. [Rewrites and rules](docs/rewrites-and-rules.md)
- **Convert values.** Turn `UP`/`DOWN` into `1`/`0`, scale counters, cut or
  reformat strings, in place or as a copy next to the leaf, and back on Set.
  Name path lists and step lists once and reuse them; select leaves by YANG type.
  [Conversions](docs/conversions.md)
- **Hide secrets.** Passwords and keys in replies become `***` (always the same,
  whatever the length); a client writing the mask back doesn't overwrite them.
  [Sensitive values](docs/sensitive-values.md)
- **Inject faults.** Fail a Get or Set on a path with a chosen gRPC code, or drop
  entries from replies, to test how a client handles errors.
  [Rules](docs/rewrites-and-rules.md#rules)
- **Share one port** between many devices, picked by gNMI target, `:authority` or
  TLS server name, with a certificate per name. [Sharing a port](docs/shared-port.md)
- **Chain proxies and use jumps**: send calls on to another gnmi-proxy that
  picks the device by name, and reach devices through SSH, SOCKS5 or HTTP CONNECT
  jumps, per target; local devices and several remote sites from one proxy.
  [Chaining](docs/chaining.md)
- **Reload everything live**, devices included: add, change or remove one without
  interrupting the others; open calls drain. [Reloading](docs/reloading.md)
- **Operate it**: health and readiness checks, Prometheus metrics, and an
  authenticated config API to read, check, push and roll back the config.
  [Admin endpoint and config API](docs/admin.md)
- **Run it anywhere**: a static binary, a systemd service, a container image,
  containerlab, Kubernetes. [Deployment](docs/deployment.md)

## Quick start

```bash
go install github.com/UniverseDevel/gnmi-proxy@latest
cat > proxy.yaml <<'EOF'
targets:
  - {name: router1, listen: ":57401", upstream: "192.0.2.11:9339"}
EOF
gnmi-proxy -config proxy.yaml
```

Then point your client at port 57401. Next steps:
[Getting started](docs/getting-started.md), the
[configuration reference](docs/configuration.md) and the
[examples](examples).

## Documentation

| Page | What's in it |
|---|---|
| [Getting started](docs/getting-started.md) | install, first config, flags, how each RPC is handled |
| [Configuration reference](docs/configuration.md) | every field, validation, YAML pitfalls |
| [Rewrites and rules](docs/rewrites-and-rules.md) | renaming, answering, filtering, failing |
| [Conversions](docs/conversions.md) | steps, maps, copies, reverse, reuse, list keys, YANG types |
| [Sensitive values](docs/sensitive-values.md) | masking and the Set guard |
| [Sharing a port](docs/shared-port.md) | routing by name, per-name certificates |
| [Chaining](docs/chaining.md) | proxy to proxy, loop guard, SSH/SOCKS5/HTTP CONNECT jumps |
| [Reloading](docs/reloading.md) | what applies live, draining, signals |
| [Admin endpoint and config API](docs/admin.md) | health, metrics, config API, `gnmi-proxy-ctl` |
| [Security](docs/security.md) | TLS, credentials, logs, config API hardening |
| [Deployment](docs/deployment.md) | binary, `deploy.sh`, container image, containerlab, Kubernetes |
| [Development](docs/development.md) | tests, source layout, CI |

## License

Apache License 2.0, see [LICENSE](LICENSE).
