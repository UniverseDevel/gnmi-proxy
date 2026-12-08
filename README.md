# gnmi-proxy

A small gNMI proxy that sits between a gNMI client and network devices and
changes what the client sees, per device, from a YAML file you can edit while it
runs.

```
gNMI client ──gNMI/TLS──► gnmi-proxy (one port per device) ──gNMI/TLS──► device
```

Use it to:

- **make a virtual device look like the real one**: a client written for real
  routers often trips over a lab image (missing models, other port names). The
  proxy answers the missing paths and renames what differs, so the client runs
  unchanged against the lab.
- **inject faults**: fail a Set or Get on a path with a chosen gRPC code, or drop
  entries from replies, to test how a client handles errors. Rules apply within
  seconds, without a restart.
- **pass traffic through** unchanged, as a starting point.

It needs no changes on the client or the device: point the client at the
proxy's port instead of the device.

## Install

```bash
go install github.com/UniverseDevel/gnmi-proxy@latest
```

Or build from a checkout: `go build -o bin/ .` (Go version in `go.mod`, no CGo).

## Run

```bash
gnmi-proxy -config proxy.yaml          # -v logs every rule hit and forwarded request
gnmi-proxy -config proxy.yaml -check   # validate the config and exit
```

`deploy.sh` builds it and runs it on a Linux host as a systemd service over SSH
(`STATION=user@host CONFIG=proxy.yaml ./deploy.sh`; `config` copies only the
config, `logs` follows the log).

## Example: Cisco XRd for a client that expects IOS-XR routers

XRd (control-plane) has no hardware inventory model and only `GigabitEthernet`
ports. A client that reads the inventory and only knows faster ports
fails against it. With this profile it sees a router with `HundredGigE` ports and
an inventory, while the router keeps its own names
([`examples/xrd.yaml`](examples/xrd.yaml)):

```yaml
targets:
  - {name: xrd1, listen: ":57601", upstream: "192.0.2.21:9339", profile: xrd, vars: {serial: XRD-0001}}

profiles:
  xrd:
    rewrites:
      - {device: GigabitEthernet, client: HundredGigE}
    rules:
      - name: inventory
        path: "Cisco-IOS-XR-platform-inventory-oper:platform-inventory/racks/rack[name=0]/attributes/basic-info"
        match: exact
        respond: '{"model-name": "XRD-CONTROL-PLANE", "serial-number": "{{.vars.serial}}", "firmware-version": "24.4.2"}'
```

More: [`examples/passthrough.yaml`](examples/passthrough.yaml),
[`examples/faults.yaml`](examples/faults.yaml).

## How each RPC is handled

| RPC | Handling |
|---|---|
| Capabilities | passed through |
| Get | per path: an `error` rule fails it; a `respond` rule answers it from the config; otherwise it is forwarded, the reply renamed, then `filter` rules applied |
| Set | an `error` rule fails it; otherwise forwarded with names rewritten |
| Subscribe | passed through, paths and notifications renamed |

## Configuration

```yaml
tls:                      # optional: the certificate the proxy serves
  cert: proxy.crt         # default: a self-signed one generated at start
  key: proxy.key
targets:                  # one listener per device
  - name: r1              # used in logs and templates
    listen: ":57601"      # where the client connects
    upstream: "192.0.2.21:9339"
    upstreamTLS: skip-verify   # default (TLS, certificate not checked) or insecure (plaintext)
    profile: xrd          # optional; none = plain passthrough
    vars: {serial: SN1}   # for respond templates: {{.vars.serial}}
profiles:
  xrd:
    rewrites: [...]
    rules: [...]
```

**Rewrites** (`{device: A, client: B}`): plain string replacement in path element
names, keys and JSON or string values. Requests get `B` replaced with `A`,
replies `A` with `B`. Choose strings that only occur where you mean them.

**Rules** are checked in order; the first matching rule of each kind wins.

| Field | Meaning |
|---|---|
| `name` | for logs |
| `path` | the path as the client sends it: `origin:elem/elem[key=value]`, keys sorted |
| `match` | `prefix` (default) or `exact` |
| `ops` | `[get]` (default), `[set]` or `[get, set]` |
| `respond` | answer a Get with this JSON, a Go template with `.target` and `.vars`; checked at load |
| `filter` | `{list, field, drop}`: drop the entries of every JSON list `list` whose `field` matches the regex `drop`; Get only |
| `error` | `{code, message}`: fail with this gRPC code (`UNAVAILABLE`, `NOT_FOUND`, …) |

Each rule has exactly one of `respond`, `filter` and `error`.

**Reloading:** the file is checked every 3 seconds. Rules, rewrites, profiles and
vars change live; a broken file is logged and the previous config kept. New
targets or a changed `listen`, `upstream` or `upstreamTLS` need a restart.

## Authentication and TLS

- Request metadata, including gNMI `username`/`password`, is passed to the
  device unchanged; the proxy doesn't store or log it. The device authenticates
  as usual.
- The proxy ends TLS on both sides, since it has to read the messages: the
  client sees the proxy's certificate, not the device's. Use `tls.cert`/`tls.key`
  for a client that verifies certificates.
- Client certificates (mTLS) are not forwarded, and the proxy presents none to
  the device.

## Development

```bash
go vet ./... && go test ./...
```

The tests run a fake gNMI device and the proxy in-process; no device needed.

## License

Apache License 2.0, see [LICENSE](LICENSE).
