# Getting started

## Install

```bash
go install github.com/UniverseDevel/gnmi-proxy@latest
```

Or build from a checkout with `go build -o bin/ .` (the Go version is in
`go.mod`; no CGo). For the container image and running it as a service see
[Deployment](deployment.md).

## A first config

The smallest useful config forwards one device unchanged
([`examples/passthrough.yaml`](../examples/passthrough.yaml)):

```yaml
targets:
  - {name: router1, listen: ":57401", upstream: "192.0.2.11:9339"}
```

Start the proxy and point your client at port 57401 instead of the device:

```bash
gnmi-proxy -config proxy.yaml
gnmic -a 127.0.0.1:57401 --skip-verify -u <user> -p <password> capabilities
```

The client's login is passed to the device. The proxy serves a self-signed
certificate unless you give it one (`tls` in the [configuration](configuration.md)).

## Example: Cisco XRd for a client that expects IOS-XR routers

XRd (control-plane) has no hardware inventory model and only `GigabitEthernet`
ports. A client that reads the inventory and only knows faster ports fails
against it. With this profile it sees a router with `HundredGigE` ports and an
inventory, while the router keeps its own names
([`examples/xrd.yaml`](../examples/xrd.yaml)):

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

More examples:

| File | Shows |
|---|---|
| [`examples/convert.yaml`](../examples/convert.yaml) | conversions for monitoring, reuse, sensitive values |
| [`examples/faults.yaml`](../examples/faults.yaml) | error injection and filtering for client tests |
| [`examples/admin/`](../examples/admin) | admin endpoint with the config API and a token file |
| [`examples/containerlab/`](../examples/containerlab) | a proxy node in front of two SR Linux nodes on one shared port |
| [`examples/chaining/`](../examples/chaining) | a front proxy with local devices and two remote sites through jumps |
| [`deploy/kubernetes/`](../deploy/kubernetes) | kustomize manifests and a config |

## Command line

```bash
gnmi-proxy -config proxy.yaml          # run (default config file: gnmi-proxy.yaml)
gnmi-proxy -config proxy.yaml -v       # also log every rule hit, conversion and forwarded request
gnmi-proxy -config proxy.yaml -check   # validate the config (YANG models included) and exit
gnmi-proxy -config new.yaml -check -against proxy.yaml   # also list what a reload would change
gnmi-proxy -config proxy.yaml -admin-write   # allow config pushes through the admin API
gnmi-proxy -config proxy.yaml -jumps jumps.yaml   # reach devices through SSH/SOCKS5/HTTP CONNECT jumps
gnmi-proxy -hash-token < ops.token     # print the hash for admin.tokenFile (token read from stdin)
gnmi-proxy -version
kill -HUP <pid>                        # reload now instead of within 3 seconds (Linux)
```

| Flag | Meaning |
|---|---|
| `-config FILE` | the config file (default `gnmi-proxy.yaml`) |
| `-v` | debug log: rule hits, conversions, forwarded requests (paths only, never credentials) |
| `-check` | load and validate, print a summary, exit 0 or 1 |
| `-against FILE` | with `-check`: list the changes compared to FILE |
| `-admin-write` | allow writes through the [config API](admin.md#config-api); off by default |
| `-jumps FILE` | the [jumps file](chaining.md#jumps) (SSH, SOCKS5, HTTP CONNECT) for `dial.via`; the config API can't see or change it |
| `-hash-token` | read a token (16 characters or more) from stdin and print `sha256:<hex>`, then exit |
| `-version` | print the version and exit |

The log goes to stderr as `key=value` text.

## How each RPC is handled

| RPC | Handling |
|---|---|
| Capabilities | passed through |
| Get | per path: an `error` rule fails it; a `respond` rule answers it from the config; otherwise it is forwarded, the reply renamed, then `filter` rules applied. Then sensitive values are masked and conversions run, also on `respond` answers |
| Set | an `error` rule fails it; masked values are left out or refused; values are converted back (`reverse` conversions) and the request is forwarded with names rewritten |
| Subscribe | forwarded; paths and notifications renamed, then masked and converted |

On a [shared port](shared-port.md) the proxy first picks the target by name.
