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
- **convert values**: turn `UP`/`DOWN` into `1`/`0`, scale counters, cut or
  reformat strings, so a monitoring pipeline (e.g. Prometheus) gets numbers. The
  converted value can replace the original or sit next to it, and can be
  converted back when a client sets it.
- **inject faults**: fail a Set or Get on a path with a chosen gRPC code, or drop
  entries from replies, to test how a client handles errors.
- **pass traffic through** unchanged, as a starting point.

Everything, including the list of devices, reloads live: add, change or remove a
device without interrupting the others.

It needs no changes on the client or the device: point the client at the
proxy's port instead of the device.

## Install

```bash
go install github.com/UniverseDevel/gnmi-proxy@latest
```

Or build from a checkout: `go build -o bin/ .` (Go version in `go.mod`, no CGo).

## Run

```bash
gnmi-proxy -config proxy.yaml          # -v logs every rule hit, conversion and forwarded request
gnmi-proxy -config proxy.yaml -check   # validate the config (YANG models included) and exit
gnmi-proxy -config new.yaml -check -against proxy.yaml   # also list what a reload would change
kill -HUP <pid>                        # reload now instead of within 3 seconds (Linux)
```

`deploy.sh` builds it and runs it on a Linux host as a systemd service over SSH
(`STATION=user@host CONFIG=proxy.yaml ./deploy.sh`). `config` checks a new
config on the host and only then swaps it in, `reload` reloads at once
(`systemctl reload gnmi-proxy`), `logs` follows the log.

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

More: [`examples/convert.yaml`](examples/convert.yaml),
[`examples/passthrough.yaml`](examples/passthrough.yaml),
[`examples/faults.yaml`](examples/faults.yaml).

## How each RPC is handled

| RPC | Handling |
|---|---|
| Capabilities | passed through |
| Get | per path: an `error` rule fails it; a `respond` rule answers it from the config; otherwise it is forwarded, the reply renamed, then `filter` rules applied. Then conversions, also on `respond` answers |
| Set | an `error` rule fails it; otherwise values are converted back (`reverse` conversions) and it is forwarded with names rewritten |
| Subscribe | passed through; paths and notifications renamed, then conversions |

## Configuration

Relative file paths (`tls`, `schema.dirs`) are relative to the config file.

```yaml
tls:                      # optional: the certificate the proxy serves
  cert: proxy.crt         # default: a self-signed one generated at start
  key: proxy.key
drainTimeout: 10s         # how long removed or changed listeners and upstreams keep open calls
schema:                   # optional: YANG models, for list keys inside JSON (see Conversions)
  dirs: [yang/]
maps: {...}               # named value maps for conversions
targets:                  # one listener per device
  - name: r1              # used in logs and templates
    listen: ":57601"      # where the client connects
    upstream: "192.0.2.21:9339"
    upstreamTLS: skip-verify   # default (TLS, certificate not checked) or insecure (plaintext)
    profile: xrd          # optional; none = plain passthrough
    vars: {serial: SN1}   # for respond and format templates: {{.vars.serial}}
profiles:
  xrd:
    rewrites: [...]
    rules: [...]
    conversions: [...]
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

## Conversions

Conversions change leaf values in replies. Each one selects leaves by regular
expressions on the leaf path and runs the value through its steps:

```yaml
maps:
  oper-status:
    values: {UP: 1, DOWN: 0}
    default: -1           # for values not listed; without it they are kept
    ignoreCase: true
profiles:
  p:
    conversions:
      - name: oper status
        path: 'interface\[name=Hu[^\]]*\]/state/oper-status$'
        exclude: 'Mgmt'                  # optional
        value: '^[A-Z]'                  # optional: only values matching this
        as: '{{.name}}-value'            # optional: keep the leaf, add oper-status-value
        steps: [{map: oper-status}]
```

| Field | Meaning |
|---|---|
| `name` | for logs |
| `path` | regex on the leaf path, client view: `origin:elem[key=value]/.../leaf` |
| `exclude` | regex; leaves whose path matches are skipped |
| `value` | regex; only leaves whose current value matches |
| `as` | add the result next to the leaf under this name (`{{.name}}` = the leaf's name) instead of replacing it |
| `reverse` | convert values in Set requests back (see below) |
| `deviceType` | with `reverse`: send the value as `string`, `int`, `float` or `bool` |
| `steps` | in order; a bare name or `{name: argument}` |

Every conversion whose regexes match applies, in order: one in place, the next on
its result. A step that fails (e.g. `toInt` on `abc`) leaves the value unchanged.

| Step | Argument | Result |
|---|---|---|
| `upper`, `lower`, `trim` | none | text |
| `substr` | `{start, length}` or `{start, end}`; counts characters, negative from the end | text |
| `replace` | `{from, to}`, every occurrence | text |
| `regexReplace` | `{pattern, with}`, `with` may use `${1}` | text |
| `prepend`, `append` | a text | text |
| `map` | a map name, or inline `{values, default, ignoreCase}` | the map's value, with its YAML type (`1` number, `"1"` text, `true` boolean) |
| `scale` | `{multiply: n}` or `{divide: n}`; exact for big counters | number |
| `toInt`, `toFloat` | none; `true`/`false` give 1/0 | number |
| `toString`, `toBool` | none | text, boolean |
| `format` | a Go template: `.value`, `.name`, `.path`, `.keys`, `.target`, `.vars` | text |

Map keys are compared as text. **Quote** keys such as `"on"`, `"off"`, `"yes"`,
`"no"`, `"true"` and `"false"`: unquoted, YAML reads them as booleans and the key
becomes `true` or `false`.

**Leaf paths and list keys.** For a gNMI path the keys are in the path. Inside a
JSON reply a list entry doesn't say which fields are its keys, so the proxy
takes them from YANG models (`schema.dirs`, searched for `.yang` files;
`schema.modules` limits loading to some modules and what they import) or from
`schema.listKeys`:

```yaml
schema:
  dirs: [yang/]
  listKeys:                # wins over the models, fills gaps
    "openconfig-interfaces:interfaces/interface": [name]
```

JSON member names appear without module prefixes. A list whose keys are unknown
is matched without keys, and logged once.

**Converted copies.** With `as`, a client can also ask for the copy directly
(Get or Subscribe `.../state/oper-status-value`): the proxy asks the device for
`oper-status` and returns only the copy. This needs `{{.name}}` in `as`.

**Back on Set (`reverse`).** A client setting the converted value (or the copy,
with `as`) gets it converted back and sent to the original leaf. Only steps that
can be undone are allowed: `map` (no two keys with the same value), `prepend`,
`append`, `scale` and the `to*` casts; anything else fails at load. The reversed
value is text unless `deviceType` says otherwise.

## Reloading

The file (and the TLS files it names) is checked every 3 seconds; `SIGHUP`
reloads at once. The whole file is checked first; a broken file is logged and the
running config kept. A valid one applies without restarting:

| Change | Effect |
|---|---|
| rules, rewrites, conversions, maps, profiles, vars | at once, for the next request |
| a target added | its listener starts; if its port is busy only that target fails |
| a target removed | its listener stops taking calls; open ones get `drainTimeout`, then are closed |
| `upstream`, `upstreamTLS` | new calls go to the new device at once; Subscribe streams on the old one are closed after `drainTimeout`, so clients resubscribe |
| `listen` | the new address opens first, then the old one drains |
| `tls` certificate | new connections get the new one |
| YANG models | rebuilt when `schema` or the `.yang` files changed; a reload picks up changed files (touch the config or send `SIGHUP`) |

Targets that didn't change are not touched. A renamed target is a removed one
plus an added one. On `SIGTERM` the proxy drains all listeners for
`drainTimeout`, then exits.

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

The tests run fake gNMI devices and the proxy in-process; no device needed.

## License

Apache License 2.0, see [LICENSE](LICENSE).
