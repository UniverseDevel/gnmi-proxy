# Configuration reference

One YAML file holds everything. It is [reloaded live](reloading.md) when it
changes. Validate a file with `gnmi-proxy -check -config FILE`.

Relative file paths (`tls`, `schema.dirs`, `admin`) are relative to the
directory of the config file.

## Top level

```yaml
tls: {...}                # the certificate(s) the proxy serves
drainTimeout: 10s         # how long removed or changed listeners and upstreams keep open calls
schema: {...}             # YANG models, for list keys and leaf types inside JSON
admin: {...}              # health, metrics, config API
maps: {...}               # named value maps for conversions
pathSets: {...}           # named path regex lists
pipelines: {...}          # named step lists
targets: [...]            # the devices
profiles: {...}           # what the proxy changes, shared by targets
```

| Field | Default | Meaning |
|---|---|---|
| `tls` | self-signed | see [TLS](#tls) |
| `drainTimeout` | `10s` | a Go duration: how long removed listeners, upstreams and routes keep serving open calls, and how long `SIGTERM` waits |
| `schema` | none | see [Schema](#schema) |
| `admin` | off | see [Admin endpoint](admin.md) |
| `maps` | | see [Conversions: maps](conversions.md#maps) |
| `pathSets`, `pipelines` | | see [Conversions: reuse](conversions.md#reuse) |
| `targets` | | see [Targets](#targets); at least one |
| `profiles` | | see [Profiles](#profiles) |

## Targets

```yaml
targets:
  - name: r1                  # unique; in logs, metrics and templates
    listen: ":57601"          # where clients connect
    upstream: "192.0.2.21:9339"   # the device's gNMI address
    upstreamTLS: skip-verify  # or insecure
    profile: xrd              # optional
    vars: {serial: SN1}       # optional, for templates
    hosts: [r1.example.com]   # optional, for shared ports
    keepTarget: false         # optional, for shared ports
    dial: {...}               # optional, for chaining and jumps
```

| Field | Default | Meaning |
|---|---|---|
| `name` | required | unique name; a renamed target counts as removed plus added |
| `listen` | required | `host:port` or `:port`. Several targets may use the same address with `hosts` ([Sharing a port](shared-port.md)) |
| `upstream` | required | the device, `host:port` |
| `upstreamTLS` | `skip-verify` | `skip-verify`: TLS without checking the device's certificate (lab devices have self-signed ones). `insecure`: plaintext. `verify`: check it (see `dial`) |
| `dial` | none | how to reach the upstream: the name sent to a next proxy, certificate checks, a jump. See [Chaining](chaining.md) |
| `profile` | none | a name from `profiles`; none = plain passthrough |
| `vars` | none | strings for `respond` and `format` templates: `{{.vars.serial}}` |
| `hosts` | none | names that pick this target on a shared address: exact names or `*.suffix`, no port. A target without `hosts` is the default of its address |
| `keepTarget` | `false` | forward the gNMI target the call was routed by; needs `hosts` |

## Profiles

```yaml
profiles:
  xrd:
    rewrites: [...]        # rename strings both ways
    rules: [...]           # answer, filter or fail requests
    conversions: [...]     # change leaf values
    sensitive: {...}       # mask secrets
```

| Field | Page |
|---|---|
| `rewrites` | [Rewrites and rules](rewrites-and-rules.md#rewrites) |
| `rules` | [Rewrites and rules](rewrites-and-rules.md#rules) |
| `conversions` | [Conversions](conversions.md) |
| `sensitive` | [Sensitive values](sensitive-values.md) |

Within a reply the order is: rewrites, filter rules, sensitive masking,
conversions.

## TLS

```yaml
tls:
  cert: proxy.crt             # default certificate
  key: proxy.key
  certs:                      # optional, per name (TLS server name)
    - {hosts: [r1.example.com, "*.lab.example.com"], cert: r1.crt, key: r1.key}
```

Without `cert`/`key` the proxy generates a self-signed certificate at start.
`certs` are picked by the name the client asks for (SNI): exact names first,
then `*.suffix`, else the default. The files are watched; a renewed certificate
applies to new connections. More in [Security](security.md).

## Schema

YANG models tell the proxy which fields are list keys inside JSON values (and,
for `yangType`, each leaf's type). Only [conversions](conversions.md#leaf-paths-and-list-keys)
and [sensitive values](sensitive-values.md) need them.

```yaml
schema:
  dirs: [yang/]               # searched recursively for .yang files
  modules: [openconfig-interfaces]   # optional: only these and what they import
  listKeys:                   # optional: wins over the models, fills gaps
    "openconfig-interfaces:interfaces/interface": [name]
```

| Field | Meaning |
|---|---|
| `dirs` | directories searched for `.yang` files |
| `modules` | load only these modules (and their imports); default all files |
| `listKeys` | `"[module:]a/b/list": [key, ...]` |

Models are parsed once and kept while neither `schema` nor the `.yang` files
change. Leaf types are recorded only when a conversion uses `yangType`.

## Validation

A config is applied only if all of it is valid. Checked at load:

- every regex, template (with the target's `vars`) and `respond` JSON;
- each rule has exactly one action; known gRPC codes;
- profiles, maps, path sets and pipelines that are referenced exist; no loops
  in `{use}`; unused ones are logged;
- conversions marked `reverse` only use steps that can be undone;
- on a shared address at most one target without `hosts`, no host twice;
- `dial` names render, its TLS files load, and `dial.via` names a jump in the
  [jumps file](chaining.md#jumps) (which is checked too);
- TLS and admin files can be read.

## YAML pitfalls

- Unquoted `on`, `off`, `yes`, `no`, `true`, `false` are booleans. Quote them as
  map keys: `{"on": 1, "off": 0}`.
- Regexes in single quotes keep their backslashes: `'interface\[name=Eth'`.
- Unknown fields are errors, so a typo doesn't go unnoticed.
