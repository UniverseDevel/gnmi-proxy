# Rewrites and rules

Both live in a [profile](configuration.md#profiles) and apply to every target
using it.

## Rewrites

```yaml
rewrites:
  - {device: GigabitEthernet, client: HundredGigE}
```

A rewrite is a plain string replacement, both ways:

- in requests the `client` string becomes the `device` string,
- in replies and notifications the `device` string becomes the `client` string.

It applies to path element names, path keys, and JSON and string values.
Several rewrites apply in order. Choose strings that only occur where you mean
them: `Gi` would also change `GigaBytes`.

Everything else the client sends (rule paths, conversion paths) is in the
client's view, after rewriting.

## Rules

Rules are checked in order; for each kind (`respond`, `filter`, `error`) the
first matching rule wins. Each rule has exactly one action.

```yaml
rules:
  - name: inventory
    path: "Cisco-IOS-XR-platform-inventory-oper:platform-inventory/racks/rack[name=0]/attributes/basic-info"
    match: exact
    respond: '{"model-name": "XRD", "serial-number": "{{.vars.serial}}"}'
  - name: hide mgmt port
    path: "Cisco-IOS-XR-ifmgr-cfg:interface-configurations"
    filter: {list: interface-configuration, field: interface-name, drop: "^MgmtEth"}
  - name: bgp down
    path: "Cisco-IOS-XR-ipv4-bgp-cfg:"
    ops: [set]
    error: {code: UNAVAILABLE, message: "injected by gnmi-proxy"}
```

| Field | Default | Meaning |
|---|---|---|
| `name` | | for logs and the `gnmi_proxy_rule_hits_total` metric |
| `path` | required | the request path as the client sends it: `origin:elem/elem[key=value]`, keys sorted by name, prefix included |
| `match` | `prefix` | `prefix`: the request path is `path` or lies below it (`a/b` covers `a/b`, `a/b/c`, `a/b[k=v]`, not `a/bc`; plain text, not a regex). `exact`: equal |
| `ops` | `[get]` | `get`, `set` or both |
| `respond` | | answer a Get with this JSON instead of asking the device |
| `filter` | | forward a Get, then drop list entries from the reply |
| `error` | | fail the request with a gRPC status |

### respond

A Go template that must produce JSON; it is checked at load for every target
using the profile. Data: `.target` (the target's name) and `.vars` (its
`vars`). The answer goes through [sensitive masking](sensitive-values.md) and
[conversions](conversions.md) like a device reply. Only paths answered this way
skip the device; other paths of the same Get are forwarded.

### filter

`{list, field, drop}`: in every JSON list named `list` in the reply, entries
whose `field` matches the regex `drop` are removed. Get only. Use it to hide
ports, neighbours or other entries from a client under test. It is not access
control: a Subscribe isn't filtered, and the rule matches on the requested path
(a request for a parent path returns the subtree unfiltered). When a device
sends notifications in another order or more than one per path, each one gets
the filters of the paths it lies under.

### error

`{code, message}`: fail the request with this gRPC code, e.g. `UNAVAILABLE`,
`NOT_FOUND`, `PERMISSION_DENIED`, `INTERNAL`, `DEADLINE_EXCEEDED` (any name from
the gRPC spec, any case; not `OK`). A Get or Set fails as a whole if any of its
paths matches. A Get with only a prefix and no paths is matched on the prefix, by `error`, `respond` and `filter` rules alike.
Subscribe is not affected. Use it to test how a client handles errors
([`examples/faults.yaml`](../examples/faults.yaml)).

Rules reload live, so you can switch a fault on and off while a client runs.

`respond` templates see `.target` and `.vars`. They (and `format` steps,
`dial` names) may use `range` only over `.vars` (and `.keys` in `format`), not
nested, no `define`/`template`, and `printf` widths and precisions up to 999;
their output is capped at 64 KiB. A `respond` answer is rendered once per target when the config
loads.
