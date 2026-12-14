# Sensitive values

Leaves marked sensitive have their values replaced in everything a client
receives: Get replies, Subscribe notifications and `respond` answers. Masking
runs before any [conversion](conversions.md).

```yaml
profiles:
  p:
    sensitive:
      paths: ['/(password|secret|community)$', {use: key-leaves}]
      exclude: ['/password-policy/']
      mask: "***"
```

| Field | Default | Meaning |
|---|---|---|
| `paths` | required | regexes or `{use: pathSet}` on the [leaf path](conversions.md#leaf-paths) |
| `exclude` | none | regexes or `{use: pathSet}`; matching leaves are shown as they are |
| `mask` | `***` | the text shown instead; must be visible text |

## What is masked

- Text, numbers and booleans become the mask. The mask is always the same text,
  so it tells nothing about the value's length.
- `null` and `""` stay as they are, so a client can still tell "not set" from
  "set".
- A sensitive list key is masked in paths too (`user[name=***]`). Entries that
  would then look the same are told apart as `***#2`, `***#3`; that shows how
  many there are, not their values.
- A [converted copy](conversions.md#converted-copies-as) of a sensitive leaf is
  not added, and no conversion runs on it.
- Paths in the proxy's own log are masked the same way.

## Set requests

A client that reads a config and writes it back would otherwise overwrite the
secret with the mask. So:

| Request | Masked value inside | Result |
|---|---|---|
| `update` | a leaf whose value is the mask (`***` or `***#n`) | that leaf is left out; the device keeps its value; the rest is sent |
| `update` | only masked leaves | nothing is sent; the Set succeeds |
| `replace`, `union_replace` | a leaf whose value is the mask | refused with `FAILED_PRECONDITION`: leaving the leaf out would delete it |
| any | a path with a masked list key | refused with `FAILED_PRECONDITION` |

A real value (anything but the mask) is sent as usual, so clients can still
change a secret through the proxy.

## Limits

Masking hides values from clients of the proxy. The device and the network
between proxy and device still see them, and a client can still write them. Use
device-side access control for anything stronger. Masked values are counted in
the `gnmi_proxy_masked_total` metric.
