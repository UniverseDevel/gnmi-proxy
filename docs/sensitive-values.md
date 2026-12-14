# Sensitive values

Leaves marked sensitive have their values replaced in everything a client
receives: Get replies, Subscribe notifications and `respond` answers. Masking
runs before any [conversion](conversions.md).

```yaml
profiles:
  p:
    sensitive:
      paths: ['/(password|secret|community)$', {use: key-leaves}]
      exclude: ['/password-policy(/|$)']
      mask: "***"
```

| Field | Default | Meaning |
|---|---|---|
| `paths` | required | regexes or `{use: pathSet}` on the [leaf path](conversions.md#leaf-paths); module prefixes (`m:password`) are left out before matching |
| `exclude` | none | regexes or `{use: pathSet}`; matching leaves are shown as they are |
| `mask` | `***` | the text shown instead; must be visible text |

## What is masked

- Text, numbers and booleans become the mask. The mask is always the same text,
  so it tells nothing about the value's length.
- `null` and `""` stay as they are, so a client can still tell "not set" from
  "set".
- A sensitive list key is masked in paths too (`user[name=***]`), in the
  prefix of a notification as well. Entries that would then look the same are
  told apart as `***#2`, `***#3`; that shows how many there are, not their
  values. All leaves of one entry get the same number, also across the
  notifications of one Subscribe stream. A stream remembers 10000 entries;
  entries after that show as plain `***` (old numbers keep their meaning).
- Inside a JSON value, list entries carry their keys only when the schema knows
  the list (`schema.dirs` or `schema.listKeys`, see [leaf
  paths](conversions.md#leaf-paths)); a pattern with `[name=...]` matches there
  only then. The proxy warns about such patterns at load.
- A container, list or list entry that a pattern names is sensitive as a
  whole: everything below it is masked, whether it comes as one JSON value, leaf
  by leaf (PROTO encoding, per-leaf Subscribe updates) or because a client asked
  for a path below it (`y/password/value` under `/password$`). The keys of a
  named list are masked in paths like sensitive keys. `exclude` can name a leaf
  below it to show that leaf.
- A [converted copy](conversions.md#converted-copies-as) of a sensitive leaf is
  not added, and no conversion runs on it.
- Paths in the proxy's own log are masked the same way, and so is the path a
  `format` step sees (`{{.path}}`, `{{.keys}}`).
- A value the proxy can't look into fails closed, as soon as the profile has
  sensitive paths: JSON that doesn't parse or is nested deeper than 100 levels, an `any`, `proto` or `ascii` value,
  or an update in the deprecated `value` field becomes the mask as a whole,
  wherever it is, also inside a leaf-list; so does JSON with more data after
  its end, and every value of a notification that uses deprecated `element`
  paths or has fields the proxy doesn't know (an alias from an older gNMI
  version); `bytes` and `decimal` values become the mask at a sensitive path.

## Get and Subscribe requests

For a target with sensitive paths, a request is refused with
`INVALID_ARGUMENT` if it asks for the encoding ASCII or BYTES (text the proxy
can't mask in; use JSON, JSON_IETF or PROTO) or uses the `cli` origin, and
with `PERMISSION_DENIED` if it names a sensitive list key (or a key of a named
list) by value
(`user[name=admin]/...`): whether data comes back would confirm a guessed
name. Ask for all entries (`user[name=*]`) instead. Errors from the device
reach the client with their code only, not the device's message; so do errors
in the deprecated reply fields (`error` of a Get or Subscribe reply, `message`
of a Set reply). Subscribe replies of a kind this proxy doesn't know are
dropped.

## Set requests

A client that reads a config and writes it back would otherwise overwrite the
secret with the mask. So:

| Request | Masked value inside | Result |
|---|---|---|
| `update` | a leaf whose value is the mask (`***` or `***#n`), at a sensitive path or anywhere below a named container, list or entry | that leaf is left out; the device keeps its value; the rest is sent |
| `update` | only masked leaves | nothing is sent; the Set succeeds, with a result for each update |
| `replace`, `union_replace` | a leaf whose value is the mask | refused with `FAILED_PRECONDITION`: leaving the leaf out would delete it |
| any | a path with a masked list key | refused with `FAILED_PRECONDITION` |
| any | the deprecated `value` field | refused with `INVALID_ARGUMENT`: its bytes can't be checked for masks |

A real value (anything but the mask) is sent as usual, so clients can still
change a secret through the proxy. A Set with no operations at all (a commit
confirm through an extension, say) goes to the device. JSON nested deeper than
100 levels is refused (`INVALID_ARGUMENT`): the proxy can't check it for masks.

## Limits

Masking hides values from clients of the proxy. The device and the network
between proxy and device still see them, and a client can still write them. It
only knows the leaves `paths` names: a secret under another name, or inside a
leaf's text (a CLI config blob, say), is not found. Use device-side access
control for anything stronger. Masked values are counted in
the `gnmi_proxy_masked_total` metric.
