# Conversions

Conversions change leaf values in replies, for example `UP`/`DOWN` to `1`/`0` so
a monitoring pipeline (Prometheus) gets numbers. A converted value can replace
the original or sit next to it, and can be converted back when a client sets
it. See [`examples/convert.yaml`](../examples/convert.yaml).

```yaml
maps:
  oper-status:
    values: {UP: 1, DOWN: 0}
    default: -1
    ignoreCase: true
profiles:
  p:
    conversions:
      - name: oper status
        path: 'interface\[name=Hu[^\]]*\]/state/oper-status$'
        exclude: 'Mgmt'
        value: '^[A-Z]'
        as: '{{.name}}-value'
        steps: [{map: oper-status}]
```

They apply to Get replies, Subscribe notifications and `respond` answers, in
every encoding (JSON values and scalar typed values alike).

## Fields

| Field | Meaning |
|---|---|
| `name` | for logs and the `gnmi_proxy_conversions_total` metric |
| `path` | regex on the leaf path (see below) |
| `paths` | more regexes or `{use: pathSet}`; a leaf matching `path` or any of `paths` is selected |
| `exclude` | a regex, or a list like `paths`; matching leaves are skipped |
| `yangType` | only leaves of these YANG base types; see [YANG types](#yang-types) |
| `value` | regex on the current value (as text); only matching values are converted |
| `as` | keep the leaf and add the result next to it under this name; `{{.name}}` is the leaf's name |
| `reverse` | convert values in Set requests back; see [Back on Set](#back-on-set-reverse) |
| `deviceType` | with `reverse`: send the value as `string`, `int`, `float` or `bool` |
| `steps` | in order; a bare name (`upper`) or one name with its argument (`{substr: {start: 0, length: 3}}`) |

At least one of `path` and `paths` is required.

Every conversion whose selection matches applies, in order: one in place, the
next on its result. A step that fails (e.g. `toInt` on `abc`) leaves the value
unchanged and is logged at debug level.

## Leaf paths

The path a regex sees is the leaf's full path in the client's view:
`origin:elem[key=value]/elem/leaf`, keys sorted by name. For example
`openconfig-interfaces:interfaces/interface[name=Ethernet1]/state/oper-status`.
Anchor regexes with `$` to avoid matching longer names
(`/oper-status$` doesn't match `oper-status-value`).

## Steps

| Step | Argument | Result |
|---|---|---|
| `upper`, `lower`, `trim` | none | text |
| `substr` | `{start, length}` or `{start, end}`; counts characters, negative counts from the end | text |
| `replace` | `{from, to}`, every occurrence; fails if the result would pass 1 MiB (and is larger than the value) | text |
| `regexReplace` | `{pattern, with}`; `with` may use `${1}`; the same 1 MiB limit | text |
| `prepend`, `append` | a text | text |
| `map` | a map name, or inline `{values, default, ignoreCase}` | the map's value, with its YAML type |
| `scale` | `{multiply: n}` or `{divide: n}` (up to 400 characters, exponent up to ±400, like values); exact for big counters | number |
| `toInt`, `toFloat` | none; `true`/`false` give 1/0 | number |
| `toString`, `toBool` | none | text, boolean |
| `format` | a Go template with `.value`, `.name`, `.path`, `.keys`, `.target`, `.vars` (`.path` and `.keys` with sensitive keys masked; `range` only over `.vars`/`.keys`, `print`/`printf` results up to 64 KiB, output at most 64 KiB) | text |
| `{use: pipeline}` | a name from `pipelines`; a conversion has at most 1000 steps once these are expanded | whatever its steps give |

Numbers in JSON IETF that arrive as strings (64-bit integers) are read as
numbers by the number steps. A number longer than 400 characters or with an
exponent beyond ±400 is not converted (the step is skipped for that value).

## Maps

```yaml
maps:
  oper-status:
    values: {UP: 1, DOWN: 0, TESTING: "2", DORMANT: true}
    default: -1
    ignoreCase: true
```

| Field | Meaning |
|---|---|
| `values` | value → result |
| `default` | result for values not listed; without it they are kept as they are |
| `ignoreCase` | compare keys without case |

Keys are compared as text, so `true` and `"true"` from the device both match the
key `"true"`. The result keeps its YAML type: `1` is a number, `"2"` text,
`true` a boolean. **Quote** keys such as `"on"`, `"off"`, `"yes"`, `"no"`,
`"true"` and `"false"`: unquoted, YAML reads them as booleans.

A map can be named in `maps` and used as `{map: name}`, or written inline as
`{map: {values: {...}}}`.

## Reuse

Paths and step lists used by several conversions can be named once:

```yaml
pathSets:
  physical: ['interface\[name=(Ethernet|HundredGigE)', {use: breakouts}]   # sets may use sets
  breakouts: ['interface\[name=[^\]]+/[0-9]+/[0-9]+:']
pipelines:
  state-number: [trim, {map: oper-status}]
profiles:
  p:
    conversions:
      - {name: oper, path: '/oper-status$', exclude: [{use: physical}], steps: [{use: state-number}]}
      - {name: admin, paths: ['/admin-status$'], steps: [{use: state-number}, {scale: {multiply: 10}}]}
```

`{use: name}` works in `paths`, `exclude` and [`sensitive`](sensitive-values.md),
and as a step. Unknown names and loops fail at load; unused ones are logged.

## Converted copies (`as`)

With `as` the original leaf stays and the result is added next to it:
`as: '{{.name}}-value'` adds `oper-status-value` beside `oper-status`.

A client can also ask for the copy directly (Get or Subscribe
`.../state/oper-status-value`): the proxy asks the device for `oper-status` and
returns only the copy. This needs `{{.name}}` in `as`, so the original name can
be worked out. A copy is not added for a [sensitive](sensitive-values.md) leaf.

## Back on Set (`reverse`)

With `reverse: true` a client that sets the converted value (or the copy, with
`as`) gets it converted back and sent to the original leaf. Only steps that can
be undone are allowed: `map` (no two keys with the same value), `prepend`,
`append`, `scale` and the `to*` casts. Anything else fails at load. The value
sent to the device is text unless `deviceType` says otherwise:

```yaml
- name: enabled as 0/1
  path: '/(config|state)/enabled$'
  as: '{{.name}}-value'
  reverse: true
  deviceType: bool
  steps: [{map: {values: {"true": 1, "false": 0}}}]
```

## Leaf paths and list keys

For a gNMI path the keys are in the path. Inside a JSON value a list entry
doesn't say which of its fields are keys, so the proxy takes them from YANG
models or `schema.listKeys` ([Schema](configuration.md#schema)):

```yaml
schema:
  dirs: [yang/]
  listKeys:
    "openconfig-interfaces:interfaces/interface": [name]
```

Inside JSON, member names appear without module prefixes. A list whose keys are
unknown is matched without keys (`interface/state/oper-status`), and logged
once.

## YANG types

`yangType` selects leaves by their YANG base type, the same in every encoding:

```yaml
schema: {dirs: [yang/]}
profiles:
  p:
    conversions:
      - {name: all text upper, path: 'system/', yangType: [string], steps: [upper]}
```

Types: `binary`, `bits`, `boolean`, `decimal64`, `empty`, `enumeration`,
`identityref`, `instance-identifier`, `int8` … `int64`, `uint8` … `uint64`,
`leafref`, `string`, `union`. Typedefs are resolved to their base type. It
needs `schema.dirs`; a leaf whose type is unknown is not selected and is logged
once.
