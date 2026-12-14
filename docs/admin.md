# Admin endpoint and config API

An optional HTTP endpoint for health checks, Prometheus metrics and, if you
configure it, reading, checking and pushing the config. Example:
[`examples/admin/`](../examples/admin).

```yaml
admin:
  listen: "127.0.0.1:9090"          # TCP; HTTPS if tls is set
  socket: /run/gnmi-proxy/admin.sock   # Unix socket, mode 0600
  tls: {cert: admin.crt, key: admin.key}
  clientCA: clients-ca.pem          # mTLS
  clientScopes: {ci-bot: [read, check]}
  tokenFile: tokens
  allowedUpstreams: [192.0.2.0/24, "*.lab.example.com"]
  allowedListen: "57600-57699"
  history: 20
```

| Field | Meaning |
|---|---|
| `listen` | TCP address. Without `tls` it serves only health and metrics |
| `socket` | Unix socket path, created with mode 0600; the config API works over it without TLS |
| `tls` | `cert`, `key`: serve HTTPS on `listen` |
| `clientCA` | CA bundle for client certificates (needs `tls`) |
| `clientScopes` | certificate common name → scopes |
| `tokenFile` | bearer tokens, as hashes (below) |
| `allowedUpstreams` | what a pushed config may point new or changed targets at: CIDRs, IPs, host names, `*.suffix` |
| `allowedListen` | which ports a pushed config may listen on: `"57600"` or `"57600-57699"` |
| `history` | how many applied configs are kept for rollback (default 20) |

`listen` or `socket` turns the endpoint on. Changing the `admin` section in the
file restarts it; the config API itself can't change it.

## Health and metrics

Open to anyone who can reach `listen` or the socket:

| Path | Answer |
|---|---|
| `GET /healthz` | `200 ok` while the process runs |
| `GET /readyz` | `200 ok` when every target has its listener, else `503` |
| `GET /metrics` | Prometheus text format |

### Metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `gnmi_proxy_rpcs_total` | counter | `target`, `method`, `code` | finished gNMI calls by gRPC code |
| `gnmi_proxy_subscribe_streams` | gauge | `target` | open Subscribe streams |
| `gnmi_proxy_upstream_state` | gauge | `target`, `upstream` | device connection: 0 idle, 1 connecting, 2 ready, 3 transient failure, 4 shutdown |
| `gnmi_proxy_rule_hits_total` | counter | `target`, `rule`, `action` | rules that matched (`respond`, `filter`, `error`) |
| `gnmi_proxy_conversions_total` | counter | `target`, `conversion`, `result` | conversions `applied` or `skipped` (a step failed) |
| `gnmi_proxy_masked_total` | counter | `target` | sensitive values masked |
| `gnmi_proxy_routed_total` | counter | `target`, `source` | calls on shared ports by how the name was found: `target`, `authority`, `sni`, `default` |
| `gnmi_proxy_jump_up` | gauge | `jump` | 1 while the last dial through the [jump](chaining.md#jumps) worked (SSH: while connected), else 0 |
| `gnmi_proxy_jump_dials_total` | counter | `jump`, `result` | connections opened through a jump, `ok` or `failed` |
| `gnmi_proxy_reloads_total` | counter | `source`, `result` | config loads by source (`file`, `signal`, `api…`) and result (`ok`, `failed`) |
| `gnmi_proxy_config_generation` | gauge | | generation of the running config |
| `gnmi_proxy_config_loaded_timestamp_seconds` | gauge | | when it was applied |
| `gnmi_proxy_build_info` | gauge | `version` | always 1 |

Plus the standard `go_*` and `process_*` metrics. An upstream is `idle` until
the first call after a (re)start: gRPC connects on first use.

## Config API

Off unless configured. It needs **all** of:

1. **A safe transport:** HTTPS (`admin.tls`) or the Unix socket. Plain HTTP never
   serves it.
2. **Authentication** on every call, reads included (a config names devices and
   addresses):
   - a client certificate signed by `clientCA` whose common name is in
     `clientScopes`, or
   - `Authorization: Bearer <token>` with a token from `tokenFile`.
3. **The scope** of the call: `read`, `check` or `write`.
4. For `write`: the proxy was started with **`-admin-write`**. A config file
   alone can't turn writing on.

### Tokens

`tokenFile` holds one token per line, as a hash; the token itself is not stored:

```
# <name> <scope,scope> sha256:<hex>
ops     read,check,write sha256:6c1f...
monitor read             sha256:9a0b...
```

Make a token and its line:

```bash
openssl rand -hex 32 > ops.token              # keep this file private
echo "ops read,check,write $(gnmi-proxy -hash-token < ops.token)" >> tokens
```

Tokens are compared in constant time. The file is watched; edits apply without
a restart. After five failed logins within a minute an address gets `429` for a
minute.

### Calls

| Call | Scope | What it does |
|---|---|---|
| `GET /config` | read | the running file as it is on disk; `ETag` header = its hash; `?format=json` for JSON |
| `GET /status` | read | version, generation, when loaded, last error, whether writing is on, a pending confirm, each target with its address and device connection state |
| `GET /config/history` | read | the configs kept for rollback: generation, time, hash |
| `POST /config/check` | check | validate the body as a config: the changes against the running one, and what a push would refuse |
| `PUT /config` | write | replace the config with the body (whole file) |
| `POST /config/confirm` | write | keep a push made with `?confirm=` |
| `POST /config/rollback?to=<generation>` | write | push a config from the history |
| `POST /reload` | write | reload the file from disk now |

A `PUT`:

- needs `If-Match: <ETag>` from `GET /config` (`428` without, `412` if the
  config changed since), so two people can't overwrite each other;
- is limited to 1 MiB, one push at a time;
- is compiled and checked like a file reload (`422` with the error if invalid);
- is refused (`403`, with the reasons) if it changes `admin` or `tls`, points a
  new or changed target (upstream, `upstreamTLS` or `dial`) at an upstream
  outside `allowedUpstreams`, listens on a port outside `allowedListen`, or names
  a `schema.dirs` or `dial` file outside the config's directory. Unset
  allowlists mean a push can't add or move targets at all. Jumps can only be
  used, not defined: they live in the [jumps file](chaining.md#jumps), which the
  API never sees;
- is written to the config file (temp file and rename), so it persists, and
  applied like a reload. A read-only file (a Kubernetes ConfigMap) gives `409`:
  change the ConfigMap instead;
- with `?confirm=2m` (5 s to 1 h) is reverted unless `POST /config/confirm`
  comes in time. Useful when a push could cut off your own access.

Each applied config is kept in `<config file>.history/` (the last `history`),
written while writing is on.

Every call is logged with the caller's name (`token:ops`, `cert:ci-bot`), never
the token; refused calls with the reason.

### gnmi-proxy-ctl

[`scripts/gnmi-proxy-ctl`](../scripts/gnmi-proxy-ctl) calls the API over the
Unix socket with a token file, without putting the token on a command line:

```bash
gnmi-proxy-ctl status
gnmi-proxy-ctl config > current.yaml
gnmi-proxy-ctl check new.yaml
gnmi-proxy-ctl push new.yaml 2m && gnmi-proxy-ctl confirm
gnmi-proxy-ctl history
gnmi-proxy-ctl rollback 7
gnmi-proxy-ctl reload
ssh host gnmi-proxy/gnmi-proxy-ctl push - < new.yaml    # from another machine
```

`SOCKET` and `TOKEN_FILE` default to `~/gnmi-proxy/admin.sock` and
`~/gnmi-proxy/admin.token`, the layout `deploy.sh` sets up
([Deployment](deployment.md#deploysh)).

### With curl

```bash
H="Authorization: Bearer $(cat ops.token)"
curl --unix-socket admin.sock -H "$H" -D- http://x/config
curl --unix-socket admin.sock -H "$H" -X PUT -H 'If-Match: "sha256:..."' --data-binary @new.yaml 'http://x/config?confirm=2m'
curl --unix-socket admin.sock -H "$H" -X POST http://x/config/confirm
```
