# Admin endpoint

An optional HTTP endpoint for health checks and Prometheus metrics. It doesn't
read or change the config: edit the file (it is [reloaded live](reloading.md)),
or in Kubernetes the ConfigMap.

```yaml
admin:
  listen: "127.0.0.1:9090"          # TCP
  tls: {cert: admin.crt, key: admin.key}   # optional: HTTPS
```

| Field | Meaning |
|---|---|
| `listen` | TCP address; turns the endpoint on |
| `tls` | `cert`, `key`: serve HTTPS (the certificate files reload with the config) |

Changing the `admin` section in the file restarts the endpoint; an address
that is busy is tried again every 10 s. The settings of the old config API
(`socket`, `tokenFile`, `clientCA`, `clientScopes`, `metricsAuth`,
`allowedUpstreams`, `allowedListen`, `history`) are accepted, ignored and
logged as a warning.

`/metrics` names targets, upstream addresses and jumps: keep `listen` on
localhost or a monitoring network.

## Health and metrics

Open to anyone who can reach `listen`:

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
| `gnmi_proxy_reloads_total` | counter | `source`, `result` | config loads by source (`file`, `signal`) and result (`ok`, `failed`) |
| `gnmi_proxy_config_generation` | gauge | | generation of the running config |
| `gnmi_proxy_config_loaded_timestamp_seconds` | gauge | | when it was applied |
| `gnmi_proxy_build_info` | gauge | `version` | always 1 |

Plus the standard `go_*` and `process_*` metrics. An upstream is `idle` until
the first call after a (re)start: gRPC connects on first use.
