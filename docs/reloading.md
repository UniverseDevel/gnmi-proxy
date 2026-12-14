# Reloading

Everything in the config reloads without a restart, including the list of
devices. Targets that didn't change are not touched.

## When

- The config file, and the TLS, client CA and token files it names, are checked
  every 3 seconds (modification time and size).
- `SIGHUP` reloads at once: `kill -HUP <pid>`, `systemctl reload gnmi-proxy`,
  `docker kill -s HUP gnmi-proxy`.

Also checked: the jumps file and the key and certificate files it names, and
the `dial` certificate files of each target. A file written while the proxy was
loading it is loaded again at the next check.

The whole file is checked first. A broken file is logged and the running config
kept; fix it and save again. `gnmi-proxy -check -config new.yaml -against
proxy.yaml` shows what a change would do before you make it.

## What happens

| Change | Effect |
|---|---|
| rules, rewrites, conversions, sensitive, maps, path sets, pipelines, profiles, vars | at once, for the next request and the next notification of open streams |
| a target added | its listener starts (or its name is added to a shared address); if its port is busy, only that target fails; the proxy tries again every 10 s (and on each reload) |
| a target removed | its listener stops taking calls; open ones get `drainTimeout`, then are closed |
| `upstream`, `upstreamTLS` | new calls go to the new device at once; Subscribe streams on the old one are closed after `drainTimeout`, so clients resubscribe |
| `listen` | the new address opens first, then the old one drains |
| `hosts`, `keepTarget` | the routing table of the address is swapped; removed names work for `drainTimeout` |
| `tls` certificates | new connections get the new ones; open connections keep theirs |
| `admin` | the admin endpoint restarts (token and certificate files reload without a restart); a busy address is tried again every 10 s |
| `drainTimeout` | used from then on |
| YANG models | rebuilt when `schema` or the `.yang` files changed; changed `.yang` files are picked up at the next reload (touch the config or send `SIGHUP`) |

A renamed target is a removed one plus an added one.

## Shutdown

On `SIGTERM` or `SIGINT` the proxy stops taking new calls, gives open ones
`drainTimeout` (Subscribe streams are then closed), and exits. Give your service
manager more time than that (`terminationGracePeriodSeconds` in Kubernetes).

## Observing reloads

Each applied config raises the generation by one. The log line `Config
reloaded` lists what changed, and the metrics `gnmi_proxy_reloads_total`
(by source and result), `gnmi_proxy_config_generation` and
`gnmi_proxy_config_loaded_timestamp_seconds` show it too. A failed load is logged as an error with the reason.
