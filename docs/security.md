# Security

## TLS and device logins

- The proxy ends TLS on both sides, since it has to read the messages. The
  client sees the proxy's certificate, not the device's. Give it a real one
  (`tls.cert`/`tls.key`, per name with `tls.certs`) for clients that verify
  certificates; the default is self-signed.
- To the device the proxy uses TLS without checking the certificate
  (`upstreamTLS: skip-verify`, the default) or plaintext (`insecure`). Lab
  devices usually have self-signed certificates. With `verify` (`dial.tls`) it
  checks the certificate against a CA and can present a client certificate:
  use that towards another gnmi-proxy or anything outside a lab.
- Request metadata, including the gNMI `username` and `password`, is passed to
  the device unchanged. The device authenticates the client as usual; the proxy
  has no logins of its own for gNMI and doesn't store or log credentials.
- Client certificates (mTLS) are not forwarded, and the proxy presents none to
  the device.

Anyone who can reach a proxy port can talk to the device behind it with their
own device login. Expose the ports only where the devices themselves could be
reached.

## Logs

The log has paths, rule and conversion names, and with `-v` the values a
conversion changed. It never has request metadata or tokens. Paths and values of
[sensitive](sensitive-values.md) leaves are masked in the log too.

## Masking

[Sensitive values](sensitive-values.md) hide secrets from clients of the proxy,
not from the device or the network in between.

## Chains and jumps

- Every proxy on a [chain](chaining.md) reads the messages and passes the
  client's login on. Use `dial.tls: verify` between proxies.
- A loop guard stops calls that come back to a proxy they passed, and paths
  longer than 8 proxies.
- Jump credentials live in a separate file (`-jumps`) the config API can't read
  or change. SSH keys without passphrase, or ssh-agent; SOCKS5 and HTTP CONNECT
  passwords only from files.
- SSH host keys are checked against `known_hosts` by default.
  `insecureIgnoreHostKey` turns that off per jump and is logged as a warning on
  every connect; keep it to labs.
- Keep the jumps file and its keys private (`chmod 600`); in Kubernetes mount
  them from a Secret.

## Config API

The [config API](admin.md#config-api) can change where the proxy sends traffic,
so it is locked down by default and in layers:

| Layer | Protection |
|---|---|
| off by default | needs `admin` with `tls` or `socket`, plus `tokenFile` or `clientCA` |
| transport | HTTPS or a Unix socket (mode 0600); never plain HTTP |
| authentication | every call, reads included: client certificate or bearer token |
| stored tokens | hashes only (`sha256:`), compared in constant time; `-hash-token` reads from stdin |
| brute force | five failed logins in a minute → `429` for a minute |
| scopes | `read`, `check`, `write` per token or certificate |
| writing | needs the `-admin-write` start flag as well; a pushed config can't enable it |
| fixed sections | a push can't change `admin` or `tls`, and never sees the jumps file |
| allowlists | new or changed targets only to `allowedUpstreams` and ports in `allowedListen`; unset = none |
| file paths | `schema.dirs` must stay in the config's directory |
| limits | 1 MiB bodies, one push at a time, `If-Match` required |
| recovery | history with rollback; confirm-or-revert per push |
| audit | every call logged with the caller's name |

Recommendations:

- Prefer the Unix socket on the host (or `kubectl exec`) over a network port.
- Give monitoring and CI only `read`/`check`; keep `write` to few people.
- Keep token files private (`chmod 600`); rotate by editing `tokenFile`.
- Leave `-admin-write` off where configs come from Git or a ConfigMap.
