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
  use that towards another gnmi-proxy or anything outside a lab. At start (and
  on reloads that change it) the proxy warns about targets that don't check the
  certificate: the client logins it passes on could be read by a man in the
  middle. Devices on the proxy's own host (a loopback upstream, no jump) are
  left out of the warning.
- Request metadata, including the gNMI `username` and `password`, is passed to
  the device as the client sent it, except gRPC's own headers (`:` pseudo
  headers, `grpc-*`, `content-type`, `user-agent`); the proxy adds
  `x-gnmi-proxy-via` for its [loop guard](chaining.md). The device
  authenticates the client as usual; the proxy has no logins of its own for
  gNMI and doesn't store or log credentials.
- A client's own certificate (mTLS) is not passed on: the device sees the
  proxy, with the client certificate from `dial.cert`/`dial.key` if one is set,
  else none.
- Errors from the device go back to the client with the device's code and
  message. For a target with [sensitive values](sensitive-values.md) only the
  code goes back: a device may quote a value in its message. `UNAVAILABLE`
  (mostly the proxy failing to reach the device) never carries the text: it
  would name the upstream address and jumps; the proxy logs it with `-v`.

Anyone who can reach a proxy port can talk to the device behind it with their
own device login. Expose the ports only where the devices themselves could be
reached.

## Limits on gNMI clients

Anyone who reaches a port can connect (logins are the device's), so:

| Limit | Value |
|---|---|
| request size (every call; a Set is the big one) | 16 MiB |
| request metadata (headers) | 64 KiB |
| calls at once per connection | 100 |
| connections per listener | 1000; more wait |
| connections per client address (IPv6: per /64) | 100; more are closed |
| TLS handshake | within 10 s |
| idle connections (no call) | closed after 1 min; pinged every 2 min |
| client pings | at most every 10 s |
| a Subscribe's first request | within 30 s |
| paths in one Get | 1000 |
| deletes and updates in one Set | 10000 |
| subscriptions in one Subscribe request | 1000 |
| Subscribe streams per target | 1000; more are refused with `RESOURCE_EXHAUSTED` |
| Gets at once | 16 per target, 64 in all; more wait |
| Sets at once (all targets) | 16; more wait |
| calls waiting for a slot (all targets) | 256; more are refused with `RESOURCE_EXHAUSTED` |
| Get, Set and Capabilities | 5 min at most, whatever deadline the client sets |
| device replies | up to 256 MiB each; replies being masked and converted at once: 512 MiB in all, more wait (allow a few times that in memory) |
| a panic in a call (Subscribe streams included) | ends that call with `Internal`, not the proxy |
| deprecated `element` paths | refused with `InvalidArgument` (rules and masking read `elem`) |
| fields this proxy's gNMI version doesn't know (aliases of older versions) | in a Subscribe request: refused with `InvalidArgument` |

## Rules are not access control

`error` and `filter` [rules](rewrites-and-rules.md#rules) shape what a client
sees for tests and adaptation; they don't keep a determined client from the
data. A `filter` applies to Get only, and `error` rules to Get and Set, not
to Subscribe; a request for a parent path returns the whole subtree. Limit
access with the device's own authorization (the client's device login).

On a [shared port](shared-port.md) the client picks the target (gNMI target,
`:authority` or TLS server name), so every target on that address is
reachable by everyone who reaches the port: share a port only between
targets with the same audience.

## Logs

The log has paths, rule and conversion names, and with `-v` the values a
conversion changed. It never has request metadata or tokens. Paths with
[sensitive](sensitive-values.md) keys are shown masked, and values of sensitive
leaves (also ones a Set converts back) are logged as the mask. Keep `-v` for
debugging; it is off unless you set it. What a client can cause on every call
(error rules hit, Sets left empty by masking) is logged only with `-v`; the
metrics count it.

## Masking

[Sensitive values](sensitive-values.md) hide secrets from clients of the proxy,
not from the device or the network in between. Masking fails closed once a
profile has sensitive paths:

- a value the proxy can't look into (JSON that doesn't parse or has more after
  it, `any`, `proto` or `ascii` values, also inside a leaf-list, the deprecated
  `value` field) is replaced by the mask as a whole;
- so is every value of a notification with deprecated `element` paths or with
  fields the proxy doesn't know (an alias from an older gNMI version);
- a container, list or entry a pattern names is masked whole, also when it
  comes leaf by leaf or a client asks below it, and a Set below it can't write
  the mask back;
- a Set with the deprecated `value` field is refused;
- Get and Subscribe must use the encoding JSON, JSON_IETF or PROTO (ASCII and
  BYTES are text the proxy can't mask in), no `cli` origin, and must not ask
  for a sensitive list key by value (`user[name=admin]`: whether data comes
  back would confirm a guess; `[name=*]` is fine).

Module prefixes (`m:password`) don't get past a pattern.

## Config

The proxy only takes its config from the file (and the [jumps
file](chaining.md#jumps)); nothing over the network can read or change it. Whoever can
write those files controls where the proxy sends traffic and what it masks, so
keep them as private as the host. Templates in the config (`respond`,
`format`, `dial` names) are limited even so: `range` only over
`.vars`/`.keys`, not nested, no `define`/`template`; `printf` widths up to 999,
and `print`, `printf` and the escaping functions refuse to build more than
64 KiB per call; the output is at most 64 KiB. Pipelines expand to at most 1000
steps, and `replace`/`regexReplace` refuse to grow a value past 1 MiB.

## Chains and jumps

- Every proxy on a [chain](chaining.md) reads the messages and passes the
  client's login on. Use `dial.tls: verify` between proxies.
- A loop guard stops calls that come back to a proxy they passed, and paths
  longer than 8 proxies.
- Jump credentials live in a separate file (`-jumps`), apart from the config.
  SSH keys without passphrase, or ssh-agent; SOCKS5 and HTTP CONNECT
  passwords only from files.
- SSH host keys are checked against `known_hosts` by default.
  `insecureIgnoreHostKey` turns that off per jump and is logged as a warning on
  every connect; keep it to labs.
- Keep the jumps file and its keys private (`chmod 600`); in Kubernetes mount
  them from a Secret.

## Admin endpoint

The [admin endpoint](admin.md) serves only `/healthz`, `/readyz` and
`/metrics`, without authentication; nothing on it reads or changes the config.
`/metrics` names targets, upstream addresses and jumps, so keep `listen` on
localhost or the monitoring network. Slow clients get 10 s for TLS and headers,
30 s for the reply and 60 s idle; at most 4 scrapes run at once, 10 s each.
