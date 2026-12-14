# Chaining: proxy to proxy, and jumps

A target can reach its upstream in more ways than a direct connection:

- **through another gnmi-proxy**, which picks the device by the name this proxy
  sends (it routes by name on a [shared port](shared-port.md));
- **through a jump**: an SSH host, a SOCKS5 proxy or an HTTP CONNECT proxy, for
  devices only reachable from a bastion or another network;
- **both at once**: through a jump to a proxy at another site.

Each target chooses its own path, so one proxy can serve local devices directly
and remote sites through different jumps and proxies at the same time:

```
                      ┌─ local device                         (direct)
client ─► gnmi-proxy ─┼─ SSH bastion ─► gnmi-proxy site B ─┬─ b1   (dial.via + dial.name)
                      │                                   └─ b2
                      └─ SOCKS5 ──────► gnmi-proxy site C ─── c1
```

Each proxy on the way applies its own profile; rewrites and conversions add up.
The client's login metadata goes through all of them to the device.

## dial

```yaml
targets:
  - name: b1
    listen: ":57400"
    hosts: [b1.example.com]
    upstream: "proxy.site-b.example.com:57400"
    dial:
      name: b1.site-b.example.com   # the name the next proxy routes by
      tls: verify                   # verify | skip-verify (default) | insecure
      ca: site-b-ca.pem
      via: site-b                   # a jump from the jumps file
```

| Field | Default | Meaning |
|---|---|---|
| `name` | none | sent upstream as gNMI target (in the request prefix), `:authority` and TLS server name, so any of a next proxy's [lookups](shared-port.md#how-the-name-is-found) finds it. Templates: `{{.name}}`, `{{.vars.x}}` |
| `target`, `authority`, `serverName` | `name` | set one of the three alone |
| `tls` | `skip-verify` | `verify`: check the upstream's certificate (against `ca`, else the system roots, for `serverName`). `skip-verify`: TLS without checking. `insecure`: plaintext. Same as `upstreamTLS`, which stays as a shorthand; set one |
| `ca` | system roots | CA bundle for `verify` |
| `cert`, `key` | none | a client certificate for the upstream (mTLS) |
| `via` | none | a jump name from the [jumps file](#jumps) |

The gNMI target the proxy adds is put back to what the client sent in replies,
so the client never sees it. A device that wants a gNMI target can get one the
same way (`dial.target`).

Changing `dial` on a running target reconnects it and drains the old
connection, like an [upstream change](reloading.md). So do changes to its files
and its jump.

## Loop guard

Each proxied target adds an id to the metadata key `x-gnmi-proxy-via`. A call
that arrives at a target it already passed (`A → B → A`) or has passed 8 proxies
fails with `ABORTED`, instead of circling until something times out. Devices
ignore the key.

## Jumps

Jumps are defined in their own file, given at start:

```bash
gnmi-proxy -config proxy.yaml -jumps jumps.yaml
```

Keeping it apart from the config means the config can be shared (a
ConfigMap, a repository) without the keys and passwords. The file and the files it names are
watched and reloaded live like the config. Relative paths in it are relative to
the jumps file.

```yaml
jumps:
  bastion:
    ssh:
      address: bastion.example.com      # port 22 by default
      user: gnmi
      key: keys/id_ed25519              # private key without passphrase
      knownHosts: keys/known_hosts      # default ~/.ssh/known_hosts
  inner:                                # an SSH host behind the bastion
    ssh: {address: "10.0.0.5:22", user: gnmi, agent: true}
    via: bastion
  site-c:
    socks5: {address: "proxy.site-c.example.com:1080", user: gnmi, passwordFile: keys/socks.pw}
  corp:
    httpConnect: {address: "proxy.example.com:3128"}
```

Each jump has exactly one of `ssh`, `socks5` and `httpConnect`, and may itself be
reached `via` another jump (chains; loops fail at load).

| `ssh` field | Meaning |
|---|---|
| `address` | `host` or `host:port` |
| `user` | login |
| `key` | a private key file without passphrase, or |
| `agent` | `true`: use ssh-agent (`SSH_AUTH_SOCK`), e.g. for keys with a passphrase |
| `knownHosts` | the host keys to check against; default `~/.ssh/known_hosts` |
| `insecureIgnoreHostKey` | `true`: don't check the host key. Logged as a warning at load and on every connect. Only for labs |

| `socks5`, `httpConnect` field | Meaning |
|---|---|
| `address` | `host:port` |
| `user` | optional login |
| `passwordFile` | the password, first line of the file; passwords are never written in the jumps file |

How it works:

- **SSH:** one connection per jump, shared by all targets behind it, kept alive
  (every 30 s) and reconnected when it breaks. Device connections are SSH
  `direct-tcpip` channels, like `ssh -J`. A device the jump can't reach fails
  on its own; the shared connection stays up for the others (it is only
  replaced when the jump stops answering). Targets that dial while the SSH
  handshake runs wait for it rather than opening their own.
- **SOCKS5, HTTP CONNECT:** a new tunnel per device connection.
- **Names** in `upstream` are resolved by the jump, so they can be names only the
  far side knows.
- A changed jump reconnects its targets; a removed one is closed after
  `drainTimeout`.

Metrics: `gnmi_proxy_jump_up{jump}` (1 while the last dial worked, for SSH while
connected) and `gnmi_proxy_jump_dials_total{jump,result}`.

## Example

[`examples/chaining/`](../examples/chaining) has a front proxy with a local
device, a site behind an SSH bastion and a site behind SOCKS5, each with its own
proxy that routes by name.

```bash
gnmi-proxy -config examples/chaining/proxy.yaml -jumps examples/chaining/jumps.yml
gnmic -a 127.0.0.1:57400 --skip-verify -u <user> -p <password> --target b1.example.com get --path /system
```

## Checking a config

`-check` needs the same `-jumps` as the running proxy when the config uses
`dial.via`:

```bash
gnmi-proxy -check -config proxy.yaml -jumps jumps.yaml
```
