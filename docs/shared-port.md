# Sharing a port

Several targets can listen on the same address. Each call goes to the target
whose `hosts` contain the name the client used. One port can then serve many
devices, which is handy behind a single Kubernetes Service or firewall rule.

```yaml
targets:
  - {name: r1, listen: ":57400", upstream: "192.0.2.11:57400", hosts: [r1.example.com]}
  - {name: r2, listen: ":57400", upstream: "192.0.2.12:57400", hosts: [r2.example.com, "*.r2.example.com"]}
  - {name: other, listen: ":57400", upstream: "192.0.2.13:57400"}   # default of the address
```

## How the name is found

In this order, the first name that matches a host wins:

1. the **gNMI target** in the request prefix: `gnmic --target r1.example.com`
   (for Subscribe, the prefix of the first request);
2. the **`:authority`** the client dialled, without port: a DNS name pointing at
   the proxy, or `grpc.WithAuthority` in Go clients;
3. the **TLS server name** (SNI) the client sent.

Matching ignores case. Exact names win over `*.suffix` patterns; `*.example.com`
matches `r1.example.com` and `a.b.example.com`, not `example.com`.

If no name matches, the call goes to the target without `hosts` (at most one per
address). Without one it fails with `NOT_FOUND`. Capabilities has no prefix, so
it is routed by `:authority`, SNI or the default.

The gNMI target used for routing is removed before the request goes to the
device (devices often reject unknown targets). Set `keepTarget: true` on the
target to forward it. A target that matched by `:authority` or SNI is forwarded
as the client sent it.

## Certificates per name

```yaml
tls:
  cert: default.crt
  key: default.key
  certs:
    - {hosts: [r1.example.com], cert: r1.crt, key: r1.key}
    - {hosts: ["*.lab.example.com"], cert: lab.crt, key: lab.key}
```

The certificate is picked by SNI: exact host, then `*.suffix`, then the
default. This is independent of routing: a client that verifies certificates
must send the name as SNI to get the matching one.

## Reload

Adding, changing or removing hosts swaps the address's routing table without
touching the listener. A removed name keeps reaching its old target for
`drainTimeout`, so clients have time to move. The `gnmi_proxy_routed_total`
metric counts calls by target and by how the name was found (`target`,
`authority`, `sni`, `default`).

## Rules checked at load

- at most one target without `hosts` per address;
- no host on two targets of the same address;
- hosts are names or `*.suffix`, without port;
- `keepTarget` needs `hosts`.
