# Deployment

gnmi-proxy is one static binary with one config file. Run it directly, as a
systemd service, as a container, in containerlab or in Kubernetes.

## Binary

```bash
go install github.com/UniverseDevel/gnmi-proxy@latest
gnmi-proxy -config proxy.yaml
```

Or `go build -o bin/ .` from a checkout. `CGO_ENABLED=0` builds for any
`GOOS`/`GOARCH`.

## Container image

Images for linux/amd64 and linux/arm64 are published to
`ghcr.io/universedevel/gnmi-proxy` for each release tag (`v1.2.3`, `1.2`,
plus a `sha-…` tag). They are distroless, have no shell and run as a non-root
user. The entrypoint is `gnmi-proxy`, the default command
`-config /etc/gnmi-proxy/proxy.yaml`.

```bash
docker run -d --name gnmi-proxy -p 57601:57601 \
  -v "$PWD/config:/etc/gnmi-proxy" ghcr.io/universedevel/gnmi-proxy:<version>
docker build --build-arg VERSION=dev -t gnmi-proxy .      # from a checkout
```

- Mount the config's **directory**, not the single file: editors and Kubernetes
  replace the file, which a single-file bind mount doesn't see, so live reload
  would miss the change.
- The proxy never writes the config; mount the directory read-only.
- With many ports, `--network host` is simpler than `-p` for each.
- `docker kill -s HUP gnmi-proxy` reloads; `docker stop` drains for
  `drainTimeout` (give it `-t` longer than that).
- To run as your own user (to share files with the host), add
  `--user "$(id -u):$(id -g)"`.

## deploy.sh

[`deploy.sh`](../deploy.sh) builds, tests and runs the proxy on a Linux host over
SSH, as a systemd service or as a Docker container built on the host:

```bash
STATION=user@host CONFIG=proxy.yaml ./deploy.sh                # systemd service gnmi-proxy
STATION=user@host CONFIG=proxy.yaml RUN=docker ./deploy.sh     # container gnmi-proxy
```

| Step | What it does |
|---|---|
| `all` (default) | `go vet`, `go test`; install the binary or build the image; install `CONFIG` **only if the host has no config yet**; start or restart |
| `config` | copy `CONFIG`, check it on the host against the running one, then swap it in (applied live) |
| `reload` | reload at once (SIGHUP) |
| `logs` | follow the log |

| Variable | Default | Meaning |
|---|---|---|
| `STATION` | required | SSH target |
| `CONFIG` | required for `all`, `config` | local config file |
| `RUN` | `systemd` | `systemd` or `docker` |
| `ARGS` | none | extra flags, e.g. `-v` (debug log) or `-jumps=jumps.yml`; only plain flags (`-name` or `-name=value`) are accepted; a `-jumps=` flag is also used for the `-check` before each swap |

On the host everything lives in `~/gnmi-proxy/`: the config `gnmi-proxy.yaml`
(the one that counts; edit it there, or replace it with `deploy.sh config`).
With `RUN=docker` the
container uses host networking, restarts with Docker (`unless-stopped`), runs as
the SSH user and mounts `~/gnmi-proxy` read-only at `/etc/gnmi-proxy`. It sees nothing else of the host: with
[jumps](chaining.md#jumps), put the jumps file, its keys and the `knownHosts`
file in `~/gnmi-proxy/` and name them relative to it (the default
`~/.ssh/known_hosts` and an SSH agent are not available in the container).
The first Docker deploy stops and disables a systemd unit of the same name. The
systemd unit is sandboxed: it writes nothing, sees the home read-only, and gets no new privileges, devices or kernel tunables.

## containerlab

[`examples/containerlab/`](../examples/containerlab) puts a proxy node in front
of two SR Linux nodes, both behind one port and picked by name
([Sharing a port](shared-port.md)):

```bash
docker build -t gnmi-proxy .
cd examples/containerlab
containerlab deploy -t gnmi-proxy.clab.yaml
gnmic -a clab-proxy-lab-proxy:57400 --skip-verify -u admin -p <password> --target srl1.lab.example.com get --path /system/name
```

The proxy is a `linux` node with the config bound in; containerlab node names
resolve inside the lab network, so upstreams are `srl1:57400`.

## Kubernetes

[`deploy/kubernetes/`](../deploy/kubernetes) is a kustomize base: namespace,
Deployment, Service and a ConfigMap from `proxy.yaml`.

```bash
kubectl apply -k deploy/kubernetes
```

- **Live config:** the ConfigMap has a fixed name and is mounted as a
  directory, so `kubectl apply -k` after editing `proxy.yaml` reaches the
  running pod (within about a minute) and is reloaded without a restart.
- **Probes:** `/healthz` (liveness) and `/readyz` (readiness) on the admin port
  9090; `/metrics` with `prometheus.io/*` annotations.
- **One port, many devices:** the example routes by name on 57400, so one
  Service port serves all devices; point DNS names at the Service or use
  `--target`.
- **Hardened:** non-root, read-only root filesystem, no capabilities, seccomp
  `RuntimeDefault`.
- **Config changes:** edit the ConfigMap (GitOps, `kubectl apply -k`). Check
  the file first with the same image, e.g. in CI: `docker run --rm -v
  "$PWD:/c:ro" <image> -check -config /c/proxy.yaml` (the pod's filesystem is
  read-only, and a broken ConfigMap is only logged: the pod keeps the running
  config).
- `terminationGracePeriodSeconds` (30) must exceed `drainTimeout`.
- Use it as a base in an overlay to change the image tag, replicas or Service
  type.

## Releases

Pushing a tag `v*` builds and publishes the image (`.github/workflows/image.yml`).
`gnmi-proxy -version` and the `gnmi_proxy_build_info` metric show the version
(`git describe` for local builds through `deploy.sh`).
