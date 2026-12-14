#!/usr/bin/env bash
# Build gnmi-proxy and run it on a Linux host over SSH, as a Docker container
# (RUN=docker) or as the systemd service gnmi-proxy (default).
#   STATION=user@host CONFIG=my.yaml ./deploy.sh          build, test, install, (re)start
#   STATION=user@host CONFIG=my.yaml ./deploy.sh config   check a config on the host, then swap it in (applied live)
#   STATION=user@host ./deploy.sh reload                  reload now (SIGHUP), e.g. after changing YANG files
#   STATION=user@host ./deploy.sh logs                    follow the log
# Files live in ~/gnmi-proxy/ on the host. The config there is the one that
# counts: "all" copies CONFIG only if the host has none yet, so changes made on
# the host are kept; "config" replaces it.
#
# RUN=docker: the image is built on the host from this checkout and runs with
# host networking as your user, ~/gnmi-proxy mounted read-only at
# /etc/gnmi-proxy.
# ARGS: extra flags, e.g. "-v" (debug log) or "-jumps=jumps.yml"; default
# none. Only plain flags are accepted (they go into a command).
set -euo pipefail
cd "$(dirname "$0")"
: "${STATION:?set STATION=user@host}"
mode=${1:-all}
RUN=${RUN:-systemd}
ARGS=${ARGS:-}
case "$mode" in logs|reload) ;; *) : "${CONFIG:?set CONFIG=path/to/config.yaml}" ;; esac
case "$RUN" in systemd|docker) ;; *) echo "RUN is systemd or docker" >&2; exit 2 ;; esac
# ARGS and the version end up in a command run on the host: only safe characters
if ! [[ "$ARGS" =~ ^([[:space:]]*-[A-Za-z][A-Za-z-]*(=[A-Za-z0-9._/:-]+)?)*[[:space:]]*$ ]]; then
  echo "ARGS: only flags like -v or -name=value (letters, digits, . _ / : -)" >&2; exit 2
fi

# -check needs the same -jumps as the proxy (configs with dial.via)
jumps=$(printf '%s\n' $ARGS | grep -- '^-jumps=' || true)

# docker run prefix for one-off commands with the files mounted read-only
oneoff='docker run --rm -i --user "$(id -u):$(id -g)" -v "$HOME/gnmi-proxy:/etc/gnmi-proxy:ro" -w /etc/gnmi-proxy gnmi-proxy:current'

case "$mode" in
logs)
  if [ "$RUN" = docker ]; then exec ssh "$STATION" 'docker logs -f -n 50 gnmi-proxy'; fi
  exec ssh "$STATION" 'sudo journalctl -u gnmi-proxy -f -n 50' ;;
reload)
  if [ "$RUN" = docker ]; then
    ssh "$STATION" 'docker kill -s HUP gnmi-proxy >/dev/null && sleep 1 && docker logs -n 5 gnmi-proxy 2>&1'
  else
    ssh "$STATION" 'sudo systemctl reload gnmi-proxy && sleep 1 && sudo journalctl -u gnmi-proxy -n 5 --no-pager'
  fi ;;
config)
  # check next to the running config (same relative paths), then rename it
  # into place: the proxy never sees a half-copied file
  scp -q "$CONFIG" "$STATION:gnmi-proxy/gnmi-proxy.yaml.new"
  check="./gnmi-proxy -check $jumps -config gnmi-proxy.yaml.new -against gnmi-proxy.yaml"
  [ "$RUN" = docker ] && check="$oneoff -check $jumps -config gnmi-proxy.yaml.new -against gnmi-proxy.yaml"
  ssh "$STATION" "set -e; cd ~/gnmi-proxy
    if ! $check; then
      rm -f gnmi-proxy.yaml.new; echo 'config rejected, running config unchanged' >&2; exit 1
    fi
    mv gnmi-proxy.yaml.new gnmi-proxy.yaml"
  echo "config swapped in; the proxy applies it within a few seconds ($0 logs)" ;;
all)
  go vet ./... && go test -count=1 ./...
  ssh "$STATION" 'mkdir -p ~/gnmi-proxy'
  scp -q "$CONFIG" "$STATION:gnmi-proxy/gnmi-proxy.yaml.seed"
  seed='cd ~/gnmi-proxy
    if [ -e gnmi-proxy.yaml ]; then rm gnmi-proxy.yaml.seed; echo "keeping the config on the host (replace it with: deploy.sh config)"
    else mv gnmi-proxy.yaml.seed gnmi-proxy.yaml; echo "config installed"; fi'
  if [ "$RUN" = docker ]; then
    ver=$(git describe --always --dirty 2>/dev/null || echo dev)
    ver=$(printf '%s' "$ver" | tr -cd 'A-Za-z0-9._-')
    ver=${ver:-dev}
    tar czf - go.mod go.sum Dockerfile .dockerignore $(ls *.go | grep -v _test.go) |
      ssh "$STATION" "set -e; rm -rf ~/gnmi-proxy/src; mkdir -p ~/gnmi-proxy/src; tar xzf - -C ~/gnmi-proxy/src
        docker build -q --build-arg VERSION=$ver -t gnmi-proxy:$ver -t gnmi-proxy:current ~/gnmi-proxy/src >/dev/null
        rm -rf ~/gnmi-proxy/src
        $seed
        $oneoff -check $jumps -config gnmi-proxy.yaml
        if systemctl is-enabled gnmi-proxy >/dev/null 2>&1; then sudo systemctl disable --now gnmi-proxy; echo 'systemd unit gnmi-proxy stopped and disabled'; fi
        docker rm -f gnmi-proxy >/dev/null 2>&1 || true
        docker run -d --name gnmi-proxy --network host --restart unless-stopped --user \"\$(id -u):\$(id -g)\" \
          -v \"\$HOME/gnmi-proxy:/etc/gnmi-proxy:ro\" gnmi-proxy:current -config /etc/gnmi-proxy/gnmi-proxy.yaml $ARGS >/dev/null
        sleep 2
        docker ps --filter name=^gnmi-proxy\$ --format '{{.Names}} {{.Image}} {{.Status}}'
        docker logs -n 10 gnmi-proxy 2>&1"
    exit 0
  fi
  CGO_ENABLED=0 GOOS=${GOOS:-linux} GOARCH=${GOARCH:-amd64} go build -trimpath -o bin/gnmi-proxy-linux .
  scp -q bin/gnmi-proxy-linux "$STATION:gnmi-proxy/gnmi-proxy.new"
  ssh "$STATION" "set -e
    $seed
    ./gnmi-proxy.new -check $jumps -config gnmi-proxy.yaml
    mv gnmi-proxy.new gnmi-proxy
    sudo tee /etc/systemd/system/gnmi-proxy.service >/dev/null <<EOF
[Unit]
Description=gnmi-proxy (gNMI proxy that adapts device replies)
After=network-online.target docker.service

[Service]
User=\$(id -un)
WorkingDirectory=\$HOME/gnmi-proxy
ExecStart=\$HOME/gnmi-proxy/gnmi-proxy -config \$HOME/gnmi-proxy/gnmi-proxy.yaml $ARGS
ExecReload=/bin/kill -HUP \\\$MAINPID
Restart=always
RestartSec=3
# it writes nothing
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload
    sudo systemctl enable --now gnmi-proxy >/dev/null 2>&1
    sudo systemctl restart gnmi-proxy
    sleep 2
    systemctl is-active gnmi-proxy
    sudo journalctl -u gnmi-proxy -n 10 --no-pager"
  ;;
*)
  echo "usage: STATION=user@host [RUN=docker] CONFIG=file $0 [all|config|reload|logs]" >&2; exit 2 ;;
esac
