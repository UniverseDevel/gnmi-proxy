#!/usr/bin/env bash
# Build gnmi-proxy and run it on a Linux host as the systemd service gnmi-proxy,
# over SSH (the remote user needs sudo for the unit).
#   STATION=user@host CONFIG=my.yaml ./deploy.sh          build, test, copy binary + config, (re)start
#   STATION=user@host CONFIG=my.yaml ./deploy.sh config   check the config on the host, then swap it in (applied live)
#   STATION=user@host ./deploy.sh reload                  reload now (SIGHUP), e.g. after changing YANG files
#   STATION=user@host ./deploy.sh logs                    follow the service log
# Files go to ~/gnmi-proxy/ on the host. GOOS/GOARCH default to linux/amd64.
set -euo pipefail
cd "$(dirname "$0")"
: "${STATION:?set STATION=user@host}"
mode=${1:-all}
case "$mode" in logs|reload) ;; *) : "${CONFIG:?set CONFIG=path/to/config.yaml}" ;; esac

case "$mode" in
logs)
  exec ssh "$STATION" 'sudo journalctl -u gnmi-proxy -f -n 50' ;;
reload)
  ssh "$STATION" 'sudo systemctl reload gnmi-proxy && sleep 1 && sudo journalctl -u gnmi-proxy -n 5 --no-pager' ;;
config)
  # check next to the running config (same relative paths), then rename it
  # into place: the proxy never sees a half-copied file
  scp -q "$CONFIG" "$STATION:gnmi-proxy/gnmi-proxy.yaml.new"
  ssh "$STATION" 'set -e; cd ~/gnmi-proxy
    if ! ./gnmi-proxy -check -config gnmi-proxy.yaml.new -against gnmi-proxy.yaml; then
      rm -f gnmi-proxy.yaml.new; echo "config rejected, running config unchanged" >&2; exit 1
    fi
    mv gnmi-proxy.yaml.new gnmi-proxy.yaml'
  echo "config swapped in; the proxy applies it within a few seconds ($0 logs)" ;;
all)
  go vet ./... && go test -count=1 ./...
  CGO_ENABLED=0 GOOS=${GOOS:-linux} GOARCH=${GOARCH:-amd64} go build -trimpath -o bin/gnmi-proxy-linux .
  ssh "$STATION" 'mkdir -p ~/gnmi-proxy'
  scp -q bin/gnmi-proxy-linux "$STATION:gnmi-proxy/gnmi-proxy.new"
  scp -q "$CONFIG" "$STATION:gnmi-proxy/gnmi-proxy.yaml.new"
  ssh "$STATION" 'set -e
    ~/gnmi-proxy/gnmi-proxy.new -check -config ~/gnmi-proxy/gnmi-proxy.yaml.new
    mv ~/gnmi-proxy/gnmi-proxy.yaml.new ~/gnmi-proxy/gnmi-proxy.yaml
    mv ~/gnmi-proxy/gnmi-proxy.new ~/gnmi-proxy/gnmi-proxy
    sudo tee /etc/systemd/system/gnmi-proxy.service >/dev/null <<EOF
[Unit]
Description=gnmi-proxy (gNMI proxy that adapts device replies)
After=network-online.target docker.service

[Service]
User=$(id -un)
ExecStart=$HOME/gnmi-proxy/gnmi-proxy -config $HOME/gnmi-proxy/gnmi-proxy.yaml -v
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload
    sudo systemctl enable --now gnmi-proxy >/dev/null 2>&1
    sudo systemctl restart gnmi-proxy
    sleep 2
    systemctl is-active gnmi-proxy
    sudo journalctl -u gnmi-proxy -n 10 --no-pager'
  ;;
*)
  echo "usage: STATION=user@host CONFIG=file $0 [all|config|reload|logs]" >&2; exit 2 ;;
esac
