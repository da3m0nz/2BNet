#!/usr/bin/env bash
# Installs badvpn-udpgw on a Linux server, so that 2BNet can carry UDP (calls
# and games). Run as root on the SSH server:
#
#   bash install-udpgw.sh             install or update
#   bash install-udpgw.sh uninstall   remove everything again
#
# The relay listens on 127.0.0.1 only, so no port is opened to the internet.
# UDPGW_PORT changes the port (default 7300).
set -euo pipefail

VERSION=1.999.130
SHA256=bfd4bbfebd7274bcec792558c9a2fd60e39cd92e04673825ade5d04154766109
PORT=${UDPGW_PORT:-7300}
BIN=/usr/local/bin/badvpn-udpgw
UNIT=/etc/systemd/system/2bnet-udpgw.service

build() { # build <output file>
  local dir; dir=$(mktemp -d)
  curl -fsSL -o "$dir/src.tgz" "https://github.com/ambrop72/badvpn/archive/refs/tags/$VERSION.tar.gz"
  echo "$SHA256  $dir/src.tgz" | sha256sum -c --quiet
  tar -xzf "$dir/src.tgz" -C "$dir"
  mkdir "$dir/build"
  (cd "$dir/build" && cmake -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1 -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 "$dir/badvpn-$VERSION" && make) >"$dir/log" 2>&1 || { tail -20 "$dir/log"; exit 1; }
  install -m 755 "$dir/build/udpgw/badvpn-udpgw" "$1"
  rm -rf "$dir"
}

if [ "${1:-}" = build ]; then # used by the tests
  build "$2"
  exit
fi

[ "$(id -u)" = 0 ] || { echo "Run this as root (sudo)."; exit 1; }
command -v systemctl >/dev/null || { echo "This script needs a server with systemd."; exit 1; }

if [ "${1:-}" = uninstall ]; then
  systemctl disable --now 2bnet-udpgw.service 2>/dev/null || true
  rm -f "$UNIT" "$BIN"
  systemctl daemon-reload
  echo "udpgw removed."
  exit
fi

[[ $PORT =~ ^[0-9]+$ ]] || { echo "UDPGW_PORT must be a number."; exit 1; }
if ! systemctl is-active --quiet 2bnet-udpgw.service && (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
  echo "Something already listens on 127.0.0.1:$PORT. If it is udpgw, there is nothing to install."
  exit 1
fi

echo "Installing build tools..."
if command -v apt-get >/dev/null; then
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates cmake gcc make libc6-dev >/dev/null
elif command -v dnf >/dev/null; then
  dnf install -y -q curl cmake gcc make tar
elif command -v yum >/dev/null; then
  yum install -y -q curl cmake gcc make tar
else
  echo "Unsupported system: needs apt, dnf or yum."; exit 1
fi

echo "Building udpgw..."
build "$BIN"
cat >"$UNIT" <<UNIT
[Unit]
Description=UDP relay for 2BNet (badvpn-udpgw)
After=network.target

[Service]
ExecStart=$BIN --listen-addr 127.0.0.1:$PORT --max-clients 32 --max-connections-for-client 256 --loglevel warning
Restart=always
RestartSec=2
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --quiet 2bnet-udpgw.service
systemctl restart 2bnet-udpgw.service
sleep 1
systemctl is-active --quiet 2bnet-udpgw.service || { journalctl -u 2bnet-udpgw -n 20 --no-pager; exit 1; }
echo "Done. udpgw is running on 127.0.0.1:$PORT. 2BNet notices it within a few seconds."
