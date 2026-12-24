#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
usage() {
  cat <<EOF
usage: $0 --token hgi_example_token [--server https://hostguard.example.com:8443] [--ca ./ca.crt] [--binary ./hostguard-agent]
          [--no-falco] [--driver auto|modern_ebpf|kmod|ebpf] [--falco-version 0.x.y]
Supported: CentOS/RHEL/Rocky/Alma 7/8/9, Ubuntu 20.04/22.04/24.04/26.04 (x86_64/aarch64)
EOF
  exit 1
}

SERVER="$(cat "$HERE/server.url" 2>/dev/null || true)"; TOKEN=""; CA="$HERE/ca.crt"; BIN=""; INSTALL_FALCO=1; DRIVER=auto; FALCO_VERSION=""
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2;;
    --token) TOKEN="$2"; shift 2;;
    --ca) CA="$2"; shift 2;;
    --binary) BIN="$2"; shift 2;;
    --no-falco) INSTALL_FALCO=0; shift;;
    --driver) DRIVER="$2"; shift 2;;
    --falco-version) FALCO_VERSION="$2"; shift 2;;
    -h|--help) usage;;
    *) usage;;
  esac
done
[ -n "$SERVER" ] && [ -n "$TOKEN" ] || usage
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 1; }
[ -f "$CA" ] || { echo "CA file not found: $CA"; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required"; exit 1; }

log() { printf '\033[1;34m[hg-agent]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[hg-agent] WARN:\033[0m %s\n' "$*"; }

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "unsupported arch: $(uname -m)"; exit 1;;
esac
if [ -z "$BIN" ]; then
  for c in "$HERE/hostguard-agent-$ARCH" "$HERE/bin/hostguard-agent-$ARCH" "$HERE/hostguard-agent"; do
    [ -f "$c" ] && { BIN="$c"; break; }
  done
fi
[ -n "$BIN" ] && [ -f "$BIN" ] || { echo "agent binary for $ARCH not found"; exit 1; }

. /etc/os-release
OS_ID="${ID}"; OS_VER="${VERSION_ID%%.*}"
case "$OS_ID" in
  centos|rhel|rocky|almalinux|ol) FAMILY=rpm
    case "$OS_VER" in 7|8|9) ;; *) warn "untested $OS_ID $VERSION_ID";; esac;;
  ubuntu|debian) FAMILY=deb
    case "${VERSION_ID}" in 20.04|22.04|24.04|26.04) ;; *) warn "untested $OS_ID $VERSION_ID";; esac;;
  *) FAMILY=unknown; warn "unsupported OS $OS_ID $VERSION_ID, Falco will not be installed automatically";;
esac
log "OS: $PRETTY_NAME, arch: $ARCH, kernel: $(uname -r)"

kver() { uname -r | awk -F. '{printf "%d%03d", $1, $2}'; }
if [ "$DRIVER" = auto ]; then
  if [ "$(kver)" -ge 5008 ] && [ -e /sys/kernel/btf/vmlinux ]; then DRIVER=modern_ebpf; else DRIVER=kmod; fi
fi
case "$DRIVER" in
  modern_ebpf) FALCO_UNIT=falco-modern-bpf;;
  kmod) FALCO_UNIT=falco-kmod;;
  ebpf) FALCO_UNIT=falco-bpf;;
  *) echo "invalid driver: $DRIVER"; exit 1;;
esac
log "falco driver: $DRIVER ($FALCO_UNIT)"

install_falco_rpm() {
  rpm --import https://falco.org/repo/falcosecurity-packages.asc
  curl -fsSL -o /etc/yum.repos.d/falcosecurity.repo https://falco.org/repo/falcosecurity-rpm.repo
  local pm=yum; command -v dnf >/dev/null && pm=dnf
  if [ "$DRIVER" != modern_ebpf ]; then
    [ "$OS_VER" != 7 ] && $pm install -y epel-release >/dev/null 2>&1 || true
    $pm install -y dkms make gcc "kernel-devel-$(uname -r)" || warn "kernel-devel-$(uname -r) not available; kmod build may fail"
  fi
  FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE="$DRIVER" $pm install -y "falco${FALCO_VERSION:+-$FALCO_VERSION}"
}

install_falco_deb() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y curl gnupg ca-certificates
  curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falcosecurity.list
  apt-get update -y
  if [ "$DRIVER" != modern_ebpf ]; then
    apt-get install -y dkms make gcc "linux-headers-$(uname -r)" || warn "linux-headers-$(uname -r) not available; kmod build may fail"
  fi
  FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE="$DRIVER" apt-get install -y "falco${FALCO_VERSION:+=$FALCO_VERSION}"
}

if [ "$INSTALL_FALCO" = 1 ] && ! command -v falco >/dev/null 2>&1; then
  log "installing Falco"
  case "$FAMILY" in
    rpm) install_falco_rpm || warn "Falco install failed";;
    deb) install_falco_deb || warn "Falco install failed";;
    *) warn "skip Falco install";;
  esac
fi
if command -v falco >/dev/null 2>&1; then
  log "falco: $(falco --version 2>/dev/null | head -1)"
  for u in falco-modern-bpf falco-kmod falco-bpf; do
    [ "$u" = "$FALCO_UNIT" ] || systemctl disable --now "$u" >/dev/null 2>&1 || true
  done
  systemctl enable "$FALCO_UNIT" >/dev/null 2>&1 || warn "cannot enable $FALCO_UNIT"
else
  warn "falco not installed; agent will report detection disabled"
fi

systemctl stop hostguard-agent >/dev/null 2>&1 || true
install -d -m 0755 /opt/hostguard/bin
install -d -m 0700 /etc/hostguard /etc/hostguard/certs /var/lib/hostguard /var/lib/hostguard/spool /var/lib/hostguard/state /var/lib/hostguard/backups
install -d -m 0750 /var/log/hostguard
install -m 0755 "$BIN" /opt/hostguard/bin/hostguard-agent
install -m 0644 "$CA" /etc/hostguard/certs/ca.crt
[ -f "$HERE/uninstall.sh" ] && install -m 0755 "$HERE/uninstall.sh" /opt/hostguard/bin/uninstall.sh
( umask 077; printf '%s' "$TOKEN" > /etc/hostguard/install-token )

if [ ! -f /etc/hostguard/agent.yaml ]; then
  sed -e "s#https://hostguard.example.com:8443#${SERVER}#" \
      -e "s#preferred_driver: .*#preferred_driver: ${DRIVER}#" \
      -e "s#^  service: .*#  service: ${FALCO_UNIT}#" \
      "$HERE/agent.yaml.example" > /etc/hostguard/agent.yaml
  chmod 0600 /etc/hostguard/agent.yaml
else
  log "keep existing /etc/hostguard/agent.yaml"
fi

UNIT=/etc/systemd/system/hostguard-agent.service
sed "s#^After=.*#After=network-online.target ${FALCO_UNIT}.service#" "$HERE/hostguard-agent.service" > "$UNIT"
SDV=$(systemctl --version | awk 'NR==1{print $2}')
if [ "${SDV:-0}" -lt 231 ]; then
  sed -i -e 's/^MemoryMax=/MemoryLimit=/' -e 's/^ReadWritePaths=/ReadWriteDirectories=/' "$UNIT"
fi
chmod 0644 "$UNIT"
mkdir -p /etc/falco/rules.d /etc/falco/config.d /var/log/falco

systemctl daemon-reload
systemctl enable --now hostguard-agent
sleep 3
if systemctl is-active -q hostguard-agent; then
  log "hostguard-agent installed and running"
else
  warn "hostguard-agent not running, check: journalctl -u hostguard-agent -n 50"
  exit 1
fi
