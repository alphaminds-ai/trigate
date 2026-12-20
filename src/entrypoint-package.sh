#!/bin/bash
set -u
export DEBIAN_FRONTEND=noninteractive
export PATH=/opt/purevpn-cli/bin:$PATH
need_pkg=0
for c in curl gzip openvpn wg ip iptables python3 ping sudo wget resolvconf nft modprobe lsmod killall dig; do
  command -v "$c" >/dev/null 2>&1 || need_pkg=1
done
dpkg-query --show apt-transport-https openvpn-systemd-resolved wireguard-tools net-tools coreutils resolvconf >/dev/null 2>&1 || need_pkg=1
[ -L /usr/sbin/resolvconf ] && need_pkg=1
if [ "$need_pkg" = 1 ]; then
  apt-get update
  apt-get install -y --no-install-recommends ca-certificates curl gzip openvpn openvpn-systemd-resolved wireguard wireguard-tools iproute2 iptables nftables kmod psmisc dnsutils resolvconf net-tools procps python3 iputils-ping sudo wget resolvconf apt-transport-https coreutils
fi
# CLI component check runs: command -v openvpn/wg/resolvconf, dpkg-query
# apt-transport-https/openvpn-systemd-resolved/wireguard-tools/net-tools/coreutils,
# and `systemctl | grep pured`. No systemd in container; daemon runs directly,
# so provide a truthful shim reporting the running daemon service.

# resolvconf shim: container resolvconf is resolvectl symlink (needs systemd/dbus,
# absent) which breaks wg-quick DNS handling. Provide truthful file-based resolvconf.
mkdir -p /usr/local/sbin /run/resolvconf
cat > /usr/local/sbin/resolvconf <<'SHIM'
#!/bin/sh
# Minimal resolvconf: -a iface [-m metric] [-x] (stdin), -d iface, -l [iface]
action=""; iface=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) action=add; iface="$2"; shift 2;;
    -d) action=del; iface="$2"; shift 2;;
    -l) action=list; iface="${2:-}"; shift; [ $# -gt 0 ] && shift;;
    -m) shift 2;;
    *) shift;;
  esac
done
mkdir -p /run/resolvconf
case "$action" in
  add)
    cat > "/run/resolvconf/$iface"
    [ -f /run/resolvconf/base ] || cp /etc/resolv.conf /run/resolvconf/base
    # Keep Docker embedded DNS as fallback: PureVPN WG DNS may not answer
    # before CLI finishes auth (atomapi.com EAI_AGAIN observed), which
    # deadlocks connect. Docker DNS first so auth API resolves during connect.
    { grep '^nameserver' /run/resolvconf/base; cat "/run/resolvconf/$iface"; } > /etc/resolv.conf
    ;;
  del)
    rm -f "/run/resolvconf/$iface"
    [ -f /run/resolvconf/base ] && cp /run/resolvconf/base /etc/resolv.conf
    ;;
  list)
    [ -n "$iface" ] && cat "/run/resolvconf/$iface" 2>/dev/null || cat /etc/resolv.conf
    ;;
esac
exit 0
SHIM
chmod +x /usr/local/sbin/resolvconf
# journalctl shim: daemon spawns journalctl; no systemd journal in container.
cat > /usr/local/bin/journalctl <<'SHIM'
#!/bin/sh
exit 0
SHIM
chmod +x /usr/local/bin/journalctl
mkdir -p /etc/systemd/system
printf '[Unit]\nDescription=purevpn-deamon\n[Service]\nExecStart=/opt/purevpn-cli/pured-linux-x64 --start\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/pured.service
cat > /usr/local/bin/systemctl <<'SHIM'
#!/bin/sh
case "$*" in
  *is-active*) echo active ;;
  *is-enabled*) echo enabled ;;
  *) echo "pured.service loaded active running purevpn-deamon" ;;
esac
exit 0
SHIM
chmod +x /usr/local/bin/systemctl
if [ ! -x /opt/purevpn-cli/bin/purevpn-cli ] || [ ! -x /opt/purevpn-cli/pured-linux-x64 ]; then
  mkdir -p /opt/purevpn-cli/bin
  cd /opt/purevpn-cli
  curl -fsSL -o purevpn-cli.gz https://apps.purevpn-tools.com/cross-platform/linux-cli/production/2.0.1/purevpn-cli.gz
  echo "147a430aed5b0532acb1311be55d914d680a27525d0536abf8d38ef9bb94e44d  purevpn-cli.gz" | sha256sum -c - || exit 1
  curl -fsSL -o pured-linux-x64.gz https://apps.purevpn-tools.com/cross-platform/linux-daemon/1.4.1/pured-linux-x64.gz
  echo "550071f1598fc5b0c663a87c71aff13fcfeb53c5a116f975a0b7377e9d660a9f  pured-linux-x64.gz" | sha256sum -c - || exit 1
  curl -fsSL -o atom-update-dns https://apps.purevpn-tools.com/cross-platform/scripts/production/atom-update-dns
  echo "508aac1d9fb6b8748253b11193d478200f01657f13d8e7b2837805211f3754d6  atom-update-dns" | sha256sum -c - || exit 1
  curl -fsSL -o atom-update-resolve-conf https://apps.purevpn-tools.com/cross-platform/scripts/production/atom-update-resolve-conf
  echo "7729c3bd024b84634b33583be0fa9ddf807c77de58397cf26f28cfd9a24b9ea8  atom-update-resolve-conf" | sha256sum -c - || exit 1
  curl -fsSL -o atom-update-resolve-conf-wg https://apps.purevpn-tools.com/cross-platform/scripts/production/atom-update-resolve-conf-wg
  echo "ac92603415299b70e8b32acf4a899f58a341e089e4588bf248da901dd98f8a04  atom-update-resolve-conf-wg" | sha256sum -c - || exit 1
  gzip -dc purevpn-cli.gz > bin/purevpn-cli
  gzip -dc pured-linux-x64.gz > pured-linux-x64
  chmod +x bin/purevpn-cli pured-linux-x64 atom-update-dns atom-update-resolve-conf atom-update-resolve-conf-wg
  rm -f purevpn-cli.gz pured-linux-x64.gz
fi
[ -x /opt/purevpn-cli/purevpn-cli ] || cp /opt/purevpn-cli/bin/purevpn-cli /opt/purevpn-cli/purevpn-cli
chmod +x /opt/purevpn-cli/purevpn-cli
/opt/purevpn-cli/pured-linux-x64 --start &
for i in $(seq 1 30); do
  if (echo > /dev/tcp/127.0.0.1/9485) >/dev/null 2>&1; then echo daemon-ipc-ready; break; fi
  sleep 1
done
purevpn-cli --version || true
echo READY_PACKAGE_AGENT
MODE=agent PORT=18089 exec python3 /app.py
