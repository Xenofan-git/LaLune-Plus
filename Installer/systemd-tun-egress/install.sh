#!/bin/sh
# Optional extension. This command never starts or restarts LaLune/M-UI itself.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
unit=lalune-tun-egress.service
lib=/usr/local/libexec/lalune-tun-egress
dest=/etc/systemd/system/$unit
case "${1:-}" in
 --render)
   test "$#" = 2
   mkdir -p "$2"
   install -m 755 "$here/egress.py" "$2/egress.py"
   install -m 644 "$here/$unit" "$2/$unit"
   install -m 644 "$here/mihomo-outbound.yaml" "$2/mihomo-outbound.yaml"
   ;;
 --install)
   test "$(id -u)" = 0
   for cmd in python3 ip nft nsenter sysctl systemctl; do
     command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }
   done
   test "$(systemctl show lalune-router.service -p PrivateNetwork --value)" = yes || { echo "This extension requires an isolated Linux LaLune router service" >&2; exit 1; }
   test ! -e "$lib" && test ! -L "$lib" && test ! -e "$dest" && test ! -L "$dest" || { echo "Existing TUN egress installation left untouched" >&2; exit 1; }
   install -d -m 755 "$lib"
   install -m 755 "$here/egress.py" "$lib/egress.py"
   install -m 644 "$here/mihomo-outbound.yaml" "$lib/mihomo-outbound.yaml"
   install -m 644 "$here/$unit" "$dest"
   systemctl daemon-reload
   systemctl enable --now "$unit"
   echo "TUN helper enabled. Its active state alone does not prove VPN connectivity."
   echo "Create LaLune-TUN in M-UI or import $lib/mihomo-outbound.yaml"
   ;;
 --disable)
   test "$(id -u)" = 0
   systemctl disable --now "$unit"
   echo "TUN helper stopped. The fail-closed mark fence intentionally remains until reboot."
   ;;
 --status)
   systemctl is-active "$unit" || true
   systemctl is-enabled "$unit" || true
   ip -4 rule show | grep -E '^100:|^101:' || true
   ip -4 route show table 20551 2>/dev/null || true
   ;;
 *)
   echo "Usage: $0 --render DIR | --install | --disable | --status"
   exit 2
   ;;
esac
