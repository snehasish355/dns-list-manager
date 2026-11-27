#!/usr/bin/env bash
# Install the weekly maintenance cron job on one Pi.
#
#   sudo bash install.sh pihole  <adguard-ip>    Mondays 05:00
#   sudo bash install.sh adguard <pihole-ip>     Mondays 05:45
#   sudo bash install.sh remove
set -eu -o pipefail

ROLE="${1:-}"
PEER="${2:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/sbin/dns-maintenance
CRON=/etc/cron.d/dns-maintenance
ROTATE=/etc/logrotate.d/dns-maintenance
PEER_FILE=/etc/dns-maintenance.peer

die() { echo "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is missing. $2"; }

[[ $(id -u) -eq 0 ]] || die "run with sudo"

case "$ROLE" in
    remove)
        rm -f "$BIN" "$CRON" "$ROTATE" "$PEER_FILE"
        echo "Removed. Logs and backups were kept."
        exit 0 ;;
    pihole)  HOUR=5; MINUTE=0;  WHEN="Monday 05:00" ;;
    adguard) HOUR=5; MINUTE=45; WHEN="Monday 05:45" ;;  # later, so both never reboot together
    *) die "usage: sudo bash install.sh pihole|adguard <other-server-ip>, or: remove" ;;
esac
[[ -n $PEER ]] || die "give the other DNS server's address: sudo bash install.sh $ROLE <other-server-ip>"

need dig "Install it with: sudo apt install -y dnsutils"
need flock "Install it with: sudo apt install -y util-linux"
need cron "Install it with: sudo apt install -y cron"
if [[ $ROLE == pihole ]]; then
    need pihole "Is this the Pi-hole Pi?"
    need pihole-FTL "Is this the Pi-hole Pi?"
else
    [[ -x /opt/AdGuardHome/AdGuardHome ]] || die "/opt/AdGuardHome/AdGuardHome not found (Docker or another folder?)"
    systemctl cat AdGuardHome >/dev/null 2>&1 || die "no AdGuardHome service found"
fi
systemctl cat unbound >/dev/null 2>&1 || echo "Note: no unbound service found, so it will be skipped."

install -m 755 "$HERE/dns-maintenance.sh" "$BIN"
printf '%s\n' "$PEER" > "$PEER_FILE"
chmod 644 "$PEER_FILE"

cat > "$CRON" <<EOF
# Weekly DNS server maintenance ($ROLE): $WHEN. Log: /var/log/dns-maintenance.log
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
$MINUTE $HOUR * * 1 root $BIN $ROLE >/dev/null 2>&1
@reboot root sleep 180 && $BIN $ROLE --after-reboot >/dev/null 2>&1
EOF
chmod 644 "$CRON"

cat > "$ROTATE" <<'EOF'
/var/log/dns-maintenance.log {
    monthly
    rotate 6
    compress
    missingok
    notifempty
}
EOF
chmod 644 "$ROTATE"

echo "Installed. Cron file $CRON:"
cat "$CRON"
echo
echo "Test now without installing anything:  sudo $BIN $ROLE --check"
