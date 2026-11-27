#!/usr/bin/env bash
# Weekly update for a Pi-hole or AdGuard Home Raspberry Pi. Run as root.
#
#   dns-maintenance pihole|adguard                  update; restart and reboot only if something changed
#   dns-maintenance pihole|adguard --check          show what is waiting; installs and restarts nothing
#   dns-maintenance pihole|adguard --after-reboot   check that services and DNS came back
#
# The other server's address is read from /etc/dns-maintenance.peer (written by install.sh).
# It does nothing if the other DNS server is not answering, and never reboots after a failed step.
set -u -o pipefail
export PATH="${DM_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
export DEBIAN_FRONTEND=noninteractive LC_ALL=C

ROLE="${1:-}"
MODE="${2:-}"
LOG="${DM_LOG:-/var/log/dns-maintenance.log}"
LOCK="${DM_LOCK:-/run/dns-maintenance.lock}"
BACKUPS="${DM_BACKUPS:-/var/backups/dns-maintenance}"
REBOOT_FLAG="${DM_REBOOT_FLAG:-/var/run/reboot-required}"
AGH_DIR="${DM_AGH_DIR:-/opt/AdGuardHome}"
TEST_NAME="${DM_TEST_NAME:-example.com}"
PEER="${DM_PEER:-$(cat /etc/dns-maintenance.peer 2>/dev/null)}"
KEEP=8

case "$ROLE" in
    pihole)  UPGRADE=(dist-upgrade) ;;            # apt full-upgrade
    adguard) UPGRADE=(upgrade --with-new-pkgs) ;; # apt upgrade
    *) echo "usage: dns-maintenance pihole|adguard [--check|--after-reboot]" >&2; exit 2 ;;
esac
case "$MODE" in
    ""|--check|--after-reboot) ;;
    *) echo "unknown option: $MODE" >&2; exit 2 ;;
esac

[[ -n $PEER ]] || { echo "No address for the other DNS server. Run install.sh again." >&2; exit 2; }

APT=(apt-get -y -o DPkg::Lock::Timeout=900 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

log()  { echo "$(date '+%F %T') [$ROLE] $*"; }
fail() { log "FAILED: $*. Not rebooting. See $LOG"; exit 1; }
step() { log "+ $*"; "$@" || fail "$*"; }

dns_ok() { dig +short +time=3 +tries=2 "@$1" "$TEST_NAME" A 2>/dev/null | grep -Eq '^[0-9]+\.'; }

# The other server may still be busy with its own update, so wait (about 25 minutes at most).
wait_for_peer() {
    local attempt
    for attempt in $(seq 1 40); do
        dns_ok "$PEER" && return 0
        (( attempt == 1 )) && log "waiting for the other DNS server $PEER"
        sleep 30
    done
    return 1
}

wait_for_local_dns() {
    for _ in $(seq 1 30); do
        dns_ok 127.0.0.1 && return 0
        sleep 2
    done
    return 1
}

has_unit() { systemctl cat "$1" >/dev/null 2>&1; }

services() {
    if [[ $ROLE == pihole ]]; then
        echo pihole-FTL
    else
        echo AdGuardHome
    fi
    has_unit unbound && echo unbound
    return 0
}

check_services() {
    local unit
    for unit in $(services); do
        systemctl is-active --quiet "$unit" || fail "service $unit is not running"
    done
    wait_for_local_dns || fail "this Pi is not answering DNS queries"
}

app_version() {
    if [[ $ROLE == pihole ]]; then
        pihole -v 2>/dev/null | sed 's/ *(Latest:[^)]*)//g'
    else
        "$AGH_DIR/AdGuardHome" --version 2>&1
    fi
}

backup_settings() {
    mkdir -p "$BACKUPS" && chmod 700 "$BACKUPS" || fail "cannot create $BACKUPS"
    if [[ $ROLE == pihole ]]; then
        log "+ pihole-FTL --teleporter (in $BACKUPS)"
        (cd "$BACKUPS" && pihole-FTL --teleporter) || fail "Pi-hole backup"
    else
        step cp -p "$AGH_DIR/AdGuardHome.yaml" "$BACKUPS/AdGuardHome-$(date '+%F-%H%M%S').yaml"
    fi
    # keep only the newest backups
    ls -1t "$BACKUPS" | tail -n +$((KEEP + 1)) | while read -r old; do rm -f -- "$BACKUPS/$old"; done
}

update_app() {
    if [[ $ROLE == pihole ]]; then
        step pihole -up
    else
        log "+ AdGuardHome --update (in $AGH_DIR)"
        (cd "$AGH_DIR" && ./AdGuardHome --update) || fail "AdGuard Home update"
    fi
}

pending_packages() {
    local plan
    plan=$(apt-get -s "${UPGRADE[@]}") || return 1
    grep -c '^Inst ' <<<"$plan" || true
}

# ---------------------------------------------------------------------------
[[ $(id -u) -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
exec > >(tee -a "$LOG") 2>&1

exec 9>"$LOCK" || fail "cannot open $LOCK"
flock -n 9 || { log "another run is in progress"; exit 0; }

if [[ $MODE == --after-reboot ]]; then
    check_services
    log "after reboot: services running and DNS answering"
    exit 0
fi

if [[ $MODE == --check ]]; then
    log "check only"
    # "pihole -v" also shows the latest versions. (pihole -up --check-only installs packages.)
    if [[ $ROLE == pihole ]]; then pihole -v; else log "version: $(app_version)"; fi
    step "${APT[@]}" update
    count=$(pending_packages) || fail "apt simulation"
    log "system packages waiting: $count"
    dns_ok "$PEER" && log "other DNS server $PEER: answering" || log "other DNS server $PEER: NOT answering"
    exit 0
fi

log "=== weekly maintenance start ==="
wait_for_peer || fail "the other DNS server $PEER is not answering, so nothing was changed"
backup_settings

before=$(app_version)
update_app
after=$(app_version)

step "${APT[@]}" update
count=$(pending_packages) || fail "apt simulation"
log "system packages to upgrade: $count"
if (( count > 0 )); then
    step "${APT[@]}" "${UPGRADE[@]}"
fi

if [[ $before == "$after" && $count -eq 0 && ! -e $REBOOT_FLAG ]]; then
    check_services
    log "=== nothing to update, no restart or reboot ==="
    exit 0
fi

# Restart the services first and prove they work, then reboot the whole Pi.
for unit in $(services); do
    step systemctl restart "$unit"
done
check_services
wait_for_peer || fail "the other DNS server $PEER stopped answering, so this Pi stays up"

log "=== updates installed, rebooting ==="
sync
sleep 5
systemctl reboot
