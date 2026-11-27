#!/usr/bin/env bash
# Run dns-maintenance.sh against stand-in commands and check what it would have done.
set -u
SCRIPT="${1:-$(cd "$(dirname "$0")" && pwd)/dns-maintenance.sh}"
WORK="$(mktemp -d)"
STUB="$WORK/bin"
mkdir -p "$STUB" "$WORK/agh"

make() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$1"; chmod +x "$1"; }
make "$STUB/id" 'echo 0'
make "$STUB/flock" 'exit 0'
make "$STUB/sleep" 'exit 0'
make "$STUB/sync" 'exit 0'
make "$STUB/dig" 'echo "dig $*" >> "$CALLS"; case "$*" in *@127.0.0.1*) [[ ${LOCAL_DOWN:-} ]] && exit 9 ;; *) [[ ${PEER_DOWN:-} ]] && { echo ";; communications error"; exit 9; } ;; esac; echo 93.184.216.34'
make "$STUB/pihole" 'echo "pihole $*" >> "$CALLS"; case "$1" in -v) if [[ -e $STATE/ph_new ]]; then echo "Core version is v6.2 (Latest: v6.2)"; else echo "Core version is v6.1 (Latest: v6.${LATEST:-1})"; fi ;; -up) [[ ${PH_UPDATE:-} && -z ${2:-} ]] && touch "$STATE/ph_new"; exit 0 ;; esac'
make "$STUB/pihole-FTL" 'echo "pihole-FTL $*" >> "$CALLS"; touch "pi-hole_test_teleporter_$RANDOM.zip"'
make "$STUB/apt-get" 'echo "apt-get $*" >> "$CALLS"; case " $* " in *" -s "*) for i in $(seq 1 ${PACKAGES:-0}); do echo "Inst pkg$i"; done ;; *upgrade*) [[ ${APT_FAIL:-} ]] && exit 100 ;; esac; exit 0'
make "$STUB/systemctl" 'echo "systemctl $*" >> "$CALLS"; if [[ $1 == is-active && ${DEAD_UNIT:-} && "$*" == *"$DEAD_UNIT"* ]]; then exit 3; fi; exit 0'
make "$WORK/agh/AdGuardHome" 'echo "AdGuardHome $*" >> "$CALLS"; case "$1" in --version) if [[ -e $STATE/ag_new ]]; then echo "version v0.2"; else echo "version v0.1"; fi ;; --update) [[ ${AG_FAIL:-} ]] && exit 1; [[ ${AG_UPDATE:-} ]] && touch "$STATE/ag_new"; exit 0 ;; esac'
echo "config" > "$WORK/agh/AdGuardHome.yaml"

FAILS=0
run() { # name role mode [VAR=value ...]
    local name="$1" role="$2" mode="$3"; shift 3
    rm -rf "$WORK/state"; mkdir -p "$WORK/state"; : > "$WORK/calls"
    env "$@" CALLS="$WORK/calls" STATE="$WORK/state" DM_PEER=192.0.2.2 DM_PATH="$STUB:/usr/bin:/bin" DM_LOG="$WORK/log" \
        DM_LOCK="$WORK/lock" DM_BACKUPS="$WORK/backups-$role" DM_REBOOT_FLAG="$WORK/state/reboot" \
        DM_AGH_DIR="$WORK/agh" bash "$SCRIPT" "$role" $mode > "$WORK/out" 2>&1
    CODE=$?
    command sleep 0.5
    NAME="$name"
}
expect()  { grep -qE -- "$1" "$WORK/calls" || { echo "FAIL [$NAME] expected: $1"; FAILS=$((FAILS+1)); }; }
refute()  { grep -qE -- "$1" "$WORK/calls" && { echo "FAIL [$NAME] unexpected: $1"; FAILS=$((FAILS+1)); }; }
code()    { [[ $CODE -eq $1 ]] || { echo "FAIL [$NAME] exit $CODE, wanted $1"; cat "$WORK/out"; FAILS=$((FAILS+1)); }; }
order()   { local got; got=$(grep -E -- "$1" "$WORK/calls" | sed -E 's/ -y .*Dpkg::Options::=--force-confold//; s/^dig.*//' | tr '\n' ';')
            [[ $got == "$2" ]] || { echo "FAIL [$NAME] order: $got"; FAILS=$((FAILS+1)); }; }
STEPS='^(pihole-FTL|pihole -up|AdGuardHome --update|apt-get -y|systemctl (restart|reboot))'

run "pihole updates" pihole "" PH_UPDATE=1 PACKAGES=3; code 0
order "$STEPS" "pihole-FTL --teleporter;pihole -up;apt-get update;apt-get dist-upgrade;systemctl restart pihole-FTL;systemctl restart unbound;systemctl reboot;"
run "pihole only packages" pihole "" PACKAGES=1; code 0; expect '^systemctl reboot'
run "pihole only app" pihole "" PH_UPDATE=1; code 0; expect '^systemctl reboot'; refute 'confold dist-upgrade'
run "pihole nothing new" pihole "" LATEST=9; code 0; refute '^systemctl (restart|reboot)'
run "apt fails" pihole "" PACKAGES=2 APT_FAIL=1; code 1; refute '^systemctl (restart|reboot)'
run "peer down" pihole "" PEER_DOWN=1 PACKAGES=2; code 1; refute '^(pihole -up|apt-get|systemctl reboot)'
run "unbound dead" pihole "" PACKAGES=2 DEAD_UNIT=unbound; code 1; refute '^systemctl reboot'
run "local dns dead" pihole "" PACKAGES=2 LOCAL_DOWN=1; code 1; refute '^systemctl reboot'
run "check only" pihole --check PACKAGES=2; code 0; expect '^pihole -v'; refute 'pihole -up|confold dist-upgrade|systemctl (restart|reboot)|teleporter'
run "after reboot" pihole --after-reboot; code 0; refute 'apt-get|pihole -up|reboot$'
run "adguard updates" adguard "" AG_UPDATE=1 PACKAGES=1; code 0
order "$STEPS" "AdGuardHome --update;apt-get update;apt-get upgrade --with-new-pkgs;systemctl restart AdGuardHome;systemctl restart unbound;systemctl reboot;"
expect '@192.0.2.2'
run "adguard nothing new" adguard ""; code 0; refute '^systemctl (restart|reboot)'
run "adguard update fails" adguard "" AG_FAIL=1 PACKAGES=1; code 1; refute '^(apt-get|systemctl reboot)'
ls "$WORK/backups-adguard"/AdGuardHome-*.yaml >/dev/null 2>&1 || { echo "FAIL adguard backup missing"; FAILS=$((FAILS+1)); }
for i in $(seq 1 12); do touch "$WORK/backups-pihole/old$i"; done
run "backup pruning" pihole ""; [[ $(ls "$WORK/backups-pihole" | wc -l) -le 8 ]] || { echo "FAIL pruning"; FAILS=$((FAILS+1)); }
run "bad role" nas ""; code 2

rm -rf "$WORK"
if [[ $FAILS -eq 0 ]]; then echo "ALL MAINTENANCE TESTS PASSED"; else echo "$FAILS failure(s)"; exit 1; fi
