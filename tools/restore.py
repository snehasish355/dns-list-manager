"""Put both lists back to what a backup holds.

usage: restore.py BACKUP_FOLDER [--apply]

Without --apply it only shows how many entries would be added and deleted.
"""
import sys

from common import HISTORY, connect, load_backup, read_raw
from core import TIMEOUT, track

if len(sys.argv) < 2:
    raise SystemExit(__doc__)
_, old_ph, old_ag = load_backup(sys.argv[1])
ph, ag = connect()


def key(i):
    return i["type"], i["kind"], i["domain"]


current, current_rules = read_raw(ph, ag)
now = {key(i) for i in current}
wanted = {key(i) for i in old_ph}
add = [i for i in old_ph if key(i) not in now]
delete = [i for i in current if key(i) not in wanted]
print(f"Pi-hole: add back {len(add)}, delete {len(delete)}")
print(f"AdGuard: {len(current_rules)} lines -> {len(old_ag)} lines")
if "--apply" not in sys.argv:
    print("PREVIEW ONLY - nothing was changed.")
    raise SystemExit(0)


def restore():
    ph._login()
    try:
        for i in add:  # add first, delete afterwards
            body = {k: i.get(k) for k in ("domain", "comment", "groups", "enabled")}
            r = ph.s.post(f"{ph.api}/domains/{i['type']}/{i['kind']}", json=body, timeout=TIMEOUT)
            r.raise_for_status()
            errors = (r.json().get("processed") or {}).get("errors") or []
            if errors:
                raise RuntimeError(f"Pi-hole rejected {i['domain']}: {errors[0].get('error')}")
        for i in delete:
            ph._delete(*key(i))
        print("Pi-hole matches the backup:", {key(i) for i in ph._domains()} == wanted)
    finally:
        ph._logout()
    ag._set_rules(old_ag)
    print("AdGuard matches the backup:", ag._user_rules() == old_ag)


track([ph, ag], "Restore", restore, HISTORY, print)
