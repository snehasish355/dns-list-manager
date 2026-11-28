"""Collect evidence about the allow/deny lists, and apply an approved plan to both servers.

usage, from the project folder:
  review.py collect [--days 7]       read only; writes backups/<date-time>/report.json
  review.py apply PLAN.json          preview only
  review.py apply PLAN.json --apply  back up, change both servers, then check DNS answers

PLAN.json (all keys optional):
  {"allow": [{"domain": "cdn.example.com", "reason": "images", "review": true}],
   "deny": [{"domain": "ads.example.net", "reason": "ads"}],
   "remove": ["old.example.org"],
   "remove_rules": ["exact text of a grouped or pattern rule, copied from the report"]}
"""
import argparse
import collections
import json
import random
import re
import socket
import struct
import sys
import time
from datetime import date
from pathlib import Path
from urllib.parse import quote, urlparse

PROJECT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(PROJECT), str(PROJECT / "tools")]
import requests  # noqa: E402
from common import DATA, HISTORY, connect, read_raw, save_backup  # noqa: E402
from core import REVIEW, _clean_domain, _pattern_names, _regex_of, check_sync, load_settings, track  # noqa: E402

MAX_NAMES = 300  # most-blocked names to examine


def parents(name):
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def under(name, root):
    return name == root or name.endswith("." + root)


# ---- DNS ------------------------------------------------------------------ #
def lookup(name, server):
    """'resolves', 'blocked', 'no such name', 'no address' or 'no reply' for an A query."""
    ident = random.randrange(65536)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split("."))
    packet = struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        try:
            s.sendto(packet, (server, 53))
            reply = s.recv(4096)
        except OSError:
            return "no reply"

    def skip(pos):  # past a name, which may end in a compression pointer
        while reply[pos]:
            if reply[pos] >= 0xC0:
                return pos + 2
            pos += reply[pos] + 1
        return pos + 1

    got, flags, questions, answers = struct.unpack(">4H", reply[:8])
    if got != ident:
        return "no reply"
    if flags & 0xF == 3:
        return "no such name"
    pos, found = 12, []
    for _ in range(questions):
        pos = skip(pos) + 4
    for _ in range(answers):
        pos = skip(pos)
        kind, _, _, size = struct.unpack(">2HIH", reply[pos : pos + 10])
        pos += 10
        if kind == 1 and size == 4:
            found.append(socket.inet_ntoa(reply[pos : pos + 4]))
        pos += size
    if not found:
        return "no address"
    return "blocked" if set(found) == {"0.0.0.0"} else "resolves"


def dns_servers():
    settings = load_settings(DATA)
    return {
        "Pi-hole": urlparse(settings["PIHOLE_URL"]).hostname,
        "AdGuard": urlparse(settings["ADGUARD_URL"]).hostname,
    }


# ---- collect -------------------------------------------------------------- #
def blocked_names(ph, ag, days):
    names = collections.defaultdict(lambda: {"pihole": 0, "adguard": 0, "clients": set(), "via": set()})
    now = int(time.time())
    ph._login()
    try:
        r = ph.s.get(f"{ph.api}/stats/database/top_domains", timeout=120,
                     params={"from": now - days * 86400, "until": now, "blocked": "true", "count": 5000})
        r.raise_for_status()
        for item in r.json()["domains"]:
            names[item["domain"].lower()]["pihole"] = item["count"]
        r = ph.s.get(f"{ph.api}/queries", timeout=180,
                     params={"from": now - 2 * 86400, "until": now, "length": 100000})
        r.raise_for_status()
        for q in r.json()["queries"]:
            name = q["domain"].lower()
            if name in names and re.match(r"GRAVITY|REGEX|DENYLIST|EXTERNAL", q["status"]):
                client = q.get("client") or {}
                names[name]["clients"].add(client.get("name") or client.get("ip"))
                if q.get("cname"):
                    names[name]["via"].add(q["cname"].lower())
    finally:
        ph._logout()
    older = ""
    for _ in range(60):
        data = ag._get(f"/control/querylog?limit=1000&response_status=blocked&older_than={quote(older)}")
        rows = data.get("data") or []
        for row in rows:
            info = names[row["question"]["name"].lower()]
            info["adguard"] += 1
            info["clients"].add(row.get("client"))
        older = data.get("oldest") or ""
        if not rows or not older:
            break
    return names


def block_lists(ag, wanted_roots, wanted_names):
    """Which of AdGuard's subscribed lists block each name, and what is blocked under each allowed name."""
    on, beneath, failed = collections.defaultdict(set), collections.defaultdict(set), []
    for item in ag._get("/control/filtering/status").get("filters") or []:
        if not (item["enabled"] and item["url"].startswith("https://")):
            continue
        try:
            r = requests.get(item["url"], timeout=240)
            r.raise_for_status()
        except requests.RequestException:
            failed.append(item["name"])
            continue
        exact, suffix = set(), set()
        for line in r.text.splitlines():
            line = line.strip().lower()
            if not line or line[0] in "!#@":
                continue
            m = re.fullmatch(r"\|\|([^\^$/*]+)\^", line)
            if m:
                suffix.add(m.group(1))
            else:
                parts = line.split()
                exact.add(parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0])
        for name in wanted_names:
            if name in exact or any(p in suffix for p in parents(name)):
                on[name].add(item["name"])
        for value in exact | suffix:
            for parent in parents(value):
                if parent in wanted_roots:
                    beneath[parent].add(value)
    return on, beneath, failed


def collect(days):
    ph, ag = connect()
    folder = save_backup(*read_raw(ph, ag))
    print(f"backup: {folder}")
    lists = {t.name: t.read_lists() for t in (ph, ag)}
    allowed, rules = {}, {}
    for server, entries in lists.items():
        for e in entries:
            if e.scope == "pattern":
                listed = _pattern_names(e.domain)
                regex = _regex_of(e.domain) or ""
                anchored = regex.startswith((r"(\.|^)", r"(^|\.)")) and regex.endswith("$")
                kind = "grouped" if listed and anchored else "BROAD: check for lookalike names"
                rules.setdefault(e.domain, {"list": e.action, "servers": [], "kind": kind, "names": listed})
                rules[e.domain]["servers"].append(server)
            if e.action == "allow":
                for name in (_pattern_names(e.domain) or []) if e.scope == "pattern" else [e.domain]:
                    allowed.setdefault(name, set()).add(server)
    seen = blocked_names(ph, ag, days)
    top = sorted(seen, key=lambda n: -(seen[n]["pihole"] + seen[n]["adguard"]))[:MAX_NAMES]
    candidates = set(top) | set(allowed) | {v for n in top for v in seen[n]["via"]}
    on, beneath, failed = block_lists(ag, set(allowed), candidates)
    servers = dns_servers()
    marked = set(ph.read_review())

    def described(name):
        via = sorted(seen[name]["via"]) if name in seen else []
        return {
            "on_lists": sorted(on.get(name, [])),
            "alias_on_lists": sorted({x for v in via for x in on.get(v, [])}),
            "phishing": any("phishing" in x.lower() for n in [name, *via] for x in on.get(n, [])),
            "dns_now": {s: lookup(name, ip) for s, ip in servers.items()},
        }

    report = {
        "days": days,
        "lists_not_downloaded": failed,
        "rules": rules,
        "allowed": {
            name: {
                "servers": sorted(where),
                "needs_review": name in marked,
                "blocked_names_under_it": sorted(beneath.get(name, []))[:25],
                "blocked_hits_under_it": sum(i["pihole"] + i["adguard"] for n, i in seen.items() if under(n, name)),
                **described(name),
            }
            for name, where in sorted(allowed.items())
        },
        "denied": sorted({e.domain for entries in lists.values() for e in entries if e.action == "deny"}),
        "blocked": [
            {"name": n, "pihole": seen[n]["pihole"], "adguard": seen[n]["adguard"],
             "clients": sorted(c for c in seen[n]["clients"] if c), "via": sorted(seen[n]["via"]), **described(n)}
            for n in top
        ],
        "adguard_clients_without_filtering": [
            c.get("name") for c in ag._get("/control/clients").get("clients") or []
            if not c.get("use_global_settings") and not c.get("filtering_enabled")
        ],
        "sync_differences": [[t.name, e.action, e.domain] for t, e in check_sync(ph, ag)[0]],
    }
    path = folder / "report.json"
    path.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"report: {path}")
    print(f"allowed names: {len(allowed)} | rules that are grouped or broad: {len(rules)} | blocked names: {len(top)}")
    if failed:
        print("WARNING, lists not downloaded:", ", ".join(failed))
    for rule, info in rules.items():
        print(f"  {info['list']:5} {info['kind']}: {rule}")


# ---- apply ---------------------------------------------------------------- #
def read_plan(path):
    plan = json.loads(Path(path).read_text(encoding="utf-8"))
    unknown = set(plan) - {"allow", "deny", "remove", "remove_rules"}
    if unknown:
        raise SystemExit(f"Unknown keys in the plan: {', '.join(sorted(unknown))}")
    allow = {_clean_domain(i["domain"]): i for i in plan.get("allow", [])}
    deny = {_clean_domain(i["domain"]): i for i in plan.get("deny", [])}
    remove = [_clean_domain(d) for d in plan.get("remove", [])]
    clash = set(allow) & set(deny) | (set(allow) | set(deny)) & set(remove)
    if clash:
        raise SystemExit(f"Listed twice with different actions: {', '.join(sorted(clash))}")
    for name, item in {**allow, **deny}.items():
        if not item.get("reason"):
            raise SystemExit(f"Give a reason for {name}.")
    report = Path(path).with_name("report.json")
    if report.exists():
        data = json.loads(report.read_text(encoding="utf-8"))
        flagged = {x["name"] for x in data["blocked"] if x["phishing"]}
        flagged |= {n for n, i in data["allowed"].items() if i["phishing"]}
        bad = [a for a in allow if any(under(f, a) for f in flagged)]
        if bad:
            raise SystemExit(f"Refused: on a phishing list: {', '.join(bad)}")
    return allow, deny, remove, plan.get("remove_rules", [])


def apply(path, write):
    allow, deny, remove, remove_rules = read_plan(path)
    ph, ag = connect()
    domains, rules = read_raw(ph, ag)
    pattern_items = [i for i in domains if i["domain"] in remove_rules]
    missing = set(remove_rules) - {i["domain"] for i in pattern_items} - set(rules)
    if missing:
        raise SystemExit(f"Rules not found on either server: {', '.join(sorted(missing))}")
    for label, items in (("allow", allow), ("deny", deny)):
        for name, item in items.items():
            note = " [review]" if label == "allow" and item.get("review") else ""
            print(f"{label:6} {name} and its subdomains{note} - {item['reason']}")
    for name in remove:
        print(f"remove {name} from both lists")
    for rule in remove_rules:
        print(f"remove rule {rule}")
    if not write:
        print("PREVIEW ONLY - nothing was changed.")
        return
    backup = save_backup(domains, rules)
    print(f"backup: {backup}")

    def change():
        for name, item in allow.items():
            comment = f"{REVIEW} {date.today()} {item['reason']}" if item.get("review") else item["reason"]
            ph.apply("allow", name, comment)
        for name, item in deny.items():
            ph.apply("block", name, item["reason"])
        for name in remove:
            ph.apply("remove", name)
        if pattern_items:
            ph._login()
            try:
                for i in pattern_items:
                    ph._delete(i["type"], i["kind"], i["domain"])
            finally:
                ph._logout()
        new = [r for r in ag._user_rules() if r not in remove_rules]
        for name in [*allow, *deny, *remove]:
            new = [kept for kept in (ag._without(r, name) for r in new) if kept is not None]
        new += [ag._rule("allow", n) for n in allow] + [ag._rule("block", n) for n in deny]
        ag._set_rules(new)  # one write, so AdGuard reloads its filters once

    track([ph, ag], "Review", change, HISTORY, print)
    print(f"undo: tools/restore.py {backup} --apply")
    print(f"sync differences: {len(check_sync(ph, ag)[0])}")

    # AdGuard needs a while to reload, so keep asking until the answers are as expected.
    waiting = [(n, s, ip, wanted) for names, wanted in ((allow, "allow"), (deny, "deny"))
               for n in names for s, ip in dns_servers().items()]
    results, deadline = {}, time.time() + 150
    while waiting:
        left = []
        for name, server, ip, wanted in waiting:
            answer = results[name, server] = lookup(name, ip)
            good = answer == "blocked" if wanted == "deny" else answer not in ("blocked", "no reply")
            if not good:
                left.append((name, server, ip, wanted))
        waiting = left
        if time.time() > deadline:
            break
        if waiting:
            time.sleep(10)
    for (name, server), answer in sorted(results.items()):
        bad = any(w[0] == name and w[1] == server for w in waiting)
        print(f"  {'CHECK' if bad else 'ok   '} {server:8} {name}: {answer}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("collect").add_argument("--days", type=int, default=7)
    doing = commands.add_parser("apply")
    doing.add_argument("plan")
    doing.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.command == "collect":
        collect(args.days)
    else:
        apply(args.plan, args.apply)


if __name__ == "__main__":
    main()
