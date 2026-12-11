"""Offline tests: run core.py against tiny fake Pi-hole and AdGuard servers."""
import json
import os
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core import (  # noqa: E402
    REVIEW,
    SETTING_DEFAULTS,
    AdGuard,
    Entry,
    PiHole,
    add_records,
    blocked_lookups,
    apply_sync,
    check_local,
    check_sync,
    cname_chain,
    decide_reviews,
    extract_domain,
    find_redundant,
    leftover_warning,
    list_rows,
    load_env,
    load_settings,
    make_targets,
    parse_input,
    parse_records,
    preview,
    read_history,
    recent_clients,
    remove_checked,
    review_items,
    snapshot_local,
    track,
)

PH = {"allow": set(), "deny": set()}  # (kind, value)
PH_OFF = set()  # values of disabled Pi-hole entries
PH_COMMENT = {}  # value -> comment
AG = {"rules": ["! my comment", "||keepme.com^"]}
LIST_URL = "https://lists.example/blocklist.txt"
LIST_LINES = [
    "! a comment", "||ads.example.org^", "0.0.0.0 exact.example.org", "||hidden.example.net^$important",
    "tracker.under.example.com", "||cdn.alias.example^",
]
GRAVITY = {"tracked.example.com"}  # names on a subscribed Pi-hole blocklist
HOSTS = ["192.0.2.10 mynas", "192.0.2.105 other.lan"]
LOG_TIME = 1_700_000_000  # time of the lookups in the fake query logs
PH_LOG = [
    {"time": LOG_TIME, "domain": name, "status": status, "cname": alias, "client": {"ip": ip, "name": ""}}
    for name, status, alias, ip in (
        ("ads.example.com", "GRAVITY", None, "192.0.2.50"),
        ("alias.example.com", "GRAVITY_CNAME", "x.example.net", "192.0.2.50"),
        ("fine.example.com", "FORWARDED", None, "192.0.2.50"),
        ("_dns.resolver.arpa", "SPECIAL_DOMAIN", None, "192.0.2.50"),
        ("other.example.com", "GRAVITY", None, "192.0.2.51"),
    )
]
AG_LOG = [
    {
        "time": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.123456789Z"),
        "client": ip, "client_info": {"name": "phone"}, "question": {"name": name}, "reason": reason,
        "rules": [{"text": f"||{name}^"}] if reason.startswith("Filtered") else [],
    }
    for at, name, reason, ip in (  # newest first, as AdGuard returns them
        (LOG_TIME, "ads.example.com", "FilteredBlackList", "192.0.2.50"),
        (LOG_TIME, "pass.example.com", "NotFilteredNotFound", "192.0.2.50"),
        (LOG_TIME - 3600, "old.example.com", "FilteredBlackList", "192.0.2.50"),
    )
]
REWRITES = [
    {"domain": "mynas", "answer": "192.0.2.10"},
    {"domain": "app.local", "answer": "192.0.2.199"},
]


REQUIRED = {"mynas": "192.0.2.10", "mynas.local": "192.0.2.10", "app.local": "192.0.2.3"}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body=None):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if body is not None:
            self.wfile.write(json.dumps(body).encode())

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_POST(self):
        p = self.path
        if p == "/api/auth":
            ok = self.body().get("password") == "pw"
            return self.send(200 if ok else 401, {"session": {"valid": ok, "sid": "S1", "message": "bad"}})
        if p.startswith("/api/domains/"):
            _, _, _, typ, kind = p.split("/")
            sent = self.body()
            d = sent["domain"]
            if (kind, d) in PH[typ]:
                return self.send(201, {"processed": {"errors": [{"item": d, "error": "UNIQUE constraint failed"}]}})
            PH[typ].add((kind, d))
            PH_COMMENT[d] = sent.get("comment")
            return self.send(201, {"processed": {"errors": [], "success": [{"item": d}]}})
        if p == "/control/filtering/set_rules":
            AG["rules"] = self.body()["rules"]
            return self.send(200, {})
        if p == "/control/rewrite/add":
            REWRITES.append(self.body())
            return self.send(200, {})
        self.send(404, {})

    def do_PUT(self):
        prefix = "/api/config/dns/hosts/"
        if self.path.startswith(prefix) and self.headers.get("sid") == "S1":
            HOSTS.append(unquote(self.path[len(prefix):]))
            return self.send(201, {})
        self.send(404, {})

    def do_DELETE(self):
        p = self.path
        if p == "/api/auth":
            return self.send(204)
        if p.startswith("/api/domains/"):
            _, _, _, typ, kind, value = p.split("/", 5)
            PH[typ].discard((kind, unquote(value)))
            return self.send(204)
        self.send(404, {})

    def do_GET(self):
        if self.path.startswith("/api/search/") and self.headers.get("sid") == "S1":
            name = unquote(self.path[len("/api/search/"):])
            found = [{"domain": name, "type": "block"}] if name in GRAVITY else []
            return self.send(200, {"search": {"gravity": found}})
        if self.path == "/api/stats/summary" and self.headers.get("sid") == "S1":
            return self.send(200, {"queries": {"total": 200, "blocked": 50}})
        if self.path == "/api/lists" and self.headers.get("sid") == "S1":
            return self.send(200, {"lists": [{"address": LIST_URL, "enabled": True, "type": "block"}]})
        if self.path.startswith("/api/queries") and self.headers.get("sid") == "S1":
            return self.send(200, {"queries": PH_LOG})
        if self.path.startswith("/control/querylog"):
            return self.send(200, {"data": AG_LOG, "oldest": ""})
        if self.path == "/control/stats":
            return self.send(200, {
                "time_units": "hours", "dns_queries": [0] * 24, "num_dns_queries": 80, "num_blocked_filtering": 10,
                "num_replaced_safebrowsing": 2, "num_replaced_parental": 1, "num_replaced_safesearch": 7,
            })
        if self.path == "/control/filtering/status":
            if self.headers.get("Authorization") is None:
                return self.send(401, {})
            return self.send(200, {"user_rules": AG["rules"], "filters": [{"url": LIST_URL, "enabled": True}]})
        if self.path == "/api/domains" and self.headers.get("sid") == "S1":
            items = [
                {"type": typ, "kind": kind, "domain": value, "enabled": value not in PH_OFF, "groups": [0],
                 "comment": PH_COMMENT.get(value)}
                for typ, values in PH.items()
                for kind, value in sorted(values)
            ]
            return self.send(200, {"domains": items})
        if self.path == "/control/rewrite/list":
            return self.send(200, REWRITES)
        if self.path == "/api/config/dns/hosts" and self.headers.get("sid") == "S1":
            return self.send(200, {"config": {"dns": {"hosts": HOSTS}}})
        self.send(404, {})


def main():
    srv = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"

    # domain parsing
    assert extract_domain("https://www.Example.com/a/b?x=1") == "example.com"
    assert extract_domain("sub.example.co.in:8080/x") == "sub.example.co.in"
    for bad in ("", "localhost", "http://"):
        try:
            extract_domain(bad)
            raise SystemExit(f"should reject {bad!r}")
        except ValueError:
            pass

    # input in plain, Pi-hole or AdGuard form
    for text, expected in {
        "Example.com": ("example.com", False),
        "*.example.com": ("example.com", False),
        "||www.example.com^": ("www.example.com", False),
        "|example.com^": ("example.com", False),
        "@@||example.com^": ("example.com", True),
        r"(\.|^)my-site\.com$": ("my-site.com", False),
        r"(^|\.)my\-site\.com$": ("my-site.com", False),
        "0.0.0.0 example.com": ("example.com", False),
        "_dmarc.example.com": ("_dmarc.example.com", False),
        "bücher.de": ("xn--bcher-kva.de", False),
    }.items():
        assert parse_input(text) == expected, (text, parse_input(text))
    for bad in ("192.0.2.1", "192.0.2.55 nas.lan", "-bad.com", "a..com", "||example.com^$important",
                "^ads[0-9]+", "two words.com", "x" * 64 + ".com"):
        try:
            parse_input(bad)
            raise SystemExit(f"should reject {bad!r}")
        except ValueError:
            pass
    assert preview("block", "my-site.com") == "Deny my-site.com and its subdomains (regex), on the ticked servers."
    assert AdGuard._rule("allow", "a.com") == r"@@/(\.|^)a\.com$/$important"
    assert AdGuard._parse_rule(AdGuard._rule("deny", "a-b.com")) == [Entry("deny", "a-b.com", "subdomains")]

    # tables show domains, not rule syntax
    group = Entry("allow", r"(\.|^)(demo|sample(cdn)?)\.com$", "pattern")
    ph_view = {group: "on", Entry("allow", "*acme*", "pattern"): "on", Entry("allow", ".*zeta.*", "pattern"): "on"}
    ag_view = {e: "on" for r in (
        "@@||img.demo.com^$important",
        r"@@/(^|\.)mirror\.[a-z]+$/$important",
        "/^(.+[-_.])?(logs|diag)\\./",
    ) for e in AdGuard._parse_rule(r)}
    assert Entry("allow", "img.demo.com", "subdomains") in ag_view
    both = {"Pi-hole": ph_view, "AdGuard": ag_view}
    assert list_rows(both, "allow", ["Pi-hole", "AdGuard"]) == [
        ("demo.com", "yes", "-"),
        ("img.demo.com", "yes", "yes"),
        ("sample.com", "yes", "-"),
        ("samplecdn.com", "yes", "-"),
        ("*acme* (not a valid pattern, check it)", "yes", "-"),
        ("any name containing zeta", "yes", "-"),
        ("mirror (any ending)", "-", "yes"),
    ], list_rows(both, "allow", ["Pi-hole", "AdGuard"])
    assert list_rows(both, "deny", ["Pi-hole", "AdGuard"]) == [("names with a part called logs, diag", "-", "yes")]

    ph, ag = PiHole(base, "pw"), AdGuard(base, "u", "p")

    # AdGuard bare domains and hosts lines are exact denies, and Remove clears them
    AG["rules"] = ["Example.com", "0.0.0.0 example.com other.com", "192.0.2.55 example.com", "! example.com"]
    assert Entry("deny", "example.com", "exact") in ag.read_lists()
    ag.apply("remove", "example.com")
    assert AG["rules"] == ["0.0.0.0 other.com", "192.0.2.55 example.com", "! example.com"], AG["rules"]
    AG["rules"] = ["! my comment", "||keepme.com^"]

    # block: always a regex, on both servers
    deny_rule = r"/(\.|^)example\.com$/"
    allow_rule = r"@@/(\.|^)example\.com$/$important"
    print(ph.apply("block", "example.com"))
    print(ag.apply("block", "example.com"))
    assert PH["deny"] == {("regex", r"(\.|^)example\.com$")}
    assert deny_rule in AG["rules"]

    # repeat is idempotent
    ph.apply("block", "example.com")
    assert len(PH["deny"]) == 1
    ag.apply("block", "example.com")
    assert AG["rules"].count(deny_rule) == 1

    # allow flips it and removes the block, including an old exact entry
    PH["deny"].add(("exact", "example.com"))
    AG["rules"].append("|example.com^")
    ph.apply("allow", "example.com")
    ag.apply("allow", "example.com")
    assert not PH["deny"] and PH["allow"] == {("regex", r"(\.|^)example\.com$")}
    assert AG["rules"] == ["! my comment", "||keepme.com^", allow_rule]

    # remove clears everything, other rules survive
    ph.apply("remove", "example.com")
    ag.apply("remove", "example.com")
    assert not PH["deny"] and not PH["allow"]
    assert AG["rules"] == ["! my comment", "||keepme.com^"]

    # query statistics: safe search rewrites do not count as blocked
    assert ph.read_stats() == {"total": 200, "blocked": 50, "period": "last 24 hours"}
    assert ag.read_stats() == {"total": 80, "blocked": 13, "period": "last 24 hours"}

    # review marks: set through the comment, listed, and cleared by allowing again
    PH["allow"], PH["deny"] = set(), set()
    ph.apply("allow", "video.example.com", REVIEW + " from logs")
    ph.apply("allow", "other.example.com")
    assert ph.read_review() == ["video.example.com"]
    ph.apply("allow", "video.example.com")
    assert ph.read_review() == [] and len(PH["allow"]) == 2
    PH["allow"] = set()

    # a domain that changes sides is marked; choosing the same action again clears the mark
    PH["allow"], PH["deny"] = set(), set()
    assert "marked" not in ph.apply("block", "moved.example.com")
    assert "marked for review" in ph.apply("allow", "moved.example.com")
    assert ph.read_review() == ["moved.example.com"] and ph.read_review("deny") == []
    assert "marked for review" in ph.apply("block", "moved.example.com")
    assert ph.read_review() == [] and ph.read_review("deny") == ["moved.example.com"]
    ph.apply("block", "moved.example.com")
    assert ph.read_review("deny") == []

    # allowing a name that a subscribed blocklist blocks is marked too; a new allow or deny is not
    ph.apply("allow", "tracked.example.com")
    ph.apply("allow", "fresh.example.com")
    ph.apply("block", "new.example.com")
    assert ph.read_review() == ["tracked.example.com"] and ph.read_review("deny") == []
    ph.apply("allow", "tracked.example.com")
    assert ph.read_review() == []
    PH["allow"], PH["deny"] = set(), set()

    # troubleshoot: blocked names of one device in a time window, from both logs together
    window = (LOG_TIME - 60, LOG_TIME + 60)
    found = blocked_lookups([ph, ag], "192.0.2.50", *window)
    assert [(r["domain"], r["servers"]) for r in found["rows"]] == [
        ("ads.example.com", {"Pi-hole": 1, "AdGuard": 1}),
        ("alias.example.com", {"Pi-hole": 1}),
    ], found
    assert found["rows"][1]["reasons"] == ["blocklist, through alias x.example.net"]
    assert found["queries"] == {"Pi-hole": 4, "AdGuard": 2} and not found["errors"], found
    seen, _ = recent_clients([ph, ag], *window)
    assert seen == [{"ip": "192.0.2.50", "name": "phone", "queries": 6},
                    {"ip": "192.0.2.51", "name": "", "queries": 1}], seen
    broken = blocked_lookups([PiHole(base, "nope"), ag], "192.0.2.50", *window)
    assert [r["domain"] for r in broken["rows"]] == ["ads.example.com"] and broken["errors"][0].startswith("Pi-hole")

    # review tab: marked entries are decided together; unmarked names are never touched
    PH["allow"], PH["deny"], AG["rules"] = set(), set(), ["||keep.example.com^"]
    for name in ("one.example.com", "two.example.com", "three.example.com"):
        ph.apply("allow", name, REVIEW + " 2026-01-01 was blocked")
        ag.apply("allow", name)
    ph.apply("allow", "settled.example.com")
    items = review_items(ph, ag)["items"]
    assert [(i["list"], i["domain"], i["note"], i["states"]) for i in items][0] == (
        "allow", "one.example.com", "2026-01-01 was blocked", {"Pi-hole": "yes", "AdGuard": "yes"}), items
    decide_reviews(ph, ag, "block", ["one.example.com", "two.example.com", "settled.example.com"])
    assert ph.read_review() == ["three.example.com"] and ph.read_review("deny") == []  # not marked again
    assert ("regex", r"(\.|^)settled\.example\.com$") in PH["allow"] and r"/(\.|^)one\.example\.com$/" in AG["rules"]
    assert AG["rules"][0] == "||keep.example.com^" and AdGuard._rule("allow", "one.example.com") not in AG["rules"]
    decide_reviews(ph, ag, "allow", ["three.example.com"])
    assert review_items(ph, ag)["items"] == [] and AG["rules"].count(AdGuard._rule("allow", "three.example.com")) == 1
    for bad in (["settled.example.com"], []):
        try:
            decide_reviews(ph, ag, "allow", bad)
            raise SystemExit("decided on an unmarked name")
        except ValueError:
            pass
    ph.apply("allow", "stay.example.com", REVIEW + " x")
    try:
        decide_reviews(ph, AdGuard("http://127.0.0.1:9", "u", "p"), "block", ["stay.example.com"])
        raise SystemExit("expected AdGuard to fail")
    except RuntimeError as e:
        assert "nothing was changed" in str(e)
    assert ph.read_review() == ["stay.example.com"]
    PH["allow"], PH["deny"] = set(), set()

    # cleanup: only entries that change nothing are offered
    PH["allow"], PH["deny"], AG["rules"] = set(), set(), []
    for name in ("harmless.example.com", "ads.example.org", "under.example.com", "viaalias.example.com",
                 "silent.example.com", "override.example.com"):
        ph.apply("allow", name)
    for name in ("sub.ads.example.org", "exact.example.org", "mine.example.com", "hidden.example.net"):
        ph.apply("block", name)
    PH["deny"].add(("regex", r"(\.|^)(override|other)\.example\.com$"))
    AG["rules"] = [AdGuard._rule(a, d) for a, d in (("block", "sub.ads.example.org"), ("allow", "harmless.example.com"))]
    aliases = {"viaalias.example.com": ["edge.cdn.alias.example"], "silent.example.com": None}
    found = find_redundant(ph, ag, lambda n: aliases.get(n, []), fetch=lambda url: LIST_LINES, seen=set())
    assert [(i["list"], i["domain"]) for i in found["items"]] == [
        ("allow", "harmless.example.com"),
        ("deny", "hidden.example.net"),
        ("deny", "sub.ads.example.org"),
    ], found
    # a blocked name seen under an allowed one keeps it
    again = find_redundant(ph, ag, lambda n: [], fetch=lambda url: LIST_LINES + ["||x.harmless.example.com^"],
                           seen={"x.harmless.example.com"})
    assert "harmless.example.com" not in [i["domain"] for i in again["items"]], again
    remove_checked(ph, ag, ["harmless.example.com", "sub.ads.example.org"])
    assert ("regex", r"(\.|^)harmless\.example\.com$") not in PH["allow"] and AG["rules"] == [], AG["rules"]
    assert cname_chain("example.com", "127.0.0.1") is None  # nothing answers there
    PH["allow"], PH["deny"] = set(), set()

    # wrong password
    try:
        PiHole(base, "nope").apply("block", "example.com")
        raise SystemExit("expected login failure")
    except RuntimeError as e:
        assert "login failed" in str(e)

    # local DNS: check is read only and reports status and differences
    before = (list(HOSTS), list(REWRITES))
    lines, missing = check_local([ph, ag], REQUIRED)
    report = "\n".join(lines)
    assert (HOSTS, REWRITES) == before
    assert "[different] app.local" in report and "other.lan: Pi-hole 192.0.2.105 | AdGuard (none)" in report
    assert [(t.name, n) for t, n, _ in missing] == [
        ("Pi-hole", "mynas.local"),
        ("Pi-hole", "app.local"),
        ("AdGuard", "mynas.local"),
    ], missing

    # adding keeps existing entries, and running it twice adds nothing new
    add_records(missing)
    assert HOSTS == before[0] + ["192.0.2.10 mynas.local", "192.0.2.3 app.local"]
    assert REWRITES[:2] == before[1] and len(REWRITES) == 3
    assert all("skipped" in line for line in add_records(missing))
    assert len(HOSTS) == 4 and len(REWRITES) == 3

    # custom rules and disabled rewrites need review, so they are never added
    AG["rules"] = ["||app.local^$dnsrewrite=192.0.2.3", "192.0.2.10 mynas.local"]
    REWRITES[:] = [{"domain": "mynas", "answer": "192.0.2.10", "enabled": False}]
    lines, missing = check_local([ag], REQUIRED)
    assert not missing and sum("[review]" in line for line in lines) == 3, lines

    # the LOCAL_RECORDS setting
    assert parse_records("") == {}
    assert parse_records(" MyNas = 192.0.2.10 , app.local=192.0.2.3,") == {
        "mynas": "192.0.2.10",
        "app.local": "192.0.2.3",
    }
    for bad in ("mynas", "=192.0.2.10", "mynas=nowhere"):
        try:
            parse_records(bad)
            raise SystemExit(f"should reject {bad!r}")
        except ValueError:
            pass

    # a failing server is reported without stopping the other
    lines, _ = check_local([PiHole(base, "nope"), ag], REQUIRED)
    assert lines[0].startswith("Pi-hole: FAILED") and any(x.startswith("AdGuard:") for x in lines)

    # remove also clears the wildcard spelling made by the Pi-hole web page
    PH["deny"] = {("regex", r"(\.|^)my-site\.com$"), ("regex", "^ads[0-9]+")}
    ph.apply("remove", "my-site.com")
    assert PH["deny"] == {("regex", "^ads[0-9]+")}

    # reading both lists in a shared form
    PH["allow"] = {("exact", "good.com"), ("exact", "clash.com")}
    PH["deny"] = {("regex", r"(\.|^)my-site\.com$"), ("regex", "^ads[0-9]+"), ("exact", "off.com")}
    PH_OFF.add("off.com")
    AG["rules"] = [
        "! note",
        "||bad.com^",
        "@@|fine.com^",
        "||clash.com^",
        "0.0.0.0 hosts-block.com",
        "192.0.2.55 nas.lan",
        "||x.com^$client=192.0.2.44",
        "||app.local^$dnsrewrite=192.0.2.3",
    ]
    a, b = ph.read_lists(), ag.read_lists()
    assert a[Entry("deny", "my-site.com", "subdomains")] == "on"
    assert a[Entry("deny", "off.com", "exact")] == "disabled"
    assert a[Entry("deny", "^ads[0-9]+", "pattern")] == "on"
    assert set(b) == {
        Entry("deny", "bad.com", "subdomains"),
        Entry("allow", "fine.com", "exact"),
        Entry("deny", "clash.com", "subdomains"),
        Entry("deny", "hosts-block.com", "exact"),
        Entry("deny", "||x.com^$client=192.0.2.44", "pattern"),
    }, b
    rows = list_rows({"Pi-hole": a, "AdGuard": None}, "allow", ["Pi-hole", "AdGuard"])
    assert ("good.com", "exact only", "?") in rows

    # sync plan is read only and skips conflicts, disabled and one-server rules
    before = ({k: set(v) for k, v in PH.items()}, list(AG["rules"]))
    adds, skipped = check_sync(ph, ag)
    assert (PH, AG["rules"]) == before
    planned = {(t.name, e.action, e.domain) for t, e in adds}
    assert planned == {
        ("AdGuard", "allow", "good.com"),
        ("AdGuard", "deny", "my-site.com"),
        ("Pi-hole", "deny", "bad.com"),
        ("Pi-hole", "deny", "hosts-block.com"),
        ("Pi-hole", "allow", "fine.com"),
        # exact entries also get the regex on their own server
        ("Pi-hole", "allow", "good.com"),
        ("AdGuard", "deny", "hosts-block.com"),
        ("AdGuard", "allow", "fine.com"),
    }, planned
    assert any(x.startswith("clash.com") for x in skipped) and any(x.startswith("off.com") for x in skipped)

    # only confirmed entries are added, nothing is removed, a second sync is empty
    apply_sync(ph, ag, adds[:1])
    assert len(check_sync(ph, ag)[0]) == len(adds) - 1
    apply_sync(ph, ag, check_sync(ph, ag)[0])
    assert check_sync(ph, ag)[0] == []
    assert all(before[0][k] <= PH[k] for k in PH) and AG["rules"][: len(before[1])] == before[1]
    assert r"@@/(\.|^)good\.com$/$important" in AG["rules"] and r"/(\.|^)my-site\.com$/" in AG["rules"]
    assert ("regex", r"(\.|^)bad\.com$") in PH["deny"] and ("regex", r"(\.|^)fine\.com$") in PH["allow"]
    assert all(kind == "regex" for typ in PH for kind, value in PH[typ] - before[0][typ])

    # $important rules: covered ones are skipped, opposite ones reported, Remove clears them
    PH["allow"] = {("regex", r"(\.|^)(shop|fire)\.(com|in)$")}
    PH["deny"] = set()
    PH_OFF.clear()
    AG["rules"] = ["@@||shop.in^$important", "||fire.com^$important", "@@||new.com^$important"]
    adds, skipped = check_sync(ph, ag)
    assert [(t.name, e.domain) for t, e in adds] == [("Pi-hole", "new.com")], adds
    assert any(x.startswith("fire.com: allowed") for x in skipped), skipped
    assert "1 pattern rule(s) on Pi-hole are not copied" in skipped
    assert "still allowed" in leftover_warning(ph.read_lists(), "block", "shop.in")
    assert leftover_warning(ph.read_lists(), "block", "other.com") == ""
    ag.apply("block", "new.com")
    assert "@@||new.com^$important" not in AG["rules"] and r"/(\.|^)new\.com$/" in AG["rules"]

    # history records what really changed, including removals and partial failures
    with tempfile.TemporaryDirectory() as folder:
        log, warnings = Path(folder) / "history.jsonl", []
        assert read_history(log) == []
        PH["allow"], PH["deny"], AG["rules"] = {("exact", "site.com")}, set(), ["@@|site.com^"]
        for t in (ph, ag):
            track([t], "Apply", lambda: t.apply("block", "site.com"), log, warnings.append)
        got = {(c["server"], c["change"], c["list"], c["domain"]) for c in read_history(log)}
        assert got == {
            (name, change, where, domain)
            for name in ("Pi-hole", "AdGuard")
            for change, where, domain in (
                ("removed", "allow", "site.com (this name only)"),
                ("added", "deny", "site.com"),
            )
        }, got
        count = len(read_history(log))
        track([ag], "Apply", lambda: ag.apply("block", "site.com"), log, warnings.append)
        assert len(read_history(log)) == count  # nothing changed, nothing recorded

        def half_done():
            ag.apply("remove", "site.com")
            raise RuntimeError("boom")

        try:
            track([ag], "Apply", half_done, log, warnings.append)
            raise SystemExit("expected failure")
        except RuntimeError:
            pass
        assert read_history(log)[0]["change"] == "removed" and not warnings
        HOSTS[:] = []
        track([ph], "Local DNS", lambda: ph.add_local_record("a.lan", "192.0.2.101"), log, warnings.append, snapshot_local)
        assert read_history(log)[0]["domain"] == "a.lan -> 192.0.2.101"
        track([PiHole(base, "nope")], "Apply", lambda: None, log, warnings.append)
        assert "history will not be recorded" in warnings[0]

    # sync stops if a server cannot be read
    try:
        check_sync(PiHole(base, "nope"), ag)
        raise SystemExit("expected sync to stop")
    except RuntimeError as e:
        assert "could not read Pi-hole" in str(e)

    # .env parsing
    with tempfile.TemporaryDirectory() as folder:
        env = Path(folder) / ".env"
        env.write_text('# note\nPIHOLE_PASSWORD="a=b #c"\nADGUARD_USER = me\n', encoding="utf-8-sig")
        assert load_env(env) == {"PIHOLE_PASSWORD": "a=b #c", "ADGUARD_USER": "me"}
        assert load_env(Path(folder) / "none") == {}

        # settings: .env, then environment, then config.json (never passwords), then defaults
        for key in SETTING_DEFAULTS:
            os.environ.pop(key, None)
        (Path(folder) / "config.json").write_text(
            '{"pihole_url": "http://saved", "adguard_url": "http://saved-ag", "pihole_password": "no"}',
            encoding="utf-8",
        )
        env.write_text("ADGUARD_URL=http://from-env\nCA_CERT=my-ca.crt\n", encoding="utf-8")
        settings = load_settings(Path(folder))
        # a CA file is looked up in the settings folder, and both clients check against it
        assert settings["CA_CERT"] == str(Path(folder) / "my-ca.crt")
        assert all(t.s.verify == settings["CA_CERT"] for t in make_targets(settings))
        assert all(t.s.verify is True for t in (PiHole(base, "pw"), AdGuard(base, "u", "p")))
        assert settings["ADGUARD_URL"] == "http://from-env" and settings["PIHOLE_URL"] == "http://saved"
        assert settings["PIHOLE_PASSWORD"] == "" and settings["APP_PASSWORD"] == ""
        assert load_settings(Path(folder) / "none")["PIHOLE_URL"] == SETTING_DEFAULTS["PIHOLE_URL"]

    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
