"""Offline tests: the web version against the fake Pi-hole and AdGuard servers."""
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import HTTPServer
from pathlib import Path

import requests

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import test_core as fake  # noqa: E402
import web  # noqa: E402

PASSWORD = "correct-horse-battery"


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


def check_https():
    """HTTPS with a throwaway certificate. Needs the openssl command."""
    if not shutil.which("openssl"):
        print("HTTPS test skipped: openssl not found")
        return
    with tempfile.TemporaryDirectory() as folder:
        data = Path(folder)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "2", "-subj", "/CN=test", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(data / "web.key"), "-out", str(data / "web.crt")],
            check=True, capture_output=True,
        )
        env = data / ".env"
        env.write_text(f"APP_PASSWORD={PASSWORD}\nTLS_CERT=web.crt\n", encoding="utf-8")
        try:
            web.make_server(data, "127.0.0.1", 0)
            raise SystemExit("started with a certificate but no key")
        except ValueError:
            pass
        env.write_text(f"APP_PASSWORD={PASSWORD}\nTLS_CERT=web.crt\nTLS_KEY=web.key\n", encoding="utf-8")
        server = web.make_server(data, "127.0.0.1", 0)
        base = serve(server).replace("http://", "https://")
        r = requests.post(base + "/api/login", json={"password": PASSWORD}, verify=str(data / "web.crt"), timeout=20)
        assert r.ok and "Secure" in r.headers["Set-Cookie"], r.headers
        web.healthcheck(data, server.server_port)

        # plain HTTP on the same port is sent to https://, and nothing else is served over it
        plain = base.replace("https://", "http://")
        r = requests.get(plain + "/app.js?x=1", allow_redirects=False, timeout=20)
        assert r.status_code == 307 and r.headers["Location"] == base + "/app.js?x=1" and not r.content, r.headers
        assert requests.get(plain + "/", verify=str(data / "web.crt"), timeout=20).url == base + "/"
        r = requests.post(plain + "/api/login", json={}, allow_redirects=False, timeout=20)
        assert r.status_code == 501 and "Set-Cookie" not in r.headers, r.status_code
        for host in ("evil.example/path", "user@evil.example", ""):
            r = requests.get(plain + "/", headers={"Host": host}, allow_redirects=False, timeout=20)
            assert r.status_code == 400 and "Location" not in r.headers, (host, r.status_code)
        socket.create_connection(("127.0.0.1", server.server_port), timeout=20).close()  # says nothing
        web.healthcheck(data, server.server_port)  # still serving
        server.shutdown()
        server.server_close()


def main():
    dns = serve(HTTPServer(("127.0.0.1", 0), fake.Fake))
    with tempfile.TemporaryDirectory() as folder:
        data = Path(folder)
        (data / ".env").write_text(
            f"APP_PASSWORD={PASSWORD}\nPIHOLE_URL={dns}\nADGUARD_URL={dns}\n"
            "PIHOLE_PASSWORD=pw\nADGUARD_USER=u\nADGUARD_PASSWORD=p\n"
            "LOCAL_RECORDS=" + ",".join(f"{n}={ip}" for n, ip in fake.REQUIRED.items()) + "\n",
            encoding="utf-8",
        )
        server = web.make_server(data, "127.0.0.1", 0)
        base = serve(server)
        s = requests.Session()

        def get(path, **kw):
            return s.get(base + path, timeout=20, **kw)

        def post(path, body, **kw):
            return s.post(base + path, json=body, timeout=20, **kw)

        # public pages, headers, no way to read other files
        assert get("/healthz").json() == {"ok": True}
        page = get("/")
        assert "DNS list manager" in page.text and "default-src 'self'" in page.headers["Content-Security-Policy"]
        assert get("/app.js").ok and get("/style.css").ok
        for path in ("/.env", "/../.env", "/static/../core.py", "/core.py"):
            assert get(path).status_code in (401, 404), path

        # everything else needs a login
        fake.PH["allow"], fake.PH["deny"] = {("exact", "good.com")}, set()
        fake.AG["rules"] = ["||bad.com^"]
        before = ({k: set(v) for k, v in fake.PH.items()}, list(fake.AG["rules"]), list(fake.HOSTS), list(fake.REWRITES))
        for method, path in web.ROUTES:
            r = get(path) if method == "GET" else post(path, {})
            assert r.status_code == 401, (path, r.status_code)
        s.cookies.set(web.COOKIE, "made-up")
        assert get("/api/lists").status_code == 401
        s.cookies.clear()
        assert post("/api/login", {"password": "nope"}).status_code == 401

        r = post("/api/login", {"password": PASSWORD})
        cookie = r.headers["Set-Cookie"]
        assert r.ok and "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Secure" not in cookie
        web.healthcheck(data, server.server_port)

        # cross-site and oversized requests are refused
        apply = {"site": "example.com", "action": "block", "servers": web.SERVERS}
        assert post("/api/apply", apply, headers={"Origin": "http://evil.example"}).status_code == 403
        assert s.post(base + "/api/apply", data="site=example.com", timeout=20).status_code == 415
        assert post("/api/apply", {"site": "x" * web.MAX_BODY}).status_code in (413,)
        assert (fake.PH, fake.AG["rules"]) == before[:2]

        stats = get("/api/stats").json()["servers"]
        assert [(x["name"], x["total"], x["blocked"]) for x in stats] == [("Pi-hole", 200, 50), ("AdGuard", 80, 13)]

        lists = get("/api/lists").json()
        assert lists["review"] == [] and lists["review_deny"] == []
        assert lists["allow"] == [["good.com", "exact only", "-"]] and lists["deny"] == [["bad.com", "-", "yes"]]
        assert "example.com" in post("/api/preview", apply).json()["text"]
        assert post("/api/preview", {"site": "bad input", "action": "block"}).status_code == 400
        assert post("/api/apply", {"site": "@@||a.com^", "action": "block", "servers": web.SERVERS}).status_code == 400
        assert post("/api/apply", {**apply, "servers": []}).status_code == 400

        # planning changes nothing; only confirmed entries are applied
        plan = post("/api/sync/plan", {}).json()
        assert plan["adds"] and (fake.PH, fake.AG["rules"]) == before[:2]
        chosen = [a for a in plan["adds"] if a["domain"] == "bad.com"]
        assert post("/api/sync/apply", {"adds": chosen}).ok
        assert ("regex", r"(\.|^)bad\.com$") in fake.PH["deny"] and fake.AG["rules"] == ["||bad.com^"]
        invented = [{"server": "Pi-hole", "action": "allow", "domain": "invented.com"}]
        post("/api/sync/apply", {"adds": invented})
        assert not any("invented" in value for typ in fake.PH.values() for _, value in typ)
        assert post("/api/sync/apply", {"adds": [{"server": "x"}]}).status_code == 400

        log = post("/api/apply", apply).json()["log"]
        assert ("regex", r"(\.|^)example\.com$") in fake.PH["deny"], log

        # the "it was blocked" tick marks an allow entry, even a brand new one
        ticked = {"site": "ticked.example.com", "action": "allow", "servers": web.SERVERS, "review": True}
        log = post("/api/apply", ticked).json()["log"]
        assert any("marked for review" in line for line in log), log
        assert get("/api/lists").json()["review"] == ["ticked.example.com"]
        post("/api/apply", {**ticked, "review": False})  # allowed again without the tick: checked
        assert get("/api/lists").json()["review"] == []
        log = post("/api/apply", {**ticked, "servers": ["AdGuard"]}).json()["log"]
        assert any("not marked for review" in line for line in log), log
        post("/api/apply", {**ticked, "action": "remove", "review": False})

        # troubleshoot: the fake logs are given the current time
        now = time.time()
        for row in fake.PH_LOG:
            row["time"] = now
        for row in fake.AG_LOG[:2]:
            row["time"] = datetime.fromtimestamp(now, timezone.utc).isoformat()
        assert get("/api/clients").json()["clients"][0]["ip"] == "192.0.2.50"
        since = post("/api/troubleshoot/start", {}).json()["since"]
        found = post("/api/troubleshoot/result", {"client": "192.0.2.50", "since": since}).json()
        assert [r["domain"] for r in found["rows"]] == ["ads.example.com", "alias.example.com"], found
        for bad in ({}, {"client": "phone", "since": since}, {"client": "192.0.2.50", "since": since - 7200}):
            assert post("/api/troubleshoot/result", bad).status_code == 400, bad

        # review tab
        post("/api/apply", {"site": "seen.example.com", "action": "allow", "servers": web.SERVERS, "review": True})
        waiting = get("/api/review").json()["items"]
        assert [i["domain"] for i in waiting] == ["seen.example.com"], waiting
        for bad in ({}, {"action": "drop", "domains": ["seen.example.com"]}, {"action": "allow", "domains": []},
                    {"action": "allow", "domains": ["other.example.com"]}):
            assert post("/api/review", bad).status_code == 400, bad
        assert post("/api/review", {"action": "allow", "domains": ["seen.example.com"]}).ok
        assert get("/api/review").json()["items"] == []
        post("/api/apply", {"site": "seen.example.com", "action": "remove", "servers": web.SERVERS})

        # find not needed, then remove ticked names from both servers
        post("/api/apply", {"site": "idle.example.com", "action": "allow", "servers": web.SERVERS})
        web.find_redundant = lambda *targets, **kw: {"items": [], "checked": {}, "errors": []}
        assert post("/api/unneeded", {}).ok
        lists = get("/api/lists").json()
        assert "idle.example.com" in lists["removable"]["allow"], lists["removable"]
        for bad in ({}, {"domains": []}, {"domains": ["never-listed.example.com"]}):
            assert post("/api/remove", bad).status_code == 400, bad
        assert post("/api/remove", {"domains": ["idle.example.com"]}).ok
        assert ("regex", r"(\.|^)idle\.example\.com$") not in fake.PH["allow"]

        found = get("/api/dns").json()
        assert found["missing"] and (fake.HOSTS, fake.REWRITES) == before[2:]
        wanted = [m for m in found["missing"] if m["server"] == "Pi-hole"]
        fakes = [{"server": "Pi-hole", "name": "evil.lan", "ip": "192.0.2.109"}]
        post("/api/dns/add", {"missing": wanted + fakes})
        assert fake.REWRITES == before[3] and len(fake.HOSTS) == len(before[2]) + len(wanted)
        assert not any("evil.lan" in line for line in fake.HOSTS)

        by = {c["by"] for c in get("/api/history").json()["changes"]}
        assert by >= {"Apply", "Sync", "Local DNS"}, by

        # logout ends the session, and repeated wrong passwords lock the door
        assert post("/api/logout", {}).ok and get("/api/lists").status_code == 401
        codes = [post("/api/login", {"password": "nope"}).status_code for _ in range(web.MAX_FAILURES + 1)]
        assert codes[-1] == 429, codes
        assert post("/api/login", {"password": PASSWORD}).status_code == 429
        server.shutdown()

        # an empty or short app password never lets anyone in
        (data / ".env").write_text("APP_PASSWORD=short\n", encoding="utf-8")
        try:
            web.State(data).login("short", "x")
            raise SystemExit("short password accepted")
        except web.ApiError:
            pass
    check_https()
    print("ALL WEB TESTS PASSED")


if __name__ == "__main__":
    main()
