"""Offline tests: the web version against the fake Pi-hole and AdGuard servers."""
import sys
import tempfile
import threading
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
        assert r.ok and "HttpOnly" in cookie and "SameSite=Strict" in cookie

        # cross-site and oversized requests are refused
        apply = {"site": "example.com", "action": "block", "servers": web.SERVERS}
        assert post("/api/apply", apply, headers={"Origin": "http://evil.example"}).status_code == 403
        assert s.post(base + "/api/apply", data="site=example.com", timeout=20).status_code == 415
        assert post("/api/apply", {"site": "x" * web.MAX_BODY}).status_code in (413,)
        assert (fake.PH, fake.AG["rules"]) == before[:2]

        lists = get("/api/lists").json()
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

        found = get("/api/dns").json()
        assert found["missing"] and (fake.HOSTS, fake.REWRITES) == before[2:]
        wanted = [m for m in found["missing"] if m["server"] == "Pi-hole"]
        fakes = [{"server": "Pi-hole", "name": "evil.lan", "ip": "10.0.0.9"}]
        post("/api/dns/add", {"missing": wanted + fakes})
        assert fake.REWRITES == before[3] and len(fake.HOSTS) == len(before[2]) + len(wanted)
        assert not any("evil.lan" in line for line in fake.HOSTS)

        by = {c["by"] for c in get("/api/history").json()["changes"]}
        assert by == {"Apply", "Sync", "Local DNS"}, by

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
    print("ALL WEB TESTS PASSED")


if __name__ == "__main__":
    main()
