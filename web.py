"""Web version of DNS list manager, for TrueNAS or any Docker host.

Settings come from <data folder>/.env or environment variables. APP_PASSWORD is required.
With TLS_CERT and TLS_KEY it serves HTTPS. "web.py --health" checks a running server.
"""
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.request
from datetime import date
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from core import (
    REVIEW,
    AdGuard,
    Entry,
    PiHole,
    add_records,
    apply_sync,
    blocked_lookups,
    check_local,
    check_sync,
    cname_chain,
    decide_reviews,
    find_redundant,
    leftover_warning,
    list_rows,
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

ROOT = Path(__file__).resolve().parent
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
SERVERS = [PiHole.name, AdGuard.name]
ACTIONS = ("block", "allow", "remove")
COOKIE = "dlm_session"
SESSION_SECONDS = 12 * 3600
MAX_BODY = 256 * 1024
MAX_FAILURES = 5
LOCK_SECONDS = 60
MIN_PASSWORD = 8
CLOCK_MARGIN = 5  # seconds the DNS servers' clocks may differ from ours
TLS_HANDSHAKE = b"\x16"  # first byte of every TLS connection
HOST = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?")  # a Host header safe to repeat


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class State:
    """Everything shared between requests."""

    def __init__(self, data: Path):
        self.data = Path(data)
        self.history = self.data / "history.jsonl"
        self.sessions = {}  # token -> expiry time
        self.failures = {}  # address -> (count, locked until)
        self.guard = threading.Lock()  # protects sessions and failures
        self.writes = threading.Lock()  # one change to the DNS servers at a time

    def settings(self):
        return load_settings(self.data)

    def required(self):
        return parse_records(self.settings()["LOCAL_RECORDS"])

    def targets(self, names=None):
        both = make_targets(self.settings())
        return [t for t in both if names is None or t.name in names]

    # ---- login ------------------------------------------------------------ #
    def login(self, password: str, address: str) -> str:
        expected = self.settings()["APP_PASSWORD"]
        with self.guard:
            count, until = self.failures.get(address, (0, 0.0))
            if time.time() < until:
                raise ApiError(429, "Too many wrong passwords. Wait a minute and try again.")
            good = len(expected) >= MIN_PASSWORD and hmac.compare_digest(password.encode(), expected.encode())
            if not good:
                count += 1
                locked = time.time() + LOCK_SECONDS if count >= MAX_FAILURES else 0.0
                self.failures[address] = (0 if locked else count, locked)
                raise ApiError(401, "Wrong password.")
            self.failures.pop(address, None)
            now = time.time()
            self.sessions = {t: e for t, e in self.sessions.items() if e > now}
            token = secrets.token_urlsafe(32)
            self.sessions[token] = now + SESSION_SECONDS
            return token

    def valid(self, token: str) -> bool:
        with self.guard:
            return self.sessions.get(token, 0) > time.time()

    def logout(self, token: str):
        with self.guard:
            self.sessions.pop(token, None)


# --------------------------------------------------------------------------- #
# Actions (same behaviour as the desktop app)
# --------------------------------------------------------------------------- #
def read_request(body) -> tuple:
    action = body.get("action")
    if action not in ACTIONS:
        raise ApiError(400, "Choose deny, allow or remove.")
    domain, allow_rule = parse_input(str(body.get("site", "")))
    if allow_rule and action == "block":
        raise ApiError(400, "'@@' means allow. Choose Allow, or remove the '@@'.")
    return action, domain


def get_lists(state, body):
    found, errors, review, review_deny = {}, [], [], []
    for t in state.targets():
        try:
            found[t.name] = t.read_lists()
            if t.name == PiHole.name:  # review marks live in Pi-hole comments
                review = t.read_review()
                review_deny = t.read_review("deny")
        except Exception as e:
            errors.append(f"{t.name}: FAILED - {e}")
    return {
        "servers": SERVERS,
        "allow": list_rows(found, "allow", SERVERS),
        "deny": list_rows(found, "deny", SERVERS),
        "errors": errors,
        "review": review,
        "review_deny": review_deny,
        # names with a rule of their own, which can be removed here (not parts of grouped rules)
        "removable": {
            action: sorted({e.domain for found_one in found.values() for e in found_one
                            if e.action == action and e.scope != "pattern"})
            for action in ("allow", "deny")
        },
    }


def get_stats(state, body):
    servers = []
    for t in state.targets():
        try:
            servers.append({"name": t.name, **t.read_stats()})
        except Exception as e:  # show the other server even if this one fails
            servers.append({"name": t.name, "error": str(e)})
    return {"servers": servers}


def get_review(state, body):
    return review_items(*state.targets())


def post_review(state, body):
    action, domains = body.get("action"), body.get("domains")
    if action not in ACTIONS or not isinstance(domains, list) or not 0 < len(domains) <= 500:
        raise ApiError(400, "Tick at least one entry and choose what to do.")
    targets = state.targets()
    log = [f"--- review: {'deny' if action == 'block' else action} {len(domains)} ---"]
    with state.writes:
        track(
            targets, "Review",
            lambda: log.extend(decide_reviews(*targets, action, [str(d) for d in domains])),
            state.history, log.append,
        )
    return {"log": log}


def post_unneeded(state, body):
    server = urlparse(state.settings()["PIHOLE_URL"]).hostname
    return find_redundant(*state.targets(), resolve=lambda name: cname_chain(name, server))


def post_remove(state, body):
    domains = body.get("domains")
    if not isinstance(domains, list) or not 0 < len(domains) <= 500:
        raise ApiError(400, "Tick at least one entry.")
    targets = state.targets()
    entries = [t.read_lists() for t in targets]
    listed = {e.domain for found in entries for e in found if e.scope != "pattern"}
    chosen = [d for d in dict.fromkeys(str(d) for d in domains) if d in listed]
    if not chosen:
        raise ApiError(400, "None of those have a rule of their own. Refresh the list.")
    log = [f"--- remove {len(chosen)} ---"]
    with state.writes:
        track(targets, "Remove", lambda: log.extend(remove_checked(*targets, chosen)), state.history, log.append)
        for t in targets:  # a grouped rule may still cover a removed name
            warnings = (leftover_warning(t.read_lists(), "remove", d) for d in chosen)
            log += [f"{t.name}: WARNING - {w}" for w in warnings if w]
    return {"log": log}


def get_clients(state, body):
    now = time.time()
    clients, errors = recent_clients(state.targets(), now - 15 * 60, now + CLOCK_MARGIN)
    return {"clients": clients, "errors": errors}


def post_troubleshoot_start(state, body):
    return {"since": time.time()}


def post_troubleshoot_result(state, body):
    try:
        client = str(ipaddress.ip_address(str(body.get("client", ""))))
        since = float(body["since"])
    except (KeyError, TypeError, ValueError):
        raise ApiError(400, "Pick a device and press Start first.")
    now = time.time()
    if not now - 3600 <= since <= now:
        raise ApiError(400, "That recording is too old. Press Start again.")
    return blocked_lookups(state.targets(), client, since - CLOCK_MARGIN, now + CLOCK_MARGIN)


def get_history(state, body):
    return {"changes": read_history(state.history)[:500]}


def post_preview(state, body):
    action, domain = read_request(body)
    return {"text": preview(action, domain)}


def post_apply(state, body):
    action, domain = read_request(body)
    targets = state.targets(body.get("servers") or [])
    if not targets:
        raise ApiError(400, "Tick Pi-hole and/or AdGuard.")
    log = [f"--- {action} {domain} ---"]
    # "It was blocked" ticked: mark the entry even if the automatic check would not (alias blocks).
    ticked = action == "allow" and body.get("review") is True
    if ticked and not any(t.name == PiHole.name for t in targets):
        log.append("WARNING - not marked for review: the mark is stored in Pi-hole, which is not ticked.")

    def change(t):
        if ticked and t.name == PiHole.name:
            result = t.apply(action, domain, f"{REVIEW} {date.today()} was blocked")
            return f"{result}, marked for review"
        return t.apply(action, domain)

    with state.writes:
        for t in targets:
            try:
                track([t], "Apply", lambda: log.append(f"{t.name}: {change(t)}"), state.history, log.append)
                warning = leftover_warning(t.read_lists(), action, domain)
                if warning:
                    log.append(f"{t.name}: WARNING - {warning}")
            except Exception as e:
                log.append(f"{t.name}: FAILED - {e}")
    return {"log": log}


def post_sync_plan(state, body):
    adds, skipped = check_sync(*state.targets())
    return {
        "adds": [{"server": t.name, "action": e.action, "domain": e.domain} for t, e in adds],
        "skipped": skipped,
    }


def post_sync_apply(state, body):
    targets = state.targets()
    by_name = {t.name: t for t in targets}
    try:
        confirmed = [
            (by_name[a["server"]], Entry(str(a["action"]), str(a["domain"]), "subdomains")) for a in body["adds"]
        ]
    except (KeyError, TypeError):
        raise ApiError(400, "Bad sync request.")
    log = []
    with state.writes:
        track(targets, "Sync", lambda: log.extend(apply_sync(*targets, confirmed)), state.history, log.append)
    return {"log": log}


def get_dns(state, body):
    lines, missing = check_local(state.targets(), state.required())
    return {
        "log": lines,
        "missing": [
            {"server": t.name, "name": name, "ip": ip, "request": t.describe_add(name, ip)} for t, name, ip in missing
        ],
    }


def post_dns_add(state, body):
    try:
        approved = {(m["server"], m["name"], m["ip"]) for m in body["missing"]}
    except (KeyError, TypeError):
        raise ApiError(400, "Bad request.")
    log = []
    with state.writes:
        # Only names that are required, still missing and confirmed by the user.
        _, missing = check_local(state.targets(), state.required())
        chosen = [(t, name, ip) for t, name, ip in missing if (t.name, name, ip) in approved]
        if not chosen:
            return {"log": ["Nothing left to add."]}
        targets = list({t.name: t for t, _, _ in chosen}.values())
        track(targets, "Local DNS", lambda: log.extend(add_records(chosen)), state.history, log.append, snapshot_local)
    return {"log": log}


ROUTES = {
    ("GET", "/api/lists"): get_lists,
    ("GET", "/api/stats"): get_stats,
    ("GET", "/api/history"): get_history,
    ("GET", "/api/review"): get_review,
    ("POST", "/api/review"): post_review,
    ("POST", "/api/unneeded"): post_unneeded,
    ("POST", "/api/remove"): post_remove,
    ("GET", "/api/clients"): get_clients,
    ("POST", "/api/troubleshoot/start"): post_troubleshoot_start,
    ("POST", "/api/troubleshoot/result"): post_troubleshoot_result,
    ("GET", "/api/dns"): get_dns,
    ("POST", "/api/preview"): post_preview,
    ("POST", "/api/apply"): post_apply,
    ("POST", "/api/sync/plan"): post_sync_plan,
    ("POST", "/api/sync/apply"): post_sync_apply,
    ("POST", "/api/dns/add"): post_dns_add,
}


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    timeout = 30
    server_version = "dns-list-manager"
    sys_version = ""
    state: State

    def log_message(self, *args):
        pass

    def reply(self, status: int, content: bytes, kind: str, cookie: str = ""):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(content)

    def json(self, status: int, data, cookie: str = ""):
        self.reply(status, json.dumps(data).encode(), "application/json", cookie)

    def token(self) -> str:
        try:
            morsel = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        except CookieError:
            return ""
        return morsel.value if morsel else ""

    def cookie(self, value: str, age: int) -> str:
        https = self.server.tls or os.environ.get("DNS_SECURE_COOKIES") == "1"
        secure = "; Secure" if https else ""
        return f"{COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}{secure}"

    def read_body(self) -> dict:
        """POST body. Only same-site JSON is accepted, which blocks cross-site forms."""
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            raise ApiError(403, "Request from another site refused.")
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            raise ApiError(415, "Send JSON.")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Bad length.")
        if not 0 <= length <= MAX_BODY:
            raise ApiError(413, "Request too large.")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise ApiError(400, "Bad JSON.")
        if not isinstance(body, dict):
            raise ApiError(400, "Bad JSON.")
        return body

    def handle_request(self, method: str):
        path = urlparse(self.path).path
        try:
            if method == "GET" and path == "/healthz":
                return self.json(200, {"ok": True})
            if method == "GET" and path in STATIC:
                name, kind = STATIC[path]
                return self.reply(200, (ROOT / "static" / name).read_bytes(), kind)
            body = self.read_body() if method == "POST" else {}
            if (method, path) == ("POST", "/api/login"):
                token = self.state.login(str(body.get("password", "")), self.client_address[0])
                return self.json(200, {"ok": True}, self.cookie(token, SESSION_SECONDS))
            route = ROUTES.get((method, path))
            if not route and (method, path) != ("POST", "/api/logout"):
                raise ApiError(404, "Not found.")
            if not self.state.valid(self.token()):
                raise ApiError(401, "Log in first.")
            if not route:
                self.state.logout(self.token())
                return self.json(200, {"ok": True}, self.cookie("", 0))
            self.json(200, route(self.state, body))
        except ApiError as e:
            self.json(e.status, {"error": str(e)})
        except ValueError as e:
            self.json(400, {"error": str(e)})
        except RuntimeError as e:
            self.json(502, {"error": str(e)})
        except Exception as e:  # keep serving, and show the cause in the app log
            print(f"{method} {path} failed: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            self.json(500, {"error": f"Something went wrong: {type(e).__name__}"})

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")


class Redirect(BaseHTTPRequestHandler):
    """Answers plain HTTP on the HTTPS port by sending the browser to https://.

    Only page requests are redirected. A POST gets an error, so nobody logs in over plain HTTP.
    """

    timeout = Handler.timeout
    server_version = Handler.server_version
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "")
        if not HOST.fullmatch(host):
            return self.send_error(400)
        self.send_response(307)  # temporary, so browsers do not remember it if HTTPS is turned off
        self.send_header("Location", f"https://{host}/{self.path.lstrip('/')}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET


class Server(ThreadingHTTPServer):
    context: Optional[ssl.SSLContext] = None  # set to serve HTTPS

    @property
    def tls(self) -> bool:
        return self.context is not None

    def finish_request(self, request, client_address):
        """Runs in the request's own thread, so a slow client blocks nobody."""
        if not self.tls:
            return super().finish_request(request, client_address)
        request.settimeout(Handler.timeout)
        first = request.recv(1, socket.MSG_PEEK)  # look without consuming it
        if not first:
            return
        if first != TLS_HANDSHAKE:
            return Redirect(request, client_address, self)
        secure = self.context.wrap_socket(request, server_side=True)
        try:
            super().finish_request(secure, client_address)
        finally:
            self.shutdown_request(secure)

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if isinstance(error, (ssl.SSLError, ConnectionError, TimeoutError)):
            # for example a browser that rejects the certificate
            print(f"Connection from {client_address[0]} dropped: {error}", file=sys.stderr, flush=True)
        else:
            super().handle_error(request, client_address)


def make_server(data: Path, host: str, port: int) -> Server:
    """HTTPS if TLS_CERT and TLS_KEY are set (plain HTTP is redirected), otherwise HTTP."""
    state = State(data)
    settings = state.settings()
    cert, key = settings["TLS_CERT"], settings["TLS_KEY"]
    if bool(cert) != bool(key):
        raise ValueError("Set both TLS_CERT and TLS_KEY, or neither.")
    context = None
    if cert:  # load the files first, so a bad path fails before the port is opened
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key, password="")  # never stop to ask for a passphrase
    server = Server((host, port), type("BoundHandler", (Handler,), {"state": state}))
    server.context = context
    return server


def healthcheck(data: Path, port: int):
    """Raises unless the server on this machine answers."""
    scheme, context = "http", None
    if load_settings(data)["TLS_CERT"]:
        # Loopback only: the certificate names the host, not 127.0.0.1, so it is not verified here.
        scheme, context = "https", ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/healthz", timeout=4, context=context).close()


def main():
    data = Path(os.environ.get("DNS_DATA") or ROOT)
    port = int(os.environ.get("DNS_PORT") or 8000)
    if "--health" in sys.argv[1:]:
        return healthcheck(data, port)
    try:
        probe = data / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        settings = load_settings(data)
    except (OSError, UnicodeError) as e:
        raise SystemExit(f"CANNOT USE THE DATA FOLDER {data}: {e}\nIt must be writable and .env readable by this user.")
    if len(settings["APP_PASSWORD"]) < MIN_PASSWORD:
        raise SystemExit(f"Set APP_PASSWORD (at least {MIN_PASSWORD} characters) in {data / '.env'} and start again.")
    for key in ("PIHOLE_PASSWORD", "ADGUARD_USER", "ADGUARD_PASSWORD"):
        if not settings[key]:
            print(f"Warning: {key} is not set in {data / '.env'}", flush=True)
    try:
        server = make_server(data, os.environ.get("DNS_HOST") or "127.0.0.1", port)
    except (OSError, ValueError) as e:
        raise SystemExit(f"CANNOT START: {e}\nCheck TLS_CERT and TLS_KEY, and that both files are readable.")
    scheme = "https" if server.tls else "http"
    print(f"DNS list manager listening on port {port} ({scheme})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
