"""Core logic shared by the desktop app, the web app and the tools.

Talks to Pi-hole (v6 API) and AdGuard Home: allow/deny lists, sync, history
and local DNS records.
"""
import ipaddress
import json
import os
import random
import re
import socket
import struct
from datetime import date, datetime
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlparse, quote

import requests

TIMEOUT = 10
COMMENT = "dns-list-manager"
# Pi-hole comment prefix: moved from blocked to allowed or back, still to be checked by a person.
REVIEW = "review:"
# Lookups left out of troubleshooting: Pi-hole v6 blocks this on purpose (encrypted DNS discovery).
IGNORED_LOOKUPS = {"_dns.resolver.arpa"}

Records = Dict[str, Set[str]]  # name -> answers
Notes = Dict[str, str]  # name -> why it needs a manual look


class Entry(NamedTuple):
    """One allow or deny entry in a form both servers share."""

    action: str  # "allow" or "deny"
    domain: str  # domain name, or the raw rule when scope is "pattern"
    scope: str  # "subdomains", "exact" or "pattern" (server specific, never synced)


Entries = Dict[Entry, str]  # entry -> "on", "disabled" or "other group"

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
# At least two labels; the last one is not all digits, so IP addresses do not match.
_DOMAIN = re.compile(rf"(?=.{{1,253}}$)(?:{_LABEL}\.)+(?!\d+$){_LABEL}")
# Pi-hole regex meaning "this domain and its subdomains" (both spellings).
_PH_SUBDOMAINS = re.compile(r"\((?:\^\|\\\.|\\\.\|\^)\)((?:[a-z0-9_-]|\\[.-])+)\$")
_AG_RULE = re.compile(r"(@@)?(\|\|?)([^|^$]+)\^")
_AG_REGEX = re.compile(r"(?:@@)?/(.*)/(?:\$important)?")
_IMPORTANT = "$important"  # AdGuard priority flag; the rule still means plain allow or deny
_BLOCK_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


# --------------------------------------------------------------------------- #
# Pattern rules: which names they cover, in words a person can read
# --------------------------------------------------------------------------- #
def _regex_of(rule: str) -> Optional[str]:
    """The regular expression in a pattern entry, or None for other special rules."""
    m = _AG_REGEX.fullmatch(rule)
    if m:
        return m.group(1)
    return None if rule.startswith(("@@", "|")) else rule


def _expand(body: str) -> Optional[List[str]]:
    """All names matched by a simple regex of literals, (a|b) groups and '?'."""
    pos = 0

    def alternatives():
        nonlocal pos
        options = sequence()
        while body[pos : pos + 1] == "|":
            pos += 1
            options += sequence()
        return options

    def sequence():
        nonlocal pos
        results = [""]
        while pos < len(body) and body[pos] not in "|)":
            if body[pos] == "(":
                pos += 1
                part = alternatives()
                if body[pos : pos + 1] != ")":
                    raise ValueError
                pos += 1
            elif body[pos : pos + 2] in (r"\.", r"\-"):
                part = [body[pos + 1]]
                pos += 2
            elif re.match(r"[a-z0-9_-]", body[pos]):
                part = [body[pos]]
                pos += 1
            else:
                raise ValueError
            if body[pos : pos + 1] == "?":
                part = [""] + part
                pos += 1
            results = [a + b for a in results for b in part]
            if len(results) > 64:
                raise ValueError
        return results

    try:
        found = alternatives()
    except ValueError:
        return None
    return found if pos == len(body) else None


def _pattern_names(rule: str) -> Optional[List[str]]:
    """The domains a grouped rule lists, or None if it cannot be written as a list."""
    regex = _regex_of(rule) or ""
    for prefix in (r"(\.|^)", r"(^|\.)", "^"):
        if regex.startswith(prefix) and regex.endswith("$"):
            names = _expand(regex[len(prefix) : -1])
            if names and all(_DOMAIN.fullmatch(n) for n in names):
                return names
    return None


def _describe(rule: str) -> str:
    regex = _regex_of(rule)
    if regex is None:
        name = re.sub(r"^@@|\^?\$.*$|\^$", "", rule).strip("|")
        return f"{name} (special rule)"
    if regex.startswith("*"):
        return f"{regex} (not a valid pattern, check it)"
    m = re.fullmatch(r"\^\(\.\+\[-_\.\]\)\?\(([a-z0-9_|-]+)\)\\\.", regex)
    if m:
        return "names with a part called " + m.group(1).replace("|", ", ")
    tail = r"\.[a-z]+$"
    for prefix in (r"(\.|^)", r"(^|\.)"):
        if regex.startswith(prefix) and regex.endswith(tail):
            heads = _expand(regex[len(prefix) : -len(tail)])
            if heads:
                return ", ".join(f"{head} (any ending)" for head in heads)
    text = re.sub(r"^\.\*|\.\*$", "", regex)
    if re.fullmatch(r"(?:[a-z0-9_-]|\\[.-])+", text):
        return "any name containing " + text.replace("\\", "")
    return f"pattern: {regex}"


def _matches(entry: "Entry", name: str) -> bool:
    if entry.scope == "exact":
        return name == entry.domain
    if entry.scope == "subdomains":
        return name == entry.domain or name.endswith("." + entry.domain)
    regex = _regex_of(entry.domain)
    if regex is None:
        return False
    try:
        return re.search(regex, name, re.IGNORECASE) is not None
    except re.error:
        return False


def _state(entries: "Entries", action: str, name: str) -> str:
    """How one server's allow or deny list treats a name."""
    found = [(e, s) for e, s in entries.items() if e.action == action and _matches(e, name)]
    on = [e for e, s in found if s == "on"]
    if any(_matches(e, "zz-test." + name) for e in on):
        return "yes"
    if on:
        return "exact only"
    return found[0][1] if found else "-"


def _listed(entries: "Entries", action: str, name: str) -> bool:
    return _state(entries, action, name) in ("yes", "exact only")


def leftover_warning(entries: "Entries", action: str, domain: str) -> str:
    """Why a deny or remove may not take effect, or an empty string."""
    if action == "block" and _listed(entries, "allow", domain):
        return f"{domain} is still allowed by another rule, so it will not be blocked"
    if action == "remove":
        lists = [typ for typ in ("allow", "deny") if _listed(entries, typ, domain)]
        if lists:
            return f"{domain} is still on the {' and '.join(lists)} list through a group rule"
    return ""


def load_env(path: Path) -> Dict[str, str]:
    """Read KEY=VALUE lines from a .env file. A missing file gives an empty dict."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


SETTING_DEFAULTS = {
    "PIHOLE_URL": "http://pi.hole",
    "PIHOLE_PASSWORD": "",
    "ADGUARD_URL": "http://adguard.local:3000",
    "ADGUARD_USER": "",
    "ADGUARD_PASSWORD": "",
    "APP_PASSWORD": "",  # login for the web version
    "LOCAL_RECORDS": "",  # local names both servers must hold: name=address, ...
    "CA_CERT": "",  # your own CA certificate file, if the servers use HTTPS with it
    "TLS_CERT": "",  # web version: certificate and key files to serve HTTPS
    "TLS_KEY": "",
}


def load_settings(folder: Path) -> Dict[str, str]:
    """Settings for the desktop app, web app and tools.

    First match wins: <folder>/.env, environment variable, <folder>/config.json
    (what the desktop window last used), built-in default. Relative file
    paths (CA_CERT, TLS_CERT, TLS_KEY) start at <folder>.
    """
    env = load_env(Path(folder) / ".env")
    try:
        saved = json.loads((Path(folder) / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}

    def pick(key: str, default: str) -> str:
        remembered = None if key.endswith("PASSWORD") else saved.get(key.lower())
        return env.get(key) or os.environ.get(key) or remembered or default

    settings = {key: pick(key, default) for key, default in SETTING_DEFAULTS.items()}
    for key in ("CA_CERT", "TLS_CERT", "TLS_KEY"):
        if settings[key]:
            settings[key] = str(Path(folder) / settings[key])
    return settings


def _wildcard(domain: str) -> str:
    """Regex for a domain and its subdomains, as the Pi-hole web page writes it."""
    return r"(\.|^)" + domain.replace(".", r"\.") + "$"


def _norm(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_records(text: str) -> Dict[str, str]:
    """The LOCAL_RECORDS setting, 'name=address, name=address', as {name: address}."""
    records = {}
    for item in filter(None, (part.strip() for part in text.split(","))):
        name, _, ip = (part.strip() for part in item.partition("="))
        if not name or not _is_ip(ip):
            raise ValueError(f"LOCAL_RECORDS: expected name=address, got: {item}")
        records[_norm(name)] = ip
    return records


def _clean_domain(host: str) -> str:
    """Lower case, ASCII (punycode) form of a domain name. Raises if it is not one."""
    host = host.lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(f"Invalid domain: {host}")
    if not _DOMAIN.fullmatch(host):
        raise ValueError(f"Invalid domain: {host}")
    return host


def parse_input(text: str) -> Tuple[str, bool]:
    """Read what was typed, in plain, Pi-hole or AdGuard form.

    Returns (domain, written as an AdGuard allow rule). Entries are always
    written as a regex that covers the domain and its subdomains.
    """
    text = (text or "").strip()
    m = _AG_RULE.fullmatch(text)  # ||domain^  |domain^  @@||domain^
    if m:
        return _clean_domain(m.group(3)), bool(m.group(1))
    m = _PH_SUBDOMAINS.fullmatch(text.lower())  # (\.|^)domain\.com$
    if m:
        return _clean_domain(m.group(1).replace("\\", "")), False
    if text.startswith("*."):
        return _clean_domain(text[2:]), False
    parts = text.split()
    if len(parts) == 2 and _is_ip(parts[0]):  # hosts style line
        if parts[0] not in _BLOCK_IPS:
            raise ValueError("That line is a local DNS record, not an allow or deny entry.")
        return _clean_domain(parts[1]), False
    return extract_domain(text), False


def extract_domain(text: str) -> str:
    """Turn a pasted URL or hostname into a clean domain name."""
    text = (text or "").strip()
    if not text:
        raise ValueError("Enter a website or domain first.")
    if "://" not in text:
        text = "http://" + text
    host = urlparse(text).hostname
    if not host:
        raise ValueError(f"Could not read a domain from: {text}")
    host = _clean_domain(host)
    if host.startswith("www.") and _DOMAIN.fullmatch(host[4:]):
        host = host[4:]
    return host


def _timestamp(text: str) -> float:
    """Seconds since 1970 from AdGuard's log time, which may have nanoseconds."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")
    return datetime.fromisoformat(text).timestamp()


def _session(ca_cert: str) -> requests.Session:
    """HTTP session. Certificates are always checked, against ca_cert if one is given."""
    session = requests.Session()
    if ca_cert:
        session.verify = ca_cert
    return session


# --------------------------------------------------------------------------- #
# Pi-hole (v6 REST API)
# --------------------------------------------------------------------------- #
class PiHole:
    name = "Pi-hole"

    def __init__(self, base_url: str, password: str, ca_cert: str = ""):
        self.api = base_url.rstrip("/") + "/api"
        self.password = password
        self.s = _session(ca_cert)

    def _login(self):
        r = self.s.post(f"{self.api}/auth", json={"password": self.password}, timeout=TIMEOUT)
        try:
            data = r.json()
        except ValueError:
            r.raise_for_status()
            raise RuntimeError("Unexpected reply from Pi-hole login.")
        sess = data.get("session", {})
        if not sess.get("valid"):
            raise RuntimeError("Pi-hole login failed: " + (sess.get("message") or "check the password"))
        if sess.get("sid"):
            self.s.headers["sid"] = sess["sid"]

    def _logout(self):
        try:
            self.s.delete(f"{self.api}/auth", timeout=TIMEOUT)
        except requests.RequestException:
            pass
        self.s.headers.pop("sid", None)

    # ---- query log ------------------------------------------------------- #
    def queries(self, since: float, until: float, client: str = "") -> List[dict]:
        """Lookups in a time window, optionally for one device address."""
        self._login()
        try:
            params = {"from": int(since), "until": int(until) + 1, "length": 20000}
            if client:
                params["client_ip"] = client
            r = self.s.get(f"{self.api}/queries", params=params, timeout=TIMEOUT * 3)
            r.raise_for_status()
            found = []
            for q in r.json()["queries"]:
                who = q.get("client") or {}
                if client and who.get("ip") != client:
                    continue
                status = q.get("status") or ""
                reason = ""
                if status.startswith("GRAVITY"):
                    reason = "blocklist"
                elif status.startswith(("REGEX", "DENYLIST")):
                    reason = "your deny list"
                elif status.startswith("EXTERNAL"):
                    reason = "blocked upstream"
                if reason and q.get("cname"):
                    reason += f", through alias {q['cname']}"
                found.append({"client": who.get("ip") or "", "client_name": who.get("name") or "",
                              "name": q["domain"].lower(), "blocked": bool(reason), "reason": reason})
            return found
        finally:
            self._logout()

    # ---- query statistics ------------------------------------------------ #
    def read_stats(self) -> dict:
        """DNS requests received and blocked."""
        self._login()
        try:
            r = self.s.get(f"{self.api}/stats/summary", timeout=TIMEOUT)
            r.raise_for_status()
            queries = r.json()["queries"]
            return {"total": queries["total"], "blocked": queries["blocked"], "period": "last 24 hours"}
        finally:
            self._logout()

    # ---- local DNS records (dns.hosts) ----------------------------------- #
    def read_local(self) -> Tuple[Records, Notes]:
        self._login()
        try:
            r = self.s.get(f"{self.api}/config/dns/hosts", timeout=TIMEOUT)
            r.raise_for_status()
            records: Records = {}
            for line in r.json()["config"]["dns"]["hosts"]:
                parts = line.split("#", 1)[0].split()
                for name in parts[1:]:
                    records.setdefault(_norm(name), set()).add(parts[0])
            return records, {}
        finally:
            self._logout()

    def _local_url(self, name: str, ip: str) -> str:
        return f"{self.api}/config/dns/hosts/{quote(f'{ip} {name}', safe='')}"

    def describe_add(self, name: str, ip: str) -> str:
        return f"PUT {self._local_url(name, ip)}"

    def add_local_record(self, name: str, ip: str):
        """Append one entry to dns.hosts. Existing entries are not touched."""
        self._login()
        try:
            r = self.s.put(self._local_url(name, ip), timeout=TIMEOUT)
            r.raise_for_status()
        finally:
            self._logout()

    @staticmethod
    def _entry(domain: str):
        return "regex", _wildcard(domain)

    def _delete(self, typ: str, kind: str, value: str):
        url = f"{self.api}/domains/{typ}/{kind}/{quote(value, safe='')}"
        r = self.s.delete(url, timeout=TIMEOUT)
        if r.status_code not in (200, 204, 404):
            r.raise_for_status()

    def _add(self, typ: str, kind: str, value: str, comment: str = COMMENT) -> str:
        r = self.s.post(
            f"{self.api}/domains/{typ}/{kind}",
            json={"domain": value, "comment": comment, "groups": [0], "enabled": True},
            timeout=TIMEOUT,
        )
        if r.status_code in (200, 201):
            errors = (r.json().get("processed") or {}).get("errors") or []
            if errors:
                msg = str(errors[0].get("error", ""))
                if "UNIQUE" in msg or "already" in msg.lower():
                    return "already on the list"
                raise RuntimeError(msg or "Pi-hole rejected the entry")
            return "added"
        if r.status_code == 400 and "already" in r.text.lower():
            return "already on the list"
        r.raise_for_status()
        return "added"

    # ---- allow / deny lists ---------------------------------------------- #
    def _domains(self) -> List[dict]:
        r = self.s.get(f"{self.api}/domains", timeout=TIMEOUT)
        r.raise_for_status()
        return r.json()["domains"]

    @staticmethod
    def _parse(item: dict) -> Entry:
        value = item["domain"]
        if item["kind"] == "exact":
            domain, scope = value.lower(), "exact"
        else:
            m = _PH_SUBDOMAINS.fullmatch(value)
            domain = m.group(1).replace("\\", "") if m else ""
            scope = "subdomains"
        if not _DOMAIN.fullmatch(domain):
            domain, scope = value, "pattern"
        return Entry(item["type"], domain, scope)

    def read_lists(self) -> Entries:
        self._login()
        try:
            entries: Entries = {}
            for item in self._domains():
                state = "on"
                if not item.get("enabled", True):
                    state = "disabled"
                elif 0 not in item.get("groups", [0]):
                    state = "other group"
                entry = self._parse(item)
                if entries.get(entry) != "on":
                    entries[entry] = state
            return entries
        finally:
            self._logout()

    def add_entries(self, entries: List[Entry]) -> List[str]:
        """Add entries only. Nothing is removed."""
        self._login()
        try:
            lines = []
            for e in entries:
                try:
                    result = self._add(e.action, *self._entry(e.domain))
                    lines.append(f"{self.name}: {e.domain} {result} ({e.action} list)")
                except Exception as exc:
                    lines.append(f"{self.name}: FAILED to add {e.domain} - {exc}")
            return lines
        finally:
            self._logout()

    def read_marks(self) -> List[dict]:
        """Entries still marked for a manual check: {"list", "domain", "note"}."""
        self._login()
        try:
            marks = {}
            for item in self._domains():
                comment = item.get("comment") or ""
                if comment.startswith(REVIEW):
                    domain = self._parse(item).domain
                    marks[item["type"], domain] = comment[len(REVIEW) :].strip()
            return [{"list": typ, "domain": d, "note": note} for (typ, d), note in sorted(marks.items())]
        finally:
            self._logout()

    def read_review(self, typ: str = "allow") -> List[str]:
        """Domains on the allow or deny list still marked for a manual check."""
        return [m["domain"] for m in self.read_marks() if m["list"] == typ]

    def blocklist_urls(self) -> List[str]:
        """Addresses of the blocklists Pi-hole uses."""
        self._login()
        try:
            r = self.s.get(f"{self.api}/lists", timeout=TIMEOUT)
            r.raise_for_status()
            return [x["address"] for x in r.json()["lists"] if x.get("enabled") and x.get("type", "block") == "block"]
        finally:
            self._logout()

    def _on_blocklist(self, domain: str) -> bool:
        """Whether a subscribed list blocks the domain."""
        r = self.s.get(f"{self.api}/search/{quote(domain, safe='')}", timeout=TIMEOUT)
        r.raise_for_status()
        types = {item.get("type") for item in r.json()["search"]["gravity"]}
        return "block" in types and "allow" not in types

    def _mark(self, action: str, domain: str, items: List[dict]) -> Tuple[str, str]:
        """(comment, note for the log) for a new entry. A domain that changes sides is marked for review."""
        had = set()
        for item in items:
            entry = self._parse(item)
            if entry.domain == domain and entry.scope != "pattern" and item.get("enabled", True):
                had.add(item["type"])
        target, other = ("deny", "allow") if action == "block" else ("allow", "deny")
        if target in had:  # applied again: the person has checked it
            return COMMENT, ""
        moved = other in had
        if action == "allow" and not moved:
            try:
                moved = self._on_blocklist(domain)
            except (requests.RequestException, KeyError, TypeError, ValueError):
                return COMMENT, ", NOT checked against blocklists so not marked"
        if not moved:
            return COMMENT, ""
        was = "allowed" if action == "block" else "blocked"
        return f"{REVIEW} {date.today()} was {was}", ", marked for review"

    def apply(self, action: str, domain: str, comment: Optional[str] = None) -> str:
        """Allow, block or remove a domain. Applying it again replaces its comment.

        Without a comment, a domain moving between blocked and allowed is marked for review.
        """
        self._login()
        try:
            return self._change(action, domain, comment)
        finally:
            self._logout()

    def apply_checked(self, action: str, domains: List[str]) -> List[str]:
        """Allow or block domains a person has just checked, in one session, without a review mark."""
        self._login()
        try:
            lines = []
            for domain in domains:
                try:
                    lines.append(f"{self.name}: {self._change(action, domain, COMMENT)}")
                except Exception as exc:
                    lines.append(f"{self.name}: FAILED - {domain} - {exc}")
            return lines
        finally:
            self._logout()

    def _change(self, action: str, domain: str, comment: Optional[str]) -> str:
        """The change itself. The caller has logged in."""
        items = self._domains()
        note = ""
        if comment is None and action != "remove":
            comment, note = self._mark(action, domain, items)  # before the old entry goes
        # Clear this domain from both lists first (exact and subdomain forms).
        for item in items:
            entry = self._parse(item)
            if entry.domain == domain and entry.scope != "pattern":
                self._delete(item["type"], item["kind"], item["domain"])
        if action == "remove":
            return "removed from allow and deny lists"
        typ = "deny" if action == "block" else "allow"
        kind, value = self._entry(domain)
        result = self._add(typ, kind, value, comment)
        return f"{domain} {result} ({typ} list){note}"


# --------------------------------------------------------------------------- #
# AdGuard Home
# --------------------------------------------------------------------------- #
class AdGuard:
    name = "AdGuard"

    def __init__(self, base_url: str, user: str, password: str, ca_cert: str = ""):
        self.base = base_url.rstrip("/")
        self.s = _session(ca_cert)
        self.s.auth = (user, password)

    def _get(self, path: str):
        r = self.s.get(f"{self.base}{path}", timeout=TIMEOUT)
        if r.status_code in (401, 403):
            raise RuntimeError("AdGuard login failed: check the username and password")
        r.raise_for_status()
        return r.json()

    def _user_rules(self) -> List[str]:
        return list(self._get("/control/filtering/status").get("user_rules") or [])

    # ---- query log ------------------------------------------------------- #
    def queries(self, since: float, until: float, client: str = "") -> List[dict]:
        """Lookups in a time window, optionally for one device address. The log is read newest first."""
        found, older = [], ""
        for _ in range(40):
            path = f"/control/querylog?limit=500&older_than={quote(older)}"
            data = self._get(path + (f"&search={quote(client)}" if client else ""))
            rows = data.get("data") or []
            for row in rows:
                at = _timestamp(row["time"])
                if at < since:
                    return found
                if at > until or (client and row.get("client") != client):
                    continue
                kind = row.get("reason") or ""
                reason = ""
                if kind.startswith("Filtered"):
                    rules = ", ".join(r.get("text", "") for r in row.get("rules") or [])
                    reason = rules or kind[len("Filtered") :]
                found.append({"client": row.get("client") or "",
                              "client_name": (row.get("client_info") or {}).get("name") or "",
                              "name": row["question"]["name"].lower(), "blocked": bool(reason), "reason": reason})
            older = data.get("oldest") or ""
            if not rows or not older:
                break
        return found

    # ---- query statistics ------------------------------------------------ #
    def read_stats(self) -> dict:
        """DNS requests received and blocked, over the period AdGuard is set to keep."""
        data = self._get("/control/stats")
        # Safe search rewrites a request instead of blocking it, so it is not counted.
        kinds = ("num_blocked_filtering", "num_replaced_safebrowsing", "num_replaced_parental")
        count = len(data.get("dns_queries") or [])  # one value per hour or day
        unit = data.get("time_units") or "hours"
        if count == 1:
            unit = unit.rstrip("s")
        return {
            "total": data["num_dns_queries"],
            "blocked": sum(data.get(kind, 0) for kind in kinds),
            "period": f"last {count} {unit}" if count else "",
        }

    # ---- local DNS records (DNS rewrites) -------------------------------- #
    @staticmethod
    def _rule_names(rule: str) -> List[str]:
        """Names that a custom rule gives an address to (hosts style or $dnsrewrite)."""
        rule = rule.strip()
        if not rule or rule[0] in "!#@":
            return []
        if "$" in rule and "dnsrewrite" in rule:
            m = re.match(r"\|{0,2}([^|^$/]+)\^?\$", rule)
            return [_norm(m.group(1))] if m else []
        parts = rule.split("#", 1)[0].split()
        if len(parts) > 1 and _is_ip(parts[0]):
            return [_norm(n) for n in parts[1:]]
        return []

    def read_local(self) -> Tuple[Records, Notes]:
        records: Records = {}
        disabled = []
        for item in self._get("/control/rewrite/list") or []:
            name = _norm(item["domain"])
            if item.get("enabled", True):
                records.setdefault(name, set()).add(item["answer"])
            else:
                disabled.append(name)
        notes = {name: "has a disabled rewrite" for name in disabled if name not in records}
        for rule in self._user_rules():
            for name in self._rule_names(rule):
                notes[name] = f"set by custom rule: {rule.strip()}"
        return records, notes

    def describe_add(self, name: str, ip: str) -> str:
        return f'POST {self.base}/control/rewrite/add  {{"domain": "{name}", "answer": "{ip}"}}'

    def add_local_record(self, name: str, ip: str):
        """Add one DNS rewrite. Existing rewrites are not touched."""
        r = self.s.post(
            f"{self.base}/control/rewrite/add",
            json={"domain": name, "answer": ip, "enabled": True},
            timeout=TIMEOUT,
        )
        r.raise_for_status()

    # ---- allow / deny lists ---------------------------------------------- #
    @staticmethod
    def _rule(action: str, domain: str) -> str:
        body = f"/{_wildcard(domain)}/"
        return f"@@{body}{_IMPORTANT}" if action == "allow" else body

    def _set_rules(self, rules: List[str]):
        r = self.s.post(f"{self.base}/control/filtering/set_rules", json={"rules": rules}, timeout=TIMEOUT)
        r.raise_for_status()

    @staticmethod
    def _parse_rule(rule: str) -> List[Entry]:
        """Allow/deny entries in one custom rule line (none for comments and local records)."""
        rule = rule.strip()
        if not rule or rule[0] in "!#" or ("$" in rule and "dnsrewrite" in rule):
            return []
        regex = _AG_REGEX.fullmatch(rule)
        if regex:  # a regex for one domain and its subdomains reads as that domain
            m = _PH_SUBDOMAINS.fullmatch(regex.group(1))
            domain = m.group(1).replace("\\", "") if m else ""
            if _DOMAIN.fullmatch(domain):
                return [Entry("allow" if rule.startswith("@@") else "deny", domain, "subdomains")]
        base = rule[: -len(_IMPORTANT)] if rule.endswith(_IMPORTANT) else rule
        m = _AG_RULE.fullmatch(base)
        if m and _DOMAIN.fullmatch(m.group(3).lower()):
            scope = "subdomains" if m.group(2) == "||" else "exact"
            return [Entry("allow" if m.group(1) else "deny", m.group(3).lower(), scope)]
        parts = rule.split("#", 1)[0].split()
        if len(parts) > 1 and _is_ip(parts[0]):  # hosts style: exact names only
            if parts[0] not in _BLOCK_IPS:
                return []
            names = [_norm(n) for n in parts[1:]]
            return [Entry("deny", n, "exact") for n in names if _DOMAIN.fullmatch(n)]
        if _DOMAIN.fullmatch(rule.lower()):  # bare domain: blocks that name only
            return [Entry("deny", rule.lower(), "exact")]
        return [Entry("allow" if rule.startswith("@@") else "deny", rule, "pattern")]

    def _without(self, rule: str, domain: str) -> Optional[str]:
        """The rule with this domain taken out, or None if nothing is left of it."""
        entries = self._parse_rule(rule)
        if not any(e.domain == domain and e.scope != "pattern" for e in entries):
            return rule
        parts = rule.split("#", 1)[0].split()
        if len(parts) > 2 and _is_ip(parts[0]):  # keep the other names on a hosts line
            others = [n for n in parts[1:] if _norm(n) != domain]
            return " ".join([parts[0], *others]) if others else None
        return None

    def read_lists(self) -> Entries:
        return {entry: "on" for rule in self._user_rules() for entry in self._parse_rule(rule)}

    def add_entries(self, entries: List[Entry]) -> List[str]:
        """Append rules only. Existing rules are kept as they are."""
        rules = self._user_rules()
        lines = []
        for e in entries:
            rule = self._rule(e.action, e.domain)
            if rule not in rules:
                rules.append(rule)
                lines.append(f"{self.name}: {e.domain} added ({e.action} list)")
        if lines:
            self._set_rules(rules)
        return lines

    def apply(self, action: str, domain: str) -> str:
        rules = [kept for kept in (self._without(x, domain) for x in self._user_rules()) if kept is not None]
        if action == "remove":
            summary = "removed from custom rules"
        else:
            rules.append(self._rule(action, domain))
            summary = f"{domain} added ({'allow' if action == 'allow' else 'deny'} list)"
        self._set_rules(rules)
        return summary

    def blocklist_urls(self) -> List[str]:
        """Addresses of the blocklists AdGuard uses."""
        filters = self._get("/control/filtering/status").get("filters") or []
        return [f["url"] for f in filters if f.get("enabled")]

    def apply_checked(self, action: str, domains: List[str]) -> List[str]:
        """Allow or block several domains with one write, so AdGuard reloads its filters once."""
        rules = self._user_rules()
        for domain in domains:
            rules = [kept for kept in (self._without(x, domain) for x in rules) if kept is not None]
        if action == "remove":
            self._set_rules(rules)
            return [f"{self.name}: {domain} removed from custom rules" for domain in domains]
        self._set_rules(rules + [self._rule(action, domain) for domain in domains])
        word = "allow" if action == "allow" else "deny"
        return [f"{self.name}: {domain} added ({word} list)" for domain in domains]


def make_targets(settings: Dict[str, str]) -> Tuple[PiHole, AdGuard]:
    """Clients for both servers from load_settings()."""
    return (
        PiHole(settings["PIHOLE_URL"], settings["PIHOLE_PASSWORD"], settings["CA_CERT"]),
        AdGuard(
            settings["ADGUARD_URL"], settings["ADGUARD_USER"], settings["ADGUARD_PASSWORD"], settings["CA_CERT"]
        ),
    )


# --------------------------------------------------------------------------- #
# Review: entries a person still has to check
# --------------------------------------------------------------------------- #
def review_items(pihole, adguard) -> dict:
    """Marked entries with how each server treats them. The marks are kept in Pi-hole."""
    marks = pihole.read_marks()
    found, errors = {}, []
    for t in (pihole, adguard):
        try:
            found[t.name] = t.read_lists()
        except Exception as exc:
            errors.append(f"{t.name}: FAILED - {exc}")
    for mark in marks:
        mark["states"] = {
            name: _state(found[name], mark["list"], mark["domain"]) if name in found else "?"
            for name in (pihole.name, adguard.name)
        }
    return {"items": marks, "errors": errors}


def decide_reviews(pihole, adguard, action: str, domains: List[str]) -> List[str]:
    """Allow or block marked entries on both servers and clear their marks.

    AdGuard goes first: if it fails, Pi-hole is left alone, so the marks stay and nothing is half done.
    """
    marked = {m["domain"] for m in pihole.read_marks()}
    chosen = [d for d in dict.fromkeys(domains) if d in marked and _DOMAIN.fullmatch(d)]
    if not chosen:
        raise ValueError("None of those are waiting for review. Reload the list.")
    try:
        lines = adguard.apply_checked(action, chosen)
    except Exception as exc:
        raise RuntimeError(f"{adguard.name} failed, so nothing was changed: {exc}") from exc
    lines += pihole.apply_checked(action, chosen)
    if action == "block":
        entries = pihole.read_lists()
        lines += [f"{pihole.name}: WARNING - {w}" for w in (leftover_warning(entries, action, d) for d in chosen) if w]
    return lines


# --------------------------------------------------------------------------- #
# Cleanup: entries that change nothing
# --------------------------------------------------------------------------- #
def cname_chain(name: str, server: str) -> Optional[List[str]]:
    """The alias names a DNS server answers with, or None if it did not answer."""
    ident = random.randrange(65536)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    packet = struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        try:
            s.sendto(packet, (server, 53))
            reply = s.recv(4096)
        except OSError:
            return None

    def read(pos, hops=0):  # (name at pos, position after it); names may point back into the message
        parts = []
        while reply[pos]:
            if reply[pos] >= 0xC0:
                if hops > 20:
                    raise ValueError("looping name")
                target = struct.unpack(">H", reply[pos : pos + 2])[0] & 0x3FFF
                return ".".join(parts + [read(target, hops + 1)[0]]), pos + 2
            parts.append(reply[pos + 1 : pos + 1 + reply[pos]].decode("ascii", "replace"))
            pos += reply[pos] + 1
        return ".".join(parts), pos + 1

    try:
        got, flags, questions, answers = struct.unpack(">4H", reply[:8])
        if got != ident or flags & 0xF not in (0, 3):  # 3: no such name, which is a real answer
            return None
        pos, chain = 12, []
        for _ in range(questions):
            pos = read(pos)[1] + 4
        for _ in range(answers):
            pos = read(pos)[1]
            kind, _, _, size = struct.unpack(">2HIH", reply[pos : pos + 10])
            pos += 10
            if kind == 5:
                chain.append(read(pos)[0].lower())
            pos += size
        return chain
    except (IndexError, ValueError, struct.error):
        return None


def download_lines(url: str):
    """Lines of a blocklist. Only web addresses can be read from here."""
    if not url.startswith(("https://", "http://")):
        raise ValueError(f"cannot read the list at {url}")
    with requests.get(url, stream=True, timeout=120) as r:
        r.raise_for_status()
        r.encoding = r.encoding or "utf-8"
        yield from r.iter_lines(chunk_size=65536, decode_unicode=True)


_SUFFIX_RULE = re.compile(r"\|\|([^\^$/*|]+)\^(?:\$[a-z,=~_-]*)?")


def _parents(name: str) -> List[str]:
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def _read_blocklist(lines, names: Set[str], roots: Set[str]):
    """(names blocked with their subdomains, names blocked alone, roots with something blocked under them)."""
    covers: Dict[str, List[str]] = {}
    for name in names:
        for parent in _parents(name):
            covers.setdefault(parent, []).append(name)
    whole: Set[str] = set()
    alone: Set[str] = set()
    under: Set[str] = set()
    for line in lines:
        line = line.strip().lower()
        if not line or line[0] in "!#@/":
            continue
        rule = _SUFFIX_RULE.fullmatch(line)
        if rule:
            value = rule.group(1)
        else:
            parts = line.split()
            value = parts[1] if len(parts) > 1 and parts[0] in _BLOCK_IPS else parts[0]
        if value in covers:
            if rule:
                whole.update(covers[value])
            elif value in names:
                alone.add(value)
        for parent in _parents(value)[1:]:
            if parent in roots:
                under.add(parent)
    return whole, alone, under


def find_redundant(pihole, adguard, resolve, fetch=download_lines, seen=None) -> dict:
    """Entries that can be removed from both servers without changing what is blocked.

    resolve(name) gives the alias names of a name, or None. fetch(url) gives a blocklist's lines.
    Anything that cannot be checked is kept. Grouped and pattern rules are never offered.
    """
    entries = [t.read_lists() for t in (pihole, adguard)]
    urls = [t.blocklist_urls() for t in (pihole, adguard)]
    both: Entries = {**entries[1], **entries[0]}
    allowed = sorted({e.domain for e in both if e.action == "allow" and e.scope != "pattern"})
    denied = sorted({e.domain for e in both if e.action == "deny" and e.scope != "pattern"})
    if seen is None:
        now = datetime.now().timestamp()
        logs, errors = _read_logs([pihole, adguard], now - 86400, now + 60)
        seen = {q["name"] for rows in logs.values() for q in rows}
    else:
        errors = []

    # Each allowed domain: itself, names seen under it, and the aliases they point to.
    related: Dict[str, Optional[Set[str]]] = {}
    for domain in allowed:
        names = {domain} | {n for n in seen if n.endswith("." + domain)}
        related[domain] = set(names)
        for name in sorted(names)[:40]:
            chain = resolve(name)
            if chain is None:
                related[domain] = None  # could not check, so it stays
                break
            related[domain].update(chain)

    wanted = set(denied).union(*(n for n in related.values() if n))
    results = {url: _read_blocklist(fetch(url), wanted, set(allowed)) for url in sorted(set(urls[0] + urls[1]))}
    blocked = {n for whole, alone, _ in results.values() for n in whole | alone}
    beneath = {n for _, _, under in results.values() for n in under}

    allow_rows = []
    for domain in allowed:
        names = related[domain]
        if names is None or domain in denied or domain in beneath or names & blocked:
            continue
        if any(e.action == "deny" and _matches(e, n) for found in entries for e in found for n in names):
            continue
        allow_rows.append({"list": "allow", "domain": domain, "why": "no blocklist or deny rule blocks it"})

    deny_rows = []
    for domain in denied:
        if domain in allowed:
            continue
        exact = all(e.scope == "exact" for e in both if e.action == "deny" and e.domain == domain)
        covered = all(
            any(domain in results[url][0] or (exact and domain in results[url][1]) for url in mine) for mine in urls
        )
        if covered:
            deny_rows.append({"list": "deny", "domain": domain, "why": "blocklists on both servers block it already"})
    return {
        "items": allow_rows + deny_rows,
        "checked": {"allow": len(allowed), "deny": len(denied), "lists": len(results)},
        "errors": errors,
    }


def remove_checked(pihole, adguard, domains: List[str]) -> List[str]:
    """Remove domains from both servers. AdGuard goes first, so a failure there changes nothing."""
    try:
        lines = adguard.apply_checked("remove", domains)
    except Exception as exc:
        raise RuntimeError(f"{adguard.name} failed, so nothing was changed: {exc}") from exc
    return lines + pihole.apply_checked("remove", domains)


# --------------------------------------------------------------------------- #
# Query logs: who is asking, and what was blocked for one device
# --------------------------------------------------------------------------- #
def _read_logs(targets, since: float, until: float, client: str = ""):
    """({server: lookups}, [errors]). One server failing does not hide the other."""
    logs, errors = {}, []
    for t in targets:
        try:
            logs[t.name] = t.queries(since, until, client)
        except Exception as exc:
            errors.append(f"{t.name}: FAILED - {exc}")
    return logs, errors


def recent_clients(targets, since: float, until: float):
    """([{ip, name, queries}], errors) for devices seen in the window, busiest first."""
    logs, errors = _read_logs(targets, since, until)
    found: Dict[str, dict] = {}
    for rows in logs.values():
        for q in rows:
            if not _is_ip(q["client"]):
                continue
            item = found.setdefault(q["client"], {"ip": q["client"], "name": "", "queries": 0})
            item["queries"] += 1
            item["name"] = item["name"] or q["client_name"]
    return sorted(found.values(), key=lambda c: -c["queries"]), errors


def blocked_lookups(targets, client: str, since: float, until: float) -> dict:
    """What was blocked for one device in the window, from both servers together."""
    logs, errors = _read_logs(targets, since, until, client)
    names: Dict[str, dict] = {}
    for server, rows in logs.items():
        for q in rows:
            if not q["blocked"] or q["name"] in IGNORED_LOOKUPS:
                continue
            item = names.setdefault(q["name"], {"domain": q["name"], "servers": {}, "reasons": []})
            item["servers"][server] = item["servers"].get(server, 0) + 1
            if q["reason"] not in item["reasons"]:
                item["reasons"].append(q["reason"])
    return {
        "rows": sorted(names.values(), key=lambda r: (-sum(r["servers"].values()), r["domain"])),
        "queries": {server: len(rows) for server, rows in logs.items()},
        "errors": errors,
    }


# --------------------------------------------------------------------------- #
# Allow / deny lists: view both servers and sync them
# --------------------------------------------------------------------------- #
def preview(action: str, domain: str) -> str:
    """One sentence saying what Apply will do."""
    if action == "remove":
        return f"Removes {domain} from both lists on the ticked servers."
    verb = "Deny" if action == "block" else "Allow"
    return f"{verb} {domain} and its subdomains (regex), on the ticked servers."


def list_rows(found: Dict[str, Optional[Entries]], action: str, names: List[str]) -> List[tuple]:
    """Rows of (domain, state per server). '?' means that server was not read.

    Grouped rules are split into the domains they list. Rules that cannot be
    listed that way get one row with a description.
    """
    domains: Set[str] = set()
    texts: Set[str] = set()
    for entries in found.values():
        for e in entries or {}:
            if e.action != action:
                continue
            if e.scope != "pattern":
                domains.add(e.domain)
                continue
            listed = _pattern_names(e.domain)
            if listed:
                domains.update(listed)
            else:
                texts.add(_describe(e.domain))

    rows = [
        (domain, *("?" if found.get(n) is None else _state(found[n], action, domain) for n in names))
        for domain in sorted(domains)
    ]
    for text in sorted(texts):
        cells = []
        for name in names:
            entries = found.get(name)
            if entries is None:
                cells.append("?")
                continue
            states = [
                s for e, s in entries.items()
                if e.action == action and e.scope == "pattern" and _describe(e.domain) == text
            ]
            cells.append("yes" if "on" in states else states[0] if states else "-")
        rows.append((text, *cells))
    return rows


def plan_sync(first, a: Entries, second, b: Entries):
    """Work out what each server lacks. Returns ([(target, Entry)], [skip reasons])."""
    actions: Dict[str, Set[str]] = {}
    for e in list(a) + list(b):
        if e.scope != "pattern":
            actions.setdefault(e.domain, set()).add(e.action)
    conflicts = {domain for domain, found in actions.items() if len(found) > 1}

    adds = []
    skipped = [f"{d}: both allowed and denied, decide it in the Add tab" for d in sorted(conflicts)]
    for source, mine, target, theirs in ((first, a, second, b), (second, b, first, a)):
        patterns = 0
        for e in sorted(mine):
            if e.scope == "pattern":
                patterns += 1
                continue
            if e.domain in conflicts:
                continue
            if mine[e] != "on":
                skipped.append(f"{e.domain}: {mine[e]} on {source.name}, not synced")
                continue
            state = _state(theirs, e.action, e.domain)
            if e in theirs or state == "yes" or (state == "exact only" and e.scope == "exact"):
                continue  # the other server already has it, maybe through a group rule
            opposite = "allow" if e.action == "deny" else "deny"
            if _listed(theirs, opposite, e.domain) or (e.action == "deny" and _listed(mine, "allow", e.domain)):
                skipped.append(f"{e.domain}: allowed by one rule and denied by another, decide it in the Add tab")
                continue
            adds.append((target, e))
            if e.scope == "exact" and _state(mine, e.action, e.domain) != "yes":
                adds.append((source, e))  # give the source the same regex, so both match
        if patterns:
            skipped.append(f"{patterns} pattern rule(s) on {source.name} are not copied")
    unique = {}
    for target, e in adds:
        unique.setdefault((target.name, e.action, e.domain), (target, e))
    return list(unique.values()), list(dict.fromkeys(skipped))


def check_sync(first, second):
    """Read-only. Raises if either server cannot be read."""
    found = []
    for t in (first, second):
        try:
            found.append(t.read_lists())
        except Exception as exc:
            raise RuntimeError(f"could not read {t.name}: {exc}") from exc
    return plan_sync(first, found[0], second, found[1])


def apply_sync(first, second, confirmed) -> List[str]:
    """Add the confirmed entries that are still missing after a fresh read."""
    adds, _ = check_sync(first, second)
    approved = {(t.name, e.action, e.domain) for t, e in confirmed}
    lines = []
    for target in (first, second):
        entries = [e for t, e in adds if t is target and (t.name, e.action, e.domain) in approved]
        if not entries:
            continue
        try:
            lines += target.add_entries(entries)
        except Exception as exc:
            lines.append(f"{target.name}: FAILED - {exc}")
    return lines or ["Nothing left to add."]


# --------------------------------------------------------------------------- #
# History: what this app added or removed
# --------------------------------------------------------------------------- #
def snapshot_lists(target) -> Set[Tuple[str, str]]:
    """(list, domain) pairs now on a server's allow and deny lists."""
    found = set()
    for e in target.read_lists():
        if e.scope == "pattern":
            label = ", ".join(_pattern_names(e.domain) or []) or _describe(e.domain)
        else:
            label = e.domain + (" (this name only)" if e.scope == "exact" else "")
        found.add((e.action, label))
    return found


def snapshot_local(target) -> Set[Tuple[str, str]]:
    records, _ = target.read_local()
    return {("local DNS", f"{name} -> {answer}") for name, answers in records.items() for answer in answers}


def track(targets, source: str, job, history: Path, warn, snapshot=snapshot_lists):
    """Run job, then save what actually changed on each server, even if job fails."""
    before = {}
    for t in targets:
        try:
            before[t.name] = snapshot(t)
        except Exception as exc:
            warn(f"{t.name}: history will not be recorded - {exc}")
    try:
        job()
    finally:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        changes = []
        for t in targets:
            if t.name not in before:
                continue
            try:
                after = snapshot(t)
            except Exception as exc:
                warn(f"{t.name}: could not record history - {exc}")
                continue
            for change, items in (("removed", before[t.name] - after), ("added", after - before[t.name])):
                changes += [
                    {"time": now, "change": change, "list": where, "domain": domain, "server": t.name, "by": source}
                    for where, domain in sorted(items)
                ]
        if changes:
            try:
                with open(history, "a", encoding="utf-8") as f:
                    f.writelines(json.dumps(c) + "\n" for c in changes)
            except OSError as exc:
                warn(f"Could not save history: {exc}")


def read_history(path: Path) -> List[dict]:
    """Saved changes, newest first. Damaged lines are ignored."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    changes = []
    for line in reversed(lines):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            changes.append(item)
    return changes


# --------------------------------------------------------------------------- #
# Local DNS records: compare and fill gaps
# --------------------------------------------------------------------------- #
def record_status(name: str, ip: str, records: Records, notes: Notes) -> str:
    """'ok', 'missing', 'different' (other address) or 'review' (see the note)."""
    if name in notes:
        return "review"
    answers = records.get(name)
    if not answers:
        return "missing"
    return "ok" if {a for a in answers if ":" not in a} == {ip} else "different"


def check_local(targets, required: Dict[str, str]):
    """Read-only. Returns (report lines, [(target, name, ip)] that are missing)."""
    lines: List[str] = []
    missing = []
    found = []
    for t in targets:
        try:
            records, notes = t.read_local()
        except Exception as e:  # report it and carry on with the other server
            lines.append(f"{t.name}: FAILED - {e}")
            continue
        found.append((t.name, records))
        lines.append(f"{t.name}: {len(records)} local name(s)")
        for name in sorted(records):
            lines.append(f"  {name} -> {', '.join(sorted(records[name]))}")
        if required:
            lines.append(f"{t.name}: required names")
        for name, ip in required.items():
            status = record_status(name, ip, records, notes)
            note = f" - {notes[name]}" if name in notes else ""
            lines.append(f"  [{status}] {name} -> {ip}{note}")
            if status == "missing":
                missing.append((t, name, ip))
    if len(found) == 2:
        (name_a, a), (name_b, b) = found
        differ = [n for n in sorted(set(a) | set(b)) if a.get(n) != b.get(n)]
        lines.append(f"Differences between {name_a} and {name_b}: {len(differ) or 'none'}")
        for n in differ:
            left = ", ".join(sorted(a.get(n, []))) or "(none)"
            right = ", ".join(sorted(b.get(n, []))) or "(none)"
            lines.append(f"  {n}: {name_a} {left} | {name_b} {right}")
    return lines, missing


def add_records(missing) -> List[str]:
    """Add the given records, re-checking each one first. Never changes or removes."""
    lines = []
    for t, name, ip in missing:
        try:
            records, notes = t.read_local()
            if record_status(name, ip, records, notes) != "missing":
                lines.append(f"{t.name}: skipped {name}, it is no longer missing")
                continue
            t.add_local_record(name, ip)
            lines.append(f"{t.name}: added {name} -> {ip}")
        except Exception as e:
            lines.append(f"{t.name}: FAILED to add {name} - {e}")
    return lines
