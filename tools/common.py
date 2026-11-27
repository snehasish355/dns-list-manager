"""Shared setup for the backup and restore scripts."""
import json
import os
import sys
from datetime import datetime
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from core import load_settings, make_targets  # noqa: E402

# Where .env, history and backups live: the project folder, or /data in the container.
DATA = Path(os.environ.get("DNS_DATA") or PROJECT)
HISTORY = DATA / "history.jsonl"


def connect():
    """Pi-hole and AdGuard clients, using the same settings as the apps."""
    settings = load_settings(DATA)
    missing = [k for k in ("PIHOLE_PASSWORD", "ADGUARD_USER", "ADGUARD_PASSWORD") if not settings[k]]
    if missing:
        raise SystemExit(f"{DATA / '.env'} is missing: {', '.join(missing)}")
    return make_targets(settings)


def read_raw(ph, ag):
    """Both lists exactly as the servers return them."""
    ph._login()
    try:
        domains = ph._domains()
    finally:
        ph._logout()
    return domains, ag._user_rules()


def save_backup(domains, rules) -> Path:
    folder = DATA / "backups" / datetime.now().strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "pihole_domains.json").write_text(json.dumps(domains, indent=2), encoding="utf-8")
    (folder / "adguard_user_rules.json").write_text(json.dumps(rules, indent=2), encoding="utf-8")
    return folder


def load_backup(folder):
    """A backup folder, given as a path or as a path inside the data folder."""
    path = Path(folder)
    if not path.exists():
        path = DATA / folder
    path = path.resolve()
    domains = json.loads((path / "pihole_domains.json").read_text(encoding="utf-8"))
    rules = json.loads((path / "adguard_user_rules.json").read_text(encoding="utf-8"))
    return path, domains, rules
