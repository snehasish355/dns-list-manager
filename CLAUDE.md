# DNS list manager

Manages the allow and deny lists and local DNS names of **Pi-hole (v6)** and **AdGuard Home** together, with a
desktop app, a web app and scripts. See [README.md](README.md) for behaviour and settings.

## Layout

| Path | Contents |
|---|---|
| `core.py` | All server logic. Put behaviour here, not in the apps |
| `app.py`, `run.bat` | Tkinter desktop app |
| `web.py`, `static/` | Web app (standard library server, no framework) |
| `tools/` | Backup and restore |
| `deploy/`, `Dockerfile` | Container image and TrueNAS install |
| `pi-maintenance/` | Weekly update scripts for the two Raspberry Pis |
| `tests/` | Offline tests against fake servers |
| `.claude/skills/dns-list-review/` | How to review and change the lists |

## Commands

On Windows use `.venv\Scripts\python.exe`.

```
python tests/test_core.py
python tests/test_web.py
python tests/test_tools.py
bash pi-maintenance/test.sh
python web.py                      # uses .env; talks to the real servers
python tools/backup.py             # read only
python tools/restore.py backups/<date-time> [--apply]
```

`test_web.py` sometimes fails on Windows with "connection aborted" at the oversized-request check. Run it
again; any other failure is real.

## The repository is public

- Never commit `.env`, `config.json`, `backups/`, `history.jsonl`, certificates, keys, image `.tar` files or
  `*.local.*` files.
- No real IP addresses, host names, user names, NAS paths or domains from the user's lists in tracked files.
  Use `192.0.2.x` and `example.com`.
- Real values go in `.env`. Real deployment files are the ignored `deploy/*.local.*` copies. Do not paste them
  into the tracked `deploy/truenas-app.yaml`.
- Before a push, search the staged files for private values. Commit with the GitHub `noreply` address.
- Commit and push only when asked.

## Changing the DNS servers

- For any analysis or change of allow or deny entries, use the **dns-list-review** skill.
- Reading is fine. Before writing: back up, preview, and get approval, unless the request names exactly what to
  change.
- Entries are regex rules for a domain and its subdomains. Never add substring or "any ending" rules.
- Never print passwords or private keys. Never turn off certificate verification; use `CA_CERT`.

## Code conventions

- Python 3.9+ with `requests` as the only dependency.
- The web page must work under its Content Security Policy: no external files, inline scripts or inline styles.
- Add or update a test in `tests/` with each behaviour change.
- Match the existing style: short docstrings, plain wording, 120-character lines.

## Releasing the web app

1. Build with the next version: `docker build --platform linux/amd64 -t dns-list-manager:<n> .`
2. `docker save` it, copy it to the NAS, `docker load` it, and change the image tag in the app's YAML.
3. Static files are inside the image, so page changes also need a new version.
