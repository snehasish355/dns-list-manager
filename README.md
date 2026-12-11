# DNS list manager

Manage **Pi-hole** (v6) and **AdGuard Home** together: allow or deny a website on
both, compare and sync their lists, keep local DNS names in step, and update both
Raspberry Pis on a weekly schedule.

| Part | Where it runs | Start here |
|------|---------------|------------|
| Desktop app | Windows PC | [Desktop app](#desktop-app) |
| Web app | TrueNAS or any Docker host | [deploy/DEPLOY-TRUENAS.md](deploy/DEPLOY-TRUENAS.md) |
| Backup and restore scripts | PC or web app shell | [Backup and restore](#backup-and-restore) |
| Weekly updates | On each Pi (cron) | [pi-maintenance/README.md](pi-maintenance/README.md) |

Default addresses: Pi-hole `http://pi.hole`, AdGuard `http://adguard.local:3000`. Set `PIHOLE_URL` and
`ADGUARD_URL` in `.env` if yours differ.

## Desktop app

Double-click `run.bat`. It creates `.venv` if needed, installs the requirements,
creates `.env` from `.env.example` if there is none, and opens the window.

Manual start (Python 3.9+ with Tkinter):

```
pip install -r requirements.txt
python app.py
```

## Settings

Put them in `.env` in the project folder (the data folder for the web app), then
restart the desktop app. The web app picks up changes without a restart.

| Key | Needed for | Meaning |
|-----|------------|---------|
| `PIHOLE_PASSWORD` | all | Pi-hole web password |
| `ADGUARD_USER` | all | AdGuard web user |
| `ADGUARD_PASSWORD` | all | AdGuard web password |
| `APP_PASSWORD` | web app | Its own login password, 8 characters or more |
| `PIHOLE_URL`, `ADGUARD_URL` | optional | Only if the addresses differ from the defaults |
| `LOCAL_RECORDS` | optional | Local names both servers must hold: `name=address`, comma separated |
| `CA_CERT` | HTTPS with your own CA | The CA certificate file, relative to the settings folder |
| `TLS_CERT`, `TLS_KEY` | web app over HTTPS | Its own certificate and private key files |

Format: `KEY=value`, one per line. Other keys are ignored.

For addresses and the AdGuard user, the first of these wins: `.env`, an
environment variable, `config.json` (what the desktop window last used), the
default. Passwords come from `.env`, the environment or the password box, and are
never written to disk by the apps.

### HTTPS

If your servers use `https://` with a certificate from your own certificate
authority, the apps report `CERTIFICATE_VERIFY_FAILED` even when your browser
accepts it, because Python keeps its own list of trusted authorities. Copy the CA
certificate (the public `.crt` or `.pem`, never a key) into the project or data
folder and set `CA_CERT=home-ca.crt`. Use an address that the server certificate
lists.

## What you can do

Both apps have the same tabs and buttons. In the web app, the first tab is a
**Dashboard**: a pie chart for each server showing requests received and blocked,
with the add or block form below. The period is the last 24 hours for Pi-hole,
and the statistics period set in AdGuard Home.

| Tab or button | What it does |
|---------------|--------------|
| Dashboard (web), Add to allow / deny (desktop) | Add a website to one list on both servers, or remove it from both |
| Allowed, Denied | Every entry on those lists, with a column per server |
| History | What was added or removed here, when, on which server and by what |
| Review (web) | Tick one, several or all marked entries and allow or deny them on both servers |
| Troubleshoot (web) | Pick a device, Start, use the app, Stop: see what was blocked for it and allow or keep each |
| Sync Pi-hole and AdGuard | Add to each server what only the other has, after you confirm |
| Check local DNS | Read only: compare local names and check the required ones |
| Add missing local DNS | Add required names that are missing, after you confirm |

### Adding a website

Entries are always **regex rules covering the domain and its subdomains**.

| Choice | Pi-hole | AdGuard |
|--------|---------|---------|
| Deny | deny, regex `(\.\|^)example\.com$` | `/(\.\|^)example\.com$/` |
| Allow | allow, regex `(\.\|^)example\.com$` | `@@/(\.\|^)example\.com$/$important` |
| Remove | Deletes the domain from both lists | Deletes its custom rules |

- Type a domain or paste a URL. `*.example.com`, `\|\|example.com^`,
  `\|example.com^`, `0.0.0.0 example.com` and the Pi-hole wildcard regex also work.
- A leading `www.` is dropped from a domain or URL.
- A bare word such as `facebook` is rejected: give a full domain.
- Choosing Deny or Allow removes the opposite entry for that domain.
- The log warns you if a grouped rule still overrides a Deny or Remove. Edit such
  rules on the server's own web page.

### Entries to check

An entry whose Pi-hole comment starts with `review:` is highlighted in the web app's **Allowed** or
**Denied** tab, until a person has checked it. Apply (web and desktop) adds the mark when a domain changes sides:

- **Allow** a domain that was on your deny list or on a subscribed Pi-hole blocklist.
- **Deny** a domain that was on your allow list.

In the web app you can also tick **It was blocked** when allowing, which marks the entry in any case.

The web app's **Review** tab lists every marked entry: tick them, then **Allow selected** or
**Deny selected** or **Remove selected**. Each settles the entry on both servers and removes the mark.

On the **Allowed** and **Denied** tabs you can tick rows and **Remove selected from both**. **Find not
needed** tags the entries that change nothing. It tags an allowed name only if no blocklist on either server blocks it, anything under it or
the names it is an alias for, and no deny rule matches it. It offers a denied name only if blocklists on
both servers already cover it with its subdomains. Grouped and pattern rules are never tagged.

Choose the same action again to keep the entry (the mark goes away), or **Remove from lists**. **Remove**
followed by **Deny** does not count as a change of side. Marks are kept in Pi-hole only, so nothing is marked
when Pi-hole is not ticked. A name blocked only through its alias (CNAME) is not detected.

### Reading the tables

Only your own entries are shown: Pi-hole's domain list and AdGuard's custom
rules. Subscribed blocklists, blocked services and per-client settings are not.

Grouped rules are split into the domains they list. Rules that cannot be listed
are described in words, such as "any name containing example".

| Cell | Meaning |
|------|---------|
| `yes` | Name and subdomains |
| `exact only` | That name only |
| `-` | Not on this list |
| `disabled`, `other group` | Present in Pi-hole but inactive, or outside the default group |
| `?` | Server not read |

### Sync

- Shows the plan first. It **only adds**, never removes or changes entries.
- Something deleted on one server comes back on the next sync. Use **Remove from
  lists** to delete it from both.
- Skips domains that are both allowed and denied, inactive entries and grouped or
  pattern rules. It does not re-add what the other server already covers.
- Copies are written as regex. When it copies an exact entry, it also adds the
  regex on the source server.

### Local DNS

Required names come from the `LOCAL_RECORDS` setting, for example
`LOCAL_RECORDS=mynas=192.0.2.10,mynas.local=192.0.2.10`. Without it, the check
only lists and compares the local names. It covers Pi-hole `dns.hosts` and
AdGuard DNS rewrites.

Status is `ok`, `missing`, `different` (another address) or `review` (disabled
rewrite or custom rule). Only `missing` names are added; nothing is changed or
removed. CNAME records are not compared. Adding a record may make Pi-hole reload
its DNS resolver.

### History

Saved in `history.jsonl` in the project or data folder, by comparing each server
before and after a change. Changes made on the Pi-hole or AdGuard web pages are
not listed. The desktop and web apps keep separate histories.

## Backup and restore

From the project folder (in the web app's shell, use `python` instead):

```
.venv\Scripts\python.exe tools\backup.py
.venv\Scripts\python.exe tools\restore.py backups\<date-time>
.venv\Scripts\python.exe tools\restore.py backups\<date-time> --apply
```

`backup.py` saves both allow and deny lists to `backups\<date-time>`. `restore.py`
previews, and with `--apply` makes both lists match that backup. It does not cover
local DNS records, blocklists or other server settings.

## Tests

All tests use fake servers or stand-in commands and do not touch your network.

```
python tests/test_core.py
python tests/test_web.py
python tests/test_tools.py
bash pi-maintenance/test.sh
```

The last one needs Bash (Git Bash on Windows).

## Security

- `.env` holds passwords in plain text. Do not share or commit it. `.gitignore`
  and `.dockerignore` keep it out of Git and the Docker image.
- The default addresses use HTTP, so logins cross your network unencrypted. Use
  [HTTPS](#https) if your servers offer it.
- Anyone with the web app's password can change your DNS lists. Do not expose it
  to the internet.

## Limits

- Needs Pi-hole v6. Pi-hole v5 is not supported.
- A browser or device using its own secure DNS (DoH) bypasses both servers.
- An allow rule overrides blocklists, so keep allow rules narrow. "Any name
  containing ..." rules also match unrelated and malicious domains.

## Files

| Path | Contents |
|------|----------|
| `core.py` | All server logic, shared by everything else |
| `app.py`, `run.bat` | Desktop app and its starter |
| `web.py`, `static/` | Web app |
| `tools/` | Backup and restore scripts |
| `Dockerfile`, `.dockerignore`, `deploy/` | Container build and TrueNAS install |
| `pi-maintenance/` | Weekly update script, installer and test |
| `tests/` | Offline tests |
| `backups/`, `history.jsonl`, `config.json` | Created at run time |
