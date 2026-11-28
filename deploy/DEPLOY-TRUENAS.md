# DNS list manager on TrueNAS 25.10: step by step

Build a Docker image on the PC, load it on the NAS, then install it with YAML.
Result: `http://<nas-ip>:9081`.

The paths below use a pool named `tank` and a share written as `<share>`. Use your own names, addresses
and time zone.

First build the image on the PC (Docker Desktop running), in the project folder:

```
docker build --platform linux/amd64 -t dns-list-manager:1.2 .
docker save dns-list-manager:1.2 -o dns-list-manager-1.2.tar
```

## 1. Make the data folder

The folder is `/mnt/tank/apps/dns-list-manager/data`. If it does not exist yet: **Datasets** >
select `tank/apps` > **Add Dataset** > name `dns-list-manager` > Save. Select it >
**Add Dataset** > name `data` > Save.

Select `tank/apps/dns-list-manager/data` > **Permissions** > **Edit**. Leave owner and group as
`root` and keep only these entries:

| Who | Permission |
|---|---|
| User `apps` | Modify (flags: File Inherit, Directory Inherit) |
| `owner@` | Full Control |
| `group@` | Modify |
| Group `builtin_administrators` | Full Control |

Remove `builtin_users` and any repeated entries. Tick *Apply permissions recursively* >
**Save Access Control List**.

Do not share this folder over SMB or NFS. It will hold your DNS passwords.

## 2. Copy the image to the NAS

In Windows Explorer open `\\<nas>\<share>\dns-list-manager` and drag in:

```
dns-list-manager-1.2.tar
deploy\truenas-app.yaml
```

## 3. Load the image

**System > Shell** on the NAS:

```
sha256sum /mnt/tank/<share>/dns-list-manager/dns-list-manager-1.2.tar
sudo docker load -i /mnt/tank/<share>/dns-list-manager/dns-list-manager-1.2.tar
sudo docker images | grep dns-list
```

The first command must print the same value as `certutil -hashfile dns-list-manager-1.2.tar SHA256`
on the PC. A different value means the copy is incomplete. The last command must show `dns-list-manager   1.2`.

## 4. Create the logins file

```
sudo nano /mnt/tank/apps/dns-list-manager/data/.env
```

Type these lines and fill in your values. Save with Ctrl+O, Enter, then Ctrl+X.

```
APP_PASSWORD=
PIHOLE_PASSWORD=
ADGUARD_USER=
ADGUARD_PASSWORD=
PIHOLE_URL=
ADGUARD_URL=
LOCAL_RECORDS=
CA_CERT=
```

- `APP_PASSWORD` is **new**: the password for this web page, 8 characters or more. Do not reuse the
  Pi password.
- `PIHOLE_PASSWORD`, `ADGUARD_USER` and `ADGUARD_PASSWORD` are the Pi-hole and AdGuard **web** logins, as in the PC's `.env`.
- The `SSH_...` lines on the PC are not needed here.
- `PIHOLE_URL` and `ADGUARD_URL` are the addresses of your two servers, such as `http://192.0.2.2`.
- `LOCAL_RECORDS` (`name=address,...`) lists names the local DNS check requires. It may stay empty.
- `CA_CERT` is only for `https://` addresses with your own certificate authority. Copy the public CA
  certificate into this data folder and give its file name, such as `home-ca.crt`. Never copy a key.
- No quotes or spaces around `=`.

The file takes the folder's permissions from step 1, so do not run `chown` or `chmod` on it.

## 5. Install the app

**Apps > Discover Apps > Custom App** (top right) > **Install via YAML**.

- Name: `dns-list-manager`
- Paste this (same as [`truenas-app.yaml`](truenas-app.yaml)), then **Save**:

```yaml
x-portals:
  - name: Web UI
    scheme: http
    host: 0.0.0.0
    port: 9081
    path: /
services:
  dns-list-manager:
    image: dns-list-manager:1.2
    pull_policy: never
    restart: unless-stopped
    user: "568:568"
    ports:
      - "9081:8000"
    environment:
      TZ: Etc/UTC
    volumes:
      - /mnt/tank/apps/dns-list-manager/data:/data
    healthcheck:
      test: ["CMD", "python", "/srv/web.py", "--health"]
      interval: 30s
      timeout: 6s
      retries: 3
      start_period: 10s
```

Wait until the app shows **Running**.

## 6. Check it works

1. Open `http://<nas-ip>:9081` (or the app's **Web UI** button) and log in with `APP_PASSWORD`.
2. Open **Allowed** and **Denied**. Both server columns should fill in.
3. Click **Check local DNS**. It should end with no differences.

None of these change anything. After they work, you can delete the `.tar` from the share.

## HTTPS (optional)

The app can serve HTTPS itself. You need a certificate that lists the address you open (the NAS name or IP),
and its private key. This needs image version `1.1` or newer.

1. Put both files in the data folder, for example `web.crt` and `web.key`. Do not share the key.
2. Add to the `.env` in that folder:

   ```
   TLS_CERT=web.crt
   TLS_KEY=web.key
   ```

3. **Apps > dns-list-manager > Edit**: under `x-portals` change `scheme: http` to `scheme: https`, then Save.
4. Open `https://<nas-ip>:9081`. A certificate from your own authority is trusted only on devices where that
   authority is installed.

From version `1.2`, an `http://` address on that port is redirected to `https://`, so old bookmarks and
a **Web UI** button that still says `http` keep working. Nothing else is served over plain HTTP. In
`1.1`, `http://` does not answer at all.

## Safety

- Anyone with the app password can change your DNS lists.
- Without [HTTPS](#https-optional) the page uses plain HTTP on your network.
- Do **not** forward port 9081 to the internet. Away from home, use Tailscale.

## Update to a new version

On the PC (Docker Desktop running), in the project folder, with the next number:

```
docker build --platform linux/amd64 -t dns-list-manager:1.3 .
docker save dns-list-manager:1.3 -o dns-list-manager-1.3.tar
```

Repeat steps 2 and 3 with the new file, then **Apps > dns-list-manager > Edit**, change the image to
`dns-list-manager:1.3` and Save. Your data stays. To go back, put `1.2` in again.

## Backup, clean list and restore

**Apps > dns-list-manager** > shell icon > `/bin/sh`:

```
python tools/backup.py
python tools/restore.py backups/<date-time>            # preview
python tools/restore.py backups/<date-time> --apply    # changes both servers
```

Files land in the data folder under `backups`. To restore a backup made on the PC, copy its folder
there first.

The web app keeps its own history in the data folder, separate from the PC's.

## If something is wrong

| You see | Cause and fix |
|---|---|
| Log says `CANNOT USE THE DATA FOLDER` | User `apps` (568) cannot write to the folder or read `.env`. Redo step 1, with *Apply permissions recursively* ticked. |
| Log says `Set APP_PASSWORD` | `.env` is missing, or the password is under 8 characters. Fix it and restart the app. |
| `FAILED` login for Pi-hole or AdGuard | Wrong value in `.env`. Edit it; no restart needed. |
| Connection errors to a server | Check `PIHOLE_URL` and `ADGUARD_URL` in the data folder's `.env`. |
| `CERTIFICATE_VERIFY_FAILED` | Your servers use your own CA. Set `CA_CERT` (see step 4). |
| Image not found | Step 3 was not done, or the tag differs from `docker images`. |
| Port already in use | Change `9081` in both places in the YAML. |
| Locked out after wrong passwords | Wait one minute. |
