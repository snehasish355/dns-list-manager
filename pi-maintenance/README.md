# Weekly updates for the two DNS Pis

| | Pi-hole | AdGuard |
|---|---|---|
| When | Monday 05:00 | Monday 05:45 |
| Backup first | `pihole-FTL --teleporter` | copy of `AdGuardHome.yaml` |
| Update | `pihole -up`, `apt-get update`, `apt-get dist-upgrade` | `AdGuardHome --update`, `apt-get update`, `apt-get upgrade --with-new-pkgs` |
| Restart | `pihole-FTL`, then `unbound` | `AdGuardHome`, then `unbound` |
| Last | reboot the Pi | reboot the Pi |

Restarts and the reboot happen only when something was updated (or the system asks
for a reboot). The start times differ, and each Pi checks that the other one
answers before updating and again before rebooting. Your devices need **both**
servers as DNS for this to help.

## Safety

- If the other DNS server does not answer within about 25 minutes, nothing more
  is changed and the Pi is not rebooted.
- If any step fails, the Pi is **not** rebooted.
- Changed configuration files are kept as they are during package upgrades.
- Updates run unattended, so a bad release can break one server. The other one
  keeps working; check the log each week.
- The newest 8 backups are kept in `/var/backups/dns-maintenance`.

## Install

From the `dns-list-manager` folder on the PC, in your own terminal (it asks for
the Pi passwords). Replace `<user>`, `<pihole-ip>` and `<adguard-ip>` with yours.
The last argument of each install is the address of the **other** server.

```
scp -r pi-maintenance <user>@<pihole-ip>:
ssh -t <user>@<pihole-ip> "sudo bash pi-maintenance/install.sh pihole <adguard-ip>"

scp -r pi-maintenance <user>@<adguard-ip>:
ssh -t <user>@<adguard-ip> "sudo bash pi-maintenance/install.sh adguard <pihole-ip>"
```

## Test

On each Pi (use `adguard` on the AdGuard Pi):

```
sudo dns-maintenance pihole --check     # refreshes the package list and shows what is waiting
sudo dns-maintenance pihole             # real run, may reboot: do it while you are home
```

`--check` installs and restarts nothing. The installer needs `dig`
(`sudo apt install -y dnsutils`). To test the script itself on the PC, run
`bash pi-maintenance/test.sh` from the project folder.

## Every week

```
sudo tail -n 40 /var/log/dns-maintenance.log
```

A good week ends with `nothing to update`, or `rebooting` followed by
`after reboot: services running and DNS answering`. Look for `FAILED`.

## Change or remove

Times are in `/etc/cron.d/dns-maintenance` (Pi local time). If a Pi is off at
that time, the run is skipped until next week. To remove:

```
sudo bash pi-maintenance/install.sh remove
```
