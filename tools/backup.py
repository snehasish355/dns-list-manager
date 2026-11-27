"""Save both allow/deny lists to backups/<date-time>. Changes nothing on the servers."""
from common import connect, read_raw, save_backup

domains, rules = read_raw(*connect())
folder = save_backup(domains, rules)
print(f"Pi-hole entries: {len(domains)}")
print(f"AdGuard rules:   {sum(1 for r in rules if r.strip())}")
print(f"backup: {folder}")
