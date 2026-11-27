"""Offline tests: tools/backup.py and tools/restore.py against the fake servers."""
import os
import subprocess
import sys
import tempfile
import threading
from http.server import HTTPServer
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROJECT), str(Path(__file__).resolve().parent)]
import test_core as fake  # noqa: E402


def main():
    server = HTTPServer(("127.0.0.1", 0), fake.Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"

    with tempfile.TemporaryDirectory() as folder:
        data = Path(folder)
        (data / ".env").write_text(
            f"PIHOLE_URL={url}\nADGUARD_URL={url}\nPIHOLE_PASSWORD=pw\nADGUARD_USER=u\nADGUARD_PASSWORD=p\n",
            encoding="utf-8",
        )

        def run(script, *args):
            done = subprocess.run(
                [sys.executable, "-B", str(PROJECT / "tools" / script), *args],
                env={**os.environ, "DNS_DATA": folder},
                capture_output=True, text=True, encoding="utf-8", timeout=120,
            )
            assert done.returncode == 0, done.stdout + done.stderr
            return done.stdout

        fake.PH["allow"], fake.PH["deny"] = {("exact", "keep.com")}, {("regex", r"(\.|^)bad\.com$")}
        fake.AG["rules"] = ["! note", "||bad.com^"]
        original = ({k: set(v) for k, v in fake.PH.items()}, list(fake.AG["rules"]))

        run("backup.py")
        (backup,) = (data / "backups").iterdir()

        fake.PH["allow"], fake.PH["deny"] = set(), {("regex", r"(\.|^)new\.com$")}
        fake.AG["rules"] = ["/changed/"]
        changed = ({k: set(v) for k, v in fake.PH.items()}, list(fake.AG["rules"]))

        assert "PREVIEW ONLY" in run("restore.py", str(backup))
        assert (fake.PH, fake.AG["rules"]) == changed

        # a path relative to the data folder works, as in the container shell
        out = run("restore.py", f"backups/{backup.name}", "--apply")
        assert "Pi-hole matches the backup: True" in out and "AdGuard matches the backup: True" in out, out
        assert (fake.PH, fake.AG["rules"]) == original
        assert (data / "history.jsonl").exists()
    print("ALL TOOL TESTS PASSED")


if __name__ == "__main__":
    main()
