"""Desktop UI: block / allow websites and keep local DNS names on Pi-hole and AdGuard."""
import json
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from core import (
    SETTING_DEFAULTS,
    AdGuard,
    PiHole,
    add_records,
    apply_sync,
    check_local,
    check_sync,
    leftover_warning,
    list_rows,
    load_settings,
    parse_input,
    parse_records,
    preview,
    read_history,
    snapshot_local,
    track,
)

SERVERS = [PiHole.name, AdGuard.name]
FOLDER = Path(__file__).resolve().parent
CONFIG = FOLDER / "config.json"  # addresses and user name last used in the window
HISTORY = FOLDER / "history.jsonl"
HISTORY_COLUMNS = (
    ("time", "Time", 130),
    ("change", "Change", 70),
    ("list", "List", 70),
    ("domain", "Domain", 220),
    ("server", "Server", 70),
    ("by", "By", 70),
)


class App(ttk.Frame):
    def __init__(self, root: tk.Tk):
        super().__init__(root, padding=12)
        self.root = root
        env_error = ""
        try:
            self.settings = load_settings(FOLDER)
        except (OSError, UnicodeError) as e:
            self.settings, env_error = dict(SETTING_DEFAULTS), f"Could not read .env: {e}"
        self.q: queue.Queue = queue.Queue()  # log lines and UI callbacks from workers
        self.buttons = []
        self.trees = {}  # "allow" / "deny" -> table
        self.counts = {}  # "allow" / "deny" -> summary text
        self.lists_loaded = False
        self.build()
        if env_error:
            self.say(env_error)
        self.after(150, self.drain)

    # ---- layout ---------------------------------------------------------- #
    def build(self):
        self.pack(fill="both", expand=True)
        self.columnconfigure(0, weight=1, uniform="server")
        self.columnconfigure(1, weight=1, uniform="server")

        self.use_ph = tk.BooleanVar(value=True)
        self.use_ag = tk.BooleanVar(value=True)
        self.ph_url = tk.StringVar(value=self.settings["PIHOLE_URL"])
        self.ph_pw = tk.StringVar(value=self.settings["PIHOLE_PASSWORD"])
        self.ag_url = tk.StringVar(value=self.settings["ADGUARD_URL"])
        self.ag_user = tk.StringVar(value=self.settings["ADGUARD_USER"])
        self.ag_pw = tk.StringVar(value=self.settings["ADGUARD_PASSWORD"])
        self.site = tk.StringVar()
        self.action = tk.StringVar(value="block")

        ph = ttk.LabelFrame(self, text=" Pi-hole ", padding=8)
        ph.grid(row=0, column=0, sticky="nsew", padx=(0, 4), pady=(0, 8))
        ph.columnconfigure(1, weight=1)
        ttk.Checkbutton(ph, text="Use", variable=self.use_ph).grid(row=0, column=0, sticky="w")
        ttk.Entry(ph, textvariable=self.ph_url).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Label(ph, text="Password").grid(row=1, column=0, sticky="w")
        ttk.Entry(ph, textvariable=self.ph_pw, show="*").grid(row=1, column=1, sticky="ew", padx=6, pady=(4, 0))

        ag = ttk.LabelFrame(self, text=" AdGuard Home ", padding=8)
        ag.grid(row=0, column=1, sticky="nsew", padx=(4, 0), pady=(0, 8))
        ag.columnconfigure(1, weight=1)
        ttk.Checkbutton(ag, text="Use", variable=self.use_ag).grid(row=0, column=0, sticky="w")
        ttk.Entry(ag, textvariable=self.ag_url).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Label(ag, text="User").grid(row=1, column=0, sticky="w")
        ttk.Entry(ag, textvariable=self.ag_user).grid(row=1, column=1, sticky="ew", padx=6, pady=(4, 0))
        ttk.Label(ag, text="Password").grid(row=2, column=0, sticky="w")
        ttk.Entry(ag, textvariable=self.ag_pw, show="*").grid(row=2, column=1, sticky="ew", padx=6, pady=(4, 0))

        bar = ttk.Frame(self)
        bar.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        self.sync_btn = ttk.Button(bar, text="Sync Pi-hole and AdGuard...", command=self.sync)
        self.sync_btn.pack(side="left")
        self.add_btn = ttk.Button(bar, text="Add missing local DNS...", command=self.add_missing)
        self.add_btn.pack(side="right")
        self.check_btn = ttk.Button(bar, text="Check local DNS", command=self.check_records)
        self.check_btn.pack(side="right", padx=6)

        self.tabs = ttk.Notebook(self)
        self.tabs.grid(row=2, column=0, columnspan=2, sticky="nsew")
        self.build_add_tab(self.tabs)
        self.build_list_tab(self.tabs, "allow", "Allowed")
        self.build_list_tab(self.tabs, "deny", "Denied")
        self.build_history_tab(self.tabs)
        self.tabs.bind("<<NotebookTabChanged>>", self.tab_changed)
        self.buttons += [self.sync_btn, self.check_btn, self.add_btn]

        self.log = tk.Text(self, height=9, state="disabled", wrap="word")
        self.log.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(10, 0))
        self.rowconfigure(2, weight=3)
        self.rowconfigure(3, weight=2)

    def build_add_tab(self, tabs: ttk.Notebook):
        tab = ttk.Frame(tabs, padding=8)
        tabs.add(tab, text="Add to allow / deny")
        tab.columnconfigure(1, weight=1)

        ttk.Label(tab, text="Website").grid(row=0, column=0, sticky="w")
        entry = ttk.Entry(tab, textvariable=self.site)
        entry.grid(row=0, column=1, sticky="ew", padx=6)
        entry.bind("<Return>", lambda _e: self.run())
        entry.focus_set()

        row = ttk.Frame(tab)
        row.grid(row=1, column=0, columnspan=2, sticky="w", pady=8)
        ttk.Radiobutton(row, text="Deny (block)", variable=self.action, value="block").pack(side="left")
        ttk.Radiobutton(row, text="Allow", variable=self.action, value="allow").pack(side="left", padx=10)
        ttk.Radiobutton(row, text="Remove from lists", variable=self.action, value="remove").pack(side="left")

        self.apply_btn = ttk.Button(tab, text="Apply", command=self.run)
        self.apply_btn.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.buttons.append(self.apply_btn)

        self.preview_text = tk.StringVar()
        ttk.Label(tab, textvariable=self.preview_text, wraplength=620, justify="left").grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(8, 0)
        )
        for var in (self.site, self.action):
            var.trace_add("write", self.update_preview)
        self.update_preview()

    def read_input(self):
        """The domain in the Website box. Raises ValueError."""
        domain, allow_rule = parse_input(self.site.get())
        if allow_rule and self.action.get() == "block":
            raise ValueError("'@@' means allow. Choose Allow, or remove the '@@'.")
        return domain

    def update_preview(self, *_):
        if not self.site.get().strip():
            self.preview_text.set("Type a domain or website address, for example example.com")
            return
        try:
            self.preview_text.set(preview(self.action.get(), self.read_input()))
        except ValueError as e:
            self.preview_text.set(str(e))

    def build_list_tab(self, tabs: ttk.Notebook, action: str, title: str):
        tab = ttk.Frame(tabs, padding=8)
        tabs.add(tab, text=title)
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        self.counts[action] = tk.StringVar(value="Not loaded yet.")
        ttk.Label(tab, textvariable=self.counts[action]).grid(row=0, column=0, sticky="w")
        refresh = ttk.Button(tab, text="Refresh", command=self.refresh)
        refresh.grid(row=0, column=1, columnspan=2, sticky="e", pady=(0, 6))
        self.buttons.append(refresh)

        columns = ("domain", "pihole", "adguard")
        tree = ttk.Treeview(tab, columns=columns, show="headings", height=8)
        for column, heading, width in zip(columns, ["Domain", *SERVERS], (360, 100, 100)):
            tree.heading(column, text=heading)
            tree.column(column, width=width, stretch=column == "domain")
        tree.grid(row=1, column=0, columnspan=2, sticky="nsew")
        scroll = ttk.Scrollbar(tab, orient="vertical", command=tree.yview)
        scroll.grid(row=1, column=2, sticky="ns")
        tree.configure(yscrollcommand=scroll.set)
        self.trees[action] = tree

    def build_history_tab(self, tabs: ttk.Notebook):
        tab = ttk.Frame(tabs, padding=8)
        tabs.add(tab, text="History")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        self.history_count = tk.StringVar()
        ttk.Label(tab, textvariable=self.history_count).grid(row=0, column=0, sticky="w", pady=(0, 6))

        keys = [key for key, _, _ in HISTORY_COLUMNS]
        tree = ttk.Treeview(tab, columns=keys, show="headings", height=8)
        for key, heading, width in HISTORY_COLUMNS:
            tree.heading(key, text=heading)
            tree.column(key, width=width, stretch=key == "domain")
        tree.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(tab, orient="vertical", command=tree.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        tree.configure(yscrollcommand=scroll.set)
        self.history_tree = tree
        self.show_history()

    def show_history(self):
        try:
            changes = read_history(HISTORY)
        except (OSError, UnicodeError) as e:
            self.history_count.set(f"Could not read history: {e}")
            return
        self.history_tree.delete(*self.history_tree.get_children())
        for item in changes:
            self.history_tree.insert("", "end", values=[item.get(key, "") for key, _, _ in HISTORY_COLUMNS])
        self.history_count.set(f"{len(changes)} change(s) made with this app, newest first.")

    # ---- worker plumbing ------------------------------------------------- #
    def say(self, text: str):
        self.q.put(text)

    def drain(self):
        try:
            while True:
                item = self.q.get_nowait()
                if callable(item):
                    item()
                    continue
                self.log.configure(state="normal")
                self.log.insert("end", item + "\n")
                self.log.see("end")
                self.log.configure(state="disabled")
        except queue.Empty:
            pass
        finally:
            self.after(150, self.drain)

    def set_busy(self, busy: bool):
        for btn in self.buttons:
            btn.state(["disabled" if busy else "!disabled"])

    def start(self, job, *args):
        """Run job in a background thread with the buttons disabled."""
        self.set_busy(True)

        def wrapper():
            try:
                job(*args)
            except Exception as e:
                self.say(f"FAILED - {e}")
                self.q.put(lambda: self.set_busy(False))

        threading.Thread(target=wrapper, daemon=True).start()

    def done(self):
        self.q.put(self.show_history)
        self.q.put(lambda: self.set_busy(False))

    def targets(self) -> list:
        targets = []
        ca_cert = self.settings.get("CA_CERT", "")
        if self.use_ph.get():
            targets.append(PiHole(self.ph_url.get().strip(), self.ph_pw.get(), ca_cert))
        if self.use_ag.get():
            user = self.ag_user.get().strip()
            targets.append(AdGuard(self.ag_url.get().strip(), user, self.ag_pw.get(), ca_cert))
        if not targets:
            self.say("Error: tick Pi-hole and/or AdGuard.")
        return targets

    def save_config(self):
        data = {
            "pihole_url": self.ph_url.get().strip(),
            "adguard_url": self.ag_url.get().strip(),
            "adguard_user": self.ag_user.get().strip(),
        }
        try:
            CONFIG.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except OSError:
            pass

    # ---- block / allow --------------------------------------------------- #
    def run(self):
        if self.apply_btn.instate(["disabled"]):
            return  # Enter pressed while a job is running
        try:
            domain = self.read_input()
        except ValueError as e:
            self.say(f"Error: {e}")
            return
        targets = self.targets()
        if not targets:
            return
        self.save_config()
        action = self.action.get()
        self.say(f"--- {action} {domain} ---")
        self.start(self.work, targets, action, domain)

    def work(self, targets, action, domain):
        for t in targets:
            try:
                track([t], "Apply", lambda: self.say(f"{t.name}: {t.apply(action, domain)}"), HISTORY, self.say)
                warning = leftover_warning(t.read_lists(), action, domain)
                if warning:
                    self.say(f"{t.name}: WARNING - {warning}")
            except Exception as e:  # show any network/auth problem in the log
                self.say(f"{t.name}: FAILED - {e}")
        if self.lists_loaded:
            self.load_lists(targets)
        self.done()

    # ---- allow / deny tables --------------------------------------------- #
    def tab_changed(self, _event=None):
        title = self.tabs.tab("current", "text")
        busy = self.apply_btn.instate(["disabled"])
        if title == "History":
            self.show_history()
        elif title in ("Allowed", "Denied") and not self.lists_loaded and not busy:
            self.refresh()

    def refresh(self):
        targets = self.targets()
        if not targets:
            return
        self.save_config()
        self.lists_loaded = True
        self.say("--- load allow and deny lists ---")
        self.start(self.refresh_work, targets)

    def refresh_work(self, targets):
        self.load_lists(targets)
        self.done()

    def load_lists(self, targets):
        """Worker thread: read each server, then update the tables on the UI thread."""
        found = {}
        for t in targets:
            try:
                found[t.name] = t.read_lists()
                self.say(f"{t.name}: list loaded")
            except Exception as e:
                self.say(f"{t.name}: FAILED - {e}")
        self.q.put(lambda: self.show_lists(found))

    def show_lists(self, found):
        for action, tree in self.trees.items():
            rows = list_rows(found, action, SERVERS)
            tree.delete(*tree.get_children())
            for row in rows:
                tree.insert("", "end", values=row)
            unread = [name for name in SERVERS if name not in found]
            note = f"  Not read: {', '.join(unread)}." if unread else ""
            self.counts[action].set(f"{len(rows)} rows (your own lists only).{note}")

    # ---- sync ------------------------------------------------------------ #
    def sync(self):
        if not (self.use_ph.get() and self.use_ag.get()):
            self.say("Error: tick both Pi-hole and AdGuard to sync.")
            return
        targets = self.targets()
        self.save_config()
        self.say("--- compare lists for sync ---")
        self.start(self.sync_plan_work, targets)

    def sync_plan_work(self, targets):
        adds, skipped = check_sync(*targets)
        if skipped:
            self.say("Skipped:\n" + "\n".join(f"  {line}" for line in skipped))
        self.q.put(lambda: self.confirm_sync(targets, adds))

    def confirm_sync(self, targets, adds):
        if not adds:
            self.say("Nothing to add. See any skipped entries above.")
            self.start(self.refresh_work, targets)
            self.lists_loaded = True
            return
        lines = [f"add to {t.name} {e.action} list: {e.domain}" for t, e in adds]
        self.say("Planned additions:\n" + "\n".join(f"  {line}" for line in lines))
        shown = "\n".join(lines[:15])
        if len(lines) > 15:
            shown += f"\n...and {len(lines) - 15} more (full list in the log)"
        ok = messagebox.askyesno(
            "Sync lists?",
            f"{len(lines)} addition(s):\n\n{shown}\n\nNothing is removed.\n\nContinue?",
            default="no",
            parent=self.root,
        )
        if not ok:
            self.say("Cancelled. Nothing was changed.")
            self.set_busy(False)
            return
        self.lists_loaded = True
        self.start(self.sync_work, targets, adds)

    def sync_work(self, targets, adds):
        track(targets, "Sync", lambda: self.say("\n".join(apply_sync(*targets, adds))), HISTORY, self.say)
        self.load_lists(targets)
        self.done()

    # ---- local DNS records ----------------------------------------------- #
    def check_records(self):
        targets = self.targets()
        if not targets:
            return
        self.save_config()
        self.say("--- check local DNS ---")
        self.start(self.check_work, targets)

    def required(self):
        return parse_records(self.settings["LOCAL_RECORDS"])

    def check_work(self, targets):
        lines, _ = check_local(targets, self.required())
        self.say("\n".join(lines))
        self.done()

    def add_missing(self):
        targets = self.targets()
        if not targets:
            return
        self.save_config()
        self.say("--- find missing local DNS records ---")
        self.start(self.plan_work, targets)

    def plan_work(self, targets):
        lines, missing = check_local(targets, self.required())
        self.say("\n".join(lines))
        self.q.put(lambda: self.confirm_add(missing))

    def confirm_add(self, missing):
        if not missing:
            self.say("Nothing to add.")
            self.set_busy(False)
            return
        requests_text = "\n\n".join(t.describe_add(name, ip) for t, name, ip in missing)
        self.say("Planned requests:\n" + requests_text)
        ok = messagebox.askyesno(
            "Add missing records?",
            f"These requests will be sent:\n\n{requests_text}\n\n"
            "Existing records are not changed. Pi-hole may reload its DNS resolver.\n\nContinue?",
            default="no",
            parent=self.root,
        )
        if not ok:
            self.say("Cancelled. Nothing was changed.")
            self.set_busy(False)
            return
        self.start(self.add_work, missing)

    def add_work(self, missing):
        targets = list({t.name: t for t, _, _ in missing}.values())
        track(targets, "Local DNS", lambda: self.say("\n".join(add_records(missing))), HISTORY, self.say, snapshot_local)
        self.done()


def main():
    root = tk.Tk()
    root.title("DNS list manager")
    root.geometry("680x640")
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
