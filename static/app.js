"use strict";
const $ = (id) => document.getElementById(id);
let lists = null;
let tab = "add";
let busy = false;

function say(text) {
  $("log").textContent += text + "\n";
  $("log").scrollTop = $("log").scrollHeight;
}

function showLogin(on) {
  $("login").hidden = !on;
  $("main").hidden = on;
  if (on) $("password").focus();
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/api/login") showLogin(true);
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

// Run one job at a time with the buttons disabled.
async function run(job) {
  if (busy) return;
  busy = true;
  document.querySelectorAll(".job").forEach((b) => (b.disabled = true));
  try {
    await job();
  } catch (e) {
    say(`FAILED - ${e.message}`);
  } finally {
    busy = false;
    document.querySelectorAll(".job").forEach((b) => (b.disabled = false));
  }
}

function fill(tbody, rows) {
  tbody.replaceChildren(...rows.map((cells) => {
    const tr = document.createElement("tr");
    for (const cell of cells) {
      const td = document.createElement("td");
      td.textContent = cell;
      tr.append(td);
    }
    return tr;
  }));
}

function showLists() {
  if (!lists || (tab !== "allow" && tab !== "deny")) {
    fill($("list-rows"), []);
    $("count").textContent = "Not loaded yet.";
    return;
  }
  const wanted = $("filter").value.trim().toLowerCase();
  const rows = lists[tab].filter((row) => row[0].toLowerCase().includes(wanted));
  fill($("list-rows"), rows);
  $("count").textContent = `${rows.length} of ${lists[tab].length} rows (your own lists only).`;
}

async function loadLists() {
  lists = await api("/api/lists");
  lists.errors.forEach(say);
  showLists();
}

async function loadHistory() {
  const { changes } = await api("/api/history");
  fill($("history-rows"), changes.map((c) => [c.time, c.change, c.list, c.domain, c.server, c.by]));
  $("history-count").textContent = `${changes.length} change(s) made with this web app, newest first.`;
}

function selectTab(name) {
  tab = name;
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $("tab-add").hidden = name !== "add";
  $("tab-list").hidden = name !== "allow" && name !== "deny";
  $("tab-history").hidden = name !== "history";
  showLists();
  if (name === "history") run(loadHistory);
  else if (name !== "add" && !lists) run(loadLists);
}

function applyBody() {
  return {
    site: $("site").value,
    action: document.querySelector("input[name=action]:checked").value,
    servers: [...document.querySelectorAll("input[name=server]:checked")].map((i) => i.value),
  };
}

let previewNumber = 0;
async function updatePreview() {
  const mine = ++previewNumber;
  let text = "Type a domain or website address, for example example.com";
  if ($("site").value.trim()) {
    try {
      text = (await api("/api/preview", applyBody())).text;
    } catch (e) {
      text = e.message;
    }
  }
  if (mine === previewNumber) $("preview").textContent = text;
}

// Ask before any bulk change. The full plan is also written to the log.
function confirmPlan(title, lines) {
  say(`${title}:\n` + lines.map((l) => `  ${l}`).join("\n"));
  let shown = lines.slice(0, 15).join("\n");
  if (lines.length > 15) shown += `\n...and ${lines.length - 15} more (full list in the log)`;
  return window.confirm(`${lines.length} addition(s):\n\n${shown}\n\nNothing is removed. Continue?`);
}

$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/login", { password: $("password").value });
    $("password").value = "";
    $("login-error").textContent = "";
    showLogin(false);
  } catch (e) {
    $("login-error").textContent = e.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("/api/logout", {}).catch(() => {});
  lists = null;
  $("log").textContent = "";
  selectTab("add");
  showLogin(true);
});

$("tabs").addEventListener("click", (event) => {
  if (event.target.dataset.tab) selectTab(event.target.dataset.tab);
});

$("apply").addEventListener("input", updatePreview);

$("apply").addEventListener("submit", (event) => {
  event.preventDefault();
  run(async () => {
    (await api("/api/apply", applyBody())).log.forEach(say);
    lists = null;
  });
});

$("filter").addEventListener("input", showLists);

$("refresh").addEventListener("click", () => run(loadLists));

$("sync").addEventListener("click", () => run(async () => {
  say("--- compare lists for sync ---");
  const plan = await api("/api/sync/plan", {});
  if (plan.skipped.length) say("Skipped:\n" + plan.skipped.map((l) => `  ${l}`).join("\n"));
  if (!plan.adds.length) {
    say("Nothing to add. See any skipped entries above.");
    return;
  }
  const lines = plan.adds.map((a) => `add to ${a.server} ${a.action} list: ${a.domain}`);
  if (!confirmPlan("Planned additions", lines)) {
    say("Cancelled. Nothing was changed.");
    return;
  }
  (await api("/api/sync/apply", { adds: plan.adds })).log.forEach(say);
  await loadLists();
}));

$("dns-check").addEventListener("click", () => run(async () => {
  say("--- check local DNS ---");
  (await api("/api/dns")).log.forEach(say);
}));

$("dns-add").addEventListener("click", () => run(async () => {
  say("--- find missing local DNS records ---");
  const found = await api("/api/dns");
  found.log.forEach(say);
  if (!found.missing.length) {
    say("Nothing to add.");
    return;
  }
  const lines = found.missing.map((m) => `${m.server}: ${m.name} -> ${m.ip}`);
  say("Requests:\n" + found.missing.map((m) => `  ${m.request}`).join("\n"));
  if (!confirmPlan("Planned records (Pi-hole may reload its DNS resolver)", lines)) {
    say("Cancelled. Nothing was changed.");
    return;
  }
  (await api("/api/dns/add", { missing: found.missing })).log.forEach(say);
}));

updatePreview().catch(() => {});
api("/api/history").then(() => showLogin(false)).catch(() => showLogin(true));
