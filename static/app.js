"use strict";
const $ = (id) => document.getElementById(id);
let lists = null;
let tab = "dashboard";
let busy = false;

// ---- activity log -----------------------------------------------------------
// One entry per message. "--- title ---" starts an action, and indented lines
// belong to the entry above them.
const ICONS = { ok: "✓", warn: "!", error: "✕", info: "i" };
const TAGS = { ok: "good", missing: "bad", different: "warn", review: "warn" };

function kindOf(text) {
  if (/\bFAILED\b/.test(text)) return "error";
  if (/\bWARNING\b|will not be|could not|Differences between .*: [1-9]/i.test(text)) return "warn";
  if (/\b(added|removed)\b/.test(text)) return "ok";
  return "info";
}

function logEntry(line) {
  const heading = line.match(/^--- (.*) ---$/);
  if (heading) {
    const item = make("li", "log-title");
    item.append(make("span", "", heading[1].charAt(0).toUpperCase() + heading[1].slice(1)));
    item.append(make("time", "", new Date().toLocaleTimeString()));
    return item;
  }
  const kind = kindOf(line);
  const item = make("li", `log-entry is-${kind}`);
  const icon = make("span", "log-icon", ICONS[kind]);
  icon.title = kind === "ok" ? "done" : kind;
  const body = make("div", "log-body");
  const message = make("div", "log-message");
  const from = line.match(/^(Pi-hole|AdGuard): (.*)$/);
  if (from) message.append(make("span", "chip", from[1]));
  message.append(from ? from[2] : line);
  body.append(message);
  item.append(icon, body, make("time", "", new Date().toLocaleTimeString()));
  return item;
}

function logDetail(entry, line) {
  const detail = make("div", "log-detail");
  const tagged = line.trim().match(/^\[(ok|missing|different|review)\] (.*)$/);
  if (tagged) detail.append(make("span", `badge ${TAGS[tagged[1]]}`, tagged[1]), ` ${tagged[2]}`);
  else detail.textContent = line.trim();
  entry.querySelector(".log-body").append(detail);
}

function say(text) {
  const log = $("log");
  for (const line of String(text).split("\n")) {
    if (!line.trim()) continue;
    const last = log.lastElementChild;
    if (/^\s/.test(line) && last?.classList.contains("log-entry")) logDetail(last, line);
    else log.append(logEntry(line.trim()));
  }
  log.scrollTop = log.scrollHeight;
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

// Table cells with exactly these words are shown as coloured badges.
const BADGES = new Map([
  ["yes", "good"], ["exact only", "info"], ["disabled", "off"], ["other group", "off"], ["?", "warn"], ["-", "none"],
  ["added", "good"], ["removed", "bad"], ["allow", "good"], ["deny", "bad"], ["local DNS", "info"],
]);

function fill(tbody, rows, review = new Set()) {
  tbody.replaceChildren(...rows.map((cells) => {
    const tr = document.createElement("tr");
    for (const cell of cells) {
      const td = document.createElement("td");
      if (BADGES.has(cell)) {
        const badge = document.createElement("span");
        badge.className = `badge ${BADGES.get(cell)}`;
        badge.textContent = cell;
        td.append(badge);
      } else {
        td.textContent = cell;
      }
      tr.append(td);
    }
    if (review.has(cells[0])) {
      tr.className = "review";
      tr.firstElementChild.append(make("span", "badge warn tag", "review"));
    }
    return tr;
  }));
}

function showLists() {
  $("review-note").hidden = true;
  if (!lists || (tab !== "allow" && tab !== "deny")) {
    fill($("list-rows"), []);
    $("count").textContent = "Not loaded yet.";
    return;
  }
  const wanted = $("filter").value.trim().toLowerCase();
  const rows = lists[tab].filter((row) => row[0].toLowerCase().includes(wanted));
  // Entries that changed sides are highlighted until someone has checked them.
  const review = new Set(tab === "allow" ? lists.review : lists.review_deny);
  // Marked rows come first, so they are not lost in a long list.
  rows.sort((a, b) => review.has(b[0]) - review.has(a[0]));
  fill($("list-rows"), rows, review);
  $("review-note").hidden = !review.size;
  const before = tab === "allow" ? "blocked" : "allowed";
  $("review-note").textContent = `${review.size} highlighted: ${before} before. `
    + `To keep or change them, use the Review tab.`;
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

// ---- dashboard: one pie per server, blocked against the rest ----------------
function make(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function svg(tag, attributes) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  return element;
}

const number = (value) => value.toLocaleString();
const percent = (part, whole) => (whole ? `${((100 * part) / whole).toFixed(1)}%` : "0%");

// Slices start at 12 o'clock and run clockwise. A single full slice is a circle.
function pie(slices, total, label) {
  const chart = svg("svg", { viewBox: "-102 -102 204 204", class: "pie", role: "img", "aria-label": label });
  const shown = slices.filter((s) => s.value > 0);
  if (!shown.length) chart.append(svg("circle", { r: 100, class: "slice empty" }));
  let start = 0;
  for (const s of shown) {
    const end = start + s.value / total;
    const point = (turn) => `${100 * Math.sin(2 * Math.PI * turn)} ${-100 * Math.cos(2 * Math.PI * turn)}`;
    const shape = shown.length === 1
      ? svg("circle", { r: 100, class: `slice ${s.kind}` })
      : svg("path", {
        d: `M 0 0 L ${point(start)} A 100 100 0 ${end - start > 0.5 ? 1 : 0} 1 ${point(end)} Z`,
        class: `slice ${s.kind}`,
      });
    const tip = svg("title", {});
    tip.textContent = `${s.name}: ${number(s.value)} (${percent(s.value, total)})`;
    shape.append(tip);
    chart.append(shape);
    start = end;
  }
  return chart;
}

function statsCard(server) {
  const card = make("article", "card stat");
  const title = make("h2", "", server.name);
  card.append(title);
  const body = make("div", "stat-body");
  card.append(body);
  if (server.error) {
    body.append(make("p", "error", `Could not read statistics: ${server.error}`));
    return card;
  }
  if (server.period) title.append(make("span", "muted", server.period));
  const { total, blocked } = server;
  const slices = [
    { kind: "blocked", name: "Blocked", value: blocked },
    { kind: "passed", name: "Not blocked", value: Math.max(total - blocked, 0) },
  ];
  const figures = make("div", "figures");
  figures.append(make("div", "total", number(total)), make("div", "muted", "requests received"));
  const legend = make("ul", "legend");
  for (const s of slices) {
    const row = make("li");
    row.append(
      make("span", `swatch ${s.kind}`), make("span", "name", s.name),
      make("strong", "", number(s.value)), make("span", "muted share", percent(s.value, total)),
    );
    legend.append(row);
  }
  figures.append(legend);
  const label = `${server.name}: ${number(total)} requests, ${number(blocked)} blocked (${percent(blocked, total)})`;
  body.append(pie(slices, total, label), figures);
  return card;
}

let statsNumber = 0;
async function loadStats() {
  const mine = ++statsNumber;
  const button = $("stats-refresh");
  button.disabled = true;
  if (!$("stats").childElementCount) $("stats").append(make("p", "muted", "Loading statistics..."));
  try {
    const { servers } = await api("/api/stats");
    if (mine === statsNumber) $("stats").replaceChildren(...servers.map(statsCard));
  } catch (e) {
    if (mine === statsNumber) $("stats").replaceChildren(make("p", "error", `Could not load statistics: ${e.message}`));
  } finally {
    if (mine === statsNumber) button.disabled = false;
  }
}

function selectTab(name) {
  tab = name;
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $("tab-dashboard").hidden = name !== "dashboard";
  $("tab-list").hidden = name !== "allow" && name !== "deny";
  $("tab-history").hidden = name !== "history";
  $("tab-review").hidden = name !== "review";
  $("tab-trouble").hidden = name !== "trouble";
  showLists();
  if (name === "history") run(loadHistory);
  else if (name === "review") run(loadReview);
  else if (name === "trouble") {
    if (!$("t-client").options.length) run(loadClients);
  } else if (name !== "dashboard" && !lists) run(loadLists);
}

function applyBody() {
  return {
    site: $("site").value,
    action: document.querySelector("input[name=action]:checked").value,
    servers: [...document.querySelectorAll("input[name=server]:checked")].map((i) => i.value),
    review: $("review").checked,
  };
}

// The tick box only applies to Allow.
function syncReview() {
  const allow = document.querySelector("input[name=action]:checked").value === "allow";
  $("review").disabled = !allow;
  if (!allow) $("review").checked = false;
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
    loadStats();
  } catch (e) {
    $("login-error").textContent = e.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("/api/logout", {}).catch(() => {});
  lists = null;
  $("log").textContent = "";
  statsNumber++; // drop a reply that is still on its way
  $("stats").replaceChildren();
  stopRecording();
  $("t-rows").replaceChildren();
  $("t-client").replaceChildren();
  $("r-rows").replaceChildren();
  $("stats-refresh").disabled = false;
  selectTab("dashboard");
  showLogin(true);
});

$("tabs").addEventListener("click", (event) => {
  const name = event.target.dataset.tab;
  if (!name) return;
  selectTab(name);
  if (name === "dashboard") loadStats();
});

$("stats-refresh").addEventListener("click", loadStats);

$("apply").addEventListener("input", () => {
  syncReview();
  updatePreview();
});

$("apply").addEventListener("submit", (event) => {
  event.preventDefault();
  run(async () => {
    (await api("/api/apply", applyBody())).log.forEach(say);
    $("review").checked = false; // never carried over to the next website
    lists = null;
  });
});

// ---- review: decide on entries that changed sides ---------------------------
const ticked = () => [...document.querySelectorAll("#r-rows input:checked")].map((box) => box.value);

function countTicked() {
  const total = $("r-rows").querySelectorAll("input").length;
  const chosen = ticked().length;
  $("r-all").checked = total > 0 && chosen === total;
  $("r-all").indeterminate = chosen > 0 && chosen < total;
  $("r-all").disabled = !total;
  $("r-count").textContent = total ? `${chosen} of ${total} selected` : "Nothing is waiting for review.";
}

function badge(text) {
  const cell = make("td");
  cell.append(make("span", `badge ${BADGES.get(text) ?? "off"}`, text));
  return cell;
}

async function loadReview() {
  const { items, errors } = await api("/api/review");
  errors.forEach(say);
  $("r-rows").replaceChildren(...items.map((item) => {
    const tr = document.createElement("tr");
    const box = make("input");
    box.type = "checkbox";
    box.value = item.domain;
    box.setAttribute("aria-label", `Select ${item.domain}`);
    const first = make("td");
    first.append(box);
    tr.append(first, make("td", "", item.domain), badge(item.list), make("td", "why", item.note),
      badge(item.states["Pi-hole"]), badge(item.states.AdGuard));
    return tr;
  }));
  countTicked();
}

function decide(action) {
  const domains = ticked();
  if (!domains.length) {
    say("Tick at least one entry first.");
    return;
  }
  const verb = action === "allow" ? "Allow" : "Deny";
  let shown = domains.slice(0, 15).join("\n");
  if (domains.length > 15) shown += `\n...and ${domains.length - 15} more`;
  if (!window.confirm(`${verb} ${domains.length} on Pi-hole and AdGuard, with their subdomains?\n\n${shown}`)) return;
  run(async () => {
    (await api("/api/review", { action, domains })).log.forEach(say);
    lists = null;
    await loadReview();
  });
}

$("r-allow").addEventListener("click", () => decide("allow"));
$("r-deny").addEventListener("click", () => decide("block"));
$("r-reload").addEventListener("click", () => run(loadReview));
$("r-rows").addEventListener("change", countTicked);
$("r-all").addEventListener("change", () => {
  document.querySelectorAll("#r-rows input").forEach((box) => (box.checked = $("r-all").checked));
  countTicked();
});

// ---- troubleshoot: what gets blocked while one device uses an app ------------
let recording = null; // { client, since, timer }

async function loadClients() {
  const { clients, errors } = await api("/api/clients");
  errors.forEach(say);
  const chosen = $("t-client").value;
  $("t-client").replaceChildren(...clients.map((c) => {
    const option = make("option", "", `${c.ip}${c.name ? ` (${c.name})` : ""} - ${number(c.queries)} lookups`);
    option.value = c.ip;
    return option;
  }));
  if (clients.some((c) => c.ip === chosen)) $("t-client").value = chosen;
}

function stopRecording() {
  if (recording) clearInterval(recording.timer);
  recording = null;
  $("t-stop").disabled = true;
  $("t-client").disabled = false;
  $("t-start").disabled = false;
  $("t-status").textContent = "";
}

function actionCell(row, tr) {
  const cell = make("td", "actions");
  const allow = make("button", "job primary small", "Allow on both");
  const keep = make("button", "small", "Keep blocked");
  allow.addEventListener("click", () => {
    const question = `Allow ${row.domain} and its subdomains on Pi-hole and AdGuard?`;
    if (!window.confirm(question)) return;
    run(async () => {
      const body = { site: row.domain, action: "allow", servers: ["Pi-hole", "AdGuard"], review: true };
      const { log } = await api("/api/apply", body);
      log.forEach(say);
      lists = null;
      const failed = log.some((line) => line.includes("FAILED"));
      cell.replaceChildren(make("span", `badge ${failed ? "bad" : "good"}`, failed ? "check the log" : "allowed"));
    });
  });
  keep.addEventListener("click", () => {
    tr.classList.add("kept");
    cell.replaceChildren(make("span", "badge off", "kept blocked"));
  });
  cell.append(allow, keep);
  return cell;
}

function showBlocked(result) {
  $("t-rows").replaceChildren(...result.rows.map((row) => {
    const tr = document.createElement("tr");
    tr.append(
      make("td", "", row.domain),
      make("td", "", String(row.servers["Pi-hole"] ?? "-")),
      make("td", "", String(row.servers.AdGuard ?? "-")),
      make("td", "why", row.reasons.join("; ")),
    );
    tr.append(actionCell(row, tr));
    return tr;
  }));
}

$("t-reload").addEventListener("click", () => run(loadClients));

$("t-start").addEventListener("click", () => run(async () => {
  const client = $("t-client").value;
  if (!client) throw new Error("Pick a device first.");
  const { since } = await api("/api/troubleshoot/start", {});
  const began = Date.now();
  $("t-rows").replaceChildren();
  const tick = () => {
    const seconds = Math.round((Date.now() - began) / 1000);
    $("t-status").textContent = `Recording ${client}: use the app now (${seconds} s)`;
  };
  recording = { client, since, timer: setInterval(tick, 1000) };
  tick();
  say(`--- troubleshoot ${client} ---`);
}).then(() => {
  // run() enables every job button again, so set the recording state afterwards
  if (recording) {
    $("t-start").disabled = true;
    $("t-client").disabled = true;
    $("t-stop").disabled = false;
  }
}));

$("t-stop").addEventListener("click", () => {
  const { client, since } = recording;
  stopRecording();
  run(async () => {
    $("t-status").textContent = "Reading both logs...";
    const result = await api("/api/troubleshoot/result", { client, since });
    result.errors.forEach(say);
    showBlocked(result);
    const seen = Object.entries(result.queries).map(([server, n]) => `${server} ${n}`).join(", ");
    $("t-status").textContent = `${result.rows.length} blocked name(s). Lookups from ${client}: ${seen || "none"}.`;
    if (!Object.values(result.queries).some(Boolean)) {
      say("WARNING - no lookups from this device. It may be using other DNS, or the phone cached the answers.");
    }
  });
});

$("log-clear").addEventListener("click", () => $("log").replaceChildren());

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

syncReview();
updatePreview().catch(() => {});
api("/api/history")
  .then(() => {
    showLogin(false);
    loadStats();
  })
  .catch(() => showLogin(true));
