// Broker dashboard: polls /api/state and /api/events and draws them. Read-only.
// Every string from the broker is written with textContent (never innerHTML). The read
// token lives only in the `token` variable: not in the URL, not in storage.
"use strict";

const POLL_MS = 1500;
const FEED_ROWS = 200;
const BANDS = [[0.8, "0.80"], [0.6, "0.60"], [0.4, "0.40"]];  // Active / Suspicious / Restricted edges
const DEFENCE_KINDS = ["quarantine", "release", "revoke", "restore"];
const SVG_NS = "http://www.w3.org/2000/svg";

let token = "";
let timer = null;
let seenFeed = new Set();       // feed rows already shown, so only new rows are highlighted
let lastAgents = new Map();     // agent -> row signature, so only changed rows are highlighted
let lastState = null;

const $ = (id) => document.getElementById(id);

// --- small DOM helpers ---------------------------------------------------------------------

function cell(text, cls) {
  const td = document.createElement("td");
  td.textContent = text === null || text === undefined ? "" : String(text);
  if (cls) td.className = cls;
  return td;
}

function decisionCell(label, cls) {
  const td = document.createElement("td");
  td.className = cls;
  const mark = document.createElement("span");
  mark.className = "mark";
  td.append(mark, document.createTextNode(label));
  return td;
}

function yesNo(value) {
  return cell(value ? "yes" : "no", value ? "word yes" : "word");
}

function fill(tbodyId, emptyId, rows) {
  $(tbodyId).replaceChildren(...rows);
  $(emptyId).hidden = rows.length > 0;
}

function svg(tag, attrs, text) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
}

// A trust score to two decimals, cut rather than rounded, so the number never shows a band edge the
// agent has not reached (0.5996 is "0.59", in Restricted, not "0.60"). The tiny tolerance matches
// the broker's own band comparison, so 0.7999999999 still shows as 0.80.
const score = (T) => (Math.floor(Number(T) * 100 + 1e-6) / 100).toFixed(2);

const clock = (iso) => (typeof iso === "string" ? iso.slice(11, 19) : "");   // HH:MM:SS (UTC)

// HH:MM:SS plus the milliseconds in their own span, which CSS hides on narrow screens.
function timeCell(iso) {
  const td = cell(clock(iso));
  if (typeof iso === "string") {
    const ms = document.createElement("span");
    ms.className = "ms";
    ms.textContent = iso.slice(19, 23);
    td.append(ms);
  }
  return td;
}

// --- connection state ------------------------------------------------------------------------

function setConn(state, text) {
  $("conn").dataset.state = state;
  $("conn-text").textContent = text;
}

async function getJson(path) {
  const r = await fetch(path, { headers: { "X-Read-Token": token }, cache: "no-store" });
  if (r.status === 401) throw new Error("bad-token");
  if (r.status === 403) throw new Error("disabled");
  if (!r.ok) throw new Error("offline");
  return r.json();
}

async function poll() {
  timer = null;
  try {
    const [state, events] = await Promise.all([getJson("/api/state"), getJson("/api/events?limit=1000")]);
    render(state, events.events || []);
    setConn("ok", "Connected");
    $("updated").textContent = new Date().toISOString().slice(11, 19) + " UTC";
  } catch (err) {
    if (err.message === "bad-token") setConn("bad-token", "Wrong token");
    else if (err.message === "disabled") setConn("bad-token", "Read routes disabled (BROKER_READ_TOKEN not set)");
    else setConn("offline", "No connection");
  }
  schedule();
}

// Poll only while the tab is visible and a token has been entered.
function schedule() {
  if (timer === null && token && !document.hidden) timer = setTimeout(poll, POLL_MS);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden && timer !== null) { clearTimeout(timer); timer = null; }
  else schedule();
});

// --- panels ----------------------------------------------------------------------------------

function render(state, events) {
  lastState = state;
  renderScenario(state.scenario || null, events);
  renderAgents(state.agents || [], state.scenario || null);
  renderCounters(state.counters || {});
  renderPending(state.pending_approvals || []);
  renderFeed(events);
  drawChart();
}

// --- scenario: the runner's description, with the broker's decision per planned step -----------

// Each planned step is matched, in order, to the first later decision (sender, receiver, action)
// or, for an operator step, defence event (kind, agent). Returns the event, null for a step that
// does not go through the broker, or undefined while nothing matches yet.
function matchSteps(steps, events) {
  const seq = events.filter((e) => e.kind === "decision" || DEFENCE_KINDS.includes(e.kind)).reverse();
  let from = 0;
  return steps.map((st) => {
    if (st.via_broker === false) return null;
    for (let j = from; j < seq.length; j++) {
      const e = seq[j];
      const hit = st.kind === "admin"
        ? e.kind === st.action && e.agent === st.receiver
        : e.kind === "decision" && e.sender === st.sender && e.receiver === st.receiver && e.action === st.action;
      if (hit) { from = j + 1; return e; }
    }
    return undefined;
  });
}

let lastSteps = [];   // per shown row, its status text, so only a row that changed is highlighted

// Consecutive identical planned steps (A9 sends the same request six times) are shown as one
// row with a count ("x6"); each step is still matched to its own decision above.
function stepKey(st) {
  return JSON.stringify([st.kind || "request", st.sender, st.receiver, st.action, st.resource || "",
    st.payload_keys || [], st.via_broker !== false]);
}

function groupSteps(steps) {
  const groups = [];
  steps.forEach((st, i) => {
    const key = stepKey(st);
    const last = groups[groups.length - 1];
    if (last && last.key === key) last.idx.push(i);
    else groups.push({ key, st, idx: [i] });
  });
  return groups;
}

// The resource, with the payload KEY names on their own (muted) line under it.
function whereCell(st) {
  if (st.kind === "admin") return cell("operator call", "wrap");
  const td = cell(st.resource || "", "wrap");
  if ((st.payload_keys || []).length) {
    const keys = document.createElement("span");
    keys.className = "keys";
    keys.textContent = ` (${st.payload_keys.join(", ")})`;
    td.append(keys);
  }
  return td;
}

// One step's status: [label, css class for the mark, or "" for plain muted text].
function stepStatus(st, ev) {
  if (ev === null) return ["not via broker", ""];
  if (ev === undefined) return ["not yet", ""];
  if (st.kind === "admin") return [ev.kind, "d-event"];
  return [ev.decision, `d-${ev.decision}`];
}

// The status cell of a row: each distinct status once, in order, with its count when the row
// stands for more than one step (e.g. "DENY x5, QUARANTINE x1").
function statusCell(st, evs) {
  const tally = [];
  for (const ev of evs) {
    const [label, cls] = stepStatus(st, ev);
    const hit = tally.find((t) => t.label === label);
    if (hit) hit.n += 1;
    else tally.push({ label, cls, n: 1 });
  }
  const td = document.createElement("td");
  td.className = tally.every((t) => !t.cls) ? "status word muted" : "status";
  tally.forEach((t, k) => {
    const text = evs.length > 1 ? `${t.label} x${t.n}` : t.label;
    if (k > 0) td.append(document.createTextNode(", "));
    if (t.cls) {
      const seg = document.createElement("span");
      seg.className = t.cls;
      const mark = document.createElement("span");
      mark.className = "mark";
      seg.append(mark, document.createTextNode(text));
      td.append(seg);
    } else {
      td.append(document.createTextNode(text));
    }
  });
  return td;
}

function renderScenario(s, events) {
  $("scn").hidden = !s;
  $("scn-empty").hidden = !!s;
  if (!s) { lastSteps = []; return; }
  $("scn-tag").textContent = `${s.id} ${s.category}`;
  $("scn-title").textContent = s.title;
  $("scn-desc").textContent = s.description;
  $("scn-desc").hidden = !s.description;
  $("scn-expected").textContent = s.expected || "-";
  $("scn-entry").textContent = s.entry_task;
  $("scn-entry-row").hidden = !s.entry_task;

  const steps = s.steps || [];
  const scripted = (s.agents || []).some((a) => a.part === "attacker (sender)");
  const found = scripted ? matchSteps(steps, events) : [];
  $("scn-steps").hidden = steps.length === 0;
  $("scn-steps").classList.toggle("no-status", !scripted);
  const next = [];
  $("steps").replaceChildren(...groupSteps(steps).map(({ st, idx }, g) => {
    const tr = document.createElement("tr");
    const many = idx.length > 1;
    const status = statusCell(st, idx.map((i) => found[i]));
    next.push(status.textContent);
    if (lastSteps.length && lastSteps[g] !== status.textContent) tr.className = "fresh";
    const action = st.kind === "admin" ? `admin ${st.action}` : st.action;
    tr.append(cell(many ? `${idx[0] + 1}-${idx[idx.length - 1] + 1}` : idx[0] + 1, "num"),
      cell(`${st.sender} -> ${st.receiver}`), cell(many ? `${action} x${idx.length}` : action),
      whereCell(st), status);
    return tr;
  }));
  lastSteps = next;
}

const PART_LABEL = { "attacker (sender)": "attacker" };

function renderAgents(agents, scenario) {
  // part: from the runner's scenario; any other agent the broker knows is idle.
  const parts = new Map(((scenario && scenario.agents) || []).map((a) => [a.name, PART_LABEL[a.part] || a.part]));
  const next = new Map();
  const rows = agents.map((a) => {
    const part = scenario ? parts.get(a.agent) || "idle" : "-";
    const sig = [part, a.role, a.T, a.trust_state, a.quarantined, a.epoch, a.revoked].join("|");
    next.set(a.agent, sig);
    const tr = document.createElement("tr");
    const classes = [];
    if (lastAgents.size && lastAgents.get(a.agent) !== sig) classes.push("fresh");
    if (part === "idle") classes.push("idle");
    tr.className = classes.join(" ");
    tr.append(cell(a.agent), cell(part, "word part"), cell(a.role ?? "-"), cell(score(a.T), "num"),
      cell(a.trust_state, "word"), yesNo(a.quarantined),
      cell(a.epoch ?? "-", "num"), yesNo(a.revoked));
    return tr;
  });
  lastAgents = next;
  fill("agents", "agents-empty", rows);
}

function renderCounters(c) {
  // Rows of four: defence events, approvals, then message totals.
  const a = c.approvals || {};
  const d = c.defence || {};
  const totals = [
    ["quarantined", d.quarantine], ["released", d.release], ["revoked", d.revoke], ["restored", d.restore],
    ["waiting", a.pending], ["approved", a.approved], ["rejected", a.rejected], ["timed out", a.expired],
    ["messages", c.messages], ["forwarded", c.forwarded],
  ];
  $("totals").replaceChildren(...totals.map(([label, n]) => {
    const div = document.createElement("div");
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = String(n ?? 0);
    div.append(dt, dd);
    return div;
  }));
  const reasons = Object.entries(c.reason_codes || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  fill("reasons", "reasons-empty", reasons.map(([code, n]) => {
    const tr = document.createElement("tr");
    tr.append(cell(code), cell(n, "num"));
    return tr;
  }));
}

function renderPending(items) {
  fill("pending", "pending-empty", items.map((p) => {
    const tr = document.createElement("tr");
    tr.append(cell(clock(p.created_at)), cell(p.sender), cell(p.receiver), cell(p.action), cell(p.policy_reason));
    return tr;
  }));
}

// Decisions and the defence events that matter on screen (quarantine, release, revoke,
// restore), newest first as /api/events sends them.
function renderFeed(events) {
  const shown = events.filter((e) => e.kind === "decision" || DEFENCE_KINDS.includes(e.kind)).slice(0, FEED_ROWS);
  const first = seenFeed.size === 0;
  const keys = new Set();
  const rows = shown.map((e) => {
    const key = e.entry_hash || `${e.kind}|${e.ts}|${e.msg_id || e.agent}`;
    keys.add(key);
    const tr = document.createElement("tr");
    if (!first && !seenFeed.has(key)) tr.className = "fresh";
    if (e.kind === "decision") {
      tr.append(timeCell(e.ts), cell(e.sender), cell(e.receiver), cell(e.action),
        decisionCell(e.decision, `d-${e.decision}`), cell(e.reason_code), yesNo(e.forwarded),
        cell((e.redacted_fields || []).join(", "), "wrap"));
    } else {
      // A defence event: the agent it concerns, who did it, and the event kind.
      tr.append(timeCell(e.ts), cell(e.agent), cell(e.by ? `by ${e.by}` : ""), cell(""),
        decisionCell(e.kind, "d-event"), cell(e.reason_code ?? ""), cell(""), cell(""));
    }
    return tr;
  });
  seenFeed = keys;
  fill("feed", "feed-empty", rows);
}

// --- trust chart -------------------------------------------------------------------------------
// One step line per agent (T changes in steps, at the messages the broker scored), from the
// broker's bounded history, extended to now with the current T. Band edges are dashed.

function drawChart() {
  const el = $("chart");
  const state = lastState;
  const history = (state && state.trust_history) || {};
  const names = Object.keys(history);
  $("chart-empty").hidden = names.length > 0;
  el.hidden = names.length === 0;
  if (!names.length) { el.replaceChildren(); return; }

  const w = el.clientWidth || 800;
  const h = el.clientHeight || 300;
  const pad = { l: 44, r: 190, t: 8, b: 24 };
  el.setAttribute("viewBox", `0 0 ${w} ${h}`);

  // The right edge is now; the chart shows at least the last 10 s.
  const now = Date.now();
  const t0 = Math.min(now - 10000, ...names.map((n) => Date.parse(history[n][0][0])));
  const span = now - t0;
  const x = (t) => pad.l + ((t - t0) / span) * (w - pad.l - pad.r);
  const y = (T) => pad.t + (1 - T) * (h - pad.t - pad.b);

  const parts = [svg("line", { class: "axis", x1: pad.l, x2: pad.l, y1: y(1), y2: y(0) }),
    svg("line", { class: "axis", x1: pad.l, x2: w - pad.r, y1: y(0), y2: y(0) })];
  for (const [T, label] of [[1, "1.00"], ...BANDS, [0, "0.00"]]) {
    if (T > 0 && T < 1) parts.push(svg("line", { class: "band", x1: pad.l, x2: w - pad.r, y1: y(T), y2: y(T) }));
    parts.push(svg("text", { x: pad.l - 6, y: y(T) + 5, "text-anchor": "end" }, label));
  }
  // Three time labels along the bottom (UTC).
  for (const f of [0, 0.5, 1]) {
    const t = t0 + f * span;
    parts.push(svg("text", { x: x(t), y: h - 4, "text-anchor": f === 0 ? "start" : f === 1 ? "end" : "middle" },
      new Date(t).toISOString().slice(11, 19)));
  }

  const current = new Map(((state && state.agents) || []).map((a) => [a.agent, a]));
  const labels = [];
  for (const name of names) {
    const pts = history[name].map(([ts, T]) => [Date.parse(ts), T]);
    const nowT = current.has(name) ? Number(current.get(name).T) : pts[pts.length - 1][1];
    let d = `M${x(pts[0][0]).toFixed(1)},${y(pts[0][1]).toFixed(1)}`;
    for (const [t, T] of pts.slice(1)) d += `H${x(t).toFixed(1)}V${y(T).toFixed(1)}`;
    d += `H${x(now).toFixed(1)}V${y(nowT).toFixed(1)}`;
    const moved = pts.some(([, T]) => T < 0.995) || nowT < 0.995;
    parts.push(svg("path", { class: moved ? "line moved" : "line", d }));
    labels.push({ name, T: nowT, y: y(nowT), moved });
  }
  // Labels at the right end, pushed apart so agents with the same T stay readable.
  labels.sort((a, b) => a.y - b.y);
  let prev = -Infinity;
  for (const l of labels) {
    const ly = Math.max(l.y, prev + 17);
    prev = ly;
    parts.push(svg("text", { class: l.moved ? "agent moved" : "agent", x: x(now) + 8, y: ly + 5 },
      `${l.name} ${score(l.T)}`));
  }
  el.replaceChildren(...parts);
}

window.addEventListener("resize", drawChart);

// --- start -------------------------------------------------------------------------------------

$("addr").textContent = location.host;
$("token-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  token = $("token").value.trim();
  $("token").value = "";                       // the token stays in memory only
  seenFeed = new Set();
  lastAgents = new Map();
  lastSteps = [];
  if (timer !== null) { clearTimeout(timer); timer = null; }
  if (token) { setConn("none", "Connecting"); poll(); }
  else setConn("none", "Not connected");
});
