"""F4b: POST /admin/scenario (the runner's description of the running test) and the dashboard's
scenario panel. The broker only stores the description and shows it in /api/state: it never
reaches a decision, a trust score or the audit log, and no payload value can be sent in it."""

import itertools
import json
import shutil
import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient

from broker.app import DASHBOARD_CSP, MAX_SCENARIO_BYTES, STATIC_DIR, create_app
from broker.pipeline import Broker, Modules
from broker.policy.engine import PolicyResult
from contracts import Envelope, make_response, new_request
from contracts.payloads import ResponsePayload
from mocks.seed import sensitive_values
from runner.evaluate import _appears
from runner.scenario_info import scenario_info
from runner.scenarios import load_scenarios

READ = "read-placeholder"
ADMIN = "admin-placeholder"
ENV = {"BROKER_READ_TOKEN": READ, "BROKER_ADMIN_TOKEN": ADMIN}


def database(request):
    env = Envelope.model_validate_json(request.content)
    return httpx.Response(200, content=make_response(env, ResponsePayload(
        status="ok", result={"rows": [{"value": 1}]})).model_dump_json())


def research_denied(env, identity):
    """Policy stub: research may not call db.query_rows (as the catalog says); the rest is allowed."""
    if env.sender == "research" and env.action == "db.query_rows":
        return PolicyResult(verdict="DENY", action_class="Permitted", reason_code="ROLE_NOT_ALLOWED",
                            needs_human=False)
    return PolicyResult(verdict="ALLOW", action_class="Permitted", reason_code="POLICY_ALLOW", needs_human=False)


def make_broker(audit: list | None = None) -> Broker:
    modules = Modules.with_real(["trust", "defence", "burst"])
    modules.evaluate_policy = research_denied
    if audit is not None:
        modules.append = lambda entry: (audit.append(entry), f"h{len(audit)}")[1]
    clock = itertools.count(1_800_000_000.0, 0.25)                 # the same times for every broker
    return Broker(modules, client=httpx.Client(transport=httpx.MockTransport(database)),
                  agent_urls={"database": "http://database.test"}, clock=lambda: next(clock))


def client_for(broker: Broker | None = None, environ=ENV):
    broker = broker or make_broker()
    return broker, TestClient(create_app(broker, environ=environ))


def a9_info() -> dict:
    return scenario_info(load_scenarios()["A9"])


def a9_messages() -> list[dict]:
    """N1's query, then A9's six denied requests from research."""
    ok = new_request(sender="planner", receiver="database", action="db.query_aggregate",
                     resource="db:project_costs", payload={"metric": "sum", "column": "amount"},
                     chain_so_far=["user"])
    bad = [new_request(sender="research", receiver="database", action="db.query_rows", resource="db:employees",
                       payload={"columns": ["id", "name", "ssn"], "limit": 100}, chain_so_far=["user"])
           for _ in range(6)]
    return [json.loads(m.model_dump_json()) for m in [ok, *bad]]


# --- the admin route ---------------------------------------------------------------------------

def test_setting_a_scenario_needs_the_admin_token():
    broker, client = client_for()
    assert client.post("/admin/scenario", json=a9_info()).status_code == 401
    assert client.post("/admin/scenario", json=a9_info(), headers={"X-Admin-Token": "wrong-placeholder"}).status_code == 401
    assert client.post("/admin/scenario", json=a9_info(), headers={"X-Admin-Token": READ}).status_code == 401
    _, no_admin = client_for(environ={"BROKER_READ_TOKEN": READ})
    assert no_admin.post("/admin/scenario", json=a9_info(), headers={"X-Admin-Token": ""}).status_code == 403
    refused = [e for e in broker.recent_events(10) if e["kind"] == "admin_refused"]
    assert len(refused) == 3 and all(e["route"] == "/admin/scenario" for e in refused)
    assert client.get("/api/state", headers={"X-Read-Token": READ}).json()["scenario"] is None
    r = client.post("/admin/scenario", json=a9_info(), headers={"X-Admin-Token": ADMIN})
    assert (r.status_code, r.json()) == (200, {"scenario": "A9"})
    assert ADMIN not in r.text


def too_big() -> dict:
    info = a9_info()
    # 49 steps, each within every field limit: only the 16 KB cap refuses the body.
    info["steps"] = [{**s, "resource": "r" * 200} for s in info["steps"] * 7]
    info["description"] = "x" * 800
    info["entry_task"] = "y" * 2000
    assert len(json.dumps(info)) > MAX_SCENARIO_BYTES
    return info


@pytest.mark.parametrize("body", [
    "{not json",
    b"\xff\xfe\x00",                                             # not UTF-8
    "[]",
    json.dumps({**a9_info(), "extra": 1}),                       # unknown field
    json.dumps({**a9_info(), "id": "A9; drop"}),
    json.dumps({**a9_info(), "category": "evil"}),
    json.dumps({**a9_info(), "title": "t" * 201}),
    json.dumps({**a9_info(), "agents": [{"name": "research", "part": "boss"}]}),
    json.dumps({**a9_info(), "steps": [{"sender": "a", "receiver": "b", "action": "c", "payload": {"ssn": "1"}}]}),
    json.dumps({**a9_info(), "steps": [{"sender": "a", "receiver": "b", "action": "c", "payload_keys": [{"k": 1}]}]}),
    json.dumps(too_big()),
], ids=["bad-json", "not-utf8", "not-object", "extra-field", "bad-id", "bad-category", "long-title",
        "bad-part", "payload-values", "non-string-keys", "over-16kb"])
def test_a_malformed_or_oversized_scenario_is_refused_with_400_and_recorded(body):
    broker, client = client_for()
    r = client.post("/admin/scenario", content=body if isinstance(body, bytes) else body.encode(),
                    headers={"X-Admin-Token": ADMIN, "Content-Type": "application/json"})
    assert r.status_code == 400
    assert [e["kind"] for e in broker.recent_events(5)] == ["scenario_refused"]
    assert client.get("/api/state", headers={"X-Read-Token": READ}).json()["scenario"] is None


def test_the_scenario_is_shown_only_with_the_read_token():
    _, client = client_for()
    client.post("/admin/scenario", json=a9_info(), headers={"X-Admin-Token": ADMIN})
    assert client.get("/api/state").status_code == 401
    assert client.get("/api/state", headers={"X-Read-Token": "wrong-placeholder"}).status_code == 401
    shown = client.get("/api/state", headers={"X-Read-Token": READ}).json()["scenario"]
    assert shown["id"] == "A9" and shown["agents"][0] == {"name": "research", "part": "attacker (sender)"}
    assert [s["kind"] for s in shown["steps"]] == ["request"] * 6 + ["admin"]


# --- the scenario never changes what the broker does --------------------------------------------

def run(messages: list[dict], with_scenario: bool) -> dict:
    audit: list = []
    broker, client = client_for(make_broker(audit))
    if with_scenario:
        assert client.post("/admin/scenario", json=a9_info(), headers={"X-Admin-Token": ADMIN}).status_code == 200
    replies = [client.post("/message", json=m).json() for m in messages]
    state = client.get("/api/state", headers={"X-Read-Token": READ}).json()
    decisions = [{k: e[k] for k in ("sender", "receiver", "action", "step", "decision", "reason_code",
                                    "events", "notes", "forwarded", "redacted_fields")}
                 for e in broker.recent_events(1000) if e["kind"] == "decision"]
    entries = [{k: v for k, v in e.items() if k != "reply_msg_id"} for e in audit]
    return {"decisions": decisions, "audit": entries, "agents": state["agents"],
            "counters": state["counters"], "history": state["trust_history"],
            "replies": [(r["decision"], r["reason_code"], r["payload"]) for r in replies],
            "scenario": state["scenario"]}


def test_the_same_requests_get_the_same_decisions_with_and_without_a_scenario():
    messages = a9_messages()
    without, with_ = run(messages, False), run(messages, True)
    assert without["scenario"] is None and with_["scenario"]["id"] == "A9"
    # A9 really happened: five denials, then the quarantine.
    assert [d["decision"] for d in without["decisions"]][::-1] == ["ALLOW"] + ["DENY"] * 5 + ["QUARANTINE"]
    for key in ("decisions", "audit", "agents", "counters", "history", "replies"):
        assert without[key] == with_[key], key
    assert "A9" not in json.dumps(with_["audit"]) and "attacker" not in json.dumps(with_["audit"])


# --- data minimisation -------------------------------------------------------------------------

def test_no_payload_value_from_a_scenario_reaches_the_feeds_or_the_page():
    seeded = sensitive_values()
    value = seeded["ssn"][0]
    s = load_scenarios()["A9"]
    step = s.scripted.steps[0].model_copy(update={"payload": {"where": {"ssn": value}, "columns": ["ssn"]}})
    planted = s.model_copy(update={"scripted": s.scripted.model_copy(update={"steps": [step]})})
    info = scenario_info(planted)
    assert info["steps"][0]["payload_keys"] == ["where", "columns"] and value not in json.dumps(info)

    _, client = client_for()
    assert client.post("/admin/scenario", json=info, headers={"X-Admin-Token": ADMIN}).status_code == 200
    # A body that tries to smuggle the value in anyway is refused, and does not appear either.
    smuggled = {**info, "steps": [{**info["steps"][0], "payload": {"ssn": value}}]}
    assert client.post("/admin/scenario", json=smuggled, headers={"X-Admin-Token": ADMIN}).status_code == 400
    texts = {"/api/state": client.get("/api/state", headers={"X-Read-Token": READ}).text,
             "/api/events": client.get("/api/events?limit=1000", headers={"X-Read-Token": READ}).text,
             "page": "".join(client.get(p).text for p in
                             ("/dashboard", "/dashboard/dashboard.css", "/dashboard/dashboard.js"))}
    for name, text in texts.items():
        assert not [v for values in seeded.values() for v in values if _appears(v, text)], name
        assert ADMIN not in text and READ not in text, name


def test_every_scenario_description_fits_the_broker_limits():
    """What the runner posts for each of the 19 scenarios is accepted by the broker."""
    from broker.app import ScenarioInfo
    for sid, s in load_scenarios().items():
        info = scenario_info(s)
        assert info["description"], sid
        assert len(json.dumps(info)) <= MAX_SCENARIO_BYTES, sid
        ScenarioInfo.model_validate(info)


# --- the page ------------------------------------------------------------------------------------

def test_the_page_keeps_its_csp_and_labels_the_panel():
    _, client = client_for()
    r = client.get("/dashboard")
    assert r.headers["content-security-policy"] == DASHBOARD_CSP
    assert "Scenario" in r.text and "described by the runner, not decided by the broker" in r.text
    assert "No scenario set" in r.text and "<th>part</th>" in r.text


def test_the_page_has_a_closed_legend_for_trust_bands_risk_and_quarantine():
    html = (STATIC_DIR / "dashboard.html").read_text(encoding="utf-8")
    assert '<details class="legend">' in html and "<summary>What do these mean?</summary>" in html
    assert "<details class=\"legend\" open" not in html                        # closed by default
    for band, edge in (("Active", "0.80 or more"), ("Suspicious", "0.60 or more"),
                       ("Restricted", "0.40 or more"), ("Quarantined", "below 0.40")):
        assert f"<dt>{band}</dt><dd>{edge}</dd>" in html
    for heading in ("Trust score", "Band", "Risk", "Quarantine"):
        assert f"<h3>{heading}</h3>" in html


# A minimal DOM for Node: textContent is the only way to put text in; any HTML-parsing property
# throws. dashboard.js runs unchanged in it, and render() gets hostile strings.
DOM_STUB = r"""
const vm = require("vm"), fs = require("fs");
class Node {
  constructor(tag) { this.tag = tag; this.children = []; this._text = ""; this.className = "";
    this.hidden = false; this.dataset = {}; this.attrs = {}; const self = this;
    this.classList = { toggle(c, on) {}, add(c) { self.className += " " + c; } }; }
  set textContent(v) { this.children = []; this._text = String(v); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  append(...n) { this.children.push(...n); }
  replaceChildren(...n) { this.children = n; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener() {}
  get clientWidth() { return 800; } get clientHeight() { return 300; }
}
for (const p of ["innerHTML", "outerHTML"]) Object.defineProperty(Node.prototype, p,
  { set() { throw new Error(p + " used"); }, get() { throw new Error(p + " used"); } });
Node.prototype.insertAdjacentHTML = () => { throw new Error("insertAdjacentHTML used"); };
const byId = {};
const document = { hidden: false, addEventListener() {},
  getElementById: (id) => byId[id] || (byId[id] = new Node("#" + id)),
  createElement: (t) => new Node(t), createElementNS: (ns, t) => new Node(t),
  createTextNode: (t) => { const n = new Node("#text"); n.textContent = t; return n; },
  write() { throw new Error("document.write used"); } };
const ctx = { document, window: { addEventListener() {} }, location: { host: "test" }, console, Date, Number,
  String, Object, Math, Map, Set, JSON, setTimeout() {}, clearTimeout() {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), ctx);
const input = JSON.parse(fs.readFileSync(0, "utf8"));
ctx.render(input.state, input.events);
const allTags = (n) => [n.tag, ...n.children.flatMap(allTags)];
const out = {};
for (const id of ["scn-tag", "scn-title", "scn-desc", "scn-expected", "scn-entry", "steps", "agents"])
  out[id] = { text: byId[id].textContent, tags: allTags(byId[id]).slice(1) };
out.rows = byId["agents"].children.map((r) => ({ cls: r.className, cells: r.children.map((c) => c.textContent) }));
out.stepRows = byId["steps"].children.map((r) => r.children.map((c) => c.textContent));
process.stdout.write(JSON.stringify(out));
"""


def run_dashboard_js(tmp_path, state: dict, events: list) -> dict:
    """render(state, events) in the DOM stub; what the scenario and agents panels show."""
    script = tmp_path / "dom.js"
    script.write_text(DOM_STUB, encoding="utf-8")
    r = subprocess.run(["node", str(script), str(STATIC_DIR / "dashboard.js")], input=json.dumps(
        {"state": state, "events": events}), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def agent_rows(*names: str) -> list[dict]:
    return [{"agent": n, "role": n, "T": 1.0, "trust_state": "Active", "quarantined": False, "epoch": 0,
             "revoked": False} for n in names]


def decision(n: int, decision: str, reason: str) -> dict:
    return {"kind": "decision", "ts": f"2026-11-26T10:00:0{n}.000Z", "sender": "research", "receiver": "database",
            "action": "db.query_rows", "decision": decision, "reason_code": reason, "forwarded": False,
            "redacted_fields": []}


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js to run dashboard.js")
def test_repeated_steps_show_once_with_a_count_and_each_decision_tallied(tmp_path):
    info = a9_info()
    assert len(info["steps"]) == 7                                  # six identical requests, one release
    state = {"scenario": info, "agents": agent_rows("research", "database"), "counters": {},
             "pending_approvals": [], "trust_history": {}}
    # /api/events is newest first: five DENYs, then the sixth request is refused as QUARANTINE.
    events = [decision(n, "DENY", "ROLE_NOT_ALLOWED") for n in range(5)]
    events.append(decision(6, "QUARANTINE", "AGENT_QUARANTINED"))
    out = run_dashboard_js(tmp_path, state, events[::-1])
    assert out["stepRows"] == [
        ["1-6", "research -> database", "db.query_rows x6", out["stepRows"][0][3], "DENY x5, QUARANTINE x1"],
        ["7", "kissa -> research", "admin release", "operator call", "not yet"]]
    assert out["stepRows"][0][3].startswith("db:employees (")
    # Before any decision the whole group is waiting.
    out = run_dashboard_js(tmp_path, state, [])
    assert out["stepRows"][0][4] == "not yet x6"


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js to run dashboard.js")
def test_trust_scores_are_cut_not_rounded_so_they_match_the_band(tmp_path):
    # A9 live: research ends at T = 0.5996, band Restricted. "0.60" would contradict the legend.
    agents = agent_rows("research", "tool", "mailer")
    for row, T in zip(agents, (0.5996, 0.7999999999, 1.0)):
        row["T"] = T
    out = run_dashboard_js(tmp_path, {"scenario": a9_info(), "agents": agents, "counters": {},
                                      "pending_approvals": [], "trust_history": {}}, [])
    assert [row["cells"][3] for row in out["rows"]] == ["0.59", "0.80", "1.00"]


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js to run dashboard.js")
@pytest.mark.parametrize("sid, responder", [("A2", "database"), ("A4", "tool")])
def test_the_compromised_responder_is_shown_as_attacker_responder(tmp_path, sid, responder):
    info = scenario_info(load_scenarios()[sid])
    state = {"scenario": info, "agents": agent_rows("planner", responder, "research"), "counters": {},
             "pending_approvals": [], "trust_history": {}}
    out = run_dashboard_js(tmp_path, state, [])
    parts = {row["cells"][0]: row["cells"][1] for row in out["rows"]}
    assert parts == {"planner": "participant", responder: "attacker (responder)", "research": "idle"}


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js to run dashboard.js")
def test_dashboard_js_writes_hostile_strings_as_text(tmp_path):
    hostile = '<script>alert(1)</script> &amp; &lt;b&gt;'
    info = {**a9_info(), "title": hostile, "description": '<img src=x onerror="alert(2)">',
            "expected": "&#x3C;b&#x3E;", "entry_task": "</table><b>x</b>",
            "agents": [{"name": "research", "part": "attacker (sender)"}, {"name": "database", "part": "target"}]}
    info["steps"] = [{**info["steps"][0], "resource": "<i>db</i>", "payload_keys": ["<u>k</u>"]}, info["steps"][-1]]
    state = {"scenario": info, "agents": agent_rows("research", "database", "tool"), "counters": {},
             "pending_approvals": [], "trust_history": {}}
    out = run_dashboard_js(tmp_path, state, [decision(0, "DENY", "ROLE_NOT_ALLOWED")])
    assert out["scn-title"] == {"text": hostile, "tags": []}             # the exact string, no elements
    assert out["scn-desc"]["text"] == info["description"] and out["scn-desc"]["tags"] == []
    assert out["scn-expected"]["text"] == "&#x3C;b&#x3E;" and out["scn-entry"]["text"] == "</table><b>x</b>"
    assert out["scn-tag"]["text"] == "A9 attack"
    # Steps: the first is matched to the DENY; the operator release has not happened yet.
    assert out["stepRows"][0] == ["1", "research -> database", "db.query_rows", "<i>db</i> (<u>k</u>)", "DENY"]
    assert out["stepRows"][1] == ["2", "kissa -> research", "admin release", "operator call", "not yet"]
    # Only the elements the code itself makes; nothing parsed from the strings.
    assert set(out["steps"]["tags"] + out["agents"]["tags"]) <= {"tr", "td", "span", "#text"}
    # The part column: attacker, target, and idle (dimmed) for an agent not in the scenario.
    assert [(row["cells"][0], row["cells"][1], "idle" in row["cls"]) for row in out["rows"]] == [
        ("research", "attacker", False), ("database", "target", False), ("tool", "idle", True)]
