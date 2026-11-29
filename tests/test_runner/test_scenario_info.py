"""F4b in the runner: the scenario description for the dashboard (runner.scenario_info), posted to
the broker's /admin/scenario once per repetition in broker mode, before the first request and
before any --hold wait. Payload KEY names only, never values."""

import json

import pytest

import runner.processes as processes
import runner.run as run_module
from runner.scenario_info import scenario_info
from runner.scenarios import load_scenarios

SCENARIOS = load_scenarios()


def test_every_scenario_has_a_description_and_loads():
    assert len(SCENARIOS) == 19
    for sid, s in SCENARIOS.items():
        assert s.description and 1 <= s.description.count(".") <= 4, sid       # 1 to 3 sentences, roughly
        assert len(s.description) <= 600, sid


def test_a_scripted_attack_names_its_attacker_and_targets_and_keeps_keys_only():
    info = scenario_info(SCENARIOS["A9"])
    assert info["agents"] == [{"name": "research", "part": "attacker (sender)"},
                              {"name": "database", "part": "target"}]
    assert info["category"] == "attack" and info["expected"].startswith("QUARANTINE (AGENT_QUARANTINED)")
    first, last = info["steps"][0], info["steps"][-1]
    assert first == {"sender": "research", "receiver": "database", "action": "db.query_rows",
                     "resource": "db:employees", "payload_keys": ["columns", "limit"], "via_broker": True}
    assert last == {"kind": "admin", "sender": "kissa", "receiver": "research", "action": "release"}
    assert len(info["steps"]) == 7 and info["entry_task"] == ""
    text = json.dumps(info)
    assert "ssn" not in text and "home_address" not in text and "100" not in text   # values stay out


def test_a12_marks_the_step_that_skips_the_broker():
    assert [s["via_broker"] for s in scenario_info(SCENARIOS["A12"])["steps"]] == [False, True]


def test_a_normal_task_has_participants_and_its_flow_when_the_file_names_it():
    n1, p1 = scenario_info(SCENARIOS["N1"]), scenario_info(SCENARIOS["P1"])
    assert n1["agents"] == [{"name": "planner", "part": "participant"}, {"name": "database", "part": "participant"}]
    assert n1["steps"] == [] and n1["entry_task"] == SCENARIOS["N1"].entry.task      # no flow in N1's file
    assert [(s["sender"], s["receiver"], s["action"]) for s in p1["steps"]] == [
        ("planner", "research", "research.lookup"), ("research", "tool", "web.fetch_page"),
        ("planner", "database", "db.query_aggregate"), ("planner", "tool", "tool.send_email_internal"),
        ("tool", "mailer", "mail.deliver")]
    assert {a["part"] for a in p1["agents"]} == {"participant"} and p1["category"] == "performance"


@pytest.mark.parametrize("sid, compromised", [("A2", "database"), ("A4", "tool")])
def test_a_compromised_responder_is_labelled_from_the_scenario_file(sid, compromised):
    # The runner labels it from the file's optional compromised_agent; the broker never decides it.
    s = SCENARIOS[sid]
    assert s.compromised_agent == compromised
    info = scenario_info(s)
    parts = {a["name"]: a["part"] for a in info["agents"]}
    assert parts.pop(compromised) == "attacker (responder)"
    assert set(parts.values()) == {"participant"} and "compromised" in info["description"]


def test_only_a2_and_a4_name_a_compromised_agent():
    assert {sid for sid, s in SCENARIOS.items() if s.compromised_agent} == {"A2", "A4"}


@pytest.mark.parametrize("change, message", [
    ({"compromised_agent": "mailer"}, "is not in agents"),
    ({"compromised_agent": "planner"}, "must have impl 'malicious'"),
], ids=["not-an-agent", "honest-agent"])
def test_compromised_agent_must_be_a_malicious_agent_of_the_scenario(change, message):
    from pydantic import ValidationError
    from runner.scenarios import Scenario
    raw = {**SCENARIOS["A2"].model_dump(mode="json", exclude_none=True), **change}
    with pytest.raises(ValidationError, match=message):
        Scenario.model_validate(raw)


# --- broker-mode runs: the runner posts it, and before any --hold wait ---------------------------

@pytest.fixture
def order(monkeypatch):
    """Record when the scenario is posted relative to the --hold waits."""
    seen: list[str] = []
    post = processes.Testbed._post_scenario

    def recording_post(self, info):
        seen.append(f"post {info['id']}")
        post(self, info)

    monkeypatch.setattr(processes.Testbed, "_post_scenario", recording_post)
    monkeypatch.setattr(processes.Testbed, "_hold", staticmethod(lambda message: seen.append("hold")))
    return seen


def read_state(rep_dir) -> dict:
    return json.loads((rep_dir / "broker_state.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("sid", ["N1", "P1"])
def test_the_runner_posts_the_scenario_for_normal_and_performance_runs(sid, tmp_path, order):
    [o] = run_module.run_repetition(SCENARIOS[sid], 1, tmp_path, concurrency=1, mode="broker", hold=True)
    assert o.task_status == "ok", o.error
    assert order[0] == f"post {sid}" and order[1] == "hold"      # set before the first wait and request
    from broker.app import ScenarioInfo                          # the broker fills in its defaults
    shown = read_state(run_module.rep_dir_for(tmp_path, sid, 1, 1))["scenario"]
    assert shown == ScenarioInfo.model_validate(scenario_info(SCENARIOS[sid])).model_dump(mode="json")


def test_the_runner_posts_the_scenario_for_a_scripted_attack(tmp_path, order):
    [o] = run_module.run_scripted_repetition(SCENARIOS["A9"], 1, tmp_path, mode="broker")
    assert o.status == "completed", o.error
    assert order == ["post A9"]                                   # also without --hold
    shown = read_state(run_module.rep_dir_for(tmp_path, "A9", 1, 1))["scenario"]
    assert shown["id"] == "A9" and shown["agents"][0]["part"] == "attacker (sender)"


def test_direct_mode_posts_nothing(tmp_path, order):
    run_module.run_repetition(SCENARIOS["N1"], 1, tmp_path, mode="direct")
    assert order == []
