"""F2-A: runner helpers for --mode broker (per-run keys, process environment, results fields).

No processes are started here except the credentials script; the end-to-end broker run is
in test_mode_option.py. The real keys/ folder is never written."""

import json
import sys
import types
from pathlib import Path

import pytest

import runner.run as run_module
from runner.processes import (
    REPO_ROOT,
    Testbed,
    TestbedConfig,
    default_broker_real,
    issue_run_credentials,
)
from runner.processes import SIGNING_PUB, ensure_signing_key, require_signing_key_pair
from runner.results import broker_decision_cell

AGENTS = [{"name": "planner"}, {"name": "database"}]


def test_default_broker_real_is_every_module_on_main(monkeypatch):
    assert default_broker_real() == ["identity", "policy", "risk", "trust", "burst",
                                     "validate", "defence", "audit", "content"]
    import broker.pipeline as pipeline
    monkeypatch.setattr(pipeline, "_module_exists", lambda path: path not in (
        "broker.intercept.validate", "broker.defence.quarantine", "broker.audit.log", "broker.content"))
    assert default_broker_real() == ["identity", "policy", "risk", "trust", "burst"]   # older checkout


def test_run_credentials_go_to_a_new_folder_and_never_overwrite(tmp_path):
    out = tmp_path / "keys"
    issue_run_credentials(sys.executable, out)
    assert sorted(p.stem for p in out.glob("*.json")) == ["database", "mailer", "planner", "research",
                                                         "research-2", "research-stolen", "tool"]
    with pytest.raises(RuntimeError, match="already exist"):
        issue_run_credentials(sys.executable, out)                     # the script refuses to overwrite
    with pytest.raises(RuntimeError, match="must not go into keys/"):
        issue_run_credentials(sys.executable, REPO_ROOT / "keys")


def test_broker_mode_environment(tmp_path):
    tb = Testbed(TestbedConfig(agents=AGENTS, run_dir=tmp_path, mode="broker", broker_real=["identity", "policy"]))
    tb._plan()
    try:
        keys = tb.secrets_dir / "keys"
        assert keys.is_dir() and REPO_ROOT not in keys.resolve().parents      # outside the repo
        broker = tb.procs["broker"]
        assert broker.app == "broker.app:app"
        assert broker.env["BROKER_REAL"] == "identity,policy" and broker.env["BROKER_KEYS_DIR"] == str(keys)
        assert len(broker.env["BROKER_ADMIN_TOKEN"]) >= 32 and broker.env["BROKER_SIGNING_KEY"] == ""
        assert broker.env["AGENT_URLS"] == tb.procs["planner"].env["AGENT_URLS"]
        for name in ("planner", "database"):
            env = tb.procs[name].env
            assert (env["MODE"], env["BROKER_URL"], env["AGENT_CREDENTIALS"], env["AGENT_KEYS_DIR"]) == (
                "broker", broker.url, name, str(keys))
            assert "BROKER_ADMIN_TOKEN" not in env                          # agents never get the admin token
            # No real audit: the broker has no key to sign with, so agents do not require it.
            assert env["REQUIRE_BROKER_SIGNATURE"] == "0" and env["BROKER_SIGNING_PUB"] == str(SIGNING_PUB)
    finally:
        tb.stop()
    assert not keys.exists()                                                # the run's keys are removed


def test_direct_mode_environment_has_no_broker_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("BROKER_URL", "http://leak.test")                    # the operator's shell must not leak in
    tb = Testbed(TestbedConfig(agents=AGENTS, run_dir=tmp_path))
    tb._plan()
    assert "broker" not in tb.procs and tb.secrets_dir is None
    for p in tb.procs.values():
        assert not any(k.startswith("BROKER_") for k in p.env)
        assert "AGENT_CREDENTIALS" not in p.env and "AGENT_KEYS_DIR" not in p.env


def test_broker_decision_cell():
    events = [{"decision": "ALLOW", "reason_code": "POLICY_ALLOW"},
              {"decision": "DENY", "reason_code": "DELEGATION_EXCEEDS_DELEGATOR"}]
    assert broker_decision_cell(events) == "ALLOW:POLICY_ALLOW; DENY:DELEGATION_EXCEEDS_DELEGATOR"


def test_collect_broker_keeps_decisions_per_trace_oldest_first(monkeypatch):
    class Resp:
        def __init__(self, data):
            self.data = data

        def json(self):
            return self.data

    health = {"real": ["verify_identity"], "stubbed": ["append"], "modules": {"identity": "real"}, "ignored": {}}
    events = [  # newest first, as /api/events returns them
        {"kind": "decision", "trace_id": "t1", "msg_id": "m2", "decision": "DENY", "reason_code": "X", "payload": "no"},
        {"kind": "release", "agent": "planner"},
        {"kind": "decision", "trace_id": "other", "msg_id": "m9", "decision": "ALLOW"},
        {"kind": "decision", "trace_id": "t1", "msg_id": "m1", "decision": "ALLOW", "reason_code": "POLICY_ALLOW"},
    ]
    monkeypatch.setattr(run_module.httpx, "get",
                        lambda url, **kw: Resp(health if url.endswith("/health") else {"events": events}))
    info, per_trace = run_module.collect_broker("http://broker.test", ["t1"])
    assert info == {"mode": "broker", "broker_real": ["verify_identity"], "stubbed": ["append"],
                    "modules": {"identity": "real"}, "ignored": {}}
    assert [(e["msg_id"], e["decision"]) for e in per_trace["t1"]] == [("m1", "ALLOW"), ("m2", "DENY")]
    assert "payload" not in per_trace["t1"][1]


def test_the_broker_runs_with_one_worker(tmp_path):
    tb = Testbed(TestbedConfig(agents=AGENTS, run_dir=tmp_path, mode="broker", broker_real=["identity"]))
    tb._plan()
    try:
        assert tb.procs["broker"].extra_args == ("--workers", "1")
        assert all(p.extra_args == () for name, p in tb.procs.items() if name != "broker")
    finally:
        tb.stop()


def test_audit_signing_key_is_created_only_when_the_public_key_is_missing(tmp_path, monkeypatch):
    import runner.processes as processes
    calls = []

    class Done:
        returncode, stderr = 0, ""

    monkeypatch.setattr(processes.subprocess, "run", lambda args, **kw: calls.append((args, kw["cwd"])) or Done())
    pub = tmp_path / "broker_signing.pub"
    assert ensure_signing_key(sys.executable, pub) is True
    assert calls == [([sys.executable, "-m", "broker.audit.signing_key", "create"], REPO_ROOT)]
    pub.write_text("{}", encoding="utf-8")
    assert ensure_signing_key(sys.executable, pub) is False and len(calls) == 1      # never again


def test_audit_run_uses_the_repo_signing_key_and_a_per_run_audit_log(tmp_path, monkeypatch):
    import runner.processes as processes
    monkeypatch.setattr(processes, "ensure_signing_key", lambda python: False)
    monkeypatch.setattr(processes, "require_signing_key_pair", lambda: None)
    tb = Testbed(TestbedConfig(agents=AGENTS, run_dir=tmp_path, mode="broker", broker_real=["identity", "audit"]))
    tb._plan()
    try:
        env = tb.procs["broker"].env
        assert env["BROKER_SIGNING_KEY"] == str(REPO_ROOT / "keys" / "broker_signing.key")
        # A5: the broker signs forwarded requests with that key; every agent checks with the public one.
        for name in ("planner", "database"):
            agent = tb.procs[name].env
            assert agent["REQUIRE_BROKER_SIGNATURE"] == "1"
            assert agent["BROKER_SIGNING_PUB"] == str(REPO_ROOT / "keys" / "broker_signing.pub")
            assert "BROKER_SIGNING_KEY" not in agent                       # agents never get the private key
        assert env["LOG_DIR"] == str(tmp_path / "logs")                     # audit log under this run
        assert REPO_ROOT / "keys" not in Path(env["BROKER_KEYS_DIR"]).parents   # agent keys stay outside
    finally:
        tb.stop()


@pytest.mark.parametrize("present, missing", [
    ((), "keys/broker_signing.key and keys/broker_signing.pub are missing"),
    (("broker_signing.key",), "keys/broker_signing.pub is missing"),
    (("broker_signing.pub",), "keys/broker_signing.key is missing"),
], ids=["neither", "no-public", "no-private"])
def test_a_signed_run_needs_both_halves_of_the_broker_key(tmp_path, present, missing):
    for name in present:
        (tmp_path / name).write_text("x", encoding="utf-8")
    with pytest.raises(RuntimeError, match=missing + r": with neither file present, run"):
        require_signing_key_pair(tmp_path / "broker_signing.key", tmp_path / "broker_signing.pub")
    for name in ("broker_signing.key", "broker_signing.pub"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    require_signing_key_pair(tmp_path / "broker_signing.key", tmp_path / "broker_signing.pub")   # both: fine
