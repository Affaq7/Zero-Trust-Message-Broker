"""Fix 3: a quarantined RECEIVER gets nothing (step 3, RECEIVER_QUARANTINED, not counted against the
sender), approve() re-checks before forwarding, and the human's answer to a HITL request is what
counts for the sender's trust: approved = ALLOW, rejected = DENY (trust and V1), timeout = nothing.
Real trust engine and real defence manager; policy is a stub that sends external email to a human."""

import json

import httpx
import pytest

from broker.pipeline import HITL_TIMEOUT_SECONDS, RECEIVER_QUARANTINED, Broker, Modules
from broker.policy.engine import PolicyResult
from broker.trust.risk import FACTORS
from broker.trust.trust import TrustEngine
from contracts import Envelope, make_response, new_request
from contracts.payloads import ResponsePayload

EMAIL = dict(receiver="tool", action="tool.send_email_external", resource="email:external",
             payload={"to": ["x@example.test"], "subject": "s", "body": "b"})
N1 = dict(receiver="database", action="db.query_aggregate", resource="db:project_costs",
          payload={"metric": "sum", "column": "amount"})


def policy(env, identity):
    human = env.action == "tool.send_email_external"
    return PolicyResult(verdict="ALLOW", action_class="Conditional" if human else "Permitted",
                        reason_code="NEEDS_APPROVAL" if human else "POLICY_ALLOW", needs_human=human)


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        self.t += 0.01
        return self.t


class World:
    def __init__(self, real=("trust", "defence")):
        self.calls: list[Envelope] = []
        self.clock = Clock()
        modules = Modules.with_real(list(real))
        modules.evaluate_policy = policy
        self.broker = Broker(modules, client=httpx.Client(transport=httpx.MockTransport(self.receive)),
                             agent_urls={"database": "http://database.test", "tool": "http://tool.test"},
                             clock=self.clock)

    def receive(self, request):
        env = Envelope.model_validate_json(request.content)
        self.calls.append(env)
        return httpx.Response(200, content=make_response(env, ResponsePayload(
            status="ok", result={"sent": True})).model_dump_json())

    def send(self, sender="planner", **kw):
        fields = {**N1, **kw}
        env = new_request(sender=sender, chain_so_far=["user"], **fields)
        return self.broker.handle(json.loads(env.model_dump_json()), {})

    def hitl(self, sender="planner") -> str:
        out = self.send(sender, **EMAIL)
        assert (out.decision, out.reason_code) == ("HITL", "HITL_PENDING")
        return self.broker.state()["pending_approvals"][-1]["approval_id"]

    def quarantine(self, agent):
        for _ in range(5):                                        # V1: 5 denials in 60 s
            self.broker.modules.defence.record_decision(agent, "DENY", self.clock())
        assert self.broker.modules.defence.is_blocked(agent)

    def T(self, agent):
        return self.broker.modules.trust.get(agent).T

    def denials(self, agent) -> int:
        return len(self.broker.modules.defence._denials.get(agent, ()))


def hitl_is_neutral_in_the_engine() -> bool:
    return TrustEngine().update("x", "HITL", {f: "L" for f in FACTORS}, False).T == pytest.approx(1.0)


# --- step 3: the receiver is quarantined -----------------------------------------------------------

def test_a_request_to_a_quarantined_responder_is_denied_and_nothing_is_forwarded():
    w = World()
    w.quarantine("database")
    out = w.send()
    assert (out.decision, out.reason_code) == ("DENY", RECEIVER_QUARANTINED)
    assert w.calls == []
    [event] = [e for e in w.broker.recent_events(10) if e["kind"] == "decision"]
    assert event["step"] == 3 and event["forwarded"] is False


def test_the_senders_trust_and_v1_count_are_unchanged_by_a_quarantined_receiver():
    w = World()
    w.send()                                                      # one normal message first
    T0, denials0 = w.T("planner"), w.denials("planner")
    w.quarantine("database")
    for _ in range(8):                                            # more than V1's 5: still not counted
        assert w.send().reason_code == RECEIVER_QUARANTINED
    assert (w.T("planner"), w.denials("planner")) == (T0, denials0)
    assert not w.broker.modules.defence.is_blocked("planner")
    assert w.broker.modules.trust.get("planner").state == "Active"


# --- approve() re-checks before forwarding ------------------------------------------------------

def test_approve_after_the_receiver_was_quarantined_forwards_nothing():
    w = World()
    approval = w.hitl()
    T0 = w.T("planner")
    w.quarantine("tool")
    item = w.broker.approve(approval, "kissa")
    assert item["status"] == "approved"
    assert item["result"] == {"decision": "DENY", "reason_code": RECEIVER_QUARANTINED, "forwarded": False}
    assert w.calls == [] and w.T("planner") == T0 and w.denials("planner") == 0


def test_approve_after_the_sender_was_quarantined_forwards_nothing():
    w = World()
    approval = w.hitl()
    w.quarantine("planner")
    item = w.broker.approve(approval, "kissa")
    assert item["result"] == {"decision": "DENY", "reason_code": "AGENT_QUARANTINED", "forwarded": False}
    assert w.calls == []
    audit = [e for e in w.broker.recent_events(10) if e["kind"] == "decision"][0]
    assert (audit["reason_code"], audit["step"]) == ("AGENT_QUARANTINED", 3)


def test_approve_after_the_sender_was_revoked_forwards_nothing():
    w = World(real=("trust",))           # the real revocation needs a credential registry; stub here

    approval = w.hitl()
    w.broker.revoke("planner", "amna")
    item = w.broker.approve(approval, "kissa")
    assert item["result"] == {"decision": "DENY", "reason_code": "AGENT_REVOKED", "forwarded": False}
    assert w.calls == []


def test_an_approved_request_is_forwarded_and_recorded_as_an_allow():
    w = World()
    approval = w.hitl()
    item = w.broker.approve(approval, "kissa")
    assert item["result"]["decision"] == "ALLOW" and item["result"]["forwarded"] is True
    assert [c.action for c in w.calls] == ["tool.send_email_external"]
    audit = [e for e in w.broker.recent_events(10) if e["kind"] == "decision"][0]
    assert audit["forwarded"] is True


# --- HITL and trust ------------------------------------------------------------------------------------

def test_a_planner_whose_external_emails_are_all_approved_keeps_its_trust():
    # The engine treats a waiting HITL as neutral (Amna, PR #26); the approvals add ALLOWs.
    assert hitl_is_neutral_in_the_engine()
    w = World()
    for _ in range(12):                                           # before the fix: Suspicious after 9
        w.broker.approve(w.hitl(), "kissa")
    st = w.broker.modules.trust.get("planner")
    assert st.T == pytest.approx(1.0) and st.state == "Active"
    assert len(w.calls) == 12


def test_a_rejected_request_counts_as_a_deny_for_trust_and_v1():
    w = World()
    approval = w.hitl()
    T0 = w.T("planner")
    item = w.broker.reject(approval, "kissa")
    assert item["result"] == {"decision": "DENY", "reason_code": "HITL_REJECTED", "forwarded": False}
    assert w.T("planner") < T0 and w.denials("planner") == 1
    assert w.calls == []


def test_five_rejections_quarantine_the_sender_like_five_denials():
    w = World()
    for _ in range(5):
        w.broker.reject(w.hitl(), "kissa")
    assert w.broker.modules.defence.is_blocked("planner")
    assert w.send().reason_code == "AGENT_QUARANTINED"
    assert [e for e in w.broker.recent_events(50) if e["kind"] == "quarantine"]


def test_a_timeout_counts_for_nothing():
    w = World()
    approval = w.hitl()
    T0, history0 = w.T("planner"), list(w.broker.state()["trust_history"].get("planner", []))
    w.clock.t += HITL_TIMEOUT_SECONDS + 1
    w.send(sender="research")                                     # the next message runs the expiry
    assert w.broker.approval(approval)["status"] == "expired"
    assert w.T("planner") == T0 and w.denials("planner") == 0
    assert w.broker.state()["trust_history"].get("planner", []) == history0
    assert [c.sender for c in w.calls] == ["research"]           # the expired email was never sent
