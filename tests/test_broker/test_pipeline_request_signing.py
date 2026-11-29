"""A5 part one, end to end in one process: the broker signs every request it forwards (start()
configures broker/transport/signing.py with the audit key; _forward() signs the exact bytes it sends)
and a real agent wrapper with REQUIRE_BROKER_SIGNATURE=1 checks them. The forwarding token
(X-Broker-Token) stays in place next to the signature.

The broker's HTTP client is bridged to the wrapper app, so the bytes and headers the broker sends
are exactly what the wrapper receives. Keys are generated into a temp folder."""

import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from broker.identity.keys import private_key_to_text, public_jwk
from broker.pipeline import Broker, Modules
from broker.policy.engine import PolicyResult
from broker.transport import signing
from contracts import Envelope, new_request
from wrapper.app import create_app
from wrapper.config import Settings

FORWARD = "forward-placeholder-secret"     # the per-run forwarding secret, a test value
PASSED = ("content-type", "x-broker-token", "x-broker-signature")


@pytest.fixture
def broker_key(tmp_path):
    key = Ed25519PrivateKey.generate()
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "broker_signing.key").write_text(private_key_to_text(key) + "\n", encoding="utf-8")
    (keys / "broker_signing.pub").write_text(json.dumps(public_jwk(key.public_key())) + "\n", encoding="utf-8")
    yield keys
    signing.reset()                                         # the module keeps the key; tests stay apart


def human_for_email(env, identity):
    """Policy stub: tool.send_email_external waits for a human; the rest is allowed."""
    human = env.action == "tool.send_email_external"
    return PolicyResult(verdict="ALLOW", action_class="Conditional" if human else "Permitted",
                        reason_code="NEEDS_APPROVAL" if human else "POLICY_ALLOW", needs_human=human)


class World:
    """A broker (real audit, so start() loads the key) forwarding to a real 'dummy' agent wrapper."""

    def __init__(self, tmp_path, keys, start=True):
        self.sent: list[httpx.Request] = []
        self.answers: list[int] = []
        self.agent = TestClient(create_app(Settings(
            mode="broker", agent_name="dummy", log_dir=tmp_path / "agent-logs", broker_forward_token=FORWARD,
            require_broker_signature=True, broker_signing_pub=keys / "broker_signing.pub")))
        modules = Modules.with_real(["audit"])
        modules.evaluate_policy = human_for_email
        self.broker = Broker(modules, client=httpx.Client(transport=httpx.MockTransport(self.bridge)),
                             agent_urls={"dummy": "http://dummy.test"},
                             environ={"BROKER_FORWARD_TOKEN": FORWARD})
        if start:
            self.broker.start(signing_key_path=keys / "broker_signing.key",
                              audit_log_path=tmp_path / "broker_audit.jsonl")

    def bridge(self, request: httpx.Request) -> httpx.Response:
        """The broker's request, as sent, into the wrapper app; its answer back."""
        self.sent.append(request)
        r = self.agent.post(request.url.path, content=request.content,
                            headers={k: v for k, v in request.headers.items() if k.lower() in PASSED})
        self.answers.append(r.status_code)
        return httpx.Response(r.status_code, content=r.content)

    def send(self, **fields):
        env = new_request(sender="planner", receiver="dummy", chain_so_far=["user"], **fields)
        return env, self.broker.handle(json.loads(env.model_dump_json()), {})


N1 = dict(action="db.query_aggregate", resource="db:project_costs", payload={"metric": "sum", "column": "amount"})
EMAIL = dict(action="tool.send_email_external", resource="email:external",
             payload={"to": ["x@example.test"], "subject": "s", "body": "b"})


def test_start_configures_request_signing_with_the_audit_key(tmp_path, broker_key):
    w = World(tmp_path, broker_key)
    assert w.broker.health()["startup"]["request_signing"] is True
    assert w.broker.health()["startup"]["audit_configured"] is True


def test_a_normal_forwarded_request_is_signed_and_accepted(tmp_path, broker_key):
    w = World(tmp_path, broker_key)
    env, out = w.send(**N1)
    assert (out.decision, out.reason_code) == ("ALLOW", "POLICY_ALLOW") and out.payload["status"] == "ok"
    [req] = w.sent
    assert w.answers == [200]
    # The forwarding token is still sent, next to the signature over the exact bytes sent.
    assert req.headers["x-broker-token"] == FORWARD
    header = req.headers["x-broker-signature"]
    assert header.startswith("v1;ts=")
    assert Envelope.model_validate_json(req.content).msg_id == env.msg_id
    verifier = signing.RequestVerifier.from_file(broker_key / "broker_signing.pub")
    assert verifier.check(header, req.content).ok                     # it verifies against those bytes


def test_every_forward_gets_its_own_signature(tmp_path, broker_key):
    w = World(tmp_path, broker_key)
    for _ in range(3):
        assert w.send(**N1)[1].decision == "ALLOW"
    assert w.answers == [200, 200, 200]
    assert len({r.headers["x-broker-signature"] for r in w.sent}) == 3


def test_an_approved_hitl_request_is_signed_when_it_is_forwarded_and_accepted(tmp_path, broker_key):
    w = World(tmp_path, broker_key)
    env, out = w.send(**EMAIL)
    assert (out.decision, out.reason_code) == ("HITL", "HITL_PENDING")
    assert w.sent == []                                             # nothing forwarded while it waits
    approval_id = w.broker.state()["pending_approvals"][-1]["approval_id"]
    result = w.broker.approve(approval_id, by="kissa")
    assert result["result"]["forwarded"] is True and result["result"]["decision"] == "ALLOW"
    [req] = w.sent
    assert w.answers == [200]
    assert Envelope.model_validate_json(req.content).msg_id == env.msg_id   # the original request
    assert req.headers["x-broker-signature"].startswith("v1;ts=")         # signed at approval time


def test_without_a_signing_key_the_wrapper_refuses_so_it_fails_closed(tmp_path, broker_key):
    # A broker that was not started (no key) forwards without X-Broker-Signature; the agent refuses it
    # and the broker answers the sender with a forward failure, not the agent's result.
    w = World(tmp_path, broker_key, start=False)
    _, out = w.send(**N1)
    [req] = w.sent
    assert "x-broker-signature" not in req.headers
    assert w.answers == [403]
    # The pipeline's existing forward-failure answer: policy allowed it, the agent did not take it.
    assert (out.decision, out.reason_code) == ("ALLOW", "FORWARD_FAILED")
    assert out.payload["status"] == "error" and "HTTP 403" in out.payload["error"]
    assert w.broker.health()["startup"]["request_signing"] is False
