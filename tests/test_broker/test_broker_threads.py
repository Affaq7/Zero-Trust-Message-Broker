"""The broker's worker-thread limit (BROKER_THREAD_LIMIT) and the DEBUG log of the proof's age at
verification. The pipeline holds a thread while it forwards, and nested forwards hold two, so
anyio's default of 40 threads is too few for 50 concurrent P1 tasks; a request that waits for a
thread can then fail the 30 s proof window (PROOF_STALE), which stays as it is."""

import json
import logging
import time

import anyio.to_thread
import httpx
import pytest
from fastapi.testclient import TestClient

from broker.app import DEFAULT_THREAD_LIMIT, MAX_THREAD_LIMIT, THREAD_LIMIT_ENV_VAR, create_app, thread_limit
from broker.identity.keys import b64url
from broker.pipeline import Broker, BrokerStartupError, Modules
from contracts import Envelope, make_response, new_request
from contracts.payloads import ResponsePayload
from contracts.tokens import PROOF_HEADER


def receiver(request):
    env = Envelope.model_validate_json(request.content)
    return httpx.Response(200, content=make_response(env, ResponsePayload(status="ok")).model_dump_json())


def stub_broker() -> Broker:
    return Broker(Modules(), client=httpx.Client(transport=httpx.MockTransport(receiver)),
                  agent_urls={"database": "http://database.test"}, environ={})


# --- the setting ---------------------------------------------------------------------------------------

def test_the_default_is_large_enough_for_50_tasks_with_nested_forwards():
    assert thread_limit({}) == DEFAULT_THREAD_LIMIT == 200
    assert thread_limit({THREAD_LIMIT_ENV_VAR: " 64 "}) == 64
    assert thread_limit({THREAD_LIMIT_ENV_VAR: str(MAX_THREAD_LIMIT)}) == MAX_THREAD_LIMIT


@pytest.mark.parametrize("value", ["0", "-1", "abc", "2.5", str(MAX_THREAD_LIMIT + 1)])
def test_a_bad_value_stops_startup(value):
    with pytest.raises(BrokerStartupError, match=f"{THREAD_LIMIT_ENV_VAR} must be a whole number"):
        thread_limit({THREAD_LIMIT_ENV_VAR: value})
    with pytest.raises(BrokerStartupError):
        create_app(stub_broker(), environ={THREAD_LIMIT_ENV_VAR: value}, start=False)


@pytest.mark.parametrize("environ, expected", [({}, DEFAULT_THREAD_LIMIT), ({THREAD_LIMIT_ENV_VAR: "75"}, 75)])
def test_the_running_app_uses_the_limit_for_its_thread_pool(environ, expected):
    app = create_app(stub_broker(), environ=environ, start=False)

    async def tokens() -> float:
        return anyio.to_thread.current_default_thread_limiter().total_tokens

    with TestClient(app) as client:                     # runs the app's startup (lifespan)
        assert client.portal.call(tokens) == expected
        assert client.get("/health").json()["thread_limit"] == expected


# --- the proof's age, logged at DEBUG when it is checked ------------------------------------------------

def fake_proof(iat: int) -> str:
    """A proof-shaped value with only an iat; the stub identity check does not look at it."""
    part = lambda d: b64url(json.dumps(d).encode("utf-8"))
    return f"{part({'alg': 'EdDSA'})}.{part({'iat': iat})}.{b64url(b'sig')}"


def handle(broker: Broker, headers: dict):
    env = new_request(sender="planner", receiver="database", action="db.query_aggregate",
                      resource="db:project_costs", payload={"metric": "sum", "column": "amount"},
                      chain_so_far=["user"])
    return broker.handle(json.loads(env.model_dump_json()), headers)


def test_the_proof_age_is_logged_at_debug_when_it_is_checked(caplog):
    caplog.set_level(logging.DEBUG, logger="broker")
    handle(stub_broker(), {PROOF_HEADER.lower(): fake_proof(int(time.time()) - 12)})
    [line] = [r.getMessage() for r in caplog.records if "proof age" in r.getMessage()]
    assert line.startswith("proof age at verification: 1") and "sender planner, ok" in line
    age = float(line.split(": ")[1].split(" s")[0])
    assert 12 <= age < 14


def test_no_proof_logs_an_unknown_age_and_nothing_is_logged_above_debug(caplog):
    caplog.set_level(logging.DEBUG, logger="broker")
    handle(stub_broker(), {})
    assert any("proof age at verification: unknown" in r.getMessage() for r in caplog.records)
    caplog.clear()
    caplog.set_level(logging.INFO, logger="broker")
    handle(stub_broker(), {PROOF_HEADER: fake_proof(int(time.time()))})
    assert not any("proof age" in r.getMessage() for r in caplog.records)
