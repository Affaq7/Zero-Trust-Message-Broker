"""A5 part one, the wrapper side: with MODE=broker and REQUIRE_BROKER_SIGNATURE=1, /message checks
X-Broker-Signature with the broker's PUBLIC key (BROKER_SIGNING_PUB) before it parses the envelope,
using Amna's broker/transport/signing.py (real keys, real RequestVerifier, real wrapper app).

Keys are generated into a temp folder; the real keys/ folder is never used."""

import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from broker.identity.keys import public_jwk
from broker.transport.signing import (BROKER_SIGNATURE_INVALID, BROKER_SIGNATURE_REPLAYED,
                                      BROKER_SIGNATURE_STALE, sign_request)
from contracts import Envelope, new_request
from wrapper.app import create_app
from wrapper.config import ConfigError, Settings, load_settings

FORWARD = "forward-placeholder-secret"     # the per-run forwarding secret (X-Broker-Token), a test value


@pytest.fixture
def broker_key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def pub_file(tmp_path, broker_key):
    path = tmp_path / "keys" / "broker_signing.pub"
    path.parent.mkdir()
    path.write_text(json.dumps(public_jwk(broker_key.public_key())) + "\n", encoding="utf-8")
    return path


def agent(tmp_path, pub_file, **over):
    """A broker-mode agent that requires the broker signature, called as the broker calls it."""
    settings = dict(mode="broker", agent_name="dummy", log_dir=tmp_path / "logs", broker_forward_token=FORWARD,
                    require_broker_signature=True, broker_signing_pub=pub_file)
    settings.update(over)
    client = TestClient(create_app(Settings(**settings)))
    client.headers["X-Broker-Token"] = FORWARD
    return client


def request_env() -> Envelope:
    return new_request(sender="planner", receiver="dummy", action="db.query_aggregate",
                       resource="db:employees", payload={"metric": "count"}, chain_so_far=["user"])


def signed(key, env=None, ts=None) -> tuple[bytes, str]:
    env = env or request_env()
    body = env.model_dump_json().encode("utf-8")
    return body, sign_request(env, body, ts=ts, private_key=key)


def post(client, body, header):
    headers = {"Content-Type": "application/json"}
    if header is not None:
        headers["X-Broker-Signature"] = header
    return client.post("/message", content=body, headers=headers)


def refused(r, code):
    return r.status_code == 403 and r.json()["reason_code"] == code


# --- accepted ----------------------------------------------------------------------------------------

def test_a_request_signed_by_the_broker_is_accepted(tmp_path, pub_file, broker_key):
    body, header = signed(broker_key)
    r = post(agent(tmp_path, pub_file), body, header)
    assert r.status_code == 200 and r.json()["msg_type"] == "response"


# --- refused: invalid, replayed, stale ------------------------------------------------------------------

def test_a_forged_signature_is_invalid(tmp_path, pub_file, broker_key):
    body, header = signed(Ed25519PrivateKey.generate())          # an agent's own key, not the broker's
    assert refused(post(agent(tmp_path, pub_file), body, header), BROKER_SIGNATURE_INVALID)


def test_one_changed_body_byte_is_invalid(tmp_path, pub_file, broker_key):
    body, header = signed(broker_key)
    changed = body.replace(b'"count"', b'"counT"')                # still a valid envelope, one byte differs
    assert changed != body and len(changed) == len(body)
    Envelope.model_validate_json(changed)
    assert refused(post(agent(tmp_path, pub_file), changed, header), BROKER_SIGNATURE_INVALID)


@pytest.mark.parametrize("header", [None, "", "v1;ts=1;sig=short", "not a signature"],
                         ids=["missing", "empty", "malformed", "garbage"])
def test_a_missing_or_malformed_header_is_invalid(tmp_path, pub_file, broker_key, header):
    body, _ = signed(broker_key)
    assert refused(post(agent(tmp_path, pub_file), body, header), BROKER_SIGNATURE_INVALID)


def test_a_replayed_request_is_refused(tmp_path, pub_file, broker_key):
    client = agent(tmp_path, pub_file)
    body, header = signed(broker_key)
    assert post(client, body, header).status_code == 200
    assert refused(post(client, body, header), BROKER_SIGNATURE_REPLAYED)        # same bytes, same msg_id
    body2, header2 = signed(broker_key, request_env())                           # a new msg_id is fine
    assert post(client, body2, header2).status_code == 200


def test_an_old_timestamp_is_stale(tmp_path, pub_file, broker_key):
    body, header = signed(broker_key, ts=time.time() - 120)                      # older than 60 s
    assert refused(post(agent(tmp_path, pub_file), body, header), BROKER_SIGNATURE_STALE)


def test_a_refused_request_never_reaches_the_agent_or_the_message_log(tmp_path, pub_file, broker_key):
    body, header = signed(Ed25519PrivateKey.generate())
    assert post(agent(tmp_path, pub_file), body, header).status_code == 403
    assert not list((tmp_path / "logs").glob("*.jsonl"))                         # nothing was parsed


# --- order and scope -------------------------------------------------------------------------------------

def test_the_forwarding_token_is_still_checked_first(tmp_path, pub_file, broker_key):
    client = agent(tmp_path, pub_file)
    del client.headers["X-Broker-Token"]
    body, header = signed(broker_key)
    r = post(client, body, header)
    assert r.status_code == 401 and "reason_code" not in r.json()           # refused by the token (A12)


def test_signature_check_is_off_without_the_flag(tmp_path, pub_file, broker_key):
    body, _ = signed(broker_key)
    assert post(agent(tmp_path, pub_file, require_broker_signature=False), body, None).status_code == 200


def test_direct_mode_never_checks_a_signature(tmp_path):
    # The baseline provides no security: the flag and a missing key file change nothing.
    client = TestClient(create_app(Settings(mode="direct", agent_name="dummy", log_dir=tmp_path,
                                            require_broker_signature=True,
                                            broker_signing_pub=tmp_path / "missing.pub")))
    assert client.post("/message", content=request_env().model_dump_json()).status_code == 200


# --- startup ---------------------------------------------------------------------------------------------------

def test_startup_fails_when_the_public_key_is_missing(tmp_path):
    missing = tmp_path / "keys" / "broker_signing.pub"
    env = {"MODE": "broker", "AGENT_NAME": "dummy", "REQUIRE_BROKER_SIGNATURE": "1",
           "BROKER_SIGNING_PUB": str(missing)}
    with pytest.raises(ConfigError, match=r"broker_signing\.pub\) does not exist: create the key pair"):
        load_settings(env)
    with pytest.raises(ConfigError, match="does not exist"):
        create_app(Settings(mode="broker", agent_name="dummy", log_dir=tmp_path,
                            require_broker_signature=True, broker_signing_pub=missing))


def test_startup_fails_on_a_file_that_is_not_a_public_key(tmp_path):
    bad = tmp_path / "broker_signing.pub"
    bad.write_text("not a key", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a valid broker public key"):
        create_app(Settings(mode="broker", agent_name="dummy", log_dir=tmp_path,
                            require_broker_signature=True, broker_signing_pub=bad))


def test_settings_read_the_public_key_path(tmp_path, pub_file):
    s = load_settings({"MODE": "broker", "AGENT_NAME": "dummy", "REQUIRE_BROKER_SIGNATURE": "1",
                       "BROKER_SIGNING_PUB": str(pub_file)})
    assert s.require_broker_signature is True and s.broker_signing_pub == pub_file
    # Without the flag a missing file is fine (nothing checks signatures).
    s = load_settings({"MODE": "broker", "AGENT_NAME": "dummy", "BROKER_SIGNING_PUB": str(tmp_path / "none")})
    assert s.require_broker_signature is False
