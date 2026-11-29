"""Task A5 part one: the broker signs every request it forwards (broker/transport/signing.py).

Done-when: a forwarded request with one changed byte, a changed signed field, an old
timestamp or a repeated msg_id is refused by the receiving wrapper's check. Keys made
here, fixed clock, no network.
"""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from broker.audit.log import AuditLog
from broker.audit.signing_key import create_key, load_private_key
from broker.identity.keys import b64url
from broker.transport import signing
from broker.transport.signing import (
    BROKER_SIGNATURE_INVALID, BROKER_SIGNATURE_REPLAYED, BROKER_SIGNATURE_STALE, OK,
    RequestVerifier, configure, parse_header, sign_request,
)
from contracts import Envelope, new_request

NOW = 1_764_240_000.0


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture(autouse=True)
def _no_configured_key():
    signing.reset()
    yield
    signing.reset()


def request(**kw) -> Envelope:
    args = dict(sender="planner", receiver="database", action="db.query_aggregate",
                resource="db:project_costs", payload={"metric": "sum", "column": "amount"},
                chain_so_far=["user"], trace_id="trace-1")
    args.update(kw)
    return new_request(**args)


def signed(key, env=None, ts=NOW):
    """What the broker sends: the body bytes and the header for them."""
    env = env or request()
    body = env.model_dump_json().encode("utf-8")
    return body, sign_request(env, body, ts=ts, private_key=key)


def verifier(key, **kw):
    return RequestVerifier(key.public_key(), **kw)


# --- a good request ------------------------------------------------------------------

def test_a_signed_request_passes(key):
    body, header = signed(key)
    assert verifier(key).check(header, body, now=NOW) == OK


def test_header_format(key):
    _, header = signed(key)
    assert header.startswith(f"v1;ts={int(NOW)};sig=")
    ts, sig = parse_header(header)
    assert ts == int(NOW) and len(sig) == 64


def test_configured_key_is_used(key):
    configure(key)
    env = request()
    body = env.model_dump_json().encode("utf-8")
    assert verifier(key).check(sign_request(env, body, ts=NOW), body, now=NOW) == OK


def test_signing_without_a_key_fails_loudly():
    env = request()
    with pytest.raises(RuntimeError):
        sign_request(env, env.model_dump_json().encode("utf-8"))


def test_body_must_be_the_envelope_being_signed(key):
    env, other = request(), request(trace_id="trace-2")
    with pytest.raises(ValueError):
        sign_request(env, other.model_dump_json().encode("utf-8"), private_key=key)
    with pytest.raises(ValueError):
        sign_request(env, b"not json", private_key=key)


# --- BROKER_SIGNATURE_INVALID ------------------------------------------------------------

def test_one_changed_byte_anywhere_in_the_body_is_refused(key):
    body, header = signed(key)
    v = verifier(key)
    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] = ord("x") if body[i] != ord("x") else ord("y")
        assert v.check(header, bytes(changed), now=NOW).reason_code == BROKER_SIGNATURE_INVALID, i


@pytest.mark.parametrize("field,value", [
    ("msg_id", "00000000-0000-4000-8000-000000000000"), ("trace_id", "trace-other"),
    ("sender", "research"), ("receiver", "tool"), ("action", "db.query_rows"),
    ("resource", "db:employees"),
])
def test_a_changed_signed_field_is_refused(key, field, value):
    body, header = signed(key)
    doc = json.loads(body)
    doc[field] = value
    forged = json.dumps(doc).encode("utf-8")
    assert verifier(key).check(header, forged, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


def test_a_changed_payload_is_refused(key):
    body, header = signed(key)
    doc = json.loads(body)
    doc["payload"] = {"metric": "sum", "column": "salary"}
    forged = json.dumps(doc).encode("utf-8")
    assert verifier(key).check(header, forged, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


def test_a_changed_timestamp_in_the_header_is_refused(key):
    body, header = signed(key)
    moved = header.replace(f"ts={int(NOW)}", f"ts={int(NOW) + 1}")
    assert verifier(key).check(moved, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


def test_another_key_is_refused(key):
    body, header = signed(Ed25519PrivateKey.generate())
    assert verifier(key).check(header, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


@pytest.mark.parametrize("header", [
    None, "", "garbage", "v1;ts=1;sig=", "v2;ts=1;sig=" + "A" * 86, "v1;ts=-1;sig=" + "A" * 86,
    "v1;ts=1;sig=" + "A" * 85, "v1;sig=" + "A" * 86 + ";ts=1", "STUB-SIG-0123",
])
def test_a_missing_or_malformed_header_is_refused(key, header):
    body, _ = signed(key)
    assert verifier(key).check(header, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


def test_a_body_that_is_not_an_envelope_is_refused(key):
    _, header = signed(key)
    for body in (b"", b"{}", b"[1, 2]", b"\xff\xfe", "not bytes"):
        assert verifier(key).check(header, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


def test_an_audit_line_signature_does_not_pass_as_a_request_signature(key, tmp_path):
    """Same broker key for both (A4 and A5); the label keeps the two apart."""
    env = request()
    body = env.model_dump_json().encode("utf-8")
    log = AuditLog(tmp_path / "audit.jsonl", key)
    log.append({"kind": "decision", "ts": "2026-11-27T10:00:00.000+00:00", "trace_id": env.trace_id,
                "msg_id": env.msg_id, "sender": env.sender, "receiver": env.receiver,
                "action": env.action, "decision": "ALLOW"})
    audit_sig = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))["signature"]
    header = f"v1;ts={int(NOW)};sig={audit_sig}"
    assert verifier(key).check(header, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


def test_raw_signature_of_the_fields_without_the_label_is_refused(key):
    env = request()
    body = env.model_dump_json().encode("utf-8")
    unlabelled = signing.signed_bytes({f: getattr(env, f) for f in signing.SIGNED_FIELDS},
                                      signing.body_hash(body), int(NOW))[len(signing.LABEL):]
    header = f"v1;ts={int(NOW)};sig={b64url(key.sign(unlabelled))}"
    assert verifier(key).check(header, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


# --- BROKER_SIGNATURE_STALE ----------------------------------------------------------------

def test_timestamp_window(key):
    body, header = signed(key)
    assert verifier(key).check(header, body, now=NOW + 60) == OK            # 60 s old: still fine
    assert verifier(key).check(header, body, now=NOW + 61).reason_code == BROKER_SIGNATURE_STALE
    assert verifier(key).check(header, body, now=NOW - 5) == OK             # 5 s ahead: fine
    assert verifier(key).check(header, body, now=NOW - 6).reason_code == BROKER_SIGNATURE_STALE


def test_a_forged_request_reports_invalid_not_stale(key):
    body, header = signed(Ed25519PrivateKey.generate(), ts=NOW - 3600)
    assert verifier(key).check(header, body, now=NOW).reason_code == BROKER_SIGNATURE_INVALID


# --- BROKER_SIGNATURE_REPLAYED --------------------------------------------------------------

def test_the_same_request_twice_is_a_replay(key):
    body, header = signed(key)
    v = verifier(key)
    assert v.check(header, body, now=NOW) == OK
    assert v.check(header, body, now=NOW + 1).reason_code == BROKER_SIGNATURE_REPLAYED


def test_a_re_signed_copy_with_the_same_msg_id_is_a_replay(key):
    env = request()
    body = env.model_dump_json().encode("utf-8")
    v = verifier(key)
    assert v.check(sign_request(env, body, ts=NOW, private_key=key), body, now=NOW) == OK
    later = sign_request(env, body, ts=NOW + 10, private_key=key)
    assert v.check(later, body, now=NOW + 10).reason_code == BROKER_SIGNATURE_REPLAYED


def test_a_refused_request_is_not_remembered(key):
    body, header = signed(key)
    v = verifier(key)
    assert v.check(header, body, now=NOW + 120).reason_code == BROKER_SIGNATURE_STALE
    assert v.check(header, body, now=NOW) == OK                  # first acceptance, not a replay


def test_different_requests_all_pass(key):
    v = verifier(key)
    for n in range(50):
        body, header = signed(key, request(trace_id=f"t-{n}"))
        assert v.check(header, body, now=NOW) == OK


def test_old_msg_ids_are_forgotten_once_they_would_be_stale_anyway(key):
    v = verifier(key)
    body, header = signed(key)
    assert v.check(header, body, now=NOW) == OK
    other_body, other_header = signed(key, request(trace_id="later"), ts=NOW + 100)
    assert v.check(other_header, other_body, now=NOW + 100) == OK
    assert len(v._seen) == 1                                      # the first one is gone
    assert v.check(header, body, now=NOW + 100).reason_code == BROKER_SIGNATURE_STALE


def test_the_replay_memory_is_capped(key):
    v = verifier(key, max_remembered=3)
    for n in range(5):
        body, header = signed(key, request(trace_id=f"t-{n}"))
        assert v.check(header, body, now=NOW) == OK
    assert len(v._seen) == 3


def test_one_verifier_per_wrapper_does_not_share_memory(key):
    body, header = signed(key)
    assert verifier(key).check(header, body, now=NOW) == OK
    assert verifier(key).check(header, body, now=NOW) == OK      # another agent's wrapper


# --- keys ---------------------------------------------------------------------------------

def test_verifier_from_the_a4_public_key_file(tmp_path):
    priv, pub = tmp_path / "broker_signing.key", tmp_path / "broker_signing.pub"
    create_key(priv, pub)
    key = load_private_key(priv)
    body, header = signed(key)
    assert RequestVerifier.from_file(pub).check(header, body, now=NOW) == OK


def test_bad_settings_and_keys_are_rejected(key):
    with pytest.raises(ValueError):
        RequestVerifier(key)                                     # a private key, not a public one
    with pytest.raises(ValueError):
        RequestVerifier(key.public_key(), max_age=0)
    with pytest.raises(ValueError):
        configure(key.public_key())


def test_the_wrapper_hook_name_is_not_offered_yet():
    """wrapper/app.py looks for verify_request_signature(signature) without the body; this
    module offers RequestVerifier.check(header, body) instead, so until Afaq switches the
    wrapper over, REQUIRE_BROKER_SIGNATURE=1 still refuses everything (fail closed)."""
    assert not hasattr(signing, "verify_request_signature")
