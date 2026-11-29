"""Broker signature on forwarded requests (task A5 part one, Amna).

Agreed with Afaq (27 Nov): the broker signs every request it forwards to an
agent, and the agent's wrapper checks the signature before it handles the
request. Agents only hold the broker's PUBLIC key, so, unlike the shared
forwarding token (X-Broker-Token), nothing an agent holds lets it forge a
forwarded request. Reply signatures (wrapper/send.py) may come later;
sign_decision() for the audit stays where it is.

What is signed: msg_id, trace_id, sender, receiver, action, resource (read
from the envelope in the body), the SHA-256 of the exact body bytes sent, and
a timestamp. The signed bytes start with a fixed label, so a request
signature can never pass as an audit-line signature, although both use the
same broker key (A4, keys/broker_signing.key; agents get
keys/broker_signing.pub).

Header (X-Broker-Signature):  v1;ts=<unix seconds>;sig=<base64url Ed25519>

The wrapper refuses a request with one of three codes:
    BROKER_SIGNATURE_INVALID   missing or malformed header, a body that is not an
                               envelope, or a signature that does not verify
                               (a changed field or one changed byte)
    BROKER_SIGNATURE_STALE     timestamp more than 60 s old or more than 5 s ahead
    BROKER_SIGNATURE_REPLAYED  a msg_id this wrapper already accepted
The codes are agreed with Kissa for identity-spec section 8 (PROVISIONAL
until she adds them).

Replay memory: accepted msg_ids are kept for max_age + max_skew seconds
(anything older already fails the timestamp check), at most 10,000, in
memory, per wrapper process.

Pure Python, no network calls. The caller may pass its clock (`now`, seconds).
"""

import hashlib
import json
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import ValidationError

from broker.identity.keys import b64url, b64url_decode
from contracts import Envelope

HEADER = "X-Broker-Signature"
VERSION = "v1"
LABEL = b"zt-broker-request-v1\n"          # domain separation from audit-line signatures
SIGNED_FIELDS = ("msg_id", "trace_id", "sender", "receiver", "action", "resource")

MAX_AGE_SECONDS = 60
MAX_SKEW_SECONDS = 5
MAX_REMEMBERED = 10_000

BROKER_SIGNATURE_INVALID = "BROKER_SIGNATURE_INVALID"
BROKER_SIGNATURE_STALE = "BROKER_SIGNATURE_STALE"
BROKER_SIGNATURE_REPLAYED = "BROKER_SIGNATURE_REPLAYED"
REASON_CODES = (BROKER_SIGNATURE_INVALID, BROKER_SIGNATURE_STALE, BROKER_SIGNATURE_REPLAYED)

_HEADER_RE = re.compile(r"v1;ts=(0|[1-9][0-9]{0,11});sig=([A-Za-z0-9_-]{86})")


# --- the signed bytes ------------------------------------------------------------------

def body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def signed_bytes(fields: dict, body_sha256: str, ts: int) -> bytes:
    """LABEL + canonical JSON (sorted keys, no spaces) of the signed fields, hash and time."""
    doc = {f: fields[f] for f in SIGNED_FIELDS}
    doc["body_sha256"] = body_sha256
    doc["ts"] = ts
    return LABEL + json.dumps(doc, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")


def _fields(env: Envelope) -> dict:
    return {f: getattr(env, f) for f in SIGNED_FIELDS}


# --- broker side -------------------------------------------------------------------------

_lock = threading.Lock()
_private_key: Ed25519PrivateKey | None = None


def configure(private_key: Ed25519PrivateKey) -> None:
    """Once, at broker startup: the key that signs forwarded requests (the A4 broker key)."""
    global _private_key
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("configure() needs an Ed25519 private key")
    with _lock:
        _private_key = private_key


def reset() -> None:
    """Forget the configured key (tests)."""
    global _private_key
    with _lock:
        _private_key = None


def sign_request(env: Envelope, body: bytes, ts: float | None = None,
                 private_key: Ed25519PrivateKey | None = None) -> str:
    """The X-Broker-Signature value for forwarding `body`, the exact bytes sent.

    `body` must be the serialised `env` (the broker sends env.model_dump_json()).
    Raises RuntimeError when no key was configured, ValueError when body and env differ.
    """
    key = private_key or _private_key
    if key is None:
        raise RuntimeError("no broker signing key: call configure() at broker startup")
    if not isinstance(body, bytes):
        raise ValueError("body must be the bytes that are sent")
    try:
        sent = Envelope.model_validate_json(body)
    except ValidationError:
        raise ValueError("body is not an envelope") from None
    if _fields(sent) != _fields(env):
        raise ValueError("body does not match the envelope being signed")
    t = int(time.time() if ts is None else ts)
    sig = key.sign(signed_bytes(_fields(env), body_hash(body), t))
    return f"{VERSION};ts={t};sig={b64url(sig)}"


# --- agent (wrapper) side -------------------------------------------------------------------

class SignatureCheck(NamedTuple):
    ok: bool
    reason_code: str | None = None


OK = SignatureCheck(True)


def parse_header(value: str) -> tuple[int, bytes]:
    """(ts, signature bytes) from a header value. Raises ValueError when malformed."""
    if not isinstance(value, str):
        raise ValueError("header must be text")
    m = _HEADER_RE.fullmatch(value.strip())
    if not m:
        raise ValueError("malformed broker signature header")
    return int(m.group(1)), b64url_decode(m.group(2))


class RequestVerifier:
    """Checks X-Broker-Signature on requests that reach one agent's wrapper.

    One instance per wrapper process: it remembers accepted msg_ids (replay).
    """

    def __init__(self, public_key: Ed25519PublicKey, max_age: float = MAX_AGE_SECONDS,
                 max_skew: float = MAX_SKEW_SECONDS, max_remembered: int = MAX_REMEMBERED):
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("RequestVerifier needs an Ed25519 public key")
        if max_age <= 0 or max_skew < 0 or max_remembered < 1:
            raise ValueError("max_age > 0, max_skew >= 0 and max_remembered >= 1 are needed")
        self.public_key = public_key
        self.max_age = max_age
        self.max_skew = max_skew
        self.max_remembered = max_remembered
        self._seen: OrderedDict[str, float] = OrderedDict()     # msg_id -> forget after
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, path: Path, **kwargs) -> "RequestVerifier":
        """Load the broker's public key (a JWK file, keys/broker_signing.pub)."""
        from broker.audit.signing_key import load_public_key
        return cls(load_public_key(Path(path)), **kwargs)

    def check(self, header: str | None, body: bytes, now: float | None = None) -> SignatureCheck:
        """OK, or the reason the request must be refused. Never raises for bad input."""
        now = time.time() if now is None else now
        if not header or not isinstance(body, bytes):
            return SignatureCheck(False, BROKER_SIGNATURE_INVALID)
        try:
            ts, sig = parse_header(header)
            env = Envelope.model_validate_json(body)
        except (ValueError, ValidationError):
            return SignatureCheck(False, BROKER_SIGNATURE_INVALID)
        try:
            self.public_key.verify(sig, signed_bytes(_fields(env), body_hash(body), ts))
        except InvalidSignature:
            return SignatureCheck(False, BROKER_SIGNATURE_INVALID)
        if now - ts > self.max_age or ts - now > self.max_skew:
            return SignatureCheck(False, BROKER_SIGNATURE_STALE)
        with self._lock:
            self._forget_old(now)
            if env.msg_id in self._seen:
                return SignatureCheck(False, BROKER_SIGNATURE_REPLAYED)
            self._seen[env.msg_id] = now + self.max_age + self.max_skew
            while len(self._seen) > self.max_remembered:
                self._seen.popitem(last=False)
        return OK

    def _forget_old(self, now: float) -> None:
        # Entries are added in time order with the same lifetime, so the oldest come first.
        while self._seen:
            msg_id, until = next(iter(self._seen.items()))
            if until > now:
                break
            self._seen.popitem(last=False)
