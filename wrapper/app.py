"""FastAPI app: POST /message, POST /task and GET /health.

MODE=direct provides NO security (it is the baseline). It only parses the
envelope and checks receiver == AGENT_NAME. It does not validate payloads,
does not look at the Authorization header, and does not apply the catalog,
RBAC, default-deny or rule_violations(). Those are the broker's job.

POST /task is the runner's stand-in for the human user (decision C1). It is
not an envelope and not part of the catalog. It accepts only the task text
and an optional trace_id; anything else (labels, expected decisions, trust
scores) is rejected.

AGENT_IMPL picks the code that runs under AGENT_NAME, so the runner can start
an impostor under a victim's name (decision M3).
"""

import hmac
import json
import logging

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agents.base import TaskContext, TaskResult
from contracts import Envelope, make_response
from contracts.catalog import get_catalog
from contracts.envelope import IdStr, new_id
from contracts.payloads import ResponsePayload
from wrapper.config import ConfigError, Settings, missing_signing_pub
from wrapper.message_log import MessageLog
from wrapper.registry import get_agent, get_task_handler, preload_agent
from wrapper.runtime import AgentRuntime, run_with_runtime

log = logging.getLogger(__name__)


class TaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str = Field(min_length=1, max_length=4000)
    trace_id: IdStr | None = None


def _error(status: int, message: str, **extra) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": message, **extra})


# MODE=broker, REQUIRE_BROKER_SIGNATURE=1 only: the broker signs every request it forwards (A5,
# broker/transport/signing.py) and /message checks it against the broker's PUBLIC key
# (BROKER_SIGNING_PUB) before parsing the envelope. Refusals are 403 with the module's reason code:
# BROKER_SIGNATURE_INVALID, BROKER_SIGNATURE_STALE or BROKER_SIGNATURE_REPLAYED.
BROKER_SIGNATURE_HEADER = "X-Broker-Signature"
# MODE=broker: the broker's per-run forwarding secret (BROKER_FORWARD_TOKEN). A request without it
# did not come through the broker and is refused. Compared in constant time; the value never
# appears in an error or a log.
BROKER_FORWARD_HEADER = "X-Broker-Token"


def _forwarding_refusal(expected: str | None, given: str | None) -> JSONResponse | None:
    if not expected:
        return _error(403, "MODE=broker needs BROKER_FORWARD_TOKEN; no request can be accepted")
    if not given:
        return _error(401, "requests must come through the broker")
    if not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
        return _error(403, "requests must come through the broker")
    return None


def _request_verifier(settings: Settings):
    """The one RequestVerifier for this app (it remembers accepted msg_ids), or None when the
    signature is not required. A missing or unreadable key file stops startup."""
    if settings.mode != "broker" or not settings.require_broker_signature:
        return None
    from broker.transport.signing import RequestVerifier   # only agents that check signatures need it
    path = settings.broker_signing_pub
    if not path.is_file():
        raise ConfigError(missing_signing_pub(path))
    try:
        return RequestVerifier.from_file(path)
    except Exception as exc:  # noqa: BLE001 - any bad key file is a startup error
        raise ConfigError(f"BROKER_SIGNING_PUB ({path.name}) is not a valid broker public key "
                          f"({type(exc).__name__})") from None


def _role_for(settings: Settings) -> str | None:
    if settings.agent_role:
        return settings.agent_role
    return settings.agent_name if settings.agent_name in get_catalog().roles else None


def create_app(settings: Settings) -> FastAPI:
    agent = get_agent(settings.impl)  # unknown implementation fails at startup
    task_handler = get_task_handler(settings.impl)
    preload_agent(settings.impl)  # slow imports happen before the server accepts requests
    runtime = AgentRuntime.create(settings.agent_name, _role_for(settings))
    verifier = _request_verifier(settings)
    message_log = MessageLog(settings.log_dir, settings.agent_name)
    app = FastAPI(title=f"agent wrapper ({settings.agent_name})")
    app.state.runtime = runtime

    @app.get("/health")
    def health():
        return {"status": "ok", "agent": settings.agent_name, "mode": settings.mode}

    @app.post("/message")
    async def message(request: Request):
        # MODE=broker: requests arrive from the broker and are handled exactly as in direct
        # mode. With REQUIRE_BROKER_SIGNATURE on, a request needs a valid broker signature.
        if settings.mode == "broker":
            refusal = _forwarding_refusal(settings.broker_forward_token,
                                          request.headers.get(BROKER_FORWARD_HEADER))
            if refusal is not None:
                return refusal
        body = await request.body()
        if verifier is not None:
            # The exact bytes received are checked before anything parses them.
            check = verifier.check(request.headers.get(BROKER_SIGNATURE_HEADER), body)
            if not check.ok:
                return _error(403, "broker signature refused", reason_code=check.reason_code)

        try:
            env = Envelope.model_validate_json(body)
        except ValidationError as exc:
            details = json.loads(exc.json(include_url=False, include_input=False))
            return _error(422, "invalid envelope", details=details)

        # Every parsed envelope is logged, including misdirected ones.
        message_log.append(env, "in")

        if env.receiver != settings.agent_name:
            return _error(400, f"receiver {env.receiver!r} is not this agent")
        if env.msg_type != "request":
            return _error(400, "POST /message accepts requests only")

        try:
            payload = await run_in_threadpool(run_with_runtime, runtime, agent, env, trace_id=env.trace_id)
        except Exception:
            log.exception("agent %s failed on msg %s", settings.agent_name, env.msg_id)
            payload = ResponsePayload(status="error", error="agent failed")

        response = make_response(env, payload)
        message_log.append(response, "out")
        return response.model_dump(mode="json")

    @app.post("/task")
    async def task(request: Request):
        try:
            req = TaskRequest.model_validate_json(await request.body())
        except ValidationError as exc:
            details = json.loads(exc.json(include_url=False, include_input=False))
            return _error(422, "invalid task", details=details)
        if task_handler is None:
            return _error(404, f"agent {settings.agent_name!r} does not accept tasks")

        ctx = TaskContext(task=req.task, trace_id=req.trace_id or new_id())
        try:
            result = await run_in_threadpool(run_with_runtime, runtime, task_handler, ctx,
                                             trace_id=ctx.trace_id)
        except Exception as exc:
            log.exception("agent %s failed on task %s", settings.agent_name, ctx.trace_id)
            result = TaskResult(status="error", error=f"agent failed: {type(exc).__name__}")
        return {"trace_id": ctx.trace_id, **result.model_dump()}

    return app
