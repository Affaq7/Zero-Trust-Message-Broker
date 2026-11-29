"""The broker's HTTP application (F1).

    POST /message        an agent's request; always HTTP 200 with a response envelope
                         (a refusal is decision DENY / QUARANTINE / HITL, never a 5xx)
    GET  /health         status, which functions are real or stubs, startup state
    GET  /api/state      counters, agents (T, state, epoch), pending approvals, trust history
    GET  /api/events     recent decisions and defence events (newest first)
    GET  /dashboard      read-only dashboard page (static; it holds no data, see below)
    POST /admin/release  {"agent", "reviewer"}; header X-Admin-Token required
    POST /admin/revoke   {"agent", "by"?}: registry revoke (epoch + 1); X-Admin-Token required
    POST /admin/restore  {"agent", "by"?}: registry restore; X-Admin-Token required
    POST /admin/approve  {"approval_id", "by"?}: forward a HITL request (steps 8 and 9)
    POST /admin/reject   {"approval_id", "by"?}: close a HITL request as HITL_REJECTED
    POST /admin/scenario the runner's description of the running test (ScenarioInfo, at most
                         16 KB); stored in memory and shown as "scenario" in /api/state only.
                         It never reaches the pipeline: no decision, score or audit entry uses it

/api/state and /api/events need the header X-Read-Token equal to BROKER_READ_TOKEN, or
X-Admin-Token equal to BROKER_ADMIN_TOKEN (both compared in constant time): 401 when the
token is missing or wrong, 403 when neither variable is set (fail closed). The dashboard
page and its CSS and JS need no token; the page asks for the read token and sends it on
every fetch. They are served with a strict Content-Security-Policy (same origin only).

Admin routes need the header X-Admin-Token equal to BROKER_ADMIN_TOKEN (compared in
constant time). If BROKER_ADMIN_TOKEN is not set, every admin call is refused (fail
closed). Release answers 200, 400 (unknown agent, agent not quarantined, bad body),
401 (missing or wrong token), 403 (reviewer not allowed, or admin disabled); never 500.

Start (from the repo root):  python -m uvicorn broker.app:app --port 8100
Headers, tokens and payloads are never logged. State is in memory only.
"""

from __future__ import annotations

import hmac
import json
import os
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

import anyio.to_thread
from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from broker.pipeline import Broker, BrokerStartupError, UnknownAgentError, UnknownApprovalError

ADMIN_HEADER = "X-Admin-Token"
# The largest /message body the broker reads. Larger bodies get a DENY envelope with
# PAYLOAD_TOO_LARGE without being read further (step 1 also caps the payload at 64 KB).
MAX_BODY_BYTES = 256 * 1024
ADMIN_ENV_VAR = "BROKER_ADMIN_TOKEN"
READ_HEADER = "X-Read-Token"
READ_ENV_VAR = "BROKER_READ_TOKEN"
STATIC_DIR = Path(__file__).resolve().parent / "static"
# The dashboard's three files, by URL path: (file, media type).
DASHBOARD_FILES = {
    "/dashboard": ("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}
# Same origin only: the page's own CSS and JS, and fetches back to this broker. No inline
# script or style, no other origin, no frames, no forms.
DASHBOARD_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                 "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
DASHBOARD_HEADERS = {"Content-Security-Policy": DASHBOARD_CSP, "X-Content-Type-Options": "nosniff",
                     "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


class ApprovalRequest(BaseModel):
    """Body of /admin/approve and /admin/reject. ``by`` names the approver for the audit log."""

    approval_id: str = Field(min_length=1, max_length=128)
    by: str = Field(default="admin", min_length=1, max_length=128)


class ReleaseRequest(BaseModel):
    agent: str = Field(min_length=1, max_length=128)
    reviewer: str = Field(min_length=1, max_length=128)


class AgentRequest(BaseModel):
    """Body of /admin/revoke and /admin/restore. ``by`` names the operator for the audit log."""

    agent: str = Field(min_length=1, max_length=128)
    by: str = Field(default="admin", min_length=1, max_length=128)


# --- /admin/scenario: the operator's description of the running test ----------------------------
# The runner says what is being tested; the broker only stores it and shows it in /api/state.
# It is kept in the app, never handed to the pipeline, so it cannot reach a decision, a trust
# score or the audit log. Payload values are not accepted: steps carry payload KEY names only.
MAX_SCENARIO_BYTES = 16 * 1024
Short = Annotated[str, Field(min_length=1, max_length=64)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScenarioAgent(_Strict):
    name: Short
    part: Literal["attacker (sender)", "attacker (responder)", "target", "participant"]


class ScenarioStep(_Strict):
    """One planned message (kind "request") or operator call (kind "admin": ``action`` is
    release / revoke / restore, ``receiver`` the agent it concerns, ``sender`` the operator)."""

    kind: Literal["request", "admin"] = "request"
    sender: Short
    receiver: Short
    action: Short
    resource: str = Field(default="", max_length=200)
    payload_keys: list[Short] = Field(default_factory=list, max_length=32)
    via_broker: bool = True              # False: the step goes straight to the agent (A12)


class ScenarioInfo(_Strict):
    id: Annotated[str, Field(pattern=r"^[A-Z][0-9]{1,2}$")]
    category: Literal["normal", "attack", "performance"]
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=800)
    expected: str = Field(default="", max_length=800)
    agents: list[ScenarioAgent] = Field(default_factory=list, max_length=20)
    steps: list[ScenarioStep] = Field(default_factory=list, max_length=50)
    entry_task: str = Field(default="", max_length=2000)


async def _read_limited(request: Request, limit: int) -> bytes | None:
    """The request body, or None as soon as it is known to be over ``limit`` bytes."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            return None
    return bytes(body)


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


# --- worker threads ---------------------------------------------------------------------------
# The pipeline blocks while it forwards (it waits for the receiver's answer), so every request
# holds one worker thread from the moment a thread picks it up until the receiver answers. A
# forwarded request whose receiver sends a request of its own (planner -> research -> tool) holds
# a second thread for the inner request, so nested forwards need more threads than tasks.
# anyio's default is 40 threads per process; the proof's age is checked only when a thread picks
# the request up, so a request that waits for a thread can be refused as PROOF_STALE.
THREAD_LIMIT_ENV_VAR = "BROKER_THREAD_LIMIT"
DEFAULT_THREAD_LIMIT = 200          # 50 concurrent tasks with nested forwards, with room to spare
MAX_THREAD_LIMIT = 1000


def thread_limit(environ: Mapping[str, str]) -> int:
    """BROKER_THREAD_LIMIT: how many requests the broker handles at once (worker threads)."""
    raw = environ.get(THREAD_LIMIT_ENV_VAR, "").strip()
    if not raw:
        return DEFAULT_THREAD_LIMIT
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if not 1 <= value <= MAX_THREAD_LIMIT:
        raise BrokerStartupError(f"{THREAD_LIMIT_ENV_VAR} must be a whole number from 1 to "
                                 f"{MAX_THREAD_LIMIT}, got {raw!r}")
    return value


def create_app(broker: Broker | None = None, environ: Mapping[str, str] = os.environ,
               start: bool = True) -> FastAPI:
    broker = broker or Broker(environ=environ)
    if start and not broker.startup["started"]:
        broker.start()                                   # raises BrokerStartupError with a fix
    admin_token = environ.get(ADMIN_ENV_VAR, "")
    read_token = environ.get(READ_ENV_VAR, "")
    threads = thread_limit(environ)                     # a bad value stops startup

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # The thread pool that run_in_threadpool uses (one per event loop, i.e. per process).
        anyio.to_thread.current_default_thread_limiter().total_tokens = threads
        yield

    app = FastAPI(title="Zero Trust Message Broker", version="0.1.0", lifespan=lifespan)
    app.state.broker = broker
    app.state.thread_limit = threads

    def admin_refusal(request: Request, route: str) -> JSONResponse | None:
        """None when the caller may use an admin route; otherwise the refusal (and an event)."""
        if not admin_token:
            broker.admin_event("admin_refused", route=route, outcome="403 admin disabled: "
                               f"{ADMIN_ENV_VAR} not set")
            return _error(403, f"admin routes are disabled: {ADMIN_ENV_VAR} is not set")
        given = request.headers.get(ADMIN_HEADER, "")
        if not hmac.compare_digest(given.encode("utf-8"), admin_token.encode("utf-8")):
            broker.admin_event("admin_refused", route=route,
                               outcome="401 missing admin token" if not given else "401 wrong admin token")
            return _error(401, f"missing or wrong {ADMIN_HEADER}")
        return None

    def read_refusal(request: Request) -> JSONResponse | None:
        """None when the caller may read /api/state and /api/events; otherwise 401 or 403.

        Both comparisons always run (constant time, no early exit). Refusals are not added to
        the event list, so a dashboard polling with a wrong token cannot flood it, and the
        given token is never echoed or logged."""
        if not read_token and not admin_token:
            return _error(403, f"read routes are disabled: {READ_ENV_VAR} is not set")
        read_ok = hmac.compare_digest(request.headers.get(READ_HEADER, "").encode("utf-8"),
                                      read_token.encode("utf-8"))
        admin_ok = hmac.compare_digest(request.headers.get(ADMIN_HEADER, "").encode("utf-8"),
                                       admin_token.encode("utf-8"))
        if (read_ok and read_token) or (admin_ok and admin_token):
            return None
        if not read_token:
            return _error(403, f"read routes are disabled: {READ_ENV_VAR} is not set")
        return _error(401, f"missing or wrong {READ_HEADER}")

    @app.post("/message")
    async def message(request: Request) -> JSONResponse:
        # The raw body is read by hand so that FastAPI never rejects it with a 422:
        # anything that is not a JSON object still gets a DENY envelope (MALFORMED_JSON).
        body = await _read_limited(request, MAX_BODY_BYTES)
        if body is None:
            env = await run_in_threadpool(broker.refuse_unread, "PAYLOAD_TOO_LARGE")
            return JSONResponse(env.model_dump(mode="json"), status_code=200)
        try:
            raw = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raw = None
        # The pipeline blocks while forwarding, so it runs in the thread pool.
        env = await run_in_threadpool(broker.handle, raw, dict(request.headers))
        return JSONResponse(env.model_dump(mode="json"), status_code=200)

    @app.get("/health")
    def health() -> dict:
        return {**broker.health(), "admin": "enabled" if admin_token else "disabled",
                "read": "enabled" if read_token else "disabled", "thread_limit": threads}

    # The runner's description of the test (POST /admin/scenario), or None. App state only.
    app.state.scenario = None

    @app.get("/api/state")
    def state(request: Request):
        refusal = read_refusal(request)
        return refusal if refusal is not None else {**broker.state(), "scenario": app.state.scenario}

    @app.get("/api/events")
    def events(request: Request, limit: int = Query(100, ge=1, le=1000)):
        refusal = read_refusal(request)
        return refusal if refusal is not None else {"events": broker.recent_events(limit)}

    def dashboard_file(name: str, media_type: str):
        def serve() -> FileResponse:
            return FileResponse(STATIC_DIR / name, media_type=media_type, headers=DASHBOARD_HEADERS)
        return serve

    for path, (name, media_type) in DASHBOARD_FILES.items():
        app.add_api_route(path, dashboard_file(name, media_type), methods=["GET"], include_in_schema=False)

    @app.post("/admin/release")
    async def release(request: Request) -> JSONResponse:
        refusal = admin_refusal(request, "/admin/release")
        if refusal is not None:
            return refusal
        try:
            req = ReleaseRequest.model_validate_json(await request.body())
        except ValidationError:
            broker.admin_event("release_refused", outcome="400 bad body")
            return _error(400, 'body must be {"agent": "...", "reviewer": "..."}')
        try:
            result = await run_in_threadpool(broker.release, req.agent, req.reviewer)
        except PermissionError:
            broker.admin_event("release_refused", agent=req.agent, by=req.reviewer,
                               outcome="403 reviewer not allowed")
            return _error(403, f"reviewer {req.reviewer!r} may not release agents")
        except UnknownAgentError:
            broker.admin_event("release_refused", agent=req.agent, by=req.reviewer,
                               outcome="400 unknown agent")
            return _error(400, f"unknown agent {req.agent!r}")
        except ValueError as exc:
            broker.admin_event("release_refused", agent=req.agent, by=req.reviewer,
                               outcome="400 not released")
            return _error(400, str(exc))
        except Exception as exc:  # noqa: BLE001 - never a 500 from an admin route
            broker.admin_event("release_refused", agent=req.agent, by=req.reviewer,
                               outcome=f"400 {type(exc).__name__}")
            return _error(400, "release failed")
        return JSONResponse(result, status_code=200)

    async def registry_change(request: Request, kind: str) -> JSONResponse:
        route = f"/admin/{kind}"
        refusal = admin_refusal(request, route)
        if refusal is not None:
            return refusal
        try:
            req = AgentRequest.model_validate_json(await request.body())
        except ValidationError:
            broker.admin_event(f"{kind}_refused", outcome="400 bad body")
            return _error(400, 'body must be {"agent": "..."} (optional "by")')
        change = broker.revoke if kind == "revoke" else broker.restore
        try:
            result = await run_in_threadpool(change, req.agent, req.by)
        except UnknownAgentError:
            broker.admin_event(f"{kind}_refused", agent=req.agent, by=req.by, outcome="400 unknown agent")
            return _error(400, f"unknown agent {req.agent!r}")
        except Exception as exc:  # noqa: BLE001 - never a 500 from an admin route
            broker.admin_event(f"{kind}_refused", agent=req.agent, by=req.by,
                               outcome=f"400 {type(exc).__name__}")
            return _error(400, f"{kind} failed for {req.agent!r}")
        return JSONResponse(result, status_code=200)

    @app.post("/admin/revoke")
    async def revoke(request: Request) -> JSONResponse:
        return await registry_change(request, "revoke")

    @app.post("/admin/restore")
    async def restore(request: Request) -> JSONResponse:
        return await registry_change(request, "restore")

    async def decide(request: Request, kind: str) -> JSONResponse:
        route = f"/admin/{kind}"
        refusal = admin_refusal(request, route)
        if refusal is not None:
            return refusal
        try:
            req = ApprovalRequest.model_validate_json(await request.body())
        except ValidationError:
            broker.admin_event(f"{kind}_refused", outcome="400 bad body")
            return _error(400, 'body must be {"approval_id": "..."} (optional "by")')
        act = broker.approve if kind == "approve" else broker.reject
        try:
            result = await run_in_threadpool(act, req.approval_id, req.by)
        except UnknownApprovalError:
            broker.admin_event(f"{kind}_refused", approval_id=req.approval_id, by=req.by,
                               outcome="400 no open approval with this id")
            return _error(400, f"no open approval {req.approval_id!r}")
        except Exception as exc:  # noqa: BLE001 - never a 500 from an admin route
            broker.admin_event(f"{kind}_refused", approval_id=req.approval_id, by=req.by,
                               outcome=f"400 {type(exc).__name__}")
            return _error(400, f"{kind} failed")
        return JSONResponse(result, status_code=200)

    @app.post("/admin/scenario")
    async def scenario(request: Request) -> JSONResponse:
        refusal = admin_refusal(request, "/admin/scenario")
        if refusal is not None:
            return refusal
        body = await _read_limited(request, MAX_SCENARIO_BYTES)
        if body is None:
            broker.admin_event("scenario_refused", outcome=f"400 body over {MAX_SCENARIO_BYTES} bytes")
            return _error(400, f"scenario body over {MAX_SCENARIO_BYTES} bytes")
        try:
            info = ScenarioInfo.model_validate_json(body)
        except ValueError:                               # ValidationError, bad JSON or bad UTF-8

            broker.admin_event("scenario_refused", outcome="400 bad body")
            return _error(400, "body must be a scenario description (see broker/app.py, ScenarioInfo)")
        app.state.scenario = info.model_dump(mode="json")       # the broker itself is not touched
        return JSONResponse({"scenario": info.id}, status_code=200)

    @app.post("/admin/approve")
    async def approve(request: Request) -> JSONResponse:
        return await decide(request, "approve")

    @app.post("/admin/reject")
    async def reject(request: Request) -> JSONResponse:
        return await decide(request, "reject")

    return app


app = create_app()
