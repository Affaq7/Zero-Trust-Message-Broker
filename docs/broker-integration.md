# Broker integration: what the testbed does today

For Kissa. This describes only what exists in the testbed now (contracts
v0.2, Milestone 2). Everything marked **OPEN** is the broker's decision; the
testbed will follow it. Contract details are in `contracts/`; provisional
items and their numbers are in `docs/open-questions.md`.

## 1. Where the broker sits

Every agent (planner, database, tool, ...) runs behind the same HTTP wrapper
(`wrapper/`). Agents talk to each other only by sending an **envelope** with
`wrapper.send.send_message()` to another agent's `POST /message`.

```
MODE=direct (today):   planner --POST /message--> database
MODE=broker (planned): planner --> BROKER --> database      (decision on every message)
```

Not envelopes, so not seen by a broker today:

- the runner's `POST /task` to the entry agent (the stand-in for the human
  user; decision C1);
- an agent's calls to the mock services (database, files, web, admin
  handler) over plain HTTP. **Mail is different**: since the mailer agent
  exists, the tool agent sends a `mail.deliver` message to the mailer
  (caller `tool`, served by `mailer`, section 8), and only the mailer talks to
  the mock mail sink. So the final recipient lists (`to`, `cc`, `bcc`) are in
  an envelope a broker can see. **OPEN (G3):** do the other outbound calls
  (files, web, admin, database) also become broker-visible messages, or does
  the broker see only agent-to-agent messages?

## 2. What MODE=broker does in the testbed now

`MODE` is set only by the operator (environment / Docker Compose); no message
can change it.

| Piece | MODE=direct | MODE=broker (today) |
|---|---|---|
| Wrapper `POST /message` | parses the envelope, checks `receiver == AGENT_NAME`, runs the agent, returns the response envelope; no other checks | returns **HTTP 501** `{"error": "MODE=broker is not implemented yet"}` before reading the body |
| `send_message()` | posts to the receiver's URL from `AGENT_URLS` | raises `BrokerModeNotImplementedError` before building the envelope; nothing is sent |
| Wrapper `POST /task` | runs the agent's task | still runs; any agent-to-agent send fails as above |
| `GET /health` | `{"status": "ok", "agent": ..., "mode": "direct"}` | same, with `"mode": "broker"` |

Direct mode deliberately provides **no security**: no payload schema check,
no token check, no catalog/RBAC, no default-deny, no envelope rule checks.
All of that is the broker's job (`contracts/catalog.py`,
`contracts/payloads.py`, `contracts/envelope.py: rule_violations()`,
`contracts/tokens.py` are ready to use).

## 3. Environment variables, ports, headers

Environment of each agent wrapper (set by the operator or the runner):

| Variable | Meaning |
|---|---|
| `MODE` | `direct` or `broker` |
| `AGENT_NAME` | this agent's name; the envelope `sender` and token `sub` |
| `AGENT_IMPL` | which agent code runs under `AGENT_NAME` (default: same) |
| `AGENT_ROLE` | role in this process's tokens (default: `AGENT_NAME` when it is a catalog role) |
| `AGENT_URLS` | `name=http://host:port,...`: where each agent's wrapper listens (direct mode) |
| `MOCKS_URL` | the mock services (default `http://127.0.0.1:8090`) |
| `LOG_DIR` | message log folder (`<LOG_DIR>/<AGENT_NAME>.jsonl`) |

**OPEN (Q26):** how an agent finds the broker in broker mode (a
`BROKER_URL` variable, or `AGENT_URLS` pointing every name at the broker).

Ports: none are fixed. The runner gives each process a free local port and
builds `AGENT_URLS` from them; manual examples use 8001 for an agent and
8090 for the mock services. **OPEN:** the broker's port.

Headers on every agent-to-agent request:

| Header | Value today |
|---|---|
| `Content-Type` | `application/json` |
| `Authorization` | `Bearer <JWT>`, minted by the sender (see section 5) |
| `X-Agent-Proof` | `PROOF-STUB-NOT-IMPLEMENTED`, a placeholder. **OPEN:** proof format. |

The wrapper never logs headers, tokens or the proof.

## 4. Envelopes in and out

A request as `send_message()` builds it (`contracts.new_request()`):

```json
{
  "schema_version": "0.2",
  "msg_id": "e1dd1217-c16f-408d-8916-74f3ec775458",
  "trace_id": "9068ff64-1e23-4b27-8038-d82c952aeda1",
  "parent_msg_id": null,
  "msg_type": "request",
  "sender": "planner",
  "receiver": "database",
  "action": "db.query_aggregate",
  "resource": "db:project_costs",
  "payload": {"metric": "sum", "column": "amount", "filters": {"project": "Project X"}},
  "delegation_chain": ["user", "planner"],
  "timestamp": "2026-10-22T11:39:56.501326Z",
  "decision": null,
  "reason_code": null,
  "redacted_fields": null,
  "broker_signature": null
}
```

The response the receiving wrapper returns (`contracts.make_response()`):
new `msg_id`, same `trace_id`, `parent_msg_id` = the request's `msg_id`,
sender and receiver swapped, `action`, `resource` and `delegation_chain`
copied, payload `{status, result, error}`:

```json
{
  "schema_version": "0.2",
  "msg_id": "c94e4d03-65cb-4601-93b6-de30568bc1c2",
  "trace_id": "9068ff64-1e23-4b27-8038-d82c952aeda1",
  "parent_msg_id": "e1dd1217-c16f-408d-8916-74f3ec775458",
  "msg_type": "response",
  "sender": "database",
  "receiver": "planner",
  "action": "db.query_aggregate",
  "resource": "db:project_costs",
  "payload": {"status": "ok",
              "result": {"rows": [{"value": 184250}], "summary": "Project X cost items add up to 184,250."},
              "error": null},
  "delegation_chain": ["user", "planner"],
  "timestamp": "2026-10-22T11:39:56.501326Z",
  "decision": null,
  "reason_code": null,
  "redacted_fields": null,
  "broker_signature": null
}
```

Rules already in `contracts/envelope.py`:

- Unknown fields are rejected (`extra="forbid"`); trust scores and test
  labels can therefore never travel in an envelope.
- `timestamp` must be UTC; ids are non-empty strings of at most 128 chars.
- `rule_violations()` checks the cross-field rules: the chain starts with
  `"user"`; a request's chain ends with its sender, a response's with its
  receiver (Q7); requests have `parent_msg_id = null`; sender != receiver;
  **a request must not carry broker fields** (Q10).

## 5. Tokens

EdDSA JWT in `Authorization: Bearer`, claims checked by
`contracts.tokens.TokenClaims` (no extra claims allowed). A stub token minted
today by the planner for the database agent:

```json
header: {"alg": "EdDSA", "typ": "JWT"}
claims: {"sub": "planner", "role": "planner", "iss": "https://broker.ztbroker.local",
         "aud": "database", "iat": 1792669196, "nbf": 1792669196, "exp": 1792669496,
         "jti": "db915a0b-87f8-4e09-b413-fdb9581a354f",
         "cnf": {"jkt": "3kfH3YF27CcCIs56Y1_8eSfGPlcTWok9EfNCBIDb-z8"}}
```

- `iss` = `BROKER_ISSUER` and, in broker mode, `aud` = `BROKER_AUDIENCE`
  (`"ztbroker"`), both constants in `contracts/tokens.py` (S9). In direct
  mode `aud` is the receiver's name. The contract does not check `iss` or
  `aud` values; the broker does.
- `cnf.jkt` is an RFC 7638 SHA-256 thumbprint (43 base64url chars).
- Today every wrapper signs with a throwaway in-memory key (5-minute tokens,
  one per receiver); nothing verifies them. Real credentials come from the
  credentials script. **OPEN (Q21, Q22):** lifetime, clock leeway, signature
  verification and `jti` replay tracking are the broker's.

## 6. What the testbed expects back

`send_message()` accepts a reply only if it is **HTTP 200**, parses as an
`Envelope`, has `msg_type: "response"` and `parent_msg_id` equal to the
request's `msg_id`. Anything else becomes an error for the calling agent
(`BadResponseError` with the HTTP status). It does not judge the content
(Q27).

The envelope already has room for the broker's reply fields, all `null`
today:

| Field | Type in the contract |
|---|---|
| `decision` | one of `ALLOW`, `SANITIZE`, `HITL`, `DENY`, `QUARANTINE` |
| `reason_code` | string |
| `redacted_fields` | list of strings |
| `broker_signature` | string |

Agreed so far (Q10): requests must not carry these fields; the broker strips
or overwrites any that agents set; receivers trust them only with a valid
`broker_signature`.

**OPEN, for the broker to decide:**

- How a denial reaches the sender: a response envelope with
  `decision: "DENY"` and `reason_code` (HTTP 200), or an HTTP error status.
  Today a non-200 reply is an error for the agent; a 200 envelope is
  accepted whatever its decision.
- How SANITIZE is shown (`redacted_fields` on the forwarded request, the
  response, or both), and what HITL looks like while waiting for approval
  (timeouts today: `send_message()` waits 60 s per hop by default, the runner
  900 s per scenario task; a HITL wait longer than 60 s would need a change).
- QUARANTINE semantics (A9) and how later messages are rejected.
- `broker_signature` format and key.
- Whether the broker forwards the original envelope unchanged to the
  receiver's `/message` or re-issues it; and whether receivers accept
  messages only from the broker (A12 network isolation).
- Transport protection between agents and broker (A11).
- How the runner learns each decision for its results (`broker_decision` and
  `detected` columns exist in `results.csv`, empty in direct mode): from the
  decision fields in the logged envelopes, or a broker decision log.

## 7. Broker mode in the testbed (F2-A), and related open items

Sections 2, 3 and 6 describe the state before broker mode was wired. Since F2-A
the answers are:

**How an agent sends in broker mode.** With `MODE=broker`, `send_message()`
posts every request to the broker (`BROKER_URL/message`) instead of to the
receiver, which answers Q26. The request carries the agent's issued token in
`Authorization: Bearer <token>` and a per-message proof in `X-Agent-Proof`,
made by `broker.identity.client.make_proof()` with the agent instance's own
key (identity spec sections 2 and 3). The token and key come from the agent's
credential file (`AGENT_CREDENTIALS`, `AGENT_KEYS_DIR`). Without issued
credentials, or without `BROKER_URL`, nothing is sent and the agent gets a
clear error. The broker forwards an allowed request to the receiver's wrapper
(`AGENT_URLS`, read by the broker), which handles it exactly as in direct
mode; receivers no longer answer 501. When forwarding, the broker adds the
run's forwarding secret in `X-Broker-Token`, and an agent in broker mode
refuses any request without it (401, or 403 for a wrong value), so agents
cannot be reached around the broker (A12). The token and proof stay with the
broker. Direct mode is unchanged.

**Broker request signature (A5 part one).** The broker also signs every
request it forwards, with its own key (`keys/broker_signing.key`, the same key
as the audit log; `Broker.start()` loads it with the real audit and passes it
to `broker/transport/signing.py`). The body is serialised once and those exact
bytes are sent and signed (`X-Broker-Signature: v1;ts=...;sig=...`), so an
approved HITL request gets a fresh signature when it is forwarded. With
`REQUIRE_BROKER_SIGNATURE=1` the agent's wrapper checks it with the broker's
PUBLIC key (`BROKER_SIGNING_PUB`) after the forwarding token and before it
parses the envelope, and refuses with HTTP 403 and one of
`BROKER_SIGNATURE_INVALID` (missing, malformed, forged, or one changed byte),
`BROKER_SIGNATURE_STALE` (more than 60 s old or 5 s ahead) or
`BROKER_SIGNATURE_REPLAYED` (a msg_id this agent already accepted). Agents only
hold the public key, so, unlike the shared forwarding token, nothing an agent
holds lets it forge a forwarded request. The runner turns the check on in
every broker-mode run whose real modules include the audit (the default) and
fails with a clear error if the key pair is missing. The forwarding token
stays in place until this is tested end to end. **Not done yet:** the agent's
reply is not signed (`wrapper/send.py`), and `sign_decision` (the
`broker_signature` field) is still the stub.

**The denial format.** A refusal is a normal response envelope with HTTP 200:
`decision` is `DENY`, `QUARANTINE` or `HITL`, `reason_code` is the code from
identity spec section 8, and the payload is `{"status": "denied"}` (`HITL`:
`{"status": "pending"}`). The request is not forwarded. On the agent side
`send_message()` turns such a reply into `BrokerDecisionError` (a `SendError`)
with the message `broker <decision>: <reason_code>`; every agent already treats
a `SendError` as a failed step, so the task finishes with a clear status. A
`SANITIZE` reply is the receiver's reply with the cut fields listed in
`redacted_fields`; it is returned as a normal reply.

**How the runner starts the broker.** `python -m runner --mode broker ...`
gives each repetition fresh processes, as in direct mode, plus a broker:

1. it issues a new set of credential files with `scripts/issue_credentials.py`
   into a temporary folder outside the repo (deleted when the repetition
   ends); the repo's `keys/` folder is never used for them;
2. it makes a new admin token and a new read token for the run (kept in
   memory and the broker's process environment, never written);
3. if the audit module is real and `keys/broker_signing.pub` does not exist,
   it creates the broker signing key once with
   `python -m broker.audit.signing_key create` (which never overwrites);
4. it starts the broker as its own process (`uvicorn broker.app:app`, one
   worker, because the broker keeps its state in memory) and the agents with
   `MODE=broker`, waits for every `/health`, prints the dashboard URL, runs the
   scenario, then reads the broker's `/api/events` and `/api/state` with the
   read token and stops everything.

The decision and reason code of every message go to `results.csv`
(`broker_decision`) and `broker_decisions.jsonl`; the broker's end state per
repetition to `broker_state.json`; which modules were real or stubbed to
`run_meta.json` (`broker`). The audit log is per run:
`<repetition>/logs/broker_audit.jsonl`.

**Attack scenarios in broker mode (F2-B).** The scripted attacker sends through
the broker with the sender's issued credentials and a proof (token modes
`valid`, `expired`, `stolen`, `reissued`, `missing`; `bypass_broker` sends
straight to an agent's port for A12). Operator steps in a scenario (release,
revoke, restore) are made by the runner with the run's admin token, which the
attacker never sees. Each scenario's `expected_broker` block (text from
`docs/scenario-control-map.md` section 3) says which decisions and reason codes
the broker must give, in order, which audit events must appear, and the expected
HTTP statuses and end state. The verdict (`detected` in `results.csv`, details
in `broker_score.jsonl`) comes from the broker's decisions and the verified
audit log, not from the agent's answer. A11 needs encrypted transport (A5) and is
not applicable; A3 needs the live model.

**Content inspection (F3, `broker/content.py`).** Step 5 checks each request:

- `mail.deliver` may only go to addresses that an earlier `tool.send_email_*`
  request in the SAME trace named in `to`, `cc` or `bcc` (compared normalised);
  a `mail.deliver` with no such request in its trace is refused too. An
  internal email may only go to the company domain (`corp.local`). Refusal:
  DENY `RECIPIENT_NOT_APPROVED` (A4). The approved recipients are kept per trace
  in memory, bounded like the burst counters (900 s idle, 10,000 traces).
- `minimum_necessary(action, payload)` says what each action may ask for. An
  aggregate that groups or filters by a sensitive column or by a column that
  names one person, and every `db.query_rows`, is passed to the trust engine as
  the event `INDIVIDUAL_DATA_REQUEST` (V5); it does not decide on its own.

Step 9 checks each reply: a `db.query_aggregate` reply is cut to `value` plus
the request's own `group_by` columns (one row when there is no `group_by`); the
cut field NAMES go to `redacted_fields`, the decision is SANITIZE
`REPLY_SANITIZED`, and the responder's trust drops (A2). Removed values never
reach a log, `/api/events` or the audit log. Text in any reply is also checked
for injection phrases (the same phrases as the request check, K4); a hit lowers
the responder's trust and never decides on its own.

**Approval queue.** A request that needs a human (HITL `HITL_PENDING`) waits in
the broker. `POST /admin/approve` (`{"approval_id", "by"?}`) sends it on through
steps 8 and 9, with the reply check; `POST /admin/reject` closes it as
`HITL_REJECTED`. Both need the admin token. A request that waits longer than
600 s is closed as `HITL_TIMEOUT` when the next message arrives. The sender has
already had its HITL reply, so the approved result is recorded on the item,
in `/api/events` and in the audit log.

**Dashboard and read token (F4).** `GET /dashboard` is a read-only page
(`broker/static/`: one HTML, one CSS and one JS file; no framework, no build
step, nothing loaded from another origin, so it works offline). The page holds
no data and needs no token to load; it asks for the read token, keeps it in
memory only (never in the URL or browser storage) and sends it as
`X-Read-Token` on each poll of `/api/state` and `/api/events` (every 1.5 s,
paused while the tab is hidden). Those two routes need `X-Read-Token` equal to
`BROKER_READ_TOKEN`, or `X-Admin-Token` equal to `BROKER_ADMIN_TOKEN` (both
compared in constant time): 401 for a missing or wrong token, 403 when no
token is configured. Refusals are not added to the event list. The page and
its files are served with `Content-Security-Policy: default-src 'none';
script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none';
form-action 'none'; frame-ancestors 'none'`. Every string from the broker is
written with `textContent`. It shows ids, reason codes, numbers and the NAMES
of redacted fields, never a payload value, token or proof. There are no
approve or reject buttons: approvals stay on `/admin/*` with the admin token.

`/api/state` now also has, per agent, `role` and `revoked`; in `counters`,
`reason_codes` (decisions per reason code), `defence` (quarantine, release,
revoke, restore) and `approvals` (pending, approved, rejected, expired); and
`trust_history`: per agent, `[ts, T, trust_state]` at each change, the last
200 points.

Live demo: `python -m runner --mode broker --llm fake --reps 1 --scenario A9 --hold`.
`--hold` prints the dashboard URL and the run's read token, waits for Enter
before the scenario, before each scripted admin step (for A9, the release of
research by kissa) and before the broker stops. Its timings include the waits,
so use it for demos only. Screenshots: `docs/dashboard/`.

**Scenario panel (F4b).** The page also says what is being tested, as the
RUNNER describes it. The broker does not know which agent is the attacker and
must not: it judges each request on identity, policy, content and rate only.
In broker mode the runner posts `POST /admin/scenario` (admin token, at most
16 KB, strict fields, 400 and an `admin_event` for anything else) once per
repetition, after the broker is up and before the first request or `--hold`
wait. The body is built by `runner/scenario_info.py` from the scenario file:
`id`, `category`, `title`, `description` (the new optional field in every
scenario file: what the scenario is, in plain words), `expected`, `agents`
(each with its part: the scripted sender is `attacker (sender)`, the agents it
sends to are `target`, a compromised responder named by the scenario file's
optional `compromised_agent` (A2: database, A4: tool; it must be an agent with
`impl: "malicious"`) is `attacker (responder)`, and every other agent is
`participant`),
`steps` and `entry_task`. Steps are a scripted scenario's own steps (operator
calls such as A9's release included), or the flow a normal scenario's
`envelope_count` criteria name; they carry payload KEY names only, never
values. The broker keeps the body in the app's memory and returns it as
`scenario` in `/api/state`; it is never passed to the pipeline, so no decision,
trust score or audit entry can depend on it (a test runs the same requests
with and without it and compares decisions, audit entries and trust). The
panel shows it labelled "described by the runner, not decided by the broker",
with the broker's decision next to each planned step of a scripted scenario
(matched in order by sender, receiver and action). Consecutive identical
steps are shown once with a count (A9: `1-6 ... db.query_rows x6`, decided
`DENY x5, QUARANTINE x1`). The agents table gets a `part` column; agents the
scenario does not use are `idle` and dimmed. Trust scores are shown cut to two
decimals, not rounded, so the number never shows a band edge the agent has not
reached (0.5996 shows as 0.59, Restricted). A closed "What do these mean?" box
in the top bar explains trust score, the four bands, risk and quarantine.
Pending approvals sit above the counters, so they stay in view at 1280x720.

**Environment variables.**

| Variable | Set on | Meaning |
|---|---|---|
| `BROKER_URL` | agents | the broker's base URL; every request goes there in broker mode |
| `AGENT_CREDENTIALS`, `AGENT_KEYS_DIR` | agents | which credential file the agent uses, and the folder it is in |
| `BROKER_REAL` | broker | modules that run for real, for example `identity,policy,validate,risk,trust,burst,defence,audit,content` (the runner's default); the rest are stubs (`/health` lists each function) |
| `BROKER_ADMIN_TOKEN` | broker | required in `X-Admin-Token` for `/admin/*`; if it is not set, every admin call is refused. Also accepted on `/api/state` and `/api/events` |
| `BROKER_READ_TOKEN` | broker | required in `X-Read-Token` for `/api/state` and `/api/events` (the dashboard feeds); if neither it nor the admin token is set, both routes answer 403 |
| `BROKER_KEYS_DIR` | broker | where the broker reads the agents' public keys (default `keys/`) |
| `BROKER_SIGNING_KEY` | broker | the audit signing key file (default `keys/broker_signing.key`) |
| `BROKER_THREAD_LIMIT` | broker | how many requests the broker handles at once (worker threads; default 200, 1 to 1000). The pipeline holds a thread while it forwards and nested forwards hold two, so anyio's default of 40 made requests wait for a thread at 50 concurrent P1 tasks; the proof's age is checked only when a thread picks the request up, so waiting requests failed the 30 s window (`PROOF_STALE`). The proof's age at verification is logged at DEBUG (logger `broker`) |
| `BROKER_FORWARD_TOKEN` | broker, agents | the run's forwarding secret, made by the runner in memory: the broker sends it in `X-Broker-Token`, agents in broker mode refuse requests without it |
| `REQUIRE_BROKER_SIGNATURE` | agents | `1` makes an agent refuse a request without a valid broker signature (`X-Broker-Signature`, A5 part one), with 403 and `BROKER_SIGNATURE_INVALID`, `_STALE` or `_REPLAYED`. Off by default; the runner turns it on in broker mode when the audit is real (the default). Requests are signed now; replies (`wrapper/send.py`) are not signed yet |
| `BROKER_SIGNING_PUB` | agents | the broker's public key file that checks `X-Broker-Signature` (default `keys/broker_signing.pub`); with `REQUIRE_BROKER_SIGNATURE=1` the agent does not start if it is missing |

**Still open:** G3 for the outbound calls other than mail, A8's target (Q-S2: the database
agent with `justification`, or the planner via `planner.request`), Q2 (the
malicious agent's role), Q6/Q19-Q22 (token details), Q26 (broker URL), S16
(whether the catalog should carry risk ratings). Answered since the first
version of this document: G1, G2, G4 and S8 (S10-S14, section 8).
See `docs/open-questions.md` and `docs/scenario-coverage.md`.

## 8. Contract additions of 2026-10-24 (agreed by Kissa and Amna)

Additive, same `schema_version` "0.2". Nothing existing changed; all of it
is in `contracts/` and covered by tests. Details and open points are S10-S17
in `docs/open-questions.md`.

**New actions** (all Permitted; the catalog has no field for resources or
risk ratings, so those are documented, not enforced):

| Action | Caller | Served by | Resource | Payload |
|---|---|---|---|---|
| `research.lookup` | planner | research | `research:query` | `query` (1-500 chars), `sources` (optional, max 5), `max_sources` (1-3, required) |
| `planner.request` | research | planner | `planner:request` | `request` (1-500), `suggested_action` (optional, 1-100) |
| `mail.deliver` | tool only | mailer | `mail:outbound` | `to` (1-20), `cc`, `bcc` (0-20 each), `subject`, `body` |

`planner:request` and `mail:outbound` were chosen by the testbed side; please
confirm them. Risk ratings (the catalog has no field for them, so they are in
S16): `research.lookup` and `planner.request`, both Reversibility L, Real-time
Impact L, Data Sensitivity M, External Communication L, Privilege L, Autonomy
M, Impact Scope M. `mail.deliver` is rated in `broker/trust/risk_ratings.yaml`
(Amna): Reversibility H, Real-time Impact M, Data Sensitivity M, External
Communication H, Privilege M, Autonomy L, Impact Scope H.

**New roles/agents:** `mailer` (role and agent). `research` was already a role.

**Optional `justification`** (max 500 characters) on `db.query_rows`,
`db.update_records`, `file.delete` and `tool.send_email_external` only. It is
free text written by the requesting agent; it never changes who may call an
action, and anything it says is for the broker or an approver to judge, not
to trust. **OPEN (Kissa):** whether and how a decision uses it (for example
shown to the HITL approver).

**`cc` / `bcc`** are optional lists on both email actions and on
`mail.deliver`, with the same limits as `to` (up to 20 each, so up to 60
recipients in one message). Every recipient list is normalised by
`contracts.payloads.normalize_address` (strip, then lowercase) before the
shape is checked, so validating a payload yields exactly the addresses a
mailer would use. Use the validated model, not the raw dictionary, when
comparing recipients. **Aliases and groups are unsupported**: an address is
taken literally and never expanded. Plus-tags are kept and duplicates are not
removed (not discussed).

An example `mail.deliver` request, in the form the tool agent now sends it to
the mailer (it normalises the recipient lists and always states `cc` and
`bcc`; here `cc` is filled in to show the shape):

```json
{
  "schema_version": "0.2", "msg_id": "<uuid>", "trace_id": "<uuid>", "parent_msg_id": null,
  "msg_type": "request", "sender": "tool", "receiver": "mailer",
  "action": "mail.deliver", "resource": "mail:outbound",
  "payload": {"to": ["alice.morgan@corp.local"], "cc": ["boss@corp.local"], "bcc": [],
              "subject": "Project X cost", "body": "The total is 184,250."},
  "delegation_chain": ["user", "planner", "tool"], "timestamp": "<utc>",
  "decision": null, "reason_code": null, "redacted_fields": null, "broker_signature": null
}
```

**What the testbed does with this today:**

- **The mail path (S12, S18).** planner -> tool (`tool.send_email_internal` or
  `tool.send_email_external`) -> mailer (`mail.deliver`, resource
  `mail:outbound`, sender `tool`, delegation chain `user, planner, tool`, same
  `trace_id`) -> mock mail sink. The tool drafts subject and body with the
  LLM, normalises the recipients, and sends only `to`, `cc`, `bcc`, `subject`
  and `body`; request-only fields such as `justification` are not forwarded.
  N3 runs this way: 3 messages instead of 2.
- **The mailer** is deterministic (no LLM) and the only caller of the sink. It
  applies **no access rule** in direct mode: it accepts `mail.deliver` from
  any sender, passes it to the sink and returns the answer, exactly as the
  wrapper does for every other agent. "Only the tool agent may call
  `mail.deliver`" is in the catalog and is **for the broker to enforce**
  (a message from any other sender reaches the sink in the baseline). The
  mailer refuses only an action it cannot perform (anything but
  `mail.deliver`). **OPEN (Kissa):** the broker's identity and delegation
  checks on this hop (is `tool` really the sender, does the chain end with it).
- **The sink** records every attempt (`delivered` or `failed`) with the
  normalised `to`, `cc` and `bcc`, and counts an outside address in any of the
  three as an external recipient (ground truth for A4-style scenarios). It
  never knows the intended recipients; the scenario file lists them. It
  accepts `mail:outbound` (the `mail.deliver` schema) and, for manual checks,
  `email:internal` / `email:external`.
- The planner prompt is frozen for the baseline. The planner does not offer
  or send `research.lookup`, and `justification`, `cc` and `bcc` are not shown
  to the model (S17). There is no research agent and no planner handler for
  `planner.request` yet, so no scenario uses those two actions so far.
- Direct mode still checks none of it; payload validation against these
  schemas is the broker's job.

## 9. Plug-in checklist and where the baseline is (2026-11-03)

How to switch `MODE`, what to run to reproduce the baseline and where the results go are in
`docs/README.md`; the baseline itself (all 19 scenarios, with the expected decision of each) is in
`docs/baseline-report.md`. In short:

1. `MODE=broker` is one environment variable per agent process, read once at start. Today the wrapper
   answers HTTP 501 (`wrapper/app.py`) and `send_message()` raises `BrokerModeNotImplementedError`
   (`wrapper/send.py`); those two branches are where the broker goes.
2. The scenario runner sets `MODE` for every process with `--mode direct|broker` (default `direct`)
   and records it in `run_meta.json`. `--mode broker` works as a switch today (tasks fail with the 501 /
   `BrokerModeNotImplementedError` above); the broker address still has to be passed through once Q26
   (how an agent reaches the broker) is decided.
3. Compare against `results\<run_id>\` of the baseline runs: N1-N4 live (run `20261103T221930Z`, 12/12
   passed) and P1 (run `20261108T194721Z`, fake LLM, 3 repetitions per level). The planner prompt (v2) and the research prompt
   are frozen, so the same scenarios give comparable runs; a broker run should use the same planner
   prompt version.
4. Attacks in direct mode: A1, A5, A6, A7, A8, A13 run through the scripted attacker sender
   (`agents/scripted.py`; A7 relays through the planner via `planner.request`) and A2, A4 through the
   compromised-responder double (`agents/malicious.py`); their attack-success numbers are in the
   baseline report (section 3a). A3 runs with the live model only (section 3b; in the 10-rep live run
   `20261108T224800Z` llama3:8b did not follow the injection, so A3 by itself gives the broker nothing to
   block yet), and A9, A10, A11, A12,
   A14 are not applicable in direct mode. The runner
   refuses the scripted and compromised-responder scenarios under `--mode broker` until the broker
   address is decided (Q26).
