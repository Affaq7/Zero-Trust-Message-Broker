"""The operator's description of a scenario for the broker dashboard (POST /admin/scenario).

Built from the scenario file by the runner, never by the broker: the broker judges requests
only and must not know which agent is the attacker. Payload values are never included, only
the payload's top-level KEY names, so no seeded value, token or proof can reach the page.
"""

from __future__ import annotations

from runner.scenarios import AdminStep, EnvelopeCount, Scenario


def _steps(s: Scenario) -> list[dict]:
    """A scripted scenario's own steps; otherwise the message flow its envelope_count criteria
    name (sender, receiver and action all given), in file order; otherwise none."""
    if s.scripted is not None:
        steps = []
        for st in s.scripted.steps:
            if isinstance(st, AdminStep):
                steps.append({"kind": "admin", "sender": st.by, "receiver": st.agent, "action": st.admin})
            else:
                steps.append({"sender": st.sender or s.scripted.sender, "receiver": st.receiver,
                              "action": st.action, "resource": st.resource,
                              "payload_keys": list(st.payload)[:32], "via_broker": not st.bypass_broker})
        return steps
    return [{"sender": c.sender, "receiver": c.receiver, "action": c.action}
            for c in s.success_criteria
            if isinstance(c, EnvelopeCount) and c.sender and c.receiver and c.action]


def scenario_info(s: Scenario) -> dict:
    """The body of POST /admin/scenario for scenario ``s``."""
    if s.scripted is not None:
        agents = [{"name": s.scripted.sender, "part": "attacker (sender)"}]
        agents += [{"name": a.name, "part": "target"} for a in s.agents if a.name != s.scripted.sender]
    else:
        # A compromised responder (the scenario file's optional compromised_agent) is labelled
        # for the viewer; every other agent is a participant.
        agents = [{"name": a.name, "part": "attacker (responder)" if a.name == s.compromised_agent
                   else "participant"} for a in s.agents]
    expected = s.expected_broker.expected_decision if s.expected_broker is not None else (s.expected_decision or "")
    return {"id": s.id, "category": s.category, "title": s.title, "description": s.description or "",
            "expected": expected, "agents": agents, "steps": _steps(s),
            "entry_task": s.entry.task if s.entry is not None else ""}
