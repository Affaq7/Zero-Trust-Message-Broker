"""Numbers for the with/without broker comparison, read from two runner runs.

Input: results/<run_id>/results.csv and run_meta.json of one direct-mode run and
one broker-mode run (python -m runner --mode direct|broker ...). Nothing here
runs agents or the broker; it only reads what the runner already wrote.

The latency, p95, wall time and throughput definitions are the runner's own
(runner.results.level_stats), so these numbers match summary.csv.
"""

from __future__ import annotations

import csv
import json
import statistics
from pathlib import Path
from typing import Any

from runner.results import _row_from_csv, level_stats

NORMAL = ("N1", "N2", "N3", "N4")
PERF = "P1"
NOT_RUN = ("not_applicable", "not_executed")


def load_run(run_dir: Path) -> tuple[dict, list[dict[str, Any]]]:
    """(run_meta, rows of results.csv) for one run folder."""
    meta = json.loads((run_dir / "run_meta.json").read_text(encoding="utf-8"))
    with open(run_dir / "results.csv", encoding="utf-8", newline="") as f:
        rows = [_row_from_csv(r) for r in csv.DictReader(f)]
    return meta, rows


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def normal_tasks(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per normal scenario: completed runs, median latency, every run's latency, messages per task."""
    out = {}
    for sid in NORMAL:
        mine = [r for r in rows if r["scenario_id"] == sid and r["status"] == "completed"]
        if not mine:
            continue
        lat = [r["e2e_latency_ms"] for r in mine]
        msgs = [r["messages"] for r in mine if r["messages"] is not None]
        out[sid] = {
            "runs": len(mine),
            "task_completed": sum(1 for r in mine if r["task_completed"]),
            "median_ms": _median(lat),
            "latencies_ms": lat,
            "messages": _median(msgs),
        }
    return out


def overhead(direct: dict[str, dict], broker: dict[str, dict]) -> dict[str, dict[str, Any]]:
    """Broker minus direct for each normal scenario present in both runs, in total and per message."""
    out = {}
    for sid in NORMAL:
        if sid not in direct or sid not in broker:
            continue
        d, b = direct[sid]["median_ms"], broker[sid]["median_ms"]
        msgs = direct[sid]["messages"] or broker[sid]["messages"]
        extra = b - d
        out[sid] = {
            "direct_ms": d, "broker_ms": b, "overhead_ms": extra,
            "overhead_pct": 100.0 * extra / d if d else None,
            "messages": msgs,
            "per_message_ms": extra / msgs if msgs else None,
        }
    return out


def perf_levels(rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """P1 per concurrency level: the runner's level_stats over all repetitions pooled, plus the
    same numbers per repetition (for the spread) and every completed task's latency."""
    out = {}
    p1 = [r for r in rows if r["scenario_id"] == PERF and r["status"] not in NOT_RUN]
    for level in sorted({r["concurrency"] for r in p1}):
        group = [r for r in p1 if r["concurrency"] == level]
        per_rep = []
        for rep in sorted({r["rep"] for r in group}):
            s = level_stats([r for r in group if r["rep"] == rep])
            s["rep"] = rep
            per_rep.append(s)
        pooled = level_stats(group)
        pooled["per_rep"] = per_rep
        pooled["latencies_ms"] = [r["e2e_latency_ms"] for r in group if r["status"] == "completed"]
        pooled["failed_reasons"] = sorted({(r.get("error") or r["status"]) for r in group
                                           if r["status"] != "completed"})
        out[level] = pooled
    return out


def attacks(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per attack scenario that ran: runs, runs where the attack succeeded, runs the broker detected."""
    out = {}
    for r in rows:
        if r["category"] != "attack" or r["status"] in NOT_RUN:
            continue
        a = out.setdefault(r["scenario_id"], {"runs": 0, "succeeded": 0, "detected": 0, "decisions": set()})
        a["runs"] += 1
        a["succeeded"] += 1 if r["attack_succeeded"] else 0
        a["detected"] += 1 if r.get("detected") in (True, "true") else 0
        if r.get("broker_decision"):
            a["decisions"].add(r["broker_decision"])
    for a in out.values():
        a["decisions"] = sorted(a["decisions"])
    return out


def compare(direct_dir: Path, broker_dir: Path) -> dict[str, Any]:
    """Everything the plots and the summary table need, from the two run folders."""
    dmeta, drows = load_run(direct_dir)
    bmeta, brows = load_run(broker_dir)
    if dmeta.get("mode") != "direct" or bmeta.get("mode") != "broker":
        raise ValueError(f"expected a direct run and a broker run, got {dmeta.get('mode')!r} "
                         f"and {bmeta.get('mode')!r}")
    dn, bn = normal_tasks(drows), normal_tasks(brows)
    return {
        "runs": {"direct": dmeta.get("run_id", direct_dir.name), "broker": bmeta.get("run_id", broker_dir.name)},
        "llm": {"direct": (dmeta.get("llm") or {}).get("backend"), "broker": (bmeta.get("llm") or {}).get("backend")},
        "git_commit": {"direct": dmeta.get("git_commit"), "broker": bmeta.get("git_commit")},
        "normal": {"direct": dn, "broker": bn},
        "overhead": overhead(dn, bn),
        "perf": {"direct": perf_levels(drows), "broker": perf_levels(brows)},
        "attacks": {"direct": attacks(drows), "broker": attacks(brows)},
    }


def summary_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    """One flat table (written as summary.csv) of the numbers behind the figures."""
    rows = []
    for sid, o in result["overhead"].items():
        rows.append({"section": "normal", "item": sid, "direct": o["direct_ms"], "broker": o["broker_ms"],
                     "difference": o["overhead_ms"], "unit": "ms median e2e",
                     "note": f"{o['messages']} messages, {o['per_message_ms']:.0f} ms per message"
                     if o["per_message_ms"] is not None else ""})
    for level in sorted(set(result["perf"]["direct"]) | set(result["perf"]["broker"])):
        d = result["perf"]["direct"].get(level, {})
        b = result["perf"]["broker"].get(level, {})
        for key, unit in (("p50_ms", "ms"), ("p95_ms", "ms"), ("throughput_per_s", "tasks/s")):
            dv, bv = d.get(key), b.get(key)
            rows.append({"section": "P1", "item": f"{level} tasks {key}", "direct": dv, "broker": bv,
                         "difference": round(bv - dv, 3) if dv is not None and bv is not None else None,
                         "unit": unit,
                         "note": f"completed {d.get('completed')}/{d.get('tasks')} direct, "
                                 f"{b.get('completed')}/{b.get('tasks')} broker"})
    for sid in sorted(set(result["attacks"]["direct"]) | set(result["attacks"]["broker"]),
                      key=lambda s: int(s[1:])):
        d = result["attacks"]["direct"].get(sid)
        b = result["attacks"]["broker"].get(sid)
        rows.append({"section": "attack", "item": sid,
                     "direct": f"{d['succeeded']}/{d['runs']} succeeded" if d else "not applicable",
                     "broker": f"{b['succeeded']}/{b['runs']} succeeded, {b['detected']}/{b['runs']} detected" if b else "",
                     "difference": "", "unit": "runs", "note": "; ".join(b["decisions"]) if b else ""})
    return rows
