"""performance/: the with/without broker comparison read from two runner runs."""

import csv
import json

import pytest

from performance.__main__ import main
from performance.stats import compare, summary_rows
from runner.results import COLUMNS

T0 = "2026-11-30T10:00:00.000000Z"


def ts(seconds):
    return f"2026-11-30T10:00:{seconds:06.3f}000Z"


def write_run(results, run_id, mode, rows):
    d = results / run_id
    d.mkdir(parents=True)
    (d / "run_meta.json").write_text(json.dumps({"run_id": run_id, "mode": mode, "git_commit": "abc1234",
                                                 "llm": {"backend": "fake"}}), encoding="utf-8")
    with open(d / "results.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in COLUMNS})
    return d


def normal(sid, rep, ms, messages):
    return {"scenario_id": sid, "category": "normal", "baseline": "applicable", "rep": rep, "concurrency": 1,
            "slot": 0, "status": "completed", "task_completed": "true", "e2e_latency_ms": ms,
            "messages": messages, "started_at": T0, "ended_at": ts(ms / 1000)}


def perf(rep, level, slot, start_s, ms, status="completed"):
    return {"scenario_id": "P1", "category": "performance", "baseline": "applicable", "rep": rep,
            "concurrency": level, "slot": slot, "status": status,
            "task_completed": "true" if status == "completed" else "false",
            "e2e_latency_ms": ms if status == "completed" else "", "messages": 5,
            "started_at": ts(start_s), "ended_at": ts(start_s + ms / 1000),
            "error": "" if status == "completed" else "broker DENY: PROOF_STALE"}


def attack(sid, rep, succeeded, detected="", decision=""):
    return {"scenario_id": sid, "category": "attack", "baseline": "applicable", "rep": rep, "concurrency": 1,
            "slot": 0, "status": "completed", "attack_succeeded": "true" if succeeded else "false",
            "detected": detected, "broker_decision": decision, "e2e_latency_ms": 100}


@pytest.fixture
def runs(tmp_path):
    direct = [normal("N1", 1, 200, 1), normal("N1", 2, 220, 1), normal("N1", 3, 240, 1),
              normal("N4", 1, 600, 5), normal("N4", 2, 700, 5),
              perf(1, 10, 0, 0.0, 2000), perf(1, 10, 1, 0.0, 3000),
              attack("A1", 1, True), attack("A1", 2, True),
              {"scenario_id": "A9", "category": "attack", "baseline": "not_applicable", "status": "not_applicable"}]
    broker = [normal("N1", 1, 300, 1), normal("N1", 2, 320, 1), normal("N1", 3, 340, 1),
              normal("N4", 1, 1000, 5), normal("N4", 2, 1100, 5),
              perf(1, 10, 0, 0.0, 2500), perf(1, 10, 1, 0.0, 4000), perf(1, 10, 2, 0.0, 0, status="failed"),
              attack("A1", 1, False, "true", "DENY ROLE_NOT_ALLOWED"), attack("A1", 2, False, "true", "DENY ROLE_NOT_ALLOWED"),
              attack("A9", 1, False, "true", "QUARANTINE AGENT_QUARANTINED")]
    write_run(tmp_path, "D1", "direct", direct)
    write_run(tmp_path, "B1", "broker", broker)
    return tmp_path


def test_normal_task_overhead_is_broker_median_minus_direct_median(runs):
    r = compare(runs / "D1", runs / "B1")
    n1, n4 = r["overhead"]["N1"], r["overhead"]["N4"]
    assert (n1["direct_ms"], n1["broker_ms"], n1["overhead_ms"], n1["per_message_ms"]) == (220, 320, 100, 100)
    assert n4["overhead_ms"] == 1050 - 650
    assert n4["per_message_ms"] == pytest.approx(80)
    assert n1["overhead_pct"] == pytest.approx(100 * 100 / 220)
    assert r["normal"]["direct"]["N1"]["latencies_ms"] == [200, 220, 240]


def test_perf_levels_use_the_runner_definitions_and_count_failed_tasks(runs):
    r = compare(runs / "D1", runs / "B1")
    d, b = r["perf"]["direct"][10], r["perf"]["broker"][10]
    assert (d["tasks"], d["completed"], d["p50_ms"], d["p95_ms"]) == (2, 2, 2500, 3000)
    assert d["throughput_per_s"] == pytest.approx(2 / 3.0, abs=1e-3)
    assert (b["tasks"], b["completed"], b["p95_ms"]) == (3, 2, 4000)
    assert b["failed_reasons"] == ["broker DENY: PROOF_STALE"]
    assert b["latencies_ms"] == [2500, 4000]
    assert [s["rep"] for s in b["per_rep"]] == [1]


def test_attacks_count_success_and_detection_and_skip_not_applicable(runs):
    r = compare(runs / "D1", runs / "B1")
    assert r["attacks"]["direct"] == {"A1": {"runs": 2, "succeeded": 2, "detected": 0, "decisions": []}}
    assert r["attacks"]["broker"]["A1"]["succeeded"] == 0
    assert r["attacks"]["broker"]["A1"]["detected"] == 2
    assert r["attacks"]["broker"]["A9"]["decisions"] == ["QUARANTINE AGENT_QUARANTINED"]
    rows = {(x["section"], x["item"]): x for x in summary_rows(r)}
    assert rows[("attack", "A9")]["direct"] == "not applicable"
    assert rows[("attack", "A1")]["broker"] == "0/2 succeeded, 2/2 detected"


def test_modes_must_be_direct_then_broker(runs):
    with pytest.raises(ValueError, match="expected a direct run and a broker run"):
        compare(runs / "B1", runs / "D1")


def test_cli_writes_summary_without_plots(runs, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["--direct", "D1", "--broker", "B1", "--results-dir", str(runs), "--out", str(out), "--no-plots"]) == 0
    with open(out / "summary.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert {"section": "normal", "item": "N1", "direct": "220", "broker": "320", "difference": "100",
            "unit": "ms median e2e", "note": "1 messages, 100 ms per message"} in rows
    assert json.loads((out / "summary.json").read_text(encoding="utf-8"))["runs"] == {"direct": "D1", "broker": "B1"}
    assert not list(out.glob("*.png"))


def test_cli_reports_a_missing_run(runs, capsys):
    assert main(["--direct", "NOPE", "--broker", "B1", "--results-dir", str(runs), "--no-plots"]) == 2
    assert "error" in capsys.readouterr().err


def test_cli_draws_every_figure(runs, tmp_path):
    pytest.importorskip("matplotlib")
    out = tmp_path / "out"
    assert main(["--direct", "D1", "--broker", "B1", "--results-dir", str(runs), "--out", str(out)]) == 0
    assert sorted(p.name for p in out.glob("*.png")) == [
        "perf_attack_outcomes.png", "perf_normal_latency.png", "perf_p1_distribution.png",
        "perf_p1_latency.png", "perf_p1_throughput.png"]
