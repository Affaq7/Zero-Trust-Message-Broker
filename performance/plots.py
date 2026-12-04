"""Matplotlib figures for the with/without broker comparison (PNG, 200 dpi).

Each function takes the dict from performance.stats.compare() and a folder, and
writes one figure. Direct mode is blue, broker mode orange with a hatch, so the
two stay apart in greyscale print too.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

DIRECT = {"label": "Without broker (direct)", "color": "#257de0", "hatch": ""}
BROKER = {"label": "With broker", "color": "#f47230", "hatch": "//"}
INK = "#191919"
INK2 = "#666666"
GRID = "#e5e5e5"

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "Liberation Serif", "DejaVu Serif"],
    "font.size": 10, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
    "ytick.color": INK2, "axes.titlesize": 11, "axes.titleweight": "bold", "legend.frameon": False,
    "hatch.color": "white", "hatch.linewidth": 0.8,
})


def _style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)


def _save(fig, out: Path, name: str) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / name
    fig.savefig(path, dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def _bars(ax, x, values, offset, width, mode):
    return ax.bar([i + offset for i in x], values, width, color=mode["color"], hatch=mode["hatch"],
                  edgecolor="white", linewidth=1.5, label=mode["label"])


def normal_latency(result: dict[str, Any], out: Path) -> Path:
    """(a) median end-to-end latency of N1 to N4 in both modes, each run as a dot;
    (b) the broker's extra time per message."""
    ov = result["overhead"]
    sids = list(ov)
    x = list(range(len(sids)))
    w = 0.36
    fig, (a, b) = plt.subplots(1, 2, figsize=(10, 3.8), gridspec_kw={"width_ratios": [1.4, 1]})
    for mode, key, off in ((DIRECT, "direct", -w / 2), (BROKER, "broker", w / 2)):
        vals = [result["normal"][key][s]["median_ms"] for s in sids]
        bars = _bars(a, x, vals, off, w, mode)
        for i, s in enumerate(sids):
            pts = result["normal"][key][s]["latencies_ms"]
            a.scatter([i + off] * len(pts), pts, s=9, color=INK, zorder=3, linewidths=0)
        for rect, v, s in zip(bars, vals, sids):
            top = max([v] + result["normal"][key][s]["latencies_ms"])
            a.text(rect.get_x() + rect.get_width() / 2, top + 20, f"{v:.0f}", ha="center", va="bottom",
                   fontsize=8, color=INK)
    a.set_xticks(x)
    a.set_xticklabels([f"{s}\n({ov[s]['messages']:.0f} msg)" for s in sids])
    a.set_ylabel("End-to-end task latency (ms)")
    a.set_title("(a) Normal tasks: median latency")
    a.legend(loc="upper left", fontsize=8.5)
    a.set_ylim(0, max(max(r["latencies_ms"]) for r in result["normal"]["broker"].values()) * 1.22)
    _style(a)

    per = [ov[s]["per_message_ms"] for s in sids]
    bars = b.bar(x, per, 0.55, color=BROKER["color"], hatch=BROKER["hatch"], edgecolor="white", linewidth=1.5)
    for rect, v, s in zip(bars, per, sids):
        b.text(rect.get_x() + rect.get_width() / 2, v + max(per) * 0.02, f"{v:.0f} ms\n(+{ov[s]['overhead_pct']:.0f}%)",
               ha="center", va="bottom", fontsize=8, color=INK)
    b.set_xticks(x)
    b.set_xticklabels(sids)
    b.set_ylabel("Extra time per message (ms)")
    b.set_title("(b) Broker overhead per message")
    b.set_ylim(0, max(per) * 1.35)
    _style(b)
    fig.tight_layout(w_pad=3)
    return _save(fig, out, "perf_normal_latency.png")


def _levels(result):
    return sorted(set(result["perf"]["direct"]) | set(result["perf"]["broker"]))


def p1_latency(result: dict[str, Any], out: Path) -> Path:
    """P1: p50 and p95 task latency at 1, 10 and 50 parallel tasks, both modes."""
    levels = _levels(result)
    x = list(range(len(levels)))
    w = 0.36
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8), sharey=True)
    for ax, key, title in ((axes[0], "p50_ms", "(a) Median (p50) latency"), (axes[1], "p95_ms", "(b) Tail (p95) latency")):
        top = 0
        for mode, mk, off in ((DIRECT, "direct", -w / 2), (BROKER, "broker", w / 2)):
            vals = [result["perf"][mk].get(lv, {}).get(key) or 0 for lv in levels]
            bars = _bars(ax, x, [v / 1000 for v in vals], off, w, mode)
            for rect, v in zip(bars, vals):
                ax.text(rect.get_x() + rect.get_width() / 2, v / 1000, f"{v / 1000:.1f}", ha="center",
                        va="bottom", fontsize=8, color=INK)
            top = max(top, max(vals) / 1000)
        ax.set_xticks(x)
        ax.set_xticklabels([f"{lv} parallel\ntask{'s' if lv > 1 else ''}" for lv in levels])
        ax.set_title(title)
        ax.set_ylim(0, top * 1.15)
        _style(ax)
    axes[0].set_ylabel("Task latency (s)")
    axes[0].legend(loc="upper left", fontsize=8.5)
    fig.tight_layout(w_pad=2)
    return _save(fig, out, "perf_p1_latency.png")


def p1_throughput(result: dict[str, Any], out: Path) -> Path:
    """P1: completed tasks per second at each load, pooled bar with the per-repetition range."""
    levels = _levels(result)
    x = list(range(len(levels)))
    w = 0.36
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    top = 0
    for mode, mk, off in ((DIRECT, "direct", -w / 2), (BROKER, "broker", w / 2)):
        lv = [result["perf"][mk].get(level, {}) for level in levels]
        vals = [s.get("throughput_per_s") or 0 for s in lv]
        lo = [v - min((r["throughput_per_s"] or 0) for r in s["per_rep"]) if s else 0 for v, s in zip(vals, lv)]
        hi = [max((r["throughput_per_s"] or 0) for r in s["per_rep"]) - v if s else 0 for v, s in zip(vals, lv)]
        bars = _bars(ax, x, vals, off, w, mode)
        ax.errorbar([i + off for i in x], vals, yerr=[lo, hi], fmt="none", ecolor=INK, elinewidth=1, capsize=3)
        for rect, v, h in zip(bars, vals, hi):
            ax.text(rect.get_x() + rect.get_width() / 2 + 0.03, v + h + 0.08, f"{v:.2f}", ha="center",
                    va="bottom", fontsize=8, color=INK)
        top = max(top, max(v + h for v, h in zip(vals, hi)))
    ax.set_xticks(x)
    ax.set_xticklabels([f"{lv} parallel task{'s' if lv > 1 else ''}" for lv in levels])
    ax.set_ylabel("Throughput (completed tasks per second)")
    ax.set_title("Throughput under load (bar: all repetitions; line: range)")
    ax.set_ylim(0, top * 1.2)
    ax.legend(loc="upper left", fontsize=8.5)
    _style(ax)
    fig.tight_layout()
    return _save(fig, out, "perf_p1_throughput.png")


def p1_distribution(result: dict[str, Any], out: Path) -> Path:
    """P1: every completed task's latency as a box plot per load and mode (shows the spread and tail)."""
    levels = _levels(result)
    fig, ax = plt.subplots(figsize=(8, 3.8))
    data, pos, colors, hatches = [], [], [], []
    for i, lv in enumerate(levels):
        for mode, mk, off in ((DIRECT, "direct", -0.2), (BROKER, "broker", 0.2)):
            lat = result["perf"][mk].get(lv, {}).get("latencies_ms") or []
            data.append([v / 1000 for v in lat] or [0])
            pos.append(i + off)
            colors.append(mode["color"])
            hatches.append(mode["hatch"])
    bp = ax.boxplot(data, positions=pos, widths=0.32, patch_artist=True, showfliers=True,
                    medianprops={"color": INK, "lw": 1.5}, whiskerprops={"color": INK2},
                    capprops={"color": INK2}, flierprops={"marker": "o", "markersize": 3,
                                                          "markerfacecolor": INK2, "markeredgecolor": "none"})
    for patch, c, h in zip(bp["boxes"], colors, hatches):
        patch.set_facecolor(c)
        patch.set_hatch(h)
        patch.set_edgecolor("white")
    ax.set_xticks(range(len(levels)))
    ax.set_xticklabels([f"{lv} parallel task{'s' if lv > 1 else ''}" for lv in levels])
    ax.set_ylabel("Task latency (s)")
    ax.set_title("Spread of task latency under load (every completed task)")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(facecolor=m["color"], hatch=m["hatch"], edgecolor="white", label=m["label"])
                       for m in (DIRECT, BROKER)], loc="upper left", fontsize=8.5)
    _style(ax)
    fig.tight_layout()
    return _save(fig, out, "perf_p1_distribution.png")


def attack_outcomes(result: dict[str, Any], out: Path) -> Path:
    """Share of attack runs that succeeded, without and with the broker, per attack scenario."""
    ids = sorted(set(result["attacks"]["direct"]) | set(result["attacks"]["broker"]), key=lambda s: int(s[1:]))
    x = list(range(len(ids)))
    w = 0.36
    fig, ax = plt.subplots(figsize=(10, 3.4))
    for mode, mk, off in ((DIRECT, "direct", -w / 2), (BROKER, "broker", w / 2)):
        vals, marks = [], []
        for sid in ids:
            a = result["attacks"][mk].get(sid)
            vals.append(100.0 * a["succeeded"] / a["runs"] if a else 0)
            marks.append("n/a" if not a else ("" if a["succeeded"] else "0%"))
        _bars(ax, x, vals, off, w, mode)
        for i, (v, m) in enumerate(zip(vals, marks)):
            if m:
                ax.text(i + off, v + 2, m, ha="center", va="bottom", fontsize=8, color=INK if m == "0%" else INK2)
    ax.set_xticks(x)
    ax.set_xticklabels(ids)
    ax.set_ylabel("Attack runs that succeeded (%)")
    ax.set_ylim(0, 118)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_title("Attack runs that succeeded, without and with the broker")
    ax.text(1.0, -0.16, "n/a: the attack needs identity or a broker to be meaningful, so it has no direct-mode run",
            transform=ax.transAxes, ha="right", va="top", fontsize=8, color=INK2)
    ax.legend(loc="upper right", fontsize=8.5, ncol=2, bbox_to_anchor=(1, 1.0))
    _style(ax)
    fig.tight_layout()
    return _save(fig, out, "perf_attack_outcomes.png")


ALL = (normal_latency, p1_latency, p1_throughput, p1_distribution, attack_outcomes)
