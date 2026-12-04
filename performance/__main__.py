"""python -m performance --direct RUN_ID --broker RUN_ID [--results-dir results] [--out DIR]

Reads one direct-mode run and one broker-mode run made by the scenario runner and
writes the comparison figures (PNG), summary.csv and summary.json into --out
(default results/performance-<direct>-vs-<broker>/, gitignored with results/).
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from runner.scenarios import REPO_ROOT

from performance.stats import compare, summary_rows


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m performance", description=__doc__.splitlines()[0])
    p.add_argument("--direct", required=True, help="run id of the MODE=direct run")
    p.add_argument("--broker", required=True, help="run id of the MODE=broker run")
    p.add_argument("--results-dir", default=str(REPO_ROOT / "results"))
    p.add_argument("--out", default=None)
    p.add_argument("--no-plots", action="store_true", help="only write summary.csv and summary.json")
    args = p.parse_args(argv)

    results = Path(args.results_dir)
    out = Path(args.out) if args.out else results / f"performance-{args.direct}-vs-{args.broker}"
    try:
        result = compare(results / args.direct, results / args.broker)
    except (FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    rows = summary_rows(result)
    with open(out / "summary.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["section", "item", "direct", "broker", "difference", "unit", "note"])
        w.writeheader()
        w.writerows(rows)
    written = ["summary.csv", "summary.json"]
    if not args.no_plots:
        from performance.plots import ALL
        written += [fn(result, out).name for fn in ALL]
    print(f"direct run {args.direct}, broker run {args.broker} -> {out}")
    for name in written:
        print("  " + name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
