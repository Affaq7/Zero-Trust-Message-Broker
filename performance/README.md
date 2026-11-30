# Broker performance: agent-to-agent traffic with and without the broker

This folder makes the graphs that compare agent-to-agent (A2A) communication
**without** the broker (`MODE=direct`, the baseline) and **with** it
(`MODE=broker`). It does not start anything itself: it reads two runs that the
scenario runner already made and draws them with matplotlib.

What it compares:

| Figure | What it shows | Scenarios |
|---|---|---|
| `perf_normal_latency.png` | (a) median end-to-end latency of the four normal tasks in both modes, every run as a dot; (b) the broker's extra time per message | N1 to N4 |
| `perf_p1_latency.png` | median (p50) and tail (p95) task latency with 1, 10 and 50 tasks at once | P1 |
| `perf_p1_throughput.png` | completed tasks per second at each load, with the range over repetitions | P1 |
| `perf_p1_distribution.png` | box plot of every completed task's latency at each load (spread and slow tail) | P1 |
| `perf_attack_outcomes.png` | share of attack runs that succeeded in each mode | attack scenarios |

`summary.csv` and `summary.json` hold the numbers behind the figures. Latency,
p95 (nearest rank), wall time and throughput use the runner's own definitions
(`runner.results.level_stats`), so they match each run's `summary.csv`.

## How to run (PowerShell, from the repo root)

1. Check the virtual environment, as for every run:

   ```powershell
   & ".\.venv\Scripts\python.exe" -c "import sys; print(sys.prefix)"
   ```

2. matplotlib is only needed for the figures and is not part of the pinned
   project dependencies. Install it into `.venv` (not globally):

   ```powershell
   & ".\.venv\Scripts\python.exe" -m pip install "matplotlib==3.11.2" -c "constraints.txt"
   ```

3. Make one run in each mode on the same machine, with the same model and the
   same number of repetitions (the fake LLM measures the broker and the
   plumbing, not the language model):

   ```powershell
   & ".\.venv\Scripts\python.exe" -m runner --mode direct --llm fake --reps 5
   & ".\.venv\Scripts\python.exe" -m runner --mode broker --llm fake --reps 5
   ```

   Each prints its run id (for example `20261130T180919Z`); results go to
   `results\<run_id>\` (gitignored).

4. Draw the comparison:

   ```powershell
   & ".\.venv\Scripts\python.exe" -m performance --direct <direct_run_id> --broker <broker_run_id>
   ```

   The figures and the summary go to
   `results\performance-<direct>-vs-<broker>\`; `--out <folder>` changes that,
   and `--no-plots` writes only the summary (no matplotlib needed).

## Reading the numbers honestly

- With `--llm fake` the model time is close to zero, so the difference between
  the modes is the broker's own cost (one extra HTTP hop each way, identity and
  proof checks, policy, trust, request signing and one signed audit line per
  message). With the live model (llama3:8b on CPU) a task takes 38 to 174 s,
  so the same overhead is a much smaller share.
- Everything runs on one machine, one process per agent and one broker
  process. These are measurements of the prototype's cost, not a capacity test.
- Always say which run ids, machine and model a figure comes from.

## Tests

```powershell
& ".\.venv\Scripts\python.exe" -m pytest tests/test_performance
```

The tests build small fake run folders; the figure test is skipped when
matplotlib is not installed.
