#!/usr/bin/env python3
"""
RJDAP-1 plots: rebuilds the report graphs from the CSVs in results/.

  loss_vs_reassignment.png   Network Loss vs. Reassignment Count
  completion_time.png        total_completion_time per scenario
  duplicates_dropped.png     duplicate_results_dropped per scenario

Each point is one run; the marker is the median and the bar is min to max. The newest
folder of every scenario (and of every loss level) is used. 0% loss = baseline.

    pip install matplotlib            # only this script needs it, not the protocol
    python scripts/plot_results.py

For more loss levels, first run e.g. (Linux / WSL):
    for p in 2 5 15 20; do
        sudo bash scripts/run_experiments.sh --scenario loss --loss-pct $p
    done
"""

import argparse
import csv
import glob
import os
import re
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COLOR = "#1f5fa8"


def load(results):
    """Return ({scenario: rows}, {loss %: rows}), newest folder of each kind."""
    scenarios, losses = {}, {}
    paths = glob.glob(os.path.join(results, "*", "runs.csv"))
    # folder names end in _YYYYMMDD_HHMMSS, so this sorts oldest to newest
    for path in sorted(paths, key=lambda p: os.path.basename(os.path.dirname(p))[-15:]):
        folder = os.path.dirname(path)
        with open(path, newline="") as f:
            rows = list(csv.DictReader(f))
        if len(rows) < 5:                     # the brief asks for at least 5 repetitions
            print(f"skipped {os.path.basename(folder)}: only {len(rows)} run(s)")
            continue
        name = rows[0]["scenario"]
        if name == "loss":
            cmds = sorted(glob.glob(os.path.join(folder, "run*", "netem_commands.txt")))
            with open(cmds[0]) as f:
                pct = float(re.search(r"netem loss ([\d.]+)%", f.read()).group(1))
            losses[pct] = rows
            if pct == 10:                     # the required Severe Loss scenario
                scenarios[name] = rows
        else:
            scenarios[name] = rows
            if name == "baseline":
                losses[0.0] = rows
    return scenarios, losses


def draw(ax, xs, groups, metric):
    for x, rows in zip(xs, groups):
        v = [float(r[metric]) for r in rows]
        med = statistics.median(v)
        ax.plot([x] * len(v), v, "o", color=COLOR, alpha=0.3, ms=5, mew=0)
        ax.errorbar(x, med, yerr=[[med - min(v)], [max(v) - med]], fmt="D", ms=6,
                    color=COLOR, capsize=6, lw=1.5)
        ax.annotate(f"{med:g}" if med >= 100 else f"{med:.3g}", (x, med),
                    xytext=(11, 5), textcoords="offset points", va="center")
    ax.grid(axis="y", alpha=0.3)
    ax.spines[["top", "right"]].set_visible(False)


def save(fig, out, name):
    fig.tight_layout()
    fig.savefig(os.path.join(out, name), dpi=150)
    plt.close(fig)
    print("wrote", os.path.join(out, name))


def main():
    p = argparse.ArgumentParser(description="RJDAP-1 plots")
    p.add_argument("--results", default=os.path.join(ROOT, "results"))
    p.add_argument("--out", default=os.path.join(ROOT, "results", "plots"))
    args = p.parse_args()
    scenarios, losses = load(args.results)
    if not scenarios and not losses:
        raise SystemExit("no scenario with at least 5 runs found in " + args.results)
    os.makedirs(args.out, exist_ok=True)

    if losses:
        pcts = sorted(losses)
        fig, ax = plt.subplots(figsize=(7, 4.3))
        draw(ax, pcts, [losses[x] for x in pcts], "reassigned_task_count")
        ax.plot(pcts, [statistics.median(float(r["reassigned_task_count"])
                                         for r in losses[x]) for x in pcts],
                color=COLOR, lw=1, alpha=0.6)
        ax.set(xlabel="Network loss, both directions (%)", ylabel="Reassigned tasks per run",
               title="Network loss vs. reassignment count (1,000 tasks)")
        ax.set_xticks(pcts)
        ax.margins(x=0.12)
        ax.set_ylim(bottom=0)
        save(fig, args.out, "loss_vs_reassignment.png")
        if len(pcts) < 3:
            print(f"note: only {len(pcts)} loss level(s) found; run more with --loss-pct")

    names = [n for n in ("baseline", "crash", "loss", "delay") if n in scenarios]
    labels = {"baseline": "Baseline", "crash": "Worker crash",
              "loss": "Severe loss\n(10%)", "delay": "Delayed ACKs\n(150 ms)"}
    for metric, ylabel, title, fname in (
            ("total_completion_time", "Seconds", "Total completion time (1,000 tasks)",
             "completion_time.png"),
            ("duplicate_results_dropped", "Duplicate results dropped per run",
             "Duplicate results dropped by the hub", "duplicates_dropped.png")):
        if not names:
            break
        fig, ax = plt.subplots(figsize=(7, 4.3))
        draw(ax, range(len(names)), [scenarios[n] for n in names], metric)
        ax.set_xticks(range(len(names)))
        ax.set_xticklabels([labels[n] for n in names])
        ax.set(ylabel=ylabel, title=title)
        ax.margins(x=0.15)
        ax.set_ylim(bottom=0)
        save(fig, args.out, fname)


if __name__ == "__main__":
    main()
