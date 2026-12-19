#!/usr/bin/env python3
"""
RJDAP-1 Phase 2 experiment runner: the four required test scenarios.

  baseline   no impairment                    1,000 tasks, zero duplicate executions
  crash      worker process 1 hard-exits      timeout detected, tasks reassigned to
             while executing its 20th task    the other workers, 100% complete
  loss       netem loss 10% (both directions  duplicate suppression triggers, no
             of the hub's UDP port)           result counted twice
  delay      netem delay 150ms (hub outbound  workers survive delayed ACKs, no
             only, filtered on source port)   infinite retransmission

Each scenario is repeated --runs times (default 5, seeds 1..5). For every run the
folder results/<scenario>_<stamp>/run<k>_seed<s>/ holds:
  hub_stdout.txt, hub_metrics.json, hub_packets.csv, tasks.csv (task distribution),
  worker<i>_stdout.txt, worker<i>_metrics.json, worker<i>_packets.csv,
  capture.pcap (first --pcap-runs runs, needs tcpdump), netem_commands.txt
and the scenario folder holds runs.csv (one row per run), stats.csv
(min / median / max of every metric) and summary.txt (PASS / FAIL per run).

netem and tcpdump need Linux and root:
    sudo python3 scripts/run_experiments.py                      # all scenarios
    sudo python3 scripts/run_experiments.py --scenario loss --runs 5
    python3 scripts/run_experiments.py --scenario baseline       # any OS, no root
    python3 scripts/run_experiments.py --scenario crash --no-pcap

Standard library only. Uses the loopback interface by default (--iface lo).
"""

import argparse
import csv
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HUB = os.path.join(ROOT, "src", "hub.py")
WORKER = os.path.join(ROOT, "src", "worker.py")

SCENARIOS = {
    "baseline": {"netem": None, "dirs": None, "crash_during": 0},
    "crash":    {"netem": None, "dirs": None, "crash_during": 20},
    "loss":     {"netem": "loss 10%", "dirs": "both", "crash_during": 0},
    "delay":    {"netem": "delay 150ms", "dirs": "hub_out", "crash_during": 0},
}
MAX_TOTAL_TX = 40               # must match worker --max-total-tx default


# --------------------------------------------------------------------------
# netem (Linux tc). Only traffic to/from the hub's UDP port is impaired:
#   root prio qdisc with 4 bands; normal traffic uses bands 1-3 (default
#   priomap), a u32 filter sends matching packets to band 4 (1:4) where the
#   netem qdisc sits.
#   hub_out : match ip sport <port>   (hub -> workers only, the Delayed ACK case)
#   both    : also match ip dport <port>  (workers -> hub as well)
# --------------------------------------------------------------------------
def netem_commands(iface, port, spec, dirs):
    cmds = [
        f"tc qdisc add dev {iface} root handle 1: prio bands 4",
        f"tc qdisc add dev {iface} parent 1:4 handle 40: netem {spec}",
        f"tc filter add dev {iface} parent 1: protocol ip prio 1 u32 "
        f"match ip protocol 17 0xff match ip sport {port} 0xffff flowid 1:4",
    ]
    if dirs == "both":
        cmds.append(f"tc filter add dev {iface} parent 1: protocol ip prio 2 u32 "
                    f"match ip protocol 17 0xff match ip dport {port} 0xffff flowid 1:4")
    return cmds


def clear_netem(iface):
    subprocess.run(["tc", "qdisc", "del", "dev", iface, "root"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def apply_netem(iface, port, spec, dirs, log_path):
    clear_netem(iface)
    cmds = netem_commands(iface, port, spec, dirs)
    with open(log_path, "w") as f:
        for c in cmds:
            f.write(c + "\n")
            subprocess.run(c.split(), check=True)
        f.write(f"# remove with: tc qdisc del dev {iface} root\n")


# --------------------------------------------------------------------------
def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def run_once(args, name, cfg, run_idx, seed, scen_dir, capture):
    run_dir = os.path.join(scen_dir, f"run{run_idx}_seed{seed}")
    os.makedirs(run_dir)
    port = args.port

    if cfg["netem"]:
        apply_netem(args.iface, port, cfg["netem"], cfg["dirs"],
                    os.path.join(run_dir, "netem_commands.txt"))
    else:
        with open(os.path.join(run_dir, "netem_commands.txt"), "w") as f:
            f.write("# no impairment\n")

    tcpdump = None
    if capture:
        tcpdump = subprocess.Popen(
            ["tcpdump", "-i", args.iface, "-U", "-w", os.path.join(run_dir, "capture.pcap"),
             "udp", "port", str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)                               # let tcpdump open the interface

    files = []
    try:
        hub_out = open(os.path.join(run_dir, "hub_stdout.txt"), "w")
        files.append(hub_out)
        hub = subprocess.Popen(
            [sys.executable, HUB, "--host", "127.0.0.1", "--port", str(port),
             "--tasks", str(args.tasks), "--min-workers", str(args.workers),
             "--seed", str(seed), "--targets", str(args.targets),
             "--range-size", str(args.range_size), "-v",
             "--metrics-json", os.path.join(run_dir, "hub_metrics.json"),
             "--tasks-csv", os.path.join(run_dir, "tasks.csv"),
             "--log", os.path.join(run_dir, "hub_packets.csv")],
            stdout=hub_out, stderr=subprocess.STDOUT, cwd=ROOT)
        time.sleep(0.5)                               # let the hub bind its socket

        workers = []
        for i in range(1, args.workers + 1):
            out = open(os.path.join(run_dir, f"worker{i}_stdout.txt"), "w")
            files.append(out)
            cmd = [sys.executable, WORKER, "--server", "127.0.0.1", "--port", str(port),
                   "--idle-exit", "3",
                   "--metrics-json", os.path.join(run_dir, f"worker{i}_metrics.json"),
                   "--log", os.path.join(run_dir, f"worker{i}_packets.csv")]
            if i == 1 and cfg["crash_during"]:
                cmd += ["--crash-during", str(cfg["crash_during"])]
            workers.append(subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT,
                                            cwd=ROOT))

        timed_out = False
        try:
            hub.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            hub.kill()
            hub.wait()
        worker_rc = []
        for w in workers:
            try:
                worker_rc.append(w.wait(timeout=20))
            except subprocess.TimeoutExpired:
                w.kill()
                worker_rc.append("killed")
    finally:
        for f in files:
            f.close()
        if tcpdump:
            time.sleep(0.5)
            tcpdump.terminate()
            try:
                tcpdump.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tcpdump.kill()
        if cfg["netem"]:
            clear_netem(args.iface)

    return collect(args, name, cfg, run_idx, seed, run_dir, timed_out, worker_rc)


def collect(args, name, cfg, run_idx, seed, run_dir, timed_out, worker_rc):
    hub = load_json(os.path.join(run_dir, "hub_metrics.json")) or {}
    wm = [load_json(os.path.join(run_dir, f"worker{i}_metrics.json"))
          for i in range(1, args.workers + 1)]
    alive = [m for m in wm if m]                      # a crashed worker writes nothing

    crashed_id = None
    if cfg["crash_during"]:
        with open(os.path.join(run_dir, "worker1_stdout.txt")) as f:
            m = re.search(r"\[worker (\d+)\] simulated hard crash", f.read())
        crashed_id = int(m.group(1)) if m else None

    idle = [m["worker_idle_time_ms"] for m in alive]
    row = {
        "scenario": name, "run": run_idx, "seed": seed,
        "tasks_done": hub.get("tasks_done", 0),
        "total_completion_time": hub.get("total_completion_time", 0.0),
        "reassigned_task_count": hub.get("reassigned_task_count", -1),
        "reassigned_to_other_worker": hub.get("reassigned_to_other_worker", -1),
        "duplicate_results_dropped": hub.get("duplicate_results_dropped", -1),
        # worker-side: time between finishing one task and starting the next
        "worker_idle_time_ms_mean": round(statistics.mean(idle), 3) if idle else "",
        "worker_idle_time_ms_max": round(max(idle), 3) if idle else "",
        "timeouts_total": hub.get("timeouts_total", -1),
        "results_received": hub.get("results_received", -1),
        "exactly_once_violations": hub.get("exactly_once_violations", -1),
        "invariant_ok": hub.get("invariant_ok", False),
        "nonce_correct": hub.get("nonce_correct", False),
        "tasks_computed_total": sum(m["tasks_computed"] for m in alive),
        "result_retransmissions": sum(m["retransmissions"] for m in alive),
        "duplicate_dispatches_ignored": sum(m["duplicate_dispatches_ignored"] for m in alive),
        "max_tx_per_result": max((m["max_tx_per_result"] for m in alive), default=0),
        "results_abandoned": sum(m["results_abandoned"] for m in alive),
        "fragments_sent": hub.get("fragments_sent", 0),
        "frag_buffers_expired": sum(m["frag_buffers_expired"] for m in alive),
        "karn_samples_skipped": hub.get("karn_samples_skipped", -1),
        "crashed_worker_id": crashed_id if crashed_id is not None else "",
        "workers_declared_dead": " ".join(map(str, hub.get("workers_declared_dead", []))),
        "hub_timed_out": timed_out,
    }

    n = args.tasks
    ok_all = (row["tasks_done"] == n and row["exactly_once_violations"] == 0
              and row["invariant_ok"] and row["nonce_correct"] and not timed_out)
    checks = [("all tasks completed, exactly-once audit clean", ok_all)]
    if name == "baseline":
        checks += [("zero duplicate executions (tasks_computed_total == tasks)",
                    row["tasks_computed_total"] == n),
                   ("zero reassignments", row["reassigned_task_count"] == 0),
                   ("zero duplicate results", row["duplicate_results_dropped"] == 0)]
    elif name == "crash":
        checks += [("crashed worker declared DEAD by the hub",
                    crashed_id is not None and
                    crashed_id in hub.get("workers_declared_dead", [])),
                   ("its task reassigned to another worker",
                    row["reassigned_to_other_worker"] >= 1)]
    elif name == "loss":
        checks += [("duplicate suppression triggered (duplicate_results_dropped > 0)",
                    row["duplicate_results_dropped"] > 0)]
    elif name == "delay":
        checks += [("no worker crashed (all exit codes 0)",
                    all(rc == 0 for rc in worker_rc)),
                   ("no infinite retransmission (max_tx_per_result < cap, none abandoned)",
                    row["max_tx_per_result"] < MAX_TOTAL_TX and row["results_abandoned"] == 0)]
    row["pass"] = all(ok for _, ok in checks)
    row["_checks"] = checks
    return row


def write_outputs(scen_dir, name, rows):
    cols = [k for k in rows[0] if not k.startswith("_")]
    with open(os.path.join(scen_dir, "runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    stats = []
    for c in cols:
        vals = [r[c] for r in rows]
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals) \
                and c not in ("run", "seed", "crashed_worker_id"):
            stats.append({"metric": c, "min": min(vals),
                          "median": round(statistics.median(vals), 3), "max": max(vals),
                          "runs": len(vals)})
    with open(os.path.join(scen_dir, "stats.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["metric", "min", "median", "max", "runs"])
        w.writeheader()
        w.writerows(stats)

    lines = ["=" * 64, f"SCENARIO: {name}   ({len(rows)} runs)", "=" * 64]
    for r in rows:
        lines.append(f"run {r['run']} (seed {r['seed']}): {'PASS' if r['pass'] else 'FAIL'}"
                     f"  time={r['total_completion_time']:.3f}s"
                     f"  reassigned={r['reassigned_task_count']}"
                     f"  dup_dropped={r['duplicate_results_dropped']}")
        for label, ok in r["_checks"]:
            lines.append(f"    [{'PASS' if ok else 'FAIL'}] {label}")
    lines.append("-" * 64)
    lines.append(f"{'metric':32s} {'min':>10s} {'median':>10s} {'max':>10s}")
    for s in stats:
        lines.append(f"{s['metric']:32s} {s['min']:>10} {s['median']:>10} {s['max']:>10}")
    lines.append("-" * 64)
    lines.append(f"SCENARIO {name}: {'PASS' if all(r['pass'] for r in rows) else 'FAIL'}")
    text = "\n".join(lines) + "\n"
    with open(os.path.join(scen_dir, "summary.txt"), "w") as f:
        f.write(text)
    return text


def parse_args():
    p = argparse.ArgumentParser(description="RJDAP-1 Phase 2 test scenarios")
    p.add_argument("--scenario", choices=list(SCENARIOS) + ["all"], default="all")
    p.add_argument("--runs", type=int, default=5, help="repetitions per scenario")
    p.add_argument("--first-seed", type=int, default=1)
    p.add_argument("--pcap-runs", type=int, default=2,
                   help="capture a pcap for the first N runs of each scenario")
    p.add_argument("--no-pcap", action="store_true")
    p.add_argument("--iface", default="lo")
    p.add_argument("--port", type=int, default=9999)
    p.add_argument("--tasks", type=int, default=1000)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--targets", type=int, default=16,
                   help="digests per TASK_DISPATCH; 16 -> 528-byte payload, 2 fragments")
    p.add_argument("--range-size", type=int, default=20000,
                   help="nonces per task; 20000 makes a run last several seconds so "
                        "the 1.5 s heartbeat DEAD detection is visible")
    p.add_argument("--timeout", type=float, default=300.0, help="per-run limit (s)")
    p.add_argument("--outdir", default=os.path.join(ROOT, "results"))
    return p.parse_args()


def main():
    args = parse_args()
    names = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    needs_netem = any(SCENARIOS[n]["netem"] for n in names)
    is_linux = platform.system() == "Linux"
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    if needs_netem and not (is_linux and is_root and shutil.which("tc")):
        sys.exit("loss / delay scenarios need Linux, root and tc (iproute2): "
                 "run with sudo, or pick --scenario baseline / crash")
    capture = not args.no_pcap and args.pcap_runs > 0
    if capture and not (is_root and shutil.which("tcpdump")):
        print("[exp] tcpdump unavailable or not root: pcap capture disabled")
        capture = False

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    reports, overall = [], True
    for name in names:
        cfg = SCENARIOS[name]
        scen_dir = os.path.join(args.outdir, f"{name}_{stamp}")
        os.makedirs(scen_dir, exist_ok=True)
        print(f"[exp] scenario {name}: {args.runs} runs -> {scen_dir}")
        rows = []
        for k in range(1, args.runs + 1):
            seed = args.first_seed + k - 1
            row = run_once(args, name, cfg, k, seed, scen_dir,
                           capture and k <= args.pcap_runs)
            print(f"[exp]   run {k} seed {seed}: {'PASS' if row['pass'] else 'FAIL'} "
                  f"({row['total_completion_time']:.3f} s)")
            rows.append(row)
        text = write_outputs(scen_dir, name, rows)
        print(text)
        reports.append(text)
        overall &= all(r["pass"] for r in rows)

    # files created under sudo: give them back to the invoking user
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and hasattr(os, "chown"):
        for dirpath, _, filenames in os.walk(args.outdir):
            for p in [dirpath] + [os.path.join(dirpath, f) for f in filenames]:
                try:
                    os.chown(p, int(uid), int(gid))
                except OSError:
                    pass

    print(f"OVERALL: {'PASS' if overall else 'FAIL'}")
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
