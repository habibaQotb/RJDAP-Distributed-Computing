# RJDAP-1: Reliable Job Dispatch & Aggregation Protocol

CSE361 Computer Networks, Fall 2026, Project 2.

RJDAP-1 is our own protocol on top of UDP. A **Command Hub** (server) splits a big
search job into 1,000 small tasks and hands them out to **4 workers**. Each task says:
"look through this range of numbers and tell me which ones have one of these SHA-256
hashes". The hard part is the network, not the maths: packets get lost, delayed or
duplicated, and workers can crash. RJDAP-1 still makes sure every task gets done and
every result is counted **exactly once**.

Team: Habiba Ahmed Kotb, Amira Botros Enaam, Mennatallah Emad, Salma Ahmed Belal, Sarah Ayman Anwar

## Links

- DEMO VIDEO: [Demo](https://drive.google.com/drive/folders/1Ctmeqk0r5Of3c9qPj5BZFS0b8EUGqhJV)

- REPO LINK: [Repo](https://github.com/habibaQotb/RJDAP-Distributed-Computing)

## What is in the repository

    src/hub.py                    Command Hub (server)
    src/worker.py                 Compute node (worker / client)
    scripts/run_experiments.py    Runs the 4 test scenarios, 5 times each, and checks them
    scripts/run_experiments.sh    Same thing, for Linux / WSL
    scripts/run_baseline.sh       Only the Baseline scenario (no root needed)
    scripts/netem.sh              Turn the netem impairments on / off by hand
    docs/RFC.pdf                  Mini-RFC (protocol specification)
    docs/RJDAP proposal.pdf       Phase 1 proposal
    results/<scenario>_<time>/    Output of every experiment run (logs, CSVs, pcaps)
    captures/                     Phase 1 Wireshark captures

## What you need

- Python 3.8 or newer. No extra packages: only the standard library (socket, struct,
  hashlib, zlib, ...).
- For the **Severe Loss** and **Delayed ACKs** tests: Linux with `tc` (iproute2) and
  root access. `tcpdump` is used to save the pcap files.
  On Windows, use **WSL 2** (that is how we ran them):

      sudo apt update
      sudo apt install -y python3 iproute2 tcpdump
      sudo tc qdisc add dev lo root netem loss 1% && echo NETEM_OK   # quick check
      sudo tc qdisc del dev lo root

  If the check prints `Specified qdisc kind is unknown`, the kernel has no netem:
  run `wsl --update` in PowerShell, or use a normal Linux VM.
- Baseline and Worker Crash work on any OS (Windows, Linux, macOS) without root.

## Run all the tests (recommended)

From the repository root:

    sudo bash scripts/run_experiments.sh

This runs the 4 scenarios below, 5 times each (seeds 1 to 5), takes about 7 minutes and
ends with `OVERALL: PASS` or `FAIL`. Useful options:

    sudo bash scripts/run_experiments.sh --scenario loss       # only one scenario
    sudo bash scripts/run_experiments.sh --runs 3              # fewer repetitions
    bash scripts/run_baseline.sh --runs 1                      # quick check, no sudo
    python scripts/run_experiments.py --scenario crash         # Windows, no netem needed

| Scenario | What we do to the network | What must happen (checked automatically) |
|---|---|---|
| `baseline` | nothing | 1,000/1,000 tasks, no task computed twice, no reassignment, no duplicate |
| `crash` | worker process 1 kills itself (`os._exit`) while working on its 20th task | hub declares it DEAD, gives its task to another worker, 1,000/1,000 tasks |
| `loss` | 10% packet loss, both directions | duplicate results are dropped (counter > 0), no result counted twice |
| `delay` | 150 ms delay on hub to worker traffic only | no worker crashes, no endless retransmission, 1,000/1,000 tasks |

Every scenario also checks: all tasks done, the exactly-once audit is clean, and all
16 secret numbers were found.

## netem commands we use

Only UDP traffic on the hub's port (9999) is impaired, so nothing else on the machine
is affected. `run_experiments.py` applies and removes these by itself; to do it by hand
use `sudo bash scripts/netem.sh loss | delay | show | clear`.

Severe Loss (`loss 10%`, both directions):

    sudo tc qdisc add dev lo root handle 1: prio bands 4
    sudo tc qdisc add dev lo parent 1:4 handle 40: netem loss 10%
    sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff match ip sport 9999 0xffff flowid 1:4
    sudo tc filter add dev lo parent 1: protocol ip prio 2 u32 match ip protocol 17 0xff match ip dport 9999 0xffff flowid 1:4

Delayed ACKs (`delay 150ms`, hub outbound only): the same, but with
`netem delay 150ms` and **only the first filter** (source port 9999 = packets the hub sends).

Remove everything:

    sudo tc qdisc del dev lo root

Why the filters: hub and workers all run on one machine, so they talk over `lo`. A plain
`tc qdisc add dev lo root netem delay 150ms` would delay both directions, but the
scenario asks for the hub's outbound traffic only.

Windows without WSL: [Clumsy](https://jagt.github.io/clumsy/) can do the same by hand,
with the filter `udp.SrcPort == 9999` (delay) or
`udp.SrcPort == 9999 or udp.DstPort == 9999` (loss). It cannot be scripted, so the
numbers in the RFC come from WSL.

## Where the results go

Each scenario gets a folder `results/<scenario>_<date>_<time>/`:

    summary.txt            PASS / FAIL for every check of every run + min/median/max table
    runs.csv               one row per run with all the metrics
    stats.csv              min / median / max of every metric over the 5 runs
    run<k>_seed<s>/
        hub_stdout.txt     what the hub printed (joins, every reassignment, final metrics)
        hub_metrics.json   all hub metrics
        hub_packets.csv    every packet the hub sent or received, with a timestamp
        tasks.csv          per task: final state, attempts, which worker finished it
        worker<i>_*.txt / .json / _packets.csv   the same for each worker
        capture.pcap       Wireshark capture (runs 1 and 2 of each scenario)
        netem_commands.txt the exact tc commands used for this run

Open a pcap in Wireshark with the filter `udp.port == 9999`.

## The metrics

| Metric | Measured by | Meaning |
|---|---|---|
| `total_completion_time` | hub | seconds from the first TASK_DISPATCH to the last result registered |
| `reassigned_task_count` | hub | times a task timed out (or its worker died) and was sent again |
| `duplicate_results_dropped` | hub | results that arrived for a task already DONE: ignored, but re-ACKed |
| `worker_idle_time_ms` | workers | time a worker spent waiting for its next task (gap between finishing one task and starting the next); we report the mean and max over the workers |
| `exactly_once_violations` | hub | must be 0: tasks registered more or less than once, or the invariant `results_received = tasks_done + duplicate_results_dropped` broken |
| `tasks_computed_total` | workers | tasks actually computed; minus 1,000 = tasks computed twice |

Note: `hub_stdout.txt` also prints a per-worker line called `worker_idle_time_ms`. That
one is the hub's own estimate (round-trip time minus the compute time the worker reports),
so it mostly shows network time. The official number is the worker-side one above.

## Running the hub and workers by hand (5 terminals)

    python src/hub.py --port 9999 --tasks 1000 --min-workers 4 --seed 1 --targets 16
    python src/worker.py --server 127.0.0.1 --port 9999          # x4, one per terminal

The hub waits until 4 workers have joined, then starts. It prints its metrics at the end.
Main options:

| Program | Option | Default | What it does |
|---|---|---|---|
| hub | `--targets K` | 1 | hashes per task; 16 makes a 528-byte dispatch, sent as 2 fragments |
| hub | `--range-size N` | 5000 | numbers per task (the scripts use 20000) |
| hub | `--task-timeout-ms` / `--task-timeout-max-ms` | 200 / 2000 | lowest / highest task timeout |
| hub | `--metrics-json F`, `--tasks-csv F`, `--log F` | | machine-readable outputs |
| hub | `-v` | off | print every reassignment |
| worker | `--crash-during N` | 0 | hard crash while working on the N-th task (crash test) |
| worker | `--idle-exit S` | 5 | exit after S seconds without hearing from the hub |

## Protocol in one paragraph

Every datagram has a 16-byte header (`!BBHIBHIB`: version/type, flags, Worker_ID,
Task_ID, Attempt_Num, Payload_Len, CRC32, reserved) and is at most 512 bytes. The five
messages are WORKER_JOIN, HEARTBEAT, TASK_DISPATCH, TASK_RESULT and ACK_RESULT. A
dispatch bigger than 496 bytes is split into fragments. The hub gives each worker one
task at a time and times it out with an adaptive timer (Jacobson/Karels with Karn's rule,
200 ms to 2 s). The worker retransmits its result until it gets an ACK_RESULT, with
backoff and a hard cap. The hub counts the first valid result for a task and drops (but
still ACKs) every later copy, so a result is never counted twice. Full details are in
`docs/RFC.pdf`.
