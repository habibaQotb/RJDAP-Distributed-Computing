#!/usr/bin/env python3
"""
RJDAP-1 Command Hub (server) - Phase 2.

PHASE 2 additions (search for "P2" in the comments):
  P2-1  adaptive per-worker task timeout (Jacobson/Karels, Karn's rule, backoff)
  P2-2  suspect-worker handling: stop feeding a silent worker, avoid re-sending
        a timed-out task to the worker that just failed it
  P2-3  Worker_ID in the header is now validated against the sender address
  P2-4  exactly-once audit (registered-once invariant and
        results_received == tasks_done + duplicate_results_dropped) + extra metrics
  P2-5  --metrics-json / --tasks-csv machine-readable outputs
  P2-6  --linger: keep re-ACKing duplicates for a moment after the last result
  P2-7  multi-target TASK_DISPATCH (--targets K) and payload fragmentation:
        a payload larger than 496 bytes is split into FRAG datagrams, each
        <= 512 bytes, and reassembled by the receiver (RFC 3.3)
  P2-8  result verification: every reported nonce is re-hashed by the hub

Conventions the worker must share with the hub:
  * digest = SHA-256( str(nonce).encode("ascii") )   (decimal ASCII)
  * range  = [range_start, range_end)                (end exclusive)

Standard library only.
    python3 src/hub.py --port 9999 --tasks 1000 --min-workers 4 --seed 1 --targets 16
"""

import argparse
import csv
import hashlib
import json
import random
import socket
import struct
import sys
import time
import zlib
from collections import deque
from dataclasses import dataclass
from typing import Optional

# --------------------------------------------------------------------------
# message formats
# --------------------------------------------------------------------------
VERSION = 1
HDR_FMT = "!BBHIBHIB"              # 1+1+2+4+1+2+4+1 = 16 bytes
HDR_LEN = struct.calcsize(HDR_FMT)
assert HDR_LEN == 16
MAX_DGRAM = 512                    # header + payload
MAX_PAYLOAD = MAX_DGRAM - HDR_LEN  # 496

# message types (4-bit field)
T_JOIN, T_HEARTBEAT, T_DISPATCH, T_RESULT, T_ACK_RESULT = 1, 2, 3, 4, 5
TYPE_NAMES = {1: "WORKER_JOIN", 2: "HEARTBEAT", 3: "TASK_DISPATCH",
              4: "TASK_RESULT", 5: "ACK_RESULT"}

# flags
F_ACK, F_FRAG, F_RETX = 0x01, 0x02, 0x04

# payload layouts
P_JOIN_REQ = struct.Struct("!BB")      # capability u8, reserved u8
P_JOIN_ACK = struct.Struct("!HH")      # heartbeat_interval_ms u16, task_timeout_ms u16
P_HEARTBEAT = struct.Struct("!BBI")    # state u8, inflight u8, ts_us u32
P_DISPATCH = struct.Struct("!QQ")     # range_start u64, range_end u64, then K x 32-byte
DIGEST_LEN = 32                        # target digests; K = (Payload_Len - 16) / 32
P_RESULT = struct.Struct("!BQI")       # found u8 (match count), nonce u64 (first match),
P_NONCE = struct.Struct("!Q")          # compute_us u32, then (found - 1) extra nonces u64


@dataclass
class Msg:
    mtype: int
    flags: int
    worker_id: int
    task_id: int
    attempt: int
    payload: bytes


def pack_msg(mtype, flags, worker_id, task_id, attempt, payload=b""):
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload exceeds 496 bytes")
    vt = (VERSION << 4) | (mtype & 0x0F)
    hdr0 = struct.pack(HDR_FMT, vt, flags, worker_id, task_id, attempt,
                       len(payload), 0, 0)               # CRC field zeroed
    crc = zlib.crc32(hdr0 + payload) & 0xFFFFFFFF
    return struct.pack(HDR_FMT, vt, flags, worker_id, task_id, attempt,
                       len(payload), crc, 0) + payload


def unpack_msg(data: bytes) -> Optional[Msg]:
    """Parse a datagram; return None if malformed or the CRC32 does not match."""
    if len(data) < HDR_LEN or len(data) > MAX_DGRAM:
        return None
    vt, flags, wid, tid, att, plen, crc, rsvd = struct.unpack(HDR_FMT, data[:HDR_LEN])
    if (vt >> 4) != VERSION or plen != len(data) - HDR_LEN:
        return None
    payload = data[HDR_LEN:]
    zeroed = struct.pack(HDR_FMT, vt, flags, wid, tid, att, plen, 0, rsvd)
    if (zlib.crc32(zeroed + payload) & 0xFFFFFFFF) != crc:
        return None
    return Msg(vt & 0x0F, flags, wid, tid, att, payload)


# P2-7 fragmentation (RFC 3.3): FRAG payload = frag_index u8, frag_total u8, data
P_FRAG_DESC = struct.Struct("!BB")
MAX_FRAG_DATA = MAX_PAYLOAD - P_FRAG_DESC.size   # 494 data bytes per fragment
MAX_FRAGS = 32                                    # larger messages are refused
FRAG_TIMEOUT = 2.0                                # s, incomplete buffers are dropped


def split_payload(payload: bytes):
    """Split a payload that does not fit in one datagram into FRAG payloads."""
    chunks = [payload[i:i + MAX_FRAG_DATA] for i in range(0, len(payload), MAX_FRAG_DATA)]
    if len(chunks) > MAX_FRAGS:
        raise ValueError(f"payload needs {len(chunks)} fragments (max {MAX_FRAGS})")
    return [P_FRAG_DESC.pack(i, len(chunks)) + c for i, c in enumerate(chunks)]


def sha(n: int) -> bytes:
    return hashlib.sha256(str(n).encode("ascii")).digest()


# P2-1: RTT estimator gains (RFC 6298 values)
RTO_ALPHA, RTO_BETA = 1 / 8, 1 / 4
MAX_BACKOFF = 8

# --------------------------------------------------------------------------
# hub state
# --------------------------------------------------------------------------
PENDING, DISPATCHED, DONE = "PENDING", "DISPATCHED", "DONE"


@dataclass
class Task:
    task_id: int
    range_start: int
    range_end: int
    state: str = PENDING
    owner: int = 0
    attempt: int = 1
    sent_at: float = 0.0
    deadline: float = 0.0
    found: bool = False
    nonce: int = 0
    prev_owner: int = 0                # P2-2: worker that last failed this task
    registered: int = 0                # P2-4: times a result was registered (must end at 1)
    dispatches: int = 0
    done_by: int = 0
    done_at: float = 0.0


@dataclass
class Worker:
    worker_id: int
    addr: tuple
    last_seen: float
    alive: bool = True
    current: Optional[int] = None      # one outstanding task per worker
    idle_ms: float = 0.0               # sum of (round-trip time - compute_us)
    srtt: Optional[float] = None       # P2-1 smoothed dispatch->result time (s)
    rttvar: float = 0.0
    backoff: int = 1                   # P2-1 exponential backoff multiplier
    consec_timeouts: int = 0           # P2-2
    suspect: bool = False              # P2-2 no new tasks until it is heard from again
    timeouts: int = 0
    tasks_done: int = 0


class Hub:
    def __init__(self, args):
        self.args = args
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((args.host, args.port))
        self.sock.settimeout(0.005)

        # 2.6: heartbeat every 500 ms, DEAD after 3 missed (1.5 s)
        self.dead_after = 3 * args.heartbeat_ms / 1000.0
        # 1.1: static server-defined task timeout (default 200 ms)
        self.task_timeout = args.task_timeout_ms / 1000.0

        self.workers_by_addr = {}
        self.workers_by_id = {}
        self.next_worker_id = 1
        self.frags = {}                # P2-7 reassembly buffers
        self.fragments_sent = 0
        self.fragments_received = 0
        self.messages_reassembled = 0
        self.frag_buffers_expired = 0
        self.invalid_results_dropped = 0   # P2-8

        self.tasks = {}
        self.pending = deque()
        rng = random.Random(args.seed)
        # P2-7: K distinct secret nonces, one digest each; every dispatch carries all K
        self.secrets = sorted(rng.sample(range(args.tasks * args.range_size), args.targets))
        self.digests = [sha(n) for n in self.secrets]
        self.digest_set = set(self.digests)
        self.target_blob = b"".join(self.digests)
        for i in range(args.tasks):
            tid = i + 1                                  # Task_ID 0 is reserved
            self.tasks[tid] = Task(tid, i * args.range_size, (i + 1) * args.range_size)
            self.pending.append(tid)

        self.done_count = 0
        self.found_results = []
        self.reassigned_task_count = 0
        self.duplicate_results_dropped = 0
        self.results_received = 0               # P2-4 valid TASK_RESULT datagrams
        self.reassigned_to_other_worker = 0     # P2-4
        self.bad_worker_id_dropped = 0          # P2-3
        self.karn_skipped = 0                   # P2-1
        self.workers_declared_dead = []         # P2-4
        self.task_timeout_max = args.task_timeout_max_ms / 1000.0
        self.t_first_dispatch: Optional[float] = None
        self.t_last_done: Optional[float] = None

        self.t0 = time.monotonic()
        self.log_file = open(args.log, "w", newline="") if args.log else None
        self.log = csv.writer(self.log_file) if self.log_file else None
        if self.log:
            self.log.writerow(["t", "dir", "type", "task_id", "attempt",
                               "worker_id", "len"])

    # ---- I/O --------------------------------------------------------------
    def _log(self, direction, mtype, task_id, attempt, worker_id, length):
        if self.log:
            self.log.writerow([f"{time.monotonic() - self.t0:.6f}", direction,
                               TYPE_NAMES.get(mtype, mtype), task_id, attempt,
                               worker_id, length])

    def send(self, addr, mtype, flags, worker_id, task_id, attempt, payload=b""):
        if len(payload) <= MAX_PAYLOAD:
            data = pack_msg(mtype, flags, worker_id, task_id, attempt, payload)
            self.sock.sendto(data, addr)
            self._log("TX", mtype, task_id, attempt, worker_id, len(data))
            return
        for part in split_payload(payload):              # P2-7: FRAG datagrams
            data = pack_msg(mtype, flags | F_FRAG, worker_id, task_id, attempt, part)
            self.sock.sendto(data, addr)
            self.fragments_sent += 1
            self._log("TX", mtype, task_id, attempt, worker_id, len(data))

    # ---- receive path -----------------------------------------------------
    def handle_datagram(self, data, addr, now):
        msg = unpack_msg(data)
        if msg is None:
            return                                        # bad format / CRC: drop
        self._log("RX", msg.mtype, msg.task_id, msg.attempt, msg.worker_id, len(data))

        if msg.flags & F_FRAG:                            # fragmentation rule
            msg = self.reassemble(msg, addr, now)
            if msg is None:
                return

        if msg.mtype == T_JOIN and not (msg.flags & F_ACK):
            self.on_join(addr, now, msg)
        elif msg.mtype == T_HEARTBEAT and not (msg.flags & F_ACK):
            self.on_heartbeat(addr, now, msg)
        elif msg.mtype == T_RESULT:
            self.on_result(addr, now, msg)

    def reassemble(self, msg: Msg, addr, now) -> Optional[Msg]:
        """P2-7 (RFC 3.3): collect FRAG datagrams of one message, keyed by
        (sender, MsgType, Task_ID, Attempt_Num). Returns the whole message once
        every fragment is present, else None. Duplicated fragments overwrite
        themselves; inconsistent ones discard the buffer."""
        self.fragments_received += 1
        if len(msg.payload) < P_FRAG_DESC.size:
            return None
        idx, total = P_FRAG_DESC.unpack_from(msg.payload)
        if total < 2 or total > MAX_FRAGS or idx >= total:
            return None
        key = (addr, msg.mtype, msg.task_id, msg.attempt)
        buf = self.frags.get(key)
        if buf is None or buf["total"] != total:
            buf = self.frags[key] = {"total": total, "parts": {}, "t": now}
        buf["parts"][idx] = msg.payload[P_FRAG_DESC.size:]
        if len(buf["parts"]) < total:
            return None
        del self.frags[key]
        self.messages_reassembled += 1
        full = b"".join(buf["parts"][i] for i in range(total))
        return Msg(msg.mtype, msg.flags & ~F_FRAG, msg.worker_id,
                   msg.task_id, msg.attempt, full)

    def expire_frags(self, now):
        for key in [k for k, b in self.frags.items() if now - b["t"] > FRAG_TIMEOUT]:
            del self.frags[key]
            self.frag_buffers_expired += 1

    def touch(self, w: Worker, now):
        w.last_seen = now
        w.alive = True
        w.suspect = False              # P2-2: heard from it, so it may get work again

    # ---- P2-1 adaptive timeout -----------------------------------------
    def rto_for(self, w: Worker):
        """timeout = min(max(RTO_min, SRTT + 4*RTTVAR) * backoff, RTO_max)"""
        base = self.task_timeout
        if w.srtt is not None:
            base = max(base, w.srtt + 4 * w.rttvar)
        return min(base * w.backoff, self.task_timeout_max)

    @staticmethod
    def sample_rtt(w: Worker, sample):
        if w.srtt is None:
            w.srtt, w.rttvar = sample, sample / 2
        else:
            w.rttvar = (1 - RTO_BETA) * w.rttvar + RTO_BETA * abs(w.srtt - sample)
            w.srtt = (1 - RTO_ALPHA) * w.srtt + RTO_ALPHA * sample

    def on_join(self, addr, now, msg):
        if len(msg.payload) != P_JOIN_REQ.size:
            return
        w = self.workers_by_addr.get(addr)
        if w is None:                                     # create entry, assign ID
            w = Worker(self.next_worker_id, addr, now)
            self.next_worker_id += 1
            self.workers_by_addr[addr] = w
            self.workers_by_id[w.worker_id] = w
            print(f"[hub] worker {w.worker_id} joined from {addr[0]}:{addr[1]}")
        else:                                             # repeated JOIN: same ID back
            self.touch(w, now)
        payload = P_JOIN_ACK.pack(self.args.heartbeat_ms, self.args.task_timeout_ms)
        self.send(addr, T_JOIN, F_ACK, w.worker_id, 0, 0, payload)

    def on_heartbeat(self, addr, now, msg):
        w = self.workers_by_addr.get(addr)
        if w is None or len(msg.payload) != P_HEARTBEAT.size:
            return
        if msg.worker_id != w.worker_id:                 # P2-3
            self.bad_worker_id_dropped += 1
            return
        self.touch(w, now)
        self.send(addr, T_HEARTBEAT, F_ACK, w.worker_id, 0, 0, msg.payload)  # echo

    def on_result(self, addr, now, msg):
        """2.4: DISPATCHED --valid TASK_RESULT--> DONE; DONE --any result--> DONE."""
        w = self.workers_by_addr.get(addr)
        task = self.tasks.get(msg.task_id)
        if w is None or task is None or len(msg.payload) < P_RESULT.size:
            return
        if msg.worker_id != w.worker_id:                 # P2-3
            self.bad_worker_id_dropped += 1
            return
        found, nonce, compute_us = P_RESULT.unpack_from(msg.payload)
        extra = max(0, found - 1)
        if len(msg.payload) != P_RESULT.size + extra * P_NONCE.size:
            return
        nonces = ([nonce] if found else []) + [
            P_NONCE.unpack_from(msg.payload, P_RESULT.size + i * P_NONCE.size)[0]
            for i in range(extra)]
        # P2-8: a reported nonce must lie in the task's range and hash to a target
        if any(not (task.range_start <= n < task.range_end) or sha(n) not in self.digest_set
               for n in nonces):
            self.invalid_results_dropped += 1
            return
        self.touch(w, now)
        self.results_received += 1
        w.consec_timeouts = 0

        def ack():
            self.send(addr, T_ACK_RESULT, 0, w.worker_id, msg.task_id, msg.attempt)

        if task.state == DONE:                            # duplicate: drop, re-ACK
            self.duplicate_results_dropped += 1
            ack()
            return

        # first valid result wins, whichever attempt or worker produced it
        owner = self.workers_by_id.get(task.owner) if task.state == DISPATCHED else None
        if task.state == DISPATCHED and task.owner == w.worker_id and task.attempt == msg.attempt:
            total = now - task.sent_at
            w.idle_ms += max(0.0, total - compute_us / 1e6) * 1000.0
            w.backoff = 1                                 # P2-1 path is healthy again
            # P2-1 Karn's rule: no sample if the dispatch or the result was a retransmission
            if task.attempt == 1 and not (msg.flags & F_RETX):
                self.sample_rtt(w, total)
            else:
                self.karn_skipped += 1

        task.state = DONE
        task.registered += 1                              # P2-4
        task.done_by, task.done_at = w.worker_id, now
        task.found, task.nonce = bool(found), (nonce if found else 0)
        self.done_count += 1
        self.t_last_done = now
        w.tasks_done += 1
        for n in nonces:
            self.found_results.append((task.task_id, n))
        if owner is not None and owner.current == task.task_id:
            owner.current = None
        if w.current == task.task_id:
            w.current = None
        ack()

    # ---- timers -----------------------------------------------------------
    def requeue(self, task: Task, worker: Worker, reason: str):
        """2.4: DISPATCHED --timeout or worker dead--> PENDING (attempt n+1)."""
        task.state = PENDING
        task.attempt = min(255, task.attempt + 1)         # Attempt_Num is 8 bits
        task.prev_owner = task.owner                      # P2-2
        task.owner = 0
        worker.current = None
        self.reassigned_task_count += 1
        self.pending.appendleft(task.task_id)
        if self.args.verbose:
            print(f"[hub] task {task.task_id} -> PENDING ({reason}, "
                  f"worker {worker.worker_id}), attempt {task.attempt}")

    def check_timers(self, now):
        self.expire_frags(now)                                         # P2-7
        for w in self.workers_by_id.values():
            if w.alive and now - w.last_seen > self.dead_after:
                w.alive = False
                self.workers_declared_dead.append(w.worker_id)
                print(f"[hub] worker {w.worker_id} marked DEAD")
                if w.current is not None:
                    t = self.tasks[w.current]
                    if t.state == DISPATCHED:
                        self.requeue(t, w, "worker dead")
                    w.current = None
                continue
            if w.current is not None:                                  # per-task timeout
                t = self.tasks[w.current]
                if t.state == DISPATCHED and now >= t.deadline:
                    w.timeouts += 1                                    # P2-1 / P2-2
                    w.consec_timeouts += 1
                    w.backoff = min(MAX_BACKOFF, w.backoff * 2)
                    if w.consec_timeouts >= self.args.suspect_after:
                        w.suspect = True
                    self.requeue(t, w, "timeout")

    def has_other_eligible(self, w: Worker):
        return any(x is not w and x.alive and not x.suspect
                   for x in self.workers_by_id.values())

    def pick_task(self, w: Worker):
        """P2-2: take the next PENDING task, but do not hand a task straight back
        to the worker that just failed it while another healthy worker exists."""
        skipped, chosen = [], None
        while self.pending and len(skipped) < 8:
            cand = self.tasks[self.pending.popleft()]
            if cand.state != PENDING:                     # already DONE: drop lazily
                continue
            if cand.prev_owner == w.worker_id and self.has_other_eligible(w):
                skipped.append(cand.task_id)
                continue
            chosen = cand
            break
        self.pending.extendleft(reversed(skipped))
        return chosen

    def dispatch(self, now):
        """2.7: one outstanding task per worker (stop-and-wait)."""
        if self.t_first_dispatch is None and self.count_alive() < self.args.min_workers:
            return
        for w in self.workers_by_id.values():
            if not w.alive or w.suspect or w.current is not None:
                continue
            task = self.pick_task(w)
            if task is None:
                continue
            if task.attempt > 1 and task.prev_owner not in (0, w.worker_id):
                self.reassigned_to_other_worker += 1
            task.state, task.owner = DISPATCHED, w.worker_id
            task.sent_at, task.deadline = now, now + self.rto_for(w)   # P2-1
            task.dispatches += 1
            w.current = task.task_id
            if self.t_first_dispatch is None:
                self.t_first_dispatch = now
            payload = P_DISPATCH.pack(task.range_start, task.range_end) + self.target_blob
            flags = F_RETX if task.attempt > 1 else 0
            self.send(w.addr, T_DISPATCH, flags, w.worker_id, task.task_id,
                      task.attempt, payload)

    def count_alive(self):
        return sum(1 for w in self.workers_by_id.values() if w.alive)

    # ---- main loop --------------------------------------------------------
    def run(self):
        print(f"[hub] listening on {self.args.host}:{self.args.port}, "
              f"{self.args.tasks} tasks, waiting for {self.args.min_workers} worker(s)")
        try:
            while self.done_count < len(self.tasks):
                try:
                    data, addr = self.sock.recvfrom(2048)
                except (socket.timeout, ConnectionResetError):
                    data = None
                now = time.monotonic()
                if data is not None:
                    self.handle_datagram(data, addr, now)
                    now = time.monotonic()
                self.check_timers(now)
                self.dispatch(now)
            self.linger()                                   # P2-6
        except KeyboardInterrupt:
            print("\n[hub] interrupted")
        self.summary()
        if self.log_file:
            self.log_file.close()
        return 0 if self.done_count == len(self.tasks) else 1

    def linger(self):
        """P2-6: after the last result keep answering for --linger seconds so a worker
        whose final ACK_RESULT was lost still gets one (and the duplicate is counted)."""
        end = time.monotonic() + self.args.linger
        while time.monotonic() < end:
            try:
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, ConnectionResetError):
                continue
            self.handle_datagram(data, addr, time.monotonic())

    def summary(self):
        total = ((self.t_last_done - self.t_first_dispatch)
                 if self.t_first_dispatch and self.t_last_done else 0.0)
        print(f"[hub] tasks done: {self.done_count}/{len(self.tasks)}")
        print(f"[hub] total_completion_time: {total:.3f} s")
        print(f"[hub] reassigned_task_count: {self.reassigned_task_count}")
        print(f"[hub] duplicate_results_dropped: {self.duplicate_results_dropped}")
        for w in self.workers_by_id.values():
            print(f"[hub] worker {w.worker_id} worker_idle_time_ms: {w.idle_ms:.1f}")
        print(f"[hub] nonces found: {len(self.found_results)}/{len(self.secrets)}")
        m = self.metrics()
        for k in ("results_received", "reassigned_to_other_worker", "timeouts_total",
                  "exactly_once_violations", "invariant_ok", "nonce_correct",
                  "bad_worker_id_dropped", "invalid_results_dropped", "karn_samples_skipped",
                  "dispatch_payload_bytes", "fragments_sent", "frag_buffers_expired",
                  "workers_declared_dead"):
            print(f"[hub] {k}: {m[k]}")
        if self.args.metrics_json:
            with open(self.args.metrics_json, "w") as f:
                json.dump(m, f, indent=2)
        if self.args.tasks_csv:
            with open(self.args.tasks_csv, "w", newline="") as f:
                c = csv.writer(f)
                c.writerow(["task_id", "state", "dispatches", "final_attempt",
                            "reassignments", "done_by_worker", "done_at_s", "found"])
                t0 = self.t_first_dispatch or 0.0
                for t in self.tasks.values():
                    c.writerow([t.task_id, t.state, t.dispatches, t.attempt,
                                t.attempt - 1, t.done_by,
                                f"{t.done_at - t0:.6f}" if t.state == DONE else "",
                                int(t.found)])

    def metrics(self):
        """P2-4: machine-readable metrics (the four required ones + audit counters)."""
        total = ((self.t_last_done - self.t_first_dispatch)
                 if self.t_first_dispatch and self.t_last_done else 0.0)
        finished = self.done_count == len(self.tasks)
        violations = sum(1 for t in self.tasks.values() if t.registered != 1)
        # P2-4 RFC 5.3 invariant: every valid result was either registered or dropped
        invariant_ok = (self.results_received ==
                        self.done_count + self.duplicate_results_dropped)
        if not invariant_ok:
            violations += 1
        expected = sorted((n // self.args.range_size + 1, n) for n in self.secrets)
        return {
            "tasks_total": len(self.tasks),
            "tasks_done": self.done_count,
            "total_completion_time": round(total, 6),
            "reassigned_task_count": self.reassigned_task_count,
            "duplicate_results_dropped": self.duplicate_results_dropped,
            "worker_idle_time_ms": {str(w.worker_id): round(w.idle_ms, 3)
                                    for w in self.workers_by_id.values()},
            "results_received": self.results_received,
            "reassigned_to_other_worker": self.reassigned_to_other_worker,
            "timeouts_total": sum(w.timeouts for w in self.workers_by_id.values()),
            "tasks_done_per_worker": {str(w.worker_id): w.tasks_done
                                      for w in self.workers_by_id.values()},
            "exactly_once_violations": violations if finished else -1,
            "invariant_ok": invariant_ok,
            "nonce_correct": finished and sorted(self.found_results) == expected,
            "targets": len(self.secrets),
            "dispatch_payload_bytes": P_DISPATCH.size + len(self.target_blob),
            "fragments_sent": self.fragments_sent,
            "fragments_received": self.fragments_received,
            "messages_reassembled": self.messages_reassembled,
            "frag_buffers_expired": self.frag_buffers_expired,
            "bad_worker_id_dropped": self.bad_worker_id_dropped,
            "invalid_results_dropped": self.invalid_results_dropped,
            "karn_samples_skipped": self.karn_skipped,
            "workers_declared_dead": self.workers_declared_dead,
            "final_srtt_ms": {str(w.worker_id): (round(w.srtt * 1000, 3) if w.srtt else None)
                              for w in self.workers_by_id.values()},
        }


def parse_args():
    p = argparse.ArgumentParser(description="RJDAP-1 Command Hub (Phase 2)")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=9999)
    p.add_argument("--tasks", type=int, default=1000)
    p.add_argument("--range-size", type=int, default=5000, help="nonces per task")
    p.add_argument("--min-workers", type=int, default=4,
                   help="workers required before the first dispatch")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--targets", type=int, default=1,
                   help="P2-7: target digests per TASK_DISPATCH; above 15 the "
                        "dispatch exceeds 496 bytes and is fragmented")
    p.add_argument("--heartbeat-ms", type=int, default=500)
    p.add_argument("--task-timeout-ms", type=int, default=200,
                   help="RTO_min: floor of the adaptive task timeout (P2-1)")
    p.add_argument("--task-timeout-max-ms", type=int, default=2000,
                   help="RTO_max: cap of the adaptive task timeout incl. backoff (P2-1)")
    p.add_argument("--suspect-after", type=int, default=2,
                   help="consecutive timeouts before a worker is suspected (P2-2)")
    p.add_argument("--linger", type=float, default=1.0,
                   help="seconds to keep re-ACKing duplicates after the last result (P2-6)")
    p.add_argument("--metrics-json", default="", help="write metrics as JSON (P2-5)")
    p.add_argument("--tasks-csv", default="", help="write per-task distribution CSV (P2-5)")
    p.add_argument("--log", default="hub_packets.csv",
                   help="per-packet CSV log ('' to disable)")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args()
    if not 1 <= a.targets <= min(255, a.tasks * a.range_size):
        p.error("--targets must be between 1 and 255")
    return a


if __name__ == "__main__":
    sys.exit(Hub(parse_args()).run())