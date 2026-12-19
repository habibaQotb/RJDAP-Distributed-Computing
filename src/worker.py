#!/usr/bin/env python3
"""
RJDAP-1 Compute Node (worker) - Phase 2.

PHASE 2 additions (search for "P2" in the comments):
  P2-1  adaptive result-retransmission timeout from heartbeat RTT samples,
        seeded by the WORKER_JOIN round trip (Karn-safe: only an un-retried JOIN)
  P2-2  hard cap on total retransmissions per result (result abandoned, hub reassigns)
  P2-3  worker-side worker_idle_time_ms (time between finishing one task and starting the next)
  P2-4  --crash-during N: hard-exit while the N-th task is being executed (Worker Crash test)
  P2-5  --metrics-json, max_tx_per_result; stdout is flushed before a simulated crash
  P2-7  multi-target TASK_DISPATCH (K digests) and FRAG reassembly with expiry (RFC 3.3)

Mirrors the Command Hub (src/hub.py):
  * 16-byte header '!BBHIBHIB', CRC32 over header (CRC field zeroed) + payload
  * WORKER_JOIN -> JOIN|ACK (assigned Worker_ID, heartbeat interval, task timeout)
  * HEARTBEAT every heartbeat_ms, hub echoes it (HEARTBEAT|ACK) -> RTT sample
  * TASK_DISPATCH -> search [range_start, range_end) for every nonce n with
        SHA-256( str(n).encode("ascii") ) in the K target digests
  * TASK_RESULT -> retransmitted (RETX flag, exponential backoff, capped) until
    ACK_RESULT arrives
  * duplicate TASK_DISPATCH of a seen task is never recomputed (2.5)

Standard library only.
    python3 src/worker.py --server 127.0.0.1 --port 9999
"""

import argparse
import csv
import hashlib
import json
import os
import socket
import struct
import sys
import time
import zlib
from collections import deque
from dataclasses import dataclass
from typing import Optional

# --------------------------------------------------------------------------
# message formats (identical to the hub)
# --------------------------------------------------------------------------
VERSION = 1
HDR_FMT = "!BBHIBHIB"              # 1+1+2+4+1+2+4+1 = 16 bytes
HDR_LEN = struct.calcsize(HDR_FMT)
assert HDR_LEN == 16
MAX_DGRAM = 512
MAX_PAYLOAD = MAX_DGRAM - HDR_LEN  # 496

T_JOIN, T_HEARTBEAT, T_DISPATCH, T_RESULT, T_ACK_RESULT = 1, 2, 3, 4, 5
TYPE_NAMES = {1: "WORKER_JOIN", 2: "HEARTBEAT", 3: "TASK_DISPATCH",
              4: "TASK_RESULT", 5: "ACK_RESULT"}

F_ACK, F_FRAG, F_RETX = 0x01, 0x02, 0x04

P_JOIN_REQ = struct.Struct("!BB")      # capability u8, reserved u8
P_JOIN_ACK = struct.Struct("!HH")      # heartbeat_interval_ms u16, task_timeout_ms u16
P_HEARTBEAT = struct.Struct("!BBI")    # state u8, inflight u8, ts_us u32
P_DISPATCH = struct.Struct("!QQ")     # range_start u64, range_end u64, then K x 32-byte
DIGEST_LEN = 32                        # target digests; K = (Payload_Len - 16) / 32
P_RESULT = struct.Struct("!BQI")       # found u8 (match count), nonce u64 (first match),
P_NONCE = struct.Struct("!Q")          # compute_us u32, then (found - 1) extra nonces u64
MAX_MATCHES = 1 + (MAX_PAYLOAD - P_RESULT.size) // P_NONCE.size   # 61 fit in one result

# P2-7 fragmentation (RFC 3.3): FRAG payload = frag_index u8, frag_total u8, data
P_FRAG_DESC = struct.Struct("!BB")
MAX_FRAG_DATA = MAX_PAYLOAD - P_FRAG_DESC.size   # 494
MAX_FRAGS = 32
FRAG_TIMEOUT = 2.0                                # s, incomplete buffers are dropped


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
                       len(payload), 0, 0)
    crc = zlib.crc32(hdr0 + payload) & 0xFFFFFFFF
    return struct.pack(HDR_FMT, vt, flags, worker_id, task_id, attempt,
                       len(payload), crc, 0) + payload


def unpack_msg(data: bytes) -> Optional[Msg]:
    """Return None if malformed or the CRC32 does not match (silent drop)."""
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


def search_range(start: int, end: int, digests, tick=None):
    """Return the list of nonces in [start, end) whose digest is a target."""
    sha = hashlib.sha256
    targets = set(digests)
    matches = []
    for n in range(start, end):
        if sha(str(n).encode("ascii")).digest() in targets:
            matches.append(n)
        if tick is not None and (n & 0x3FF) == 0:
            tick()                     # keep heartbeats / retransmits / ACKs alive
    return matches


# --------------------------------------------------------------------------
# worker
# --------------------------------------------------------------------------
@dataclass
class PendingResult:
    """A computed result still waiting for its ACK_RESULT (2.5 RESULT_PENDING)."""
    task_id: int
    attempt: int
    payload: bytes
    next_tx: float
    rto: float
    retries: int = 0
    tx_count: int = 1                  # P2-2 total transmissions of this result


class Worker:
    def __init__(self, args):
        self.args = args
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server = (args.server, args.port)
        self.worker_id = 0
        self.joined = False
        self.heartbeat_s = args.heartbeat_ms / 1000.0
        self.task_timeout_s = 0.2

        self.inbox = deque()           # dispatches waiting to be computed
        self.queued = set()            # (task_id, attempt) in inbox / computing
        self.pending = {}              # task_id -> PendingResult (unACKed results)
        self.acked = set()             # task_ids whose result the hub confirmed
        self.frags = {}                # P2-7 reassembly buffers
        self.fragments_received = 0
        self.messages_reassembled = 0
        self.frag_buffers_expired = 0
        self.join_sent_at = []         # P2-1 JOIN send times (Karn: sample only if 1)

        self.computing = False
        self.t0 = time.monotonic()
        self.last_hub_rx = self.t0
        self.next_hb = 0.0
        self.rtt_samples = []
        self.srtt = None               # P2-1 smoothed heartbeat RTT (s)
        self.rttvar = 0.0
        self.last_done_t = None        # P2-3
        self.idle_s = 0.0
        self.max_tx_per_result = 1     # P2-2
        self.results_abandoned = 0

        self.tasks_computed = 0
        self.results_sent = 0
        self.retransmissions = 0
        self.dup_dispatch_ignored = 0
        self.busy_s = 0.0

        self.log_file = open(args.log, "w", newline="") if args.log else None
        self.log = csv.writer(self.log_file) if self.log_file else None
        if self.log:
            self.log.writerow(["t", "dir", "type", "task_id", "attempt",
                               "worker_id", "len"])

    # ---- I/O --------------------------------------------------------------
    def _log(self, direction, mtype, task_id, attempt, length):
        if self.log:
            self.log.writerow([f"{time.monotonic() - self.t0:.6f}", direction,
                               TYPE_NAMES.get(mtype, mtype), task_id, attempt,
                               self.worker_id, length])

    def send(self, mtype, flags, task_id, attempt, payload=b""):
        if len(payload) <= MAX_PAYLOAD:
            parts, flags_out = [payload], flags
        else:                                              # P2-7 (never needed today)
            chunks = [payload[i:i + MAX_FRAG_DATA]
                      for i in range(0, len(payload), MAX_FRAG_DATA)]
            parts = [P_FRAG_DESC.pack(i, len(chunks)) + c for i, c in enumerate(chunks)]
            flags_out = flags | F_FRAG
        for part in parts:
            data = pack_msg(mtype, flags_out, self.worker_id, task_id, attempt, part)
            self.sock.sendto(data, self.server)
            self._log("TX", mtype, task_id, attempt, len(data))

    def recv_one(self, timeout):
        """Receive and handle at most one datagram. Returns True if one arrived."""
        self.sock.settimeout(timeout)
        try:
            data, addr = self.sock.recvfrom(2048)
        except (socket.timeout, BlockingIOError, ConnectionResetError):
            return False
        if addr[0] != self.server[0] or addr[1] != self.server[1]:
            return True                                    # not from the hub: ignore
        msg = unpack_msg(data)
        if msg is None:
            return True                                    # bad format / CRC: drop
        self.last_hub_rx = time.monotonic()
        self._log("RX", msg.mtype, msg.task_id, msg.attempt, len(data))
        if msg.flags & F_FRAG:
            msg = self.reassemble(msg)
            if msg is None:
                return True
        self.handle(msg)
        return True

    def drain(self, limit=32):
        for _ in range(limit):
            if not self.recv_one(0.0):
                break

    def reassemble(self, msg: Msg) -> Optional[Msg]:
        """P2-7 (RFC 3.3): first 2 payload bytes are frag_index u8, frag_total u8.
        Buffers are keyed by (MsgType, Task_ID, Attempt_Num); a duplicated fragment
        overwrites itself, a buffer with a different frag_total is restarted, and an
        incomplete buffer is dropped after FRAG_TIMEOUT (a lost fragment = a lost
        dispatch, which the hub's task timeout repairs)."""
        self.fragments_received += 1
        if len(msg.payload) < P_FRAG_DESC.size:
            return None
        idx, total = P_FRAG_DESC.unpack_from(msg.payload)
        if total < 2 or total > MAX_FRAGS or idx >= total:
            return None
        key = (msg.mtype, msg.task_id, msg.attempt)
        buf = self.frags.get(key)
        if buf is None or buf["total"] != total:
            buf = self.frags[key] = {"total": total, "parts": {}, "t": time.monotonic()}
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

    # ---- message handling -------------------------------------------------
    def handle(self, msg: Msg):
        if msg.mtype == T_JOIN and (msg.flags & F_ACK):
            self.on_join_ack(msg)
        elif msg.mtype == T_HEARTBEAT and (msg.flags & F_ACK):
            self.on_heartbeat_ack(msg)
        elif msg.mtype == T_DISPATCH:
            self.on_dispatch(msg)
        elif msg.mtype == T_ACK_RESULT:
            self.on_ack_result(msg)

    def on_join_ack(self, msg: Msg):
        if self.joined or len(msg.payload) != P_JOIN_ACK.size or msg.worker_id == 0:
            return
        hb_ms, to_ms = P_JOIN_ACK.unpack(msg.payload)
        if len(self.join_sent_at) == 1:                    # P2-1: un-retried JOIN only
            self.rtt_sample(time.monotonic() - self.join_sent_at[0])
        self.worker_id = msg.worker_id
        self.heartbeat_s = hb_ms / 1000.0
        self.task_timeout_s = to_ms / 1000.0
        self.joined = True
        print(f"[worker {self.worker_id}] joined hub {self.server[0]}:{self.server[1]} "
              f"(heartbeat {hb_ms} ms, task timeout {to_ms} ms)")

    def on_heartbeat_ack(self, msg: Msg):
        if len(msg.payload) != P_HEARTBEAT.size:
            return
        _, _, ts_us = P_HEARTBEAT.unpack(msg.payload)
        now_us = int(time.monotonic() * 1e6) & 0xFFFFFFFF
        rtt_ms = ((now_us - ts_us) & 0xFFFFFFFF) / 1000.0  # clock only meaningful to us
        if rtt_ms < 60_000:            # P2-1: heartbeats are never retransmitted, so
            self.rtt_samples.append(rtt_ms)   # every echo is a valid (Karn-safe) sample
            self.rtt_sample(rtt_ms / 1000.0)

    def rtt_sample(self, s):
        if self.srtt is None:
            self.srtt, self.rttvar = s, s / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - s)
            self.srtt = 0.875 * self.srtt + 0.125 * s

    def current_rto(self):
        """P2-1: RTO = clamp(max(initial_rto, SRTT + 4*RTTVAR), max_rto)."""
        base = self.args.initial_rto
        if self.srtt is not None:
            base = max(base, self.srtt + 4 * self.rttvar)
        return min(base, self.args.max_rto)

    def on_dispatch(self, msg: Msg):
        n = len(msg.payload) - P_DISPATCH.size             # P2-7: K digests follow
        if n < DIGEST_LEN or n % DIGEST_LEN:
            return
        tid, att = msg.task_id, msg.attempt
        # 2.5: an already-seen task is never recomputed
        if tid in self.acked:
            self.dup_dispatch_ignored += 1
            return
        if tid in self.pending:                            # have the result: resend it
            self.dup_dispatch_ignored += 1
            pr = self.pending[tid]
            pr.attempt = att
            self.transmit_result(pr, retx=True)
            return
        if any(q[0] == tid for q in self.queued):
            self.dup_dispatch_ignored += 1                 # already queued/computing
            return
        self.queued.add((tid, att))
        self.inbox.append(msg)

    def on_ack_result(self, msg: Msg):
        self.pending.pop(msg.task_id, None)
        self.acked.add(msg.task_id)

    # ---- timers -----------------------------------------------------------
    def send_heartbeat(self, now):
        busy = 1 if (self.computing or self.inbox) else 0
        inflight = min(255, len(self.pending) + len(self.inbox) + (1 if self.computing else 0))
        ts_us = int(now * 1e6) & 0xFFFFFFFF
        self.send(T_HEARTBEAT, 0, 0, 0, P_HEARTBEAT.pack(busy, inflight, ts_us))

    def transmit_result(self, pr: PendingResult, retx: bool):
        flags = F_RETX if retx else 0
        self.send(T_RESULT, flags, pr.task_id, pr.attempt, pr.payload)
        if retx:
            self.retransmissions += 1
            pr.tx_count += 1
            self.max_tx_per_result = max(self.max_tx_per_result, pr.tx_count)
        else:
            self.results_sent += 1

    def tick(self):
        """Called between compute chunks and from the main loop."""
        self.drain()
        now = time.monotonic()
        self.expire_frags(now)                             # P2-7
        if self.joined and now >= self.next_hb:
            self.send_heartbeat(now)
            self.next_hb = now + self.heartbeat_s
            # after the retry cap, results are resent only on the heartbeat tick
            for pr in list(self.pending.values()):
                if pr.retries >= self.args.max_retries:
                    self.transmit_result(pr, retx=True)
        for pr in list(self.pending.values()):
            if pr.tx_count > self.args.max_total_tx:       # P2-2: never retransmit forever
                del self.pending[pr.task_id]
                self.results_abandoned += 1
                continue
            if pr.retries < self.args.max_retries and now >= pr.next_tx:
                pr.retries += 1
                pr.rto = min(pr.rto * 2, self.args.max_rto)   # exponential backoff
                pr.next_tx = now + pr.rto
                self.transmit_result(pr, retx=True)

    # ---- compute ----------------------------------------------------------
    def run_task(self, msg: Msg):
        tid, att = msg.task_id, msg.attempt
        start, end = P_DISPATCH.unpack_from(msg.payload)
        blob = msg.payload[P_DISPATCH.size:]
        digests = [blob[i:i + DIGEST_LEN] for i in range(0, len(blob), DIGEST_LEN)]
        if self.args.crash_during and self.tasks_computed + 1 >= self.args.crash_during:
            print(f"[worker {self.worker_id}] simulated hard crash while executing task {tid}")
            sys.stdout.flush()
            if self.log_file:
                self.log_file.flush()
            os._exit(1)                                    # P2-4: no cleanup, no result
        self.computing = True
        t = time.monotonic()
        if self.last_done_t is not None:                   # P2-3
            self.idle_s += t - self.last_done_t
        matches = search_range(start, end, digests, tick=self.tick)[:MAX_MATCHES]
        elapsed = time.monotonic() - t
        self.last_done_t = time.monotonic()
        self.computing = False
        self.busy_s += elapsed
        self.tasks_computed += 1
        compute_us = min(0xFFFFFFFF, int(elapsed * 1e6))
        payload = (P_RESULT.pack(len(matches), matches[0] if matches else 0, compute_us)
                   + b"".join(P_NONCE.pack(m) for m in matches[1:]))
        now = time.monotonic()
        rto = self.current_rto()                           # P2-1
        pr = PendingResult(tid, att, payload, now + rto, rto)
        self.queued.discard((tid, att))
        self.pending[tid] = pr
        self.transmit_result(pr, retx=False)
        if self.args.crash_after and self.tasks_computed >= self.args.crash_after:
            print(f"[worker {self.worker_id}] simulated crash after "
                  f"{self.tasks_computed} tasks")
            sys.stdout.flush()
            if self.log_file:
                self.log_file.flush()
            os._exit(1)

    # ---- main -------------------------------------------------------------
    def join(self):
        """JOINING: resend WORKER_JOIN every 1 s until JOIN|ACK arrives."""
        deadline = time.monotonic() + self.args.join_timeout
        while not self.joined:
            if time.monotonic() > deadline:
                print("[worker] no JOIN|ACK from hub, giving up")
                return False
            self.join_sent_at.append(time.monotonic())
            self.send(T_JOIN, 0, 0, 0, P_JOIN_REQ.pack(0, 0))
            t_end = time.monotonic() + 1.0
            while not self.joined and time.monotonic() < t_end:
                self.recv_one(0.05)
        return True

    def run(self):
        print(f"[worker] connecting to {self.server[0]}:{self.server[1]}")
        try:
            if not self.join():
                return 1
            self.last_hub_rx = time.monotonic()
            while True:
                self.tick()
                if self.inbox:
                    msg = self.inbox.popleft()
                    if msg.task_id in self.acked or msg.task_id in self.pending:
                        self.queued.discard((msg.task_id, msg.attempt))
                        continue
                    self.run_task(msg)
                    continue
                self.recv_one(0.005)
                if time.monotonic() - self.last_hub_rx > self.args.idle_exit:
                    print(f"[worker {self.worker_id}] hub silent for "
                          f"{self.args.idle_exit:.0f} s, exiting")
                    break
        except KeyboardInterrupt:
            print("\n[worker] interrupted")
        self.summary()
        if self.log_file:
            self.log_file.close()
        return 0

    def summary(self):
        wall = time.monotonic() - self.t0
        rtt = (sum(self.rtt_samples) / len(self.rtt_samples)) if self.rtt_samples else 0.0
        w = self.worker_id
        print(f"[worker {w}] tasks_computed: {self.tasks_computed}")
        print(f"[worker {w}] results_sent: {self.results_sent}, "
              f"retransmissions: {self.retransmissions}")
        print(f"[worker {w}] duplicate_dispatches_ignored: {self.dup_dispatch_ignored}")
        print(f"[worker {w}] unacked_results: {len(self.pending)}")
        print(f"[worker {w}] mean_heartbeat_rtt_ms: {rtt:.3f}")
        print(f"[worker {w}] busy_s: {self.busy_s:.3f} of {wall:.3f} s")
        print(f"[worker {w}] worker_idle_time_ms: {self.idle_s * 1000:.1f}")
        print(f"[worker {w}] max_tx_per_result: {self.max_tx_per_result}, "
              f"results_abandoned: {self.results_abandoned}")
        print(f"[worker {w}] fragments_received: {self.fragments_received}, "
              f"reassembled: {self.messages_reassembled}, "
              f"expired: {self.frag_buffers_expired}")
        if self.args.metrics_json:
            with open(self.args.metrics_json, "w") as f:
                json.dump({
                    "worker_id": w, "tasks_computed": self.tasks_computed,
                    "results_sent": self.results_sent,
                    "retransmissions": self.retransmissions,
                    "duplicate_dispatches_ignored": self.dup_dispatch_ignored,
                    "unacked_results": len(self.pending),
                    "results_abandoned": self.results_abandoned,
                    "max_tx_per_result": self.max_tx_per_result,
                    "fragments_received": self.fragments_received,
                    "messages_reassembled": self.messages_reassembled,
                    "frag_buffers_expired": self.frag_buffers_expired,
                    "mean_heartbeat_rtt_ms": round(rtt, 3),
                    "final_rto_ms": round(self.current_rto() * 1000, 3),
                    "busy_s": round(self.busy_s, 6),
                    "worker_idle_time_ms": round(self.idle_s * 1000, 3),
                }, f, indent=2)


def parse_args():
    p = argparse.ArgumentParser(description="RJDAP-1 compute node (Phase 2)")
    p.add_argument("--server", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9999)
    p.add_argument("--heartbeat-ms", type=int, default=500,
                   help="used until the hub's JOIN|ACK overrides it")
    p.add_argument("--initial-rto", type=float, default=0.1,
                   help="first TASK_RESULT retransmit timeout (s)")
    p.add_argument("--max-rto", type=float, default=2.0)
    p.add_argument("--max-retries", type=int, default=8,
                   help="backoff retransmissions per result before heartbeat-tick resends")
    p.add_argument("--join-timeout", type=float, default=30.0)
    p.add_argument("--idle-exit", type=float, default=5.0,
                   help="exit after this many seconds of hub silence")
    p.add_argument("--max-total-tx", type=int, default=40,
                   help="P2-2: give up on a result after this many transmissions")
    p.add_argument("--crash-during", type=int, default=0,
                   help="P2-4 test aid: hard-exit while executing the N-th task (0 = never)")
    p.add_argument("--metrics-json", default="", help="P2-5: write metrics as JSON")
    p.add_argument("--crash-after", type=int, default=0,
                   help="test aid: hard-exit after N computed tasks (0 = never)")
    p.add_argument("--log", default="worker_packets.csv",
                   help="per-packet CSV log ('' to disable)")
    return p.parse_args()


if __name__ == "__main__":
    sys.exit(Worker(parse_args()).run())