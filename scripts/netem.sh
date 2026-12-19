#!/usr/bin/env bash
# RJDAP-1 netem helper (Linux, root). Impairs only UDP traffic of the hub's port.
#
#   sudo ./scripts/netem.sh loss  [IF] [PORT]   # loss 10%, both directions
#   sudo ./scripts/netem.sh delay [IF] [PORT]   # delay 150ms, hub -> workers only
#   sudo ./scripts/netem.sh show  [IF]
#   sudo ./scripts/netem.sh clear [IF]
#
# IF defaults to lo, PORT to 9999. run_experiments.py applies the same commands
# by itself; this script is for manual runs and for the README.
set -e
MODE=${1:-show}; IF=${2:-lo}; PORT=${3:-9999}

setup() {   # $1 = netem spec, $2 = both | hub_out
  tc qdisc del dev "$IF" root 2>/dev/null || true
  tc qdisc add dev "$IF" root handle 1: prio bands 4
  tc qdisc add dev "$IF" parent 1:4 handle 40: netem $1
  # hub -> workers (source port = hub port)
  tc filter add dev "$IF" parent 1: protocol ip prio 1 u32 \
     match ip protocol 17 0xff match ip sport "$PORT" 0xffff flowid 1:4
  if [ "$2" = both ]; then
    # workers -> hub (destination port = hub port)
    tc filter add dev "$IF" parent 1: protocol ip prio 2 u32 \
       match ip protocol 17 0xff match ip dport "$PORT" 0xffff flowid 1:4
  fi
}

case "$MODE" in
  loss)  setup "loss 10%" both ;;
  delay) setup "delay 150ms" hub_out ;;
  clear) tc qdisc del dev "$IF" root 2>/dev/null || true ;;
  show)  ;;
  *) echo "usage: $0 loss|delay|show|clear [IF] [PORT]"; exit 1 ;;
esac
tc qdisc show dev "$IF"
tc filter show dev "$IF" 2>/dev/null || true
