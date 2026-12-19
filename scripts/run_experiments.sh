#!/usr/bin/env bash
# RJDAP-1 Phase 2: all four scenarios, 5 runs each, pcaps for runs 1-2.
# Usage: sudo ./scripts/run_experiments.sh [--scenario loss] [--runs 5] ...
set -e
cd "$(dirname "$0")/.."
exec python3 scripts/run_experiments.py "$@"
