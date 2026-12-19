#!/usr/bin/env bash
# RJDAP-1 Baseline (LAN) scenario - Linux/macOS/WSL wrapper (no root needed).
# Usage: ./scripts/run_baseline.sh [--runs 5]
set -e
cd "$(dirname "$0")/.."
exec python3 scripts/run_experiments.py --scenario baseline "$@"