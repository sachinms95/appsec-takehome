#!/usr/bin/env bash
# One command: scan, then report. Exits with the scan's code.
set -uo pipefail
cd "$(dirname "$0")"

python3 scripts/scan_secrets.py "$@"
status=$?
[ "$status" -le 1 ] || exit "$status"

python3 scripts/triage_report.py || exit 2
exit "$status"
