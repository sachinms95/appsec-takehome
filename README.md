# AppSec take-home: tasks 1 and 3

Secrets scanning with a baseline (gitleaks), plus a triage report.

## Requirements
- Linux or macOS with Python 3.9+
- Docker (uses `ghcr.io/gitleaks/gitleaks:v8.30.1`), or a local `gitleaks` binary

## Run
    ./run.sh

With a local binary instead of Docker:

    GITLEAKS_BIN=gitleaks ./run.sh

## Expected result on the demo repo
`findings=4 suppressed=2 new=2`, exit code 1.
The two new findings are in `demo-repo/deploy/`.

To see exit code 0, scan only the folder whose findings are all baselined:

    ./run.sh --target demo-repo/app

## Exit codes
| Code | Meaning |
|---|---|
| 0 | No new findings |
| 1 | At least one new finding |
| 2 | The scan failed |

## Outputs
- `artifacts/secrets.raw.json`: all findings after the scanner allowlist
- `artifacts/secrets.filtered.json`: findings not in `baseline.json`
- `artifacts/triage.md`: counts, top 5, suppressed vs new

## Tuning choices
`generic-api-key` is disabled to cut noise, and `tests/fixtures/` is excluded.
The baseline matches on rule, file and secret hash, so line moves do not reopen findings.
Secret values are never written to `artifacts/`. All demo values are fake.
