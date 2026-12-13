# Secrets scanning: run report

**Result:** 4 findings, 2 suppressed by the baseline, 2 new, exit code 1. All values are fake demo secrets.

Run on 13 December 2026, macOS, local gitleaks 8.30.1.

## Configuration

| Item | Setting | Why |
|---|---|---|
| Scanner | gitleaks, version 8.30.1 | Open-source secret scanner |
| Scan target | `demo-repo/` | Small sample app with fake secrets |
| Default rules | Enabled (`useDefault = true`) | Keep the built-in coverage |
| Disabled rule | `generic-api-key` | Noisy and overlaps specific rules |
| Allowlist | `tests/fixtures/` | Holds dummy values on purpose |
| Custom rules | `demo-cloud-key`, `demo-db-password`, `demo-api-token` | Detect the demo formats without real-looking keys |
| Baseline | `baseline.json`, matched on rule, file and secret hash | A line move does not reopen a finding |
| Severity | Assigned per rule in `scripts/triage_report.py` | gitleaks has no severity field |
| Secret handling | Only SHA-256 hashes are written to `artifacts/` | No secret values in results |
| Exit codes | 0 no new, 1 new findings, 2 scan failed | Lets a pipeline block on new secrets |

The full scanner configuration is in `config/gitleaks.toml`.

## Process

1. `./run.sh` calls `scripts/scan_secrets.py`, which runs gitleaks.
2. Findings are compared with `baseline.json` and split into suppressed and new.
3. `scripts/triage_report.py` writes `artifacts/triage.md`.

## Findings

| Severity | Rule | File (in `demo-repo/`) | Line | Status |
|---|---|---|---|---|
| Critical | `demo-cloud-key` | `deploy/env.sh` | 2 | New |
| High | `demo-db-password` | `app/config.py` | 2 | Suppressed |
| Medium | `demo-api-token` | `deploy/settings.yaml` | 2 | New |
| Medium | `demo-api-token` | `app/client.js` | 2 | Suppressed |

## Checks

- Scanning only `demo-repo/app` gave 0 new findings and exit code 0.
- Two runs in a row produced the same report.
- Not tested: the Docker route, and Linux with real gitleaks.

## Evidence

Screenshots are cropped from the Terminal session.

### Scan run
![Scan run](evidence/01-scan-run.png)

### Run script
![Run script](evidence/02-run-script.png)

### Triage report
![Triage report](evidence/03-triage-report.png)

### New finding: cloud key
![New finding](evidence/04-new-finding-cloud-key.png)

### Suppressed findings and baseline
![Suppressed findings and baseline](evidence/05-suppressed-and-baseline.png)
