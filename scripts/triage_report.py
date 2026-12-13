#!/usr/bin/env python3
"""Write artifacts/triage.md from the scan output."""
import json
from collections import Counter
from pathlib import Path

ARTIFACTS = Path(__file__).resolve().parent.parent / "artifacts"
# gitleaks has no severity field, so it is assigned per rule here.
SEVERITY = {"demo-cloud-key": "CRITICAL", "private-key": "CRITICAL",
            "aws-access-token": "CRITICAL", "demo-db-password": "HIGH",
            "demo-api-token": "MEDIUM"}
ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def severity(finding):
    return SEVERITY.get(finding["ruleId"], "HIGH")  # unknown rules stay visible


def main():
    raw = json.loads((ARTIFACTS / "secrets.raw.json").read_text())
    new = json.loads((ARTIFACTS / "secrets.filtered.json").read_text())
    by_severity = Counter(map(severity, new))
    by_rule = Counter(f["ruleId"] for f in new)
    top = sorted(new, key=lambda f: (ORDER.index(severity(f)), f["file"], f["line"]))[:5]

    lines = ["# Secrets triage report", "", "## Suppressed vs new", "",
             f"- Total findings: {len(raw)}",
             f"- Suppressed by baseline: {len(raw) - len(new)}",
             f"- New: {len(new)}", "", "## New findings by severity", ""]
    lines += [f"- {level}: {by_severity[level]}" for level in ORDER]
    lines += ["", "## New findings by category", ""]
    lines += [f"- {rule}: {count}" for rule, count in sorted(by_rule.items())] or ["- none"]
    lines += ["", "## Top 5 new findings", ""]
    lines += [f"{i}. **{severity(f)}** `{f['ruleId']}` in `{f['file']}` line {f['line']}"
              for i, f in enumerate(top, 1)] or ["No new findings."]
    (ARTIFACTS / "triage.md").write_text("\n".join(lines) + "\n")
    print("wrote artifacts/triage.md")


if __name__ == "__main__":
    main()
