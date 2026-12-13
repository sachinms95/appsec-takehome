#!/usr/bin/env python3
"""Run gitleaks, then split findings into known (baselined) and new.

Exit codes: 0 no new findings, 1 new findings, 2 the scan itself failed.
Secret values are never written to artifacts/, only their SHA-256.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / "artifacts"
VERSION = "v8.30.1"
IMAGE = os.environ.get("GITLEAKS_IMAGE", f"ghcr.io/gitleaks/gitleaks:{VERSION}")


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    sys.exit(2)


def gitleaks_command():
    """Prefer the pinned Docker image; fall back to a local binary."""
    local = os.environ.get("GITLEAKS_BIN")
    if local:
        return [local]
    if shutil.which("docker") and subprocess.run(
            ["docker", "info"], capture_output=True).returncode == 0:
        return ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{ROOT}:/work", "-w", "/work", IMAGE]
    if shutil.which("gitleaks"):
        print("warning: Docker not available, using local gitleaks", file=sys.stderr)
        return ["gitleaks"]
    fail("need Docker or a gitleaks binary")


def scan(target):
    if not (ROOT / target).is_dir():
        fail(f"target not found: {target}")
    ARTIFACTS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ARTIFACTS) as tmp:
        report = Path(tmp) / "report.json"
        command = gitleaks_command() + [
            "dir", target,
            "--config", "config/gitleaks.toml",
            "--report-format", "json",
            "--report-path", report.relative_to(ROOT).as_posix(),
            "--exit-code", "0",
            "--no-banner",
        ]
        if subprocess.run(command, cwd=ROOT).returncode != 0 or not report.exists():
            fail("gitleaks did not complete")
        return json.loads(report.read_text() or "[]")


def normalise(finding):
    return {
        "ruleId": finding["RuleID"],
        "file": finding["File"],
        "line": finding["StartLine"],
        "description": finding["Description"],
        "secretSha256": hashlib.sha256(finding["Secret"].encode()).hexdigest(),
    }


def key(item):
    # No line number, so editing above a known secret does not make it "new".
    return item["ruleId"], item["file"], item["secretSha256"]


def write(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="demo-repo")
    parser.add_argument("--baseline", default="baseline.json")
    args = parser.parse_args()

    try:
        baseline = json.loads((ROOT / args.baseline).read_text())
        known = {key(item) for item in baseline}
    except (OSError, ValueError, KeyError) as error:
        fail(f"cannot read baseline: {error}")

    findings = sorted((normalise(f) for f in scan(args.target)),
                      key=lambda f: (f["file"], f["line"], f["ruleId"]))
    new = [f for f in findings if key(f) not in known]
    write(ARTIFACTS / "secrets.raw.json", findings)
    write(ARTIFACTS / "secrets.filtered.json", new)
    print(f"findings={len(findings)} suppressed={len(findings) - len(new)} new={len(new)}")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
