
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "reports/secrets.json"


def confidence(finding):
    rule = finding["RuleID"]
    entropy = finding.get("Entropy", 0)

    if rule == "hardcoded-password":
        return 80

    if rule == "generic-api-key":
        return 85 if entropy >= 4.5 else 75 if entropy >= 4 else 60

    return 90


def remediation(rule):
    if "password" in rule:
        return "Reset the password and use a secrets manager."

    if "token" in rule:
        return "Revoke the token and issue a secure replacement."

    return (
        "Investigate the credential, revoke or rotate it "
        "if genuine, and remove it from source code."
    )


def scan():
    with tempfile.TemporaryDirectory() as directory:
        raw_report = Path(directory) / "gitleaks.json"

        result = subprocess.run(
            [
                "gitleaks", "git", ".",
                "--config=.gitleaks.toml",
                "--log-opts=--all",
                "--redact=100",
                "--report-format=json",
                f"--report-path={raw_report}",
                "--exit-code=10",
                "--ignore-gitleaks-allow"
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600
        )

        if result.returncode not in (0, 10):
            raise RuntimeError("Gitleaks execution failed")

        raw_findings = json.loads(raw_report.read_text())

        if not isinstance(raw_findings, list):
            raise ValueError("Invalid scanner report")

        if bool(raw_findings) != (result.returncode == 10):
            raise RuntimeError("Inconsistent scanner result")

        findings = [
            {
                "fingerprint": f["Fingerprint"],
                "rule": f["RuleID"],
                "description": f["Description"],
                "file": f["File"],
                "line": f["StartLine"],
                "commit": f["Commit"],
                "entropy": f.get("Entropy", 0),
                "confidence": confidence(f),
                "remediation": remediation(f["RuleID"])
            }
            for f in raw_findings
        ]

    return {
        "scanner": "gitleaks",
        "scan_type": "secrets",
        "status": "FAIL" if findings else "PASS",
        "total": len(findings),
        "findings": findings
    }


if __name__ == "__main__":
    try:
        report = scan()
    except Exception as error:
        report = {
            "status": "ERROR",
            "error": type(error).__name__
        }

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2))

    print("Secrets scan:", report["status"])
    print("Total findings:", report.get("total", "Unknown"))
    print("Report:", REPORT)

    sys.exit({
        "PASS": 0,
        "FAIL": 1,
        "ERROR": 2
    }[report["status"]])
