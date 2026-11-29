
import json
import hashlib
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT = Path("reports/secrets.json")


def scan():
    baseline = json.loads(
        (BASE_DIR / "baseline.json").read_text()
    )

    command = [
        "trufflehog", "git", Path.cwd().as_uri(),
        f"--config={BASE_DIR / 'detectors.yml'}",
        "--results=verified,unknown,unverified",
        "--json",
        "--no-update",
        "--no-ignore-tag",
        "--fail-on-scan-errors"
    ]

    # Enable verification only when explicitly authorized.
    if "--verify" not in sys.argv:
        command.append("--no-verification")

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=600,
        check=True
    )

    findings = []

    for line in result.stdout.splitlines():
        secret = json.loads(line)
        source = secret["SourceMetadata"]["Data"]["Git"]

        detector = secret["DetectorName"]
        custom_name = (secret.get("ExtraData") or {}).get("name")
        verified = secret.get("Verified", False)

        # Identify a specific historical finding.
        identity = json.dumps([
            detector,
            custom_name,
            source["commit"],
            source["file"],
            source["line"]
        ])

        fingerprint = hashlib.sha256(
            identity.encode()
        ).hexdigest()

        # Confidence scoring.
        confidence = (
            100 if verified else
            70 if "custom" in detector.lower() else 85
        )

        # Evaluate previously reviewed findings.
        status = baseline.get(fingerprint, "UNRESOLVED")

        if verified:
            status = "ACTIVE"

        blocking = status not in {
            "REMEDIATED", "FALSE_POSITIVE"
        }

        findings.append({
            "fingerprint": fingerprint,
            "detector": custom_name or detector,
            "file": source["file"],
            "line": source["line"],
            "commit": source["commit"],
            "verified": verified,
            "confidence": confidence,
            "status": status,
            "blocking": blocking,
            "remediation": (
                "Investigate, revoke or rotate the credential "
                "if genuine, and remove it from source code."
                if blocking else
                "Previously reviewed and resolved."
            )
        })

    return {
        "scanner": "trufflehog",
        "status": "FAIL" if any(
            f["blocking"] for f in findings
        ) else "PASS",
        "total": len(findings),
        "blocking": sum(f["blocking"] for f in findings),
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
    print("Report:", REPORT)

    sys.exit({
        "PASS": 0,
        "FAIL": 1,
        "ERROR": 2
    }[report["status"]])
