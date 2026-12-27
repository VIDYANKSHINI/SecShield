from pathlib import Path

from secshield.normalizer import (
    build_report,
    make_fingerprint,
    normalize_path,
    redact_secret,
    redact_text,
)
from secshield.schemas import ScannerRun


def test_normalize_path_windows_and_relative(tmp_path: Path) -> None:
    target = tmp_path / "repo" / "app"
    assert normalize_path(r".\src\api\admin.ts") == "src/api/admin.ts"
    assert normalize_path(r"src\routes\users.js") == "src/routes/users.js"
    assert normalize_path(str(target / "src" / "index.ts"), target) == "src/index.ts"


def test_secret_redaction_masks_raw_credentials() -> None:
    secret = "".join(["AKIA", "IOSFODNN7EXAMPLE"])
    masked = redact_secret(secret)
    assert secret not in masked
    assert masked == "AKIA****MPLE"

    text = f'const key = "{secret}";'
    scrubbed = redact_text(text)
    assert secret not in scrubbed
    assert "AKIA****MPLE" in scrubbed
    assert redact_secret("tiny") == "****"


def test_fingerprint_stable_across_line_shifts_and_distinct_secrets() -> None:
    fp1 = make_fingerprint("src/app.py", "SAST", "rule-1", "cursor.execute(f'SELECT {x}')")
    fp2 = make_fingerprint("src/app.py", "SAST", "rule-1", "cursor.execute(f'SELECT  {x}')")
    assert fp1 == fp2

    secret_fp_a = make_fingerprint("config.env", "Secrets", "generic-key", "super-secret-value-A")
    secret_fp_b = make_fingerprint("config.env", "Secrets", "generic-key", "super-secret-value-B")
    assert secret_fp_a != secret_fp_b


def test_build_report_redacts_secrets_and_deduplicates() -> None:
    fake_secret = "".join(["sk-", "proj-", "1234567890", "abcdefghijklmnop"])
    raw_gitleaks = [
        {
            "File": r".\.env",
            "StartLine": 2,
            "RuleID": "openai-api-key",
            "Description": "OpenAI API Key",
            "Secret": fake_secret,
            "Match": f"OPENAI_API_KEY={fake_secret}",
        }
    ]
    raw_semgrep = [
        {
            "check_id": "secshield-js-sqli-template-literal",
            "path": r".\src\db\query.ts",
            "start": {"line": 14},
            "extra": {
                "severity": "ERROR",
                "message": "Potential SQL injection",
                "lines": "db.query(`SELECT * FROM users WHERE id=${id}`)",
                "metadata": {"category": "Injection"},
            },
        },
        {
            "check_id": "dup-sqli-rule",
            "path": r"src/db/query.ts",
            "start": {"line": 14},
            "extra": {
                "severity": "WARNING",
                "message": "Duplicate SQLi warning",
                "lines": "db.query(`SELECT * FROM users WHERE id=${id}`)",
                "metadata": {"category": "Injection"},
            },
        },
    ]
    raw_trivy = [
        {
            "Target": "package-lock.json",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "lodash",
                    "InstalledVersion": "4.17.15",
                    "FixedVersion": "4.17.21",
                    "Severity": "HIGH",
                    "Title": "Prototype Pollution",
                }
            ],
        }
    ]
    runs = [
        ScannerRun(tool="gitleaks", status="ok", findings_count=1),
        ScannerRun(tool="semgrep", status="ok", findings_count=2),
        ScannerRun(tool="trivy", status="ok", findings_count=1),
    ]

    report = build_report("run-1", "abc123def456", runs, raw_gitleaks, raw_semgrep, raw_trivy)
    serialized = report.model_dump_json()

    assert fake_secret not in serialized
    assert report.summary.status == "BLOCKED"
    assert report.summary.critical == 1
    assert report.summary.high == 2
    assert len(report.findings) == 3
    assert report.findings[0].id == "SECSHIELD-001"
    assert report.findings[0].category == "Secrets"
    assert report.findings[0].file == ".env"


def test_crashed_scanner_prevents_pass_verdict() -> None:
    runs = [
        ScannerRun(tool="gitleaks", status="failed", error="boom"),
        ScannerRun(tool="semgrep", status="ok", findings_count=0),
        ScannerRun(tool="trivy", status="ok", findings_count=0),
    ]
    report = build_report("run-2", "deadbeef", runs)
    assert report.summary.status == "REVIEW_REQUIRED"
    assert report.summary.not_verified == 1
    assert report.summary.failed == 0


def test_clean_run_passes_only_when_all_scanners_ok() -> None:
    runs = [
        ScannerRun(tool="gitleaks", status="ok", findings_count=0),
        ScannerRun(tool="semgrep", status="ok", findings_count=0),
        ScannerRun(tool="trivy", status="ok", findings_count=0),
    ]
    report = build_report("run-3", "cafebabe", runs)
    assert report.summary.status == "PASS"
    assert report.summary.not_verified == 0


def test_semgrep_requires_login_reads_local_line_and_blocks_traversal(tmp_path: Path) -> None:
    src = tmp_path / "src" / "search.js"
    src.parent.mkdir(parents=True)
    src.write_text("const a = 1;\ndb.query(`SELECT * FROM users WHERE name='${q}'`);\n", encoding="utf-8")

    raw = [
        {
            "check_id": "sqli",
            "path": "src/search.js",
            "start": {"line": 2},
            "extra": {"severity": "ERROR", "message": "SQLi", "lines": "requires login"},
        },
        {
            "check_id": "escape",
            "path": "../../etc/passwd",
            "start": {"line": 1},
            "extra": {"severity": "ERROR", "message": "Traversal", "lines": "requires login"},
        },
    ]
    report = build_report(
        "run-4",
        "deadbeef",
        [ScannerRun(tool="semgrep", status="ok", findings_count=2)],
        raw_semgrep=raw,
        target_dir=tmp_path,
    )
    by_rule = {f.rule_id: f for f in report.findings}
    assert "db.query" in by_rule["sqli"].evidence
    assert by_rule["escape"].evidence == "requires login"
