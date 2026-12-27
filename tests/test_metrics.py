from __future__ import annotations

from pathlib import Path

from secshield.metrics import compute_metrics, load_baseline_report
from secshield.normalizer import build_report
from secshield.reporter import format_markdown_report
from secshield.schemas import BlueprintFeature, ControlResult, ScannerRun


def _semgrep_item(path: str, line: int, rule_id: str, snippet: str) -> dict:
    return {
        "check_id": rule_id,
        "path": path,
        "start": {"line": line},
        "extra": {
            "severity": "ERROR",
            "message": f"Issue {rule_id}",
            "lines": snippet,
            "metadata": {"category": "Injection"},
        },
    }


def test_retest_delta_tracks_fixed_still_open_and_new_across_line_shifts() -> None:
    baseline_runs = [
        ScannerRun(tool="gitleaks", status="ok", duration_ms=50),
        ScannerRun(tool="semgrep", status="ok", duration_ms=1000, findings_count=2),
    ]
    baseline = build_report(
        "run-1",
        "aaa111222333",
        baseline_runs,
        raw_semgrep=[
            _semgrep_item("src/a.py", 10, "sqli-rule", "cur.execute(f'SELECT {x}')"),
            _semgrep_item("src/b.py", 20, "cmd-rule", "subprocess.run(cmd, shell=True)"),
        ],
    )

    current_runs = [
        ScannerRun(tool="gitleaks", status="ok", duration_ms=40),
        ScannerRun(tool="semgrep", status="ok", duration_ms=1200, findings_count=2),
    ]
    # src/a.py shifted from line 10 -> 15 (should stay STILL OPEN, not Fixed + New!)
    # src/b.py was fixed (should count as FIXED)
    # src/c.py was introduced (should count as NEW)
    current = build_report(
        "run-2",
        "bbb444555666",
        current_runs,
        raw_semgrep=[
            _semgrep_item("src/a.py", 15, "sqli-rule", "cur.execute(f'SELECT {x}')"),
            _semgrep_item("src/c.py", 5, "eval-rule", "eval(user_input)"),
        ],
    )
    current.blueprint = [
        BlueprintFeature(
            feature="Database",
            detected_files=["src/a.py"],
            controls=[
                ControlResult(name="Parameterized queries", verdict="FAIL", evidence_source="semgrep"),
                ControlResult(name="No exposed DB credentials", verdict="PASS", evidence_source="gitleaks"),
                ControlResult(name="Rate limiting", verdict="NOT VERIFIED"),
            ],
        )
    ]

    metrics = compute_metrics(current, baseline=baseline)
    assert metrics.total_duration_ms == 1240
    assert metrics.scanners_ok == 2
    assert metrics.scanners_total == 2
    assert metrics.controls_passed == 1
    assert metrics.controls_failed == 1
    assert metrics.controls_not_verified == 1
    assert metrics.delta is not None
    assert metrics.delta.still_open_count == 1
    assert metrics.delta.fixed_count == 1
    assert metrics.delta.new_count == 1

    current.metrics = metrics
    md = format_markdown_report(current)
    assert "### Verification Metrics" in md
    assert "1240 ms" in md
    assert "### Retest Delta (vs `aaa111222333`)" in md


def test_load_baseline_report_handles_missing_and_corrupt_files(tmp_path: Path) -> None:
    assert load_baseline_report(None) is None
    assert load_baseline_report(tmp_path / "missing.json") is None

    bad = tmp_path / "bad.json"
    bad.write_text("{not-valid-json", encoding="utf-8")
    assert load_baseline_report(bad) is None

    good = tmp_path / "good.json"
    rep = build_report("r0", "000111", [ScannerRun(tool="gitleaks", status="ok")])
    good.write_text(rep.model_dump_json(), encoding="utf-8")
    loaded = load_baseline_report(good)
    assert loaded is not None
    assert loaded.commit_sha == "000111"
