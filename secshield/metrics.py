from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from secshield.schemas import RetestDelta, RunMetrics, SecShieldReport


def load_baseline_report(path: Path | None) -> SecShieldReport | None:
    """Safely load a prior SecShieldReport JSON for Phase 4 retest delta tracking."""
    if path is None or not path.exists():
        return None
    try:
        content = path.read_text(encoding="utf-8")
        return SecShieldReport.model_validate_json(content)
    except (OSError, ValidationError, ValueError):
        return None


def compute_retest_delta(
    current: SecShieldReport,
    baseline: SecShieldReport,
) -> RetestDelta:
    """Compare findings across two runs using stable line-independent fingerprints."""
    current_by_fp = {f.fingerprint: f for f in current.findings}
    baseline_fps = {f.fingerprint for f in baseline.findings}
    current_fps = set(current_by_fp.keys())

    new_ids = sorted(current_by_fp[fp].id for fp in (current_fps - baseline_fps))
    still_open_ids = sorted(current_by_fp[fp].id for fp in (current_fps & baseline_fps))
    fixed_fps = sorted(baseline_fps - current_fps)

    return RetestDelta(
        baseline_commit_sha=baseline.commit_sha,
        new_count=len(new_ids),
        still_open_count=len(still_open_ids),
        fixed_count=len(fixed_fps),
        new_finding_ids=new_ids,
        still_open_finding_ids=still_open_ids,
        fixed_fingerprints=fixed_fps,
    )


def compute_metrics(
    report: SecShieldReport,
    baseline: SecShieldReport | None = None,
) -> RunMetrics:
    """Compute latency, scanner health ratio, control coverage, and optional delta."""
    controls = [ctrl for feat in report.blueprint for ctrl in feat.controls]
    delta = compute_retest_delta(report, baseline) if baseline is not None else None

    return RunMetrics(
        total_duration_ms=sum(run.duration_ms for run in report.scanners),
        scanners_ok=sum(1 for run in report.scanners if run.status == "ok"),
        scanners_total=len(report.scanners),
        controls_total=len(controls),
        controls_passed=sum(1 for c in controls if c.verdict == "PASS"),
        controls_failed=sum(1 for c in controls if c.verdict == "FAIL"),
        controls_not_verified=sum(1 for c in controls if c.verdict == "NOT VERIFIED"),
        delta=delta,
    )
