from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from secshield.schemas import ScannerRun


def run_trivy(
    target_dir: Path,
    output_dir: Path,
    timeout_sec: int = 180,
) -> tuple[ScannerRun, list[dict]]:
    """Run Trivy filesystem scan for vulnerabilities and IaC misconfigurations.

    Returns (ScannerRun, raw_results) where raw_results is Trivy's Results list.
    Never raises for missing binary, timeouts, or scanner errors.
    """
    tool = "trivy"
    binary = shutil.which(tool)
    if not binary:
        return (
            ScannerRun(
                tool=tool,
                status="skipped",
                error="trivy binary not found in PATH",
            ),
            [],
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "trivy.json"
    if report_path.exists():
        report_path.unlink()

    cmd = [
        binary,
        "fs",
        "--format",
        "json",
        "--output",
        str(report_path),
        "--scanners",
        "vuln,misconfig",
        "--quiet",
        str(target_dir),
    ]

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        elapsed = int((time.monotonic() - start) * 1000)
        return (
            ScannerRun(
                tool=tool,
                status="timeout",
                duration_ms=elapsed,
                error=f"trivy timed out after {timeout_sec}s",
            ),
            [],
        )
    except OSError as exc:
        elapsed = int((time.monotonic() - start) * 1000)
        return (
            ScannerRun(
                tool=tool,
                status="failed",
                duration_ms=elapsed,
                error=f"failed to execute trivy: {exc}",
            ),
            [],
        )

    elapsed = int((time.monotonic() - start) * 1000)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return (
            ScannerRun(
                tool=tool,
                status="failed",
                duration_ms=elapsed,
                error=err[:500],
            ),
            [],
        )

    if not report_path.exists():
        return (
            ScannerRun(tool=tool, status="ok", duration_ms=elapsed, findings_count=0),
            [],
        )

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        raw = data.get("Results") or []
        if not isinstance(raw, list):
            raise ValueError("expected 'Results' list in trivy JSON")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return (
            ScannerRun(
                tool=tool,
                status="failed",
                duration_ms=elapsed,
                error=f"invalid trivy JSON output: {exc}",
            ),
            [],
        )

    item_count = sum(
        len(res.get("Vulnerabilities") or []) + len(res.get("Misconfigurations") or [])
        for res in raw
        if isinstance(res, dict)
    )
    return (
        ScannerRun(
            tool=tool,
            status="ok",
            duration_ms=elapsed,
            findings_count=item_count,
        ),
        raw,
    )
