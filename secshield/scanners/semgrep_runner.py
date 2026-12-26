from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from secshield.schemas import ScannerRun


def run_semgrep(
    target_dir: Path,
    output_dir: Path,
    rules_dir: Path | None = None,
    extra_configs: list[str] | None = None,
    timeout_sec: int = 180,
) -> tuple[ScannerRun, list[dict]]:
    """Run Semgrep against target_dir and return (ScannerRun, raw_results).

    Uses local custom rules in rules_dir when available, plus optional
    registry configs (e.g. 'p/owasp-top-ten'). Never raises for missing
    binary, timeouts, or scanner errors.
    """
    tool = "semgrep"
    binary = shutil.which(tool)
    if not binary:
        return (
            ScannerRun(
                tool=tool,
                status="skipped",
                error="semgrep binary not found in PATH",
            ),
            [],
        )

    configs: list[str] = []
    if rules_dir and rules_dir.exists() and any(rules_dir.glob("*.y*ml")):
        configs.append(str(rules_dir))
    if extra_configs:
        configs.extend(extra_configs)
    if not configs:
        configs.append("p/default")

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "semgrep.json"
    if report_path.exists():
        report_path.unlink()

    cmd = [binary, "scan", "--json", "--output", str(report_path), "--metrics=off"]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    cmd.append(str(target_dir))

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
                error=f"semgrep timed out after {timeout_sec}s",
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
                error=f"failed to execute semgrep: {exc}",
            ),
            [],
        )

    elapsed = int((time.monotonic() - start) * 1000)
    if proc.returncode not in (0, 1):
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
            ScannerRun(
                tool=tool,
                status="failed",
                duration_ms=elapsed,
                error="semgrep did not produce JSON output file",
            ),
            [],
        )

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        raw = data.get("results", [])
        if not isinstance(raw, list):
            raise ValueError("expected 'results' list in semgrep JSON")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return (
            ScannerRun(
                tool=tool,
                status="failed",
                duration_ms=elapsed,
                error=f"invalid semgrep JSON output: {exc}",
            ),
            [],
        )

    return (
        ScannerRun(
            tool=tool,
            status="ok",
            duration_ms=elapsed,
            findings_count=len(raw),
        ),
        raw,
    )
