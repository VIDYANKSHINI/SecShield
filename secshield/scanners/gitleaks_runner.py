from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from secshield.schemas import ScannerRun


_DEFAULT_GITLEAKS_CONFIG = """title = "SecShield default gitleaks config"

[extend]
useDefault = true

[allowlist]
description = "Ignore VCS, virtualenv, cache, dependency, and temp scanner directories"
paths = [
  '''(^|/)__pycache__/''',
  '''(^|/)\\.venv/''',
  '''(^|/)\\.pytest_cache/''',
  '''(^|/)\\.secshield-tmp/''',
  '''(^|/)\\.git/''',
  '''(^|/)node_modules/''',
]
"""


def run_gitleaks(
    target_dir: Path,
    output_dir: Path,
    timeout_sec: int = 120,
    use_git: bool = False,
) -> tuple[ScannerRun, list[dict]]:
    """Run Gitleaks against target_dir and return (ScannerRun, raw_findings).

    Never raises for missing binary, timeouts, or scanner errors so the rest
    of the SecShield pipeline can continue (graceful degradation).
    """
    tool = "gitleaks"
    binary = shutil.which(tool)
    if not binary:
        return (
            ScannerRun(
                tool=tool,
                status="skipped",
                error="gitleaks binary not found in PATH",
            ),
            [],
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "gitleaks.json"
    if report_path.exists():
        report_path.unlink()

    cmd = [
        binary,
        "detect",
        "--source",
        str(target_dir),
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
        "--no-banner",
        "--exit-code",
        "1",
    ]
    if not (target_dir / ".gitleaks.toml").exists():
        default_cfg = output_dir / "gitleaks-default.toml"
        default_cfg.write_text(_DEFAULT_GITLEAKS_CONFIG, encoding="utf-8")
        cmd.extend(["--config", str(default_cfg)])
    if not use_git:
        cmd.append("--no-git")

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
                error=f"gitleaks timed out after {timeout_sec}s",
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
                error=f"failed to execute gitleaks: {exc}",
            ),
            [],
        )

    elapsed = int((time.monotonic() - start) * 1000)
    # Gitleaks exits 0 when clean and 1 when secrets are found.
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
            ScannerRun(tool=tool, status="ok", duration_ms=elapsed, findings_count=0),
            [],
        )

    try:
        content = report_path.read_text(encoding="utf-8").strip()
        raw = json.loads(content) if content else []
        if not isinstance(raw, list):
            raise ValueError("expected JSON array from gitleaks")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return (
            ScannerRun(
                tool=tool,
                status="failed",
                duration_ms=elapsed,
                error=f"invalid gitleaks JSON output: {exc}",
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
