from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import requests

from secshield.schemas import ScannerRun

_SAFE_ENV_KEYS = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "DOCKER_HOST")
_XSS_PROBE = "<script>alert('secshield-xss')</script>"


def _safe_env() -> dict[str, str]:
    """Strip host secrets (e.g. API keys, GITHUB_TOKEN) before invoking Docker."""
    return {k: v for k, v in os.environ.items() if k in _SAFE_ENV_KEYS}


def _wait_for_health(base_url: str, timeout_sec: int = 45) -> bool:
    deadline = time.monotonic() + timeout_sec
    url = f"{base_url.rstrip('/')}/health"
    while time.monotonic() < deadline:
        try:
            resp = requests.get(url, timeout=2)
            if resp.status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1.5)
    return False


def run_attack_probes(base_url: str, session: requests.Session | None = None) -> list[dict]:
    """Execute deterministic runtime security attack probes against a running sandbox app."""
    http = session or requests.Session()
    base = base_url.rstrip("/")
    findings: list[dict] = []

    # 1. Unauthorized /admin access (Broken Access Control)
    try:
        resp = http.get(f"{base}/api/admin/users", timeout=5)
        if resp.status_code == 200:
            body_text = resp.text[:200]
            if "admin" in body_text.lower() or "users" in body_text.lower():
                findings.append(
                    {
                        "rule_id": "dynamic-admin-unauthenticated",
                        "severity": "HIGH",
                        "category": "Authorization",
                        "title": "Unauthenticated access to /api/admin/users",
                        "file": "src/routes/admin.js",
                        "evidence": f"GET /api/admin/users -> HTTP {resp.status_code}: {body_text}",
                        "why_it_matters": "Any anonymous user can access administrative endpoints and user records.",
                    }
                )
    except requests.RequestException:
        pass

    # 2. Reflected XSS probe
    try:
        resp = http.get(f"{base}/profile", params={"name": _XSS_PROBE}, timeout=5)
        if resp.status_code == 200 and _XSS_PROBE in resp.text:
            findings.append(
                {
                    "rule_id": "dynamic-reflected-xss",
                    "severity": "HIGH",
                    "category": "XSS",
                    "title": "Reflected XSS payload rendered unescaped on /profile",
                    "file": "src/server.js",
                    "evidence": f"GET /profile?name=<script>... -> unescaped script tag returned (HTTP {resp.status_code})",
                    "why_it_matters": "Attackers can execute arbitrary JavaScript in victims' browsers via crafted links.",
                }
            )
    except requests.RequestException:
        pass

    # 3. Negative order quantity / total manipulation (Business Logic)
    try:
        resp = http.post(f"{base}/api/orders", json={"quantity": -5, "price": 100}, timeout=5)
        if 200 <= resp.status_code < 300:
            data = resp.json()
            total = data.get("total")
            if isinstance(total, (int, float)) and total < 0:
                findings.append(
                    {
                        "rule_id": "dynamic-negative-order-total",
                        "severity": "HIGH",
                        "category": "Business Logic",
                        "title": "Order endpoint accepts negative quantity and produces negative total",
                        "file": "src/routes/orders.js",
                        "evidence": f"POST /api/orders {{-5, 100}} -> HTTP {resp.status_code}, total={total}",
                        "why_it_matters": "Attackers can manipulate checkout totals to receive unauthorized credits or free goods.",
                    }
                )
    except (requests.RequestException, ValueError):
        pass

    # 4. Malicious file upload extension acceptance
    try:
        resp = http.post(
            f"{base}/api/upload",
            json={"filename": "shell.php", "contentType": "application/x-php"},
            timeout=5,
        )
        if 200 <= resp.status_code < 300:
            data = resp.json()
            if data.get("accepted") is True:
                findings.append(
                    {
                        "rule_id": "dynamic-insecure-file-upload",
                        "severity": "HIGH",
                        "category": "File Upload",
                        "title": "Upload endpoint accepts dangerous .php executable filename",
                        "file": "src/routes/upload.js",
                        "evidence": f"POST /api/upload shell.php -> HTTP {resp.status_code}, accepted=true",
                        "why_it_matters": "Missing extension/MIME allowlists enable remote code execution or malware hosting.",
                    }
                )
    except (requests.RequestException, ValueError):
        pass

    return findings


def _run_zap_baseline(
    docker_bin: str,
    target_url: str,
    output_dir: Path,
    timeout_sec: int = 180,
) -> tuple[ScannerRun, list[dict]]:
    """Run OWASP ZAP baseline scan inside a resource-capped ephemeral container."""
    tool = "zap"
    output_dir.mkdir(parents=True, exist_ok=True)
    zap_json = output_dir / "zap.json"
    if zap_json.exists():
        zap_json.unlink()

    cmd = [
        docker_bin,
        "run",
        "--rm",
        "--cpus=1.0",
        "--memory=1g",
        "--network=host",
        "-v",
        f"{output_dir.resolve()}:/zap/wrk:rw",
        "ghcr.io/zaproxy/zaproxy:stable",
        "zap-baseline.py",
        "-t",
        target_url,
        "-J",
        "zap.json",
        "-I",
        "-m",
        "1",
    ]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            env=_safe_env(),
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
                error=f"OWASP ZAP timed out after {timeout_sec}s",
            ),
            [],
        )
    except OSError as exc:
        elapsed = int((time.monotonic() - start) * 1000)
        return (
            ScannerRun(tool=tool, status="failed", duration_ms=elapsed, error=str(exc)[:300]),
            [],
        )

    elapsed = int((time.monotonic() - start) * 1000)
    # ZAP baseline returns 0 (pass), 1 (fail), 2 (warn) — all valid when JSON exists.
    if not zap_json.exists():
        err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return (
            ScannerRun(tool=tool, status="failed", duration_ms=elapsed, error=err[:300]),
            [],
        )

    try:
        data = json.loads(zap_json.read_text(encoding="utf-8"))
        alerts: list[dict] = []
        for site in data.get("site") or []:
            for alert in site.get("alerts") or []:
                if isinstance(alert, dict):
                    alerts.append(alert)
        return (
            ScannerRun(tool=tool, status="ok", duration_ms=elapsed, findings_count=len(alerts)),
            alerts,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return (
            ScannerRun(tool=tool, status="failed", duration_ms=elapsed, error=str(exc)[:300]),
            [],
        )


def run_sandbox(
    target_dir: Path,
    output_dir: Path,
    base_url: str = "http://127.0.0.1:3000",
    enable_zap: bool = False,
    timeout_sec: int = 180,
) -> tuple[list[ScannerRun], list[dict], list[dict]]:
    """Launch target_dir/docker-compose.yml safely, run dynamic probes (+ optional ZAP), and tear down.

    Returns (scanner_runs, dynamic_findings, zap_alerts).
    """
    compose_file = target_dir / "docker-compose.yml"
    if not compose_file.exists():
        return (
            [ScannerRun(tool="dynamic", status="skipped", error="no docker-compose.yml in target")],
            [],
            [],
        )

    docker_bin = shutil.which("docker")
    if not docker_bin:
        return (
            [ScannerRun(tool="dynamic", status="skipped", error="docker binary not found in PATH")],
            [],
            [],
        )

    runs: list[ScannerRun] = []
    dynamic_findings: list[dict] = []
    zap_alerts: list[dict] = []
    env = _safe_env()
    project_name = f"secshield-sandbox-{int(time.time())}"
    base_cmd = [docker_bin, "compose", "-f", str(compose_file), "-p", project_name]

    start = time.monotonic()
    try:
        up = subprocess.run(
            [*base_cmd, "up", "--build", "-d"],
            cwd=str(target_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        if up.returncode != 0:
            elapsed = int((time.monotonic() - start) * 1000)
            err = (up.stderr or up.stdout or f"exit code {up.returncode}").strip()
            return (
                [ScannerRun(tool="dynamic", status="failed", duration_ms=elapsed, error=err[:300])],
                [],
                [],
            )

        if not _wait_for_health(base_url, timeout_sec=45):
            elapsed = int((time.monotonic() - start) * 1000)
            return (
                [
                    ScannerRun(
                        tool="dynamic",
                        status="timeout",
                        duration_ms=elapsed,
                        error=f"sandbox app did not become healthy at {base_url}/health",
                    )
                ],
                [],
                [],
            )

        dynamic_findings = run_attack_probes(base_url)
        elapsed = int((time.monotonic() - start) * 1000)
        runs.append(
            ScannerRun(
                tool="dynamic",
                status="ok",
                duration_ms=elapsed,
                findings_count=len(dynamic_findings),
            )
        )

        if enable_zap:
            zap_run, zap_alerts = _run_zap_baseline(
                docker_bin,
                base_url,
                output_dir,
                timeout_sec=timeout_sec,
            )
            runs.append(zap_run)
    except subprocess.TimeoutExpired:
        elapsed = int((time.monotonic() - start) * 1000)
        runs.append(
            ScannerRun(
                tool="dynamic",
                status="timeout",
                duration_ms=elapsed,
                error=f"sandbox timed out after {timeout_sec}s",
            )
        )
    except OSError as exc:
        elapsed = int((time.monotonic() - start) * 1000)
        runs.append(ScannerRun(tool="dynamic", status="failed", duration_ms=elapsed, error=str(exc)[:300]))
    finally:
        subprocess.run(
            [*base_cmd, "down", "-v", "--remove-orphans"],
            cwd=str(target_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    return runs, dynamic_findings, zap_alerts
