from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

from secshield.ai_engine.blueprint import build_blueprint
from secshield.ai_engine.evaluator import evaluate_blueprint
from secshield.ai_engine.llm_client import LLMClient, load_llm_config
from secshield.ai_engine.prompt_generator import populate_remediation_prompts
from secshield.metrics import compute_metrics, load_baseline_report
from secshield.normalizer import build_report
from secshield.reporter import (
    create_check_run,
    format_markdown_report,
    upsert_pr_comment,
    write_job_summary,
)
from secshield.scanners.gitleaks_runner import run_gitleaks
from secshield.scanners.sandbox_runner import run_sandbox
from secshield.scanners.semgrep_runner import run_semgrep
from secshield.scanners.trivy_runner import run_trivy
from secshield.schemas import ScannerRun


def _detect_commit_sha(target_dir: Path) -> str:
    env_sha = os.getenv("GITHUB_SHA")
    if env_sha:
        return env_sha
    try:
        proc = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "local"


def _detect_pr_number() -> int | None:
    event_path = os.getenv("GITHUB_EVENT_PATH")
    if not event_path or not Path(event_path).exists():
        return None
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        pr = event.get("pull_request") or {}
        number = pr.get("number")
        return int(number) if number is not None else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def _load_fixture_json(path: Path, tool: str) -> tuple[ScannerRun, list[dict]]:
    if not path.exists():
        return ScannerRun(tool=tool, status="skipped", error=f"fixture missing: {path.name}"), []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if tool == "semgrep" and isinstance(data, dict):
            items = data.get("results", [])
        elif tool == "trivy" and isinstance(data, dict):
            items = data.get("Results", [])
        elif isinstance(data, list):
            items = data
        else:
            raise ValueError(f"unexpected fixture format for {tool}")
        count = len(items)
        if tool == "trivy":
            count = sum(
                len(r.get("Vulnerabilities") or []) + len(r.get("Misconfigurations") or [])
                for r in items
                if isinstance(r, dict)
            )
        return ScannerRun(tool=tool, status="ok", findings_count=count), items
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return ScannerRun(tool=tool, status="failed", error=str(exc)), []


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="secshield",
        description="Run static security verification and generate unified GitHub-ready reports.",
    )
    parser.add_argument("--target", type=Path, default=Path("."), help="Target repository directory to scan.")
    parser.add_argument("--output", type=Path, default=Path("secshield-report.json"), help="Output path for unified JSON report.")
    parser.add_argument("--tmp-dir", type=Path, default=Path(".secshield-tmp"), help="Temporary directory for raw scanner JSON.")
    parser.add_argument("--rules-dir", type=Path, default=Path("rules"), help="Directory containing custom Semgrep YAML rules.")
    parser.add_argument("--semgrep-config", action="append", default=[], help="Additional Semgrep config (repeatable, e.g. p/owasp-top-ten).")
    parser.add_argument("--timeout", type=int, default=180, help="Per-scanner timeout in seconds.")
    parser.add_argument("--run-id", default=None, help="Run identifier (defaults to GITHUB_RUN_ID or UUID).")
    parser.add_argument("--commit-sha", default=None, help="Commit SHA (defaults to GITHUB_SHA or git rev-parse).")
    parser.add_argument("--fixtures-dir", type=Path, default=None, help="Read raw gitleaks/semgrep/trivy JSON from fixtures instead of running tools.")
    parser.add_argument("--dynamic", action="store_true", help="Run isolated Docker Compose dynamic attack probes when docker-compose.yml exists.")
    parser.add_argument("--zap", action="store_true", help="Also run OWASP ZAP baseline scan inside Docker (requires --dynamic).")
    parser.add_argument("--sandbox-url", default="http://127.0.0.1:3000", help="Base URL exposed by the target docker-compose sandbox.")
    parser.add_argument("--no-ai", action="store_true", help="Disable LLM calls and use deterministic blueprint/prompt fallbacks only.")
    parser.add_argument("--baseline-report", type=Path, default=None, help="Optional previous secshield-report.json to compute Fixed / Still Open / New retest delta.")
    parser.add_argument("--post-github", action="store_true", help="Post/update PR comment and create Check Run using GitHub environment variables.")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit with code 1 when status is BLOCKED (Critical or High findings).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target_dir = args.target.resolve()
    tmp_dir = args.tmp_dir.resolve()
    run_id = args.run_id or os.getenv("GITHUB_RUN_ID") or uuid.uuid4().hex[:12]
    commit_sha = args.commit_sha or _detect_commit_sha(target_dir)

    scanner_runs: list[ScannerRun]
    raw_dynamic: list[dict] = []
    raw_zap: list[dict] = []
    if args.fixtures_dir:
        fdir = args.fixtures_dir.resolve()
        gl_run, gl_raw = _load_fixture_json(fdir / "gitleaks.json", "gitleaks")
        sg_run, sg_raw = _load_fixture_json(fdir / "semgrep.json", "semgrep")
        tv_run, tv_raw = _load_fixture_json(fdir / "trivy.json", "trivy")
        scanner_runs = [gl_run, sg_run, tv_run]
    else:
        gl_run, gl_raw = run_gitleaks(target_dir, tmp_dir, timeout_sec=args.timeout)
        sg_run, sg_raw = run_semgrep(
            target_dir,
            tmp_dir,
            rules_dir=args.rules_dir.resolve() if args.rules_dir else None,
            extra_configs=args.semgrep_config or None,
            timeout_sec=args.timeout,
        )
        tv_run, tv_raw = run_trivy(target_dir, tmp_dir, timeout_sec=args.timeout)
        scanner_runs = [gl_run, sg_run, tv_run]
        if args.dynamic:
            dyn_runs, raw_dynamic, raw_zap = run_sandbox(
                target_dir,
                tmp_dir,
                base_url=args.sandbox_url,
                enable_zap=args.zap,
                timeout_sec=args.timeout,
            )
            scanner_runs.extend(dyn_runs)

    report = build_report(
        run_id=run_id,
        commit_sha=commit_sha,
        scanner_runs=scanner_runs,
        raw_gitleaks=gl_raw,
        raw_semgrep=sg_raw,
        raw_trivy=tv_raw,
        raw_dynamic=raw_dynamic,
        raw_zap=raw_zap,
        target_dir=target_dir,
    )

    llm_cfg = load_llm_config(disabled=args.no_ai)
    llm_client = LLMClient(llm_cfg) if llm_cfg else None
    blueprint_features, blueprint_mode = build_blueprint(target_dir, llm_client=llm_client)
    report.blueprint = evaluate_blueprint(
        blueprint_features,
        report.findings,
        report.scanners,
        llm_client=llm_client,
    )
    populate_remediation_prompts(report.findings, llm_client=llm_client)

    baseline = load_baseline_report(args.baseline_report)
    report.metrics = compute_metrics(report, baseline=baseline)

    passed_controls = sum(
        1 for feat in report.blueprint for ctrl in feat.controls if ctrl.verdict == "PASS"
    )
    not_verified_controls = sum(
        1 for feat in report.blueprint for ctrl in feat.controls if ctrl.verdict == "NOT VERIFIED"
    )
    incomplete_scanners = sum(1 for run in report.scanners if run.status != "ok")
    report.summary.passed = passed_controls
    report.summary.not_verified = not_verified_controls + incomplete_scanners
    llm_note = f" ({llm_client.last_error})" if llm_client and llm_client.last_error else ""
    print(f"[secshield] Blueprint mode: {blueprint_mode}{llm_note}", file=sys.stderr)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    markdown = format_markdown_report(report)
    write_job_summary(markdown)
    print(markdown)

    if args.post_github:
        token = os.getenv("GITHUB_TOKEN") or ""
        repo = os.getenv("GITHUB_REPOSITORY") or ""
        if token and repo:
            pr_number = _detect_pr_number()
            if pr_number is not None:
                comment_result = upsert_pr_comment(repo, pr_number, token, markdown)
                print(f"[secshield] PR comment: {comment_result}", file=sys.stderr)
            check_result = create_check_run(repo, commit_sha, token, report, markdown)
            print(f"[secshield] Check run: {check_result}", file=sys.stderr)
        else:
            print("[secshield] Skipping GitHub API reporting: missing GITHUB_TOKEN or GITHUB_REPOSITORY", file=sys.stderr)

    if args.fail_on_high and report.summary.status == "BLOCKED":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
