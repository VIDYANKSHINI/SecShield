from __future__ import annotations

import os
from pathlib import Path

import requests

from secshield.schemas import SecShieldReport

COMMENT_MARKER = "<!-- secshield-report -->"
MAX_PR_COMMENT_CHARS = 60_000  # Keep safely under GitHub's 65,536-char limit.


def _status_badge(status: str) -> str:
    return {
        "PASS": "PASS",
        "REVIEW_REQUIRED": "REVIEW REQUIRED",
        "BLOCKED": "BLOCKED",
    }.get(status, status)


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def format_markdown_report(
    report: SecShieldReport,
    max_chars: int = MAX_PR_COMMENT_CHARS,
) -> str:
    """Render a clean, size-capped Markdown report for PR comments & job summaries."""
    s = report.summary
    lines: list[str] = [
        COMMENT_MARKER,
        f"## SecShield Security Check — **{_status_badge(s.status)}**",
        "",
        f"Commit: `{report.commit_sha[:12]}` | Run: `{report.run_id}`",
        "",
        "### Summary",
        "| Status | Critical | High | Medium | Low | Not Verified |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
        f"| **{s.status}** | {s.critical} | {s.high} | {s.medium} | {s.low} | {s.not_verified} |",
        "",
    ]

    if report.scanners:
        lines.extend(
            [
                "### Scanner Health",
                "| Scanner | Status | Findings | Duration | Notes |",
                "| :--- | :--- | ---: | ---: | :--- |",
            ]
        )
        for run in report.scanners:
            note = _escape_cell(run.error or "-")[:120]
            lines.append(
                f"| `{run.tool}` | `{run.status}` | {run.findings_count} | {run.duration_ms} ms | {note} |"
            )
        lines.append("")

    if report.metrics:
        m = report.metrics
        lines.extend(
            [
                "### Verification Metrics",
                "| Total Scan Time | Scanners OK | Controls Verified (PASS / FAIL / NOT VERIFIED) |",
                "| ---: | :---: | :---: |",
                (
                    f"| {m.total_duration_ms} ms | {m.scanners_ok} / {m.scanners_total} | "
                    f"{m.controls_passed} / {m.controls_failed} / {m.controls_not_verified} |"
                ),
                "",
            ]
        )
        if m.delta:
            d = m.delta
            lines.extend(
                [
                    f"### Retest Delta (vs `{d.baseline_commit_sha[:12]}`)",
                    "| New | Still Open | Fixed |",
                    "| ---: | ---: | ---: |",
                    f"| {d.new_count} | {d.still_open_count} | {d.fixed_count} |",
                    "",
                ]
            )

    if report.blueprint:
        lines.extend(
            [
                "### Application Security Blueprint",
                "| Feature | Control | Verdict | Evidence | Notes |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for feat in report.blueprint:
            for ctrl in feat.controls:
                src = f"`{ctrl.evidence_source}`" if ctrl.evidence_source else "-"
                reason = _escape_cell(ctrl.reason or "-")[:100]
                lines.append(
                    f"| {_escape_cell(feat.feature)} | {_escape_cell(ctrl.name)} | **{ctrl.verdict}** | {src} | {reason} |"
                )
        lines.append("")

    if not report.findings:
        if any(run.status != "ok" for run in report.scanners):
            lines.append(
                "> No findings were reported, but one or more scanners did not complete cleanly. "
                "Controls covered by those scanners are **NOT VERIFIED**."
            )
        else:
            lines.append("> All executed static scanners completed with zero findings.")
    else:
        lines.extend(
            [
                f"### Findings ({len(report.findings)})",
                "| ID | Severity | Category | Tool | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            loc = f"`{f.file}:{f.line}`" if f.line > 0 else f"`{f.file}`"
            tools = ", ".join(f.source_tools) if f.source_tools else f.tool
            lines.append(
                f"| `{f.id}` | **{f.severity}** | {_escape_cell(f.category)} | `{tools}` | {loc} | {_escape_cell(f.title)[:100]} |"
            )

        lines.extend(["", "<details>", "<summary>Evidence Details (Redacted)</summary>", ""])
        for f in report.findings:
            loc = f"{f.file}:{f.line}" if f.line > 0 else f.file
            lines.append(f"**{f.id}** ({f.severity}) — `{loc}` (`{f.rule_id}`)")
            if f.evidence:
                lines.append(f"- Evidence: `{f.evidence}`")
            if f.why_it_matters:
                lines.append(f"- Impact: {f.why_it_matters}")
            lines.append("")
        lines.append("</details>")

        prompt_findings = [f for f in report.findings if f.remediation_prompt]
        if prompt_findings:
            lines.extend(["", "<details>", "<summary>AI Fix Prompts (Cursor / Claude Code / Copilot)</summary>", ""])
            for f in prompt_findings:
                lines.append(f"**{f.id} — {_escape_cell(f.title)}**")
                lines.append("```text")
                lines.append(f.remediation_prompt)
                lines.append("```")
                lines.append("")
            lines.append("</details>")

    body = "\n".join(lines).strip() + "\n"
    if len(body) <= max_chars:
        return body

    notice = (
        "\n\n---\n"
        "> Report truncated to fit GitHub PR comment size limits. "
        "See the full `secshield-report.json` artifact or Actions Job Summary.\n"
    )
    return body[: max_chars - len(notice)].rstrip() + notice


def write_job_summary(markdown: str, summary_path: str | None = None) -> bool:
    """Append Markdown report to GITHUB_STEP_SUMMARY when running in GitHub Actions."""
    path_str = summary_path if summary_path is not None else os.getenv("GITHUB_STEP_SUMMARY")
    if not path_str:
        return False
    try:
        with Path(path_str).open("a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")
        return True
    except OSError:
        return False


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def upsert_pr_comment(
    repo: str,
    pr_number: int,
    token: str,
    markdown: str,
    api_base: str = "https://api.github.com",
    session: requests.Session | None = None,
) -> str:
    """Create or update the single SecShield PR comment.

    Returns 'updated', 'created', or 'skipped:<reason>' on permission/API error.
    """
    http = session or requests.Session()
    headers = _github_headers(token)
    list_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments"

    existing_id: int | None = None
    try:
        page = 1
        while page <= 5:
            resp = http.get(
                list_url,
                headers=headers,
                params={"per_page": 100, "page": page},
                timeout=15,
            )
            if resp.status_code == 403:
                return "skipped:forbidden"
            resp.raise_for_status()
            comments = resp.json()
            if not comments:
                break
            for comment in comments:
                if COMMENT_MARKER in str(comment.get("body") or ""):
                    existing_id = int(comment["id"])
                    break
            if existing_id is not None or len(comments) < 100:
                break
            page += 1

        if existing_id is not None:
            patch_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/comments/{existing_id}"
            resp = http.patch(patch_url, headers=headers, json={"body": markdown}, timeout=15)
            if resp.status_code == 403:
                return "skipped:forbidden"
            resp.raise_for_status()
            return "updated"

        resp = http.post(list_url, headers=headers, json={"body": markdown}, timeout=15)
        if resp.status_code == 403:
            return "skipped:forbidden"
        resp.raise_for_status()
        return "created"
    except requests.RequestException as exc:
        return f"skipped:error:{type(exc).__name__}"


def create_check_run(
    repo: str,
    commit_sha: str,
    token: str,
    report: SecShieldReport,
    markdown: str,
    api_base: str = "https://api.github.com",
    session: requests.Session | None = None,
) -> str:
    """Publish a GitHub Checks API status gate for the commit.

    Gracefully returns 'skipped:<reason>' if token lacks checks:write (e.g. forked PRs).
    """
    http = session or requests.Session()
    url = f"{api_base.rstrip('/')}/repos/{repo}/check-runs"
    conclusion = {
        "BLOCKED": "failure",
        "REVIEW_REQUIRED": "neutral",
        "PASS": "success",
    }.get(report.summary.status, "neutral")

    payload = {
        "name": "SecShield Security Verification",
        "head_sha": commit_sha,
        "status": "completed",
        "conclusion": conclusion,
        "output": {
            "title": f"SecShield: {report.summary.status}",
            "summary": (
                f"Critical: {report.summary.critical} | High: {report.summary.high} | "
                f"Medium: {report.summary.medium} | Low: {report.summary.low} | "
                f"Not Verified: {report.summary.not_verified}"
            ),
            "text": markdown[:MAX_PR_COMMENT_CHARS],
        },
    }
    try:
        resp = http.post(url, headers=_github_headers(token), json=payload, timeout=15)
        if resp.status_code == 403:
            return "skipped:forbidden"
        resp.raise_for_status()
        return "created"
    except requests.RequestException as exc:
        return f"skipped:error:{type(exc).__name__}"
