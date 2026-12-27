from __future__ import annotations

import json

from secshield.ai_engine.llm_client import LLMClient
from secshield.normalizer import redact_text
from secshield.schemas import Finding

MAX_LLM_PROMPTS = 10

_PROMPT_SYSTEM = """You are a senior AppSec engineer writing concise, copy-pasteable remediation prompts for AI coding editors (Cursor, Claude Code, GitHub Copilot).

Return ONLY a JSON object with this exact shape:
{
  "prompts": [
    {
      "id": "SECSHIELD-001",
      "prompt": "Actionable multi-sentence fix prompt referencing the file, security requirement, non-breaking constraints, and verification test."
    }
  ]
}

Rules:
- Never include raw secrets or placeholder keys that look real.
- Keep each prompt under 120 words, specific, and immediately pasteable into an AI coding editor.
"""


def _template_prompt(finding: Finding) -> str:
    loc = f"{finding.file}:{finding.line}" if finding.line > 0 else finding.file
    cat = finding.category.lower()

    if cat == "secrets":
        requirement = (
            "Remove the hardcoded credential from source code, read it from an environment variable "
            "with a startup validation check, rotate/revoke the exposed key, and add a safe placeholder "
            "to `.env.example` (never `.env`)."
        )
        test_hint = "Verify the app fails gracefully when the env var is missing and Gitleaks reports 0 findings."
    elif cat == "authorization":
        requirement = (
            "Add server-side authentication and role-based authorization middleware before executing "
            "the route handler. Return HTTP 401 for unauthenticated requests and HTTP 403 for non-admin users."
        )
        test_hint = "Add tests confirming unauthenticated and standard-user requests are rejected while admins succeed."
    elif cat == "injection":
        requirement = (
            "Replace dynamic string interpolation or shell execution with parameterized queries or safe "
            "argument arrays, and validate/allowlist untrusted input before use."
        )
        test_hint = "Add a regression test using SQL/command injection payloads confirming they are safely treated as data."
    elif cat == "xss":
        requirement = (
            "Remove raw HTML injection (`innerHTML`/`dangerouslySetInnerHTML`) or sanitize strictly with "
            "a maintained allowlist sanitizer (e.g., DOMPurify) before rendering untrusted content."
        )
        test_hint = "Add a test confirming `<script>` or event-handler payloads render as escaped text."
    elif cat == "dependency":
        requirement = (
            "Upgrade the vulnerable dependency to the fixed version (or a compatible patched release) "
            "and regenerate the lockfile."
        )
        test_hint = "Run the full test suite and re-run Trivy to confirm the CVE is resolved."
    elif cat == "iac":
        requirement = (
            "Harden the flagged configuration to follow least-privilege and secure-by-default container/IaC settings."
        )
        test_hint = "Re-run Trivy config checks and confirm the service still builds and starts cleanly."
    elif cat == "business logic":
        requirement = (
            "Enforce strict server-side validation for positive integers/amounts (reject negative or zero "
            "quantities and client-supplied prices). Recompute totals from authoritative server-side pricing."
        )
        test_hint = "Add tests confirming negative quantity, zero price, and tampered totals return HTTP 400."
    elif cat == "file upload":
        requirement = (
            "Enforce a strict file extension and MIME-type allowlist, reject executable extensions "
            "(`.php`, `.sh`, `.exe`, `.js`), strip directory paths from filenames, and generate safe random storage names."
        )
        test_hint = "Add tests confirming `.php` and `../` path-traversal filenames are rejected while valid images succeed."
    else:
        requirement = "Remediate the reported security weakness following least-privilege and strict server-side validation."
        test_hint = "Add a unit or integration test verifying the unsafe behavior is blocked without breaking existing functionality."

    return (
        f"Fix {finding.id} ({finding.severity} {finding.category}) in `{loc}` ({finding.title}). "
        f"{requirement} "
        f"Preserve existing API contracts and unrelated behavior. {test_hint}"
    )


def populate_remediation_prompts(
    findings: list[Finding],
    llm_client: LLMClient | None = None,
    max_llm_items: int = MAX_LLM_PROMPTS,
) -> list[Finding]:
    """Attach copy-pasteable AI coding editor fix prompts to each finding."""
    if not findings:
        return findings

    # Always initialize with a solid deterministic template fallback.
    for finding in findings:
        finding.remediation_prompt = redact_text(_template_prompt(finding))

    if llm_client is None:
        return findings

    targets = findings[:max_llm_items]
    payload = {
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "category": f.category,
                "rule_id": f.rule_id,
                "file": f.file,
                "line": f.line,
                "title": f.title,
                "evidence": redact_text(f.evidence),
            }
            for f in targets
        ]
    }
    response = llm_client.generate_json(_PROMPT_SYSTEM, json.dumps(payload))
    if not response or not isinstance(response.get("prompts"), list):
        return findings

    by_id = {f.id: f for f in targets}
    for item in response["prompts"]:
        if not isinstance(item, dict):
            continue
        fid = str(item.get("id") or "").strip()
        prompt_text = str(item.get("prompt") or "").strip()
        if fid in by_id and prompt_text:
            by_id[fid].remediation_prompt = redact_text(prompt_text[:1000])

    return findings
