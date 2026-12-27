from __future__ import annotations

import json

from secshield.ai_engine.llm_client import LLMClient
from secshield.schemas import BlueprintFeature, ControlResult, Finding, ScannerRun, Verdict

DYNAMIC_TOOLS = {"playwright", "zap", "dynamic"}

# Controls that cannot be proven PASS from static analysis alone — require Phase 3 dynamic checks.
RUNTIME_ONLY_KEYWORDS = (
    "role verification",
    "payment amount",
    "quantity and total",
    "total validation",
    "extension and mime",
    "rate limit",
    "csrf",
    "idor",
    "bypass",
    "business logic",
)

# Static control keywords mapped to the scanner that actually verifies them.
STATIC_TOOL_HINTS: dict[str, tuple[str, ...]] = {
    "gitleaks": ("secret", "credential", "api key", "token", "hardcoded"),
    "semgrep": ("sql", "parameterized", "injection", "xss", "route", "input validation", "filename", "path", "eval"),
    "trivy": ("dependency", "dockerfile", "iac", "cve", "container"),
}

_EVAL_SYSTEM_PROMPT = """You are a strict security control auditor for SecShield.
Evaluate each blueprint control using ONLY the provided scanner health and redacted findings.

Return ONLY a JSON object with this exact shape:
{
  "evaluations": [
    {
      "feature": "Exact feature name",
      "control": "Exact control name",
      "verdict": "PASS | FAIL | NOT VERIFIED",
      "evidence_source": "gitleaks | semgrep | trivy | playwright | zap | null",
      "reason": "Brief factual justification referencing tool evidence"
    }
  ]
}

STRICT RULES:
- Never mark PASS without naming a concrete tool whose status is "ok".
- Never mark runtime/business-logic controls (role checks, payment tampering, order totals, upload MIME) PASS from static tools alone — use NOT VERIFIED.
- If a finding relates to the control, mark FAIL.
- When in doubt, use NOT VERIFIED.
"""


def _is_runtime_only_control(control_name: str) -> bool:
    lower = control_name.lower()
    return any(k in lower for k in RUNTIME_ONLY_KEYWORDS)


def _infer_required_tool(control_name: str) -> str | None:
    lower = control_name.lower()
    for tool, keywords in STATIC_TOOL_HINTS.items():
        if any(k in lower for k in keywords):
            return tool
    return None


def _matching_findings(feature: BlueprintFeature, control: ControlResult, findings: list[Finding]) -> list[Finding]:
    """Return findings tied to this feature's files and relevant to the control."""
    feature_files = set(feature.detected_files)
    ctrl_lower = control.name.lower()
    hits: list[Finding] = []
    for f in findings:
        in_feature_file = f.file in feature_files
        cat_lower = f.category.lower()
        title_lower = f.title.lower()

        if any(k in ctrl_lower for k in ("secret", "credential", "api key", "token")):
            if cat_lower == "secrets" and (in_feature_file or feature.feature.lower() in f.file.lower()):
                hits.append(f)
        elif any(k in ctrl_lower for k in ("sql", "parameterized", "quer")):
            if in_feature_file and (cat_lower == "injection" or "sql" in title_lower):
                hits.append(f)
        elif any(k in ctrl_lower for k in ("admin", "role", "route", "auth")):
            if in_feature_file and cat_lower in ("authorization", "authentication", "secrets", "injection"):
                hits.append(f)
        elif any(k in ctrl_lower for k in ("upload", "filename", "path", "extension", "mime")):
            if in_feature_file and cat_lower in ("injection", "sast", "authorization", "file upload"):
                hits.append(f)
        elif any(k in ctrl_lower for k in ("quantity", "total", "payment amount", "price")):
            if in_feature_file and cat_lower in ("business logic", "injection", "authorization"):
                hits.append(f)
        elif in_feature_file and cat_lower in ("injection", "xss", "authorization", "secrets", "business logic", "file upload"):
            hits.append(f)
    return hits


def enforce_evidence_guardrail(
    feature: BlueprintFeature,
    control: ControlResult,
    findings: list[Finding],
    scanner_status: dict[str, str],
) -> ControlResult:
    """Hard Python guardrail enforcing SecShield Rule 2 (zero hallucinated PASS).

    - Matching findings always force FAIL.
    - PASS is allowed ONLY when a relevant scanner ran with status == 'ok'
      AND the control does not require Phase 3 dynamic runtime testing.
    """
    matched = _matching_findings(feature, control, findings)
    if matched:
        primary = matched[0]
        return ControlResult(
            name=control.name,
            verdict="FAIL",
            evidence_source=primary.tool,
            reason=f"Flagged by {primary.id} ({primary.severity}) in {primary.file}",
        )

    if control.verdict == "FAIL":
        # Keep FAIL only if attributed to a tool that actually ran or findings exist.
        src = (control.evidence_source or "").strip().lower()
        if src and scanner_status.get(src) == "ok":
            return control
        return ControlResult(
            name=control.name,
            verdict="NOT VERIFIED",
            evidence_source=None,
            reason="Downgraded: FAIL claim lacked matching finding evidence",
        )

    if control.verdict == "PASS":
        src = (control.evidence_source or "").strip().lower()
        if _is_runtime_only_control(control.name) and src not in DYNAMIC_TOOLS:
            return ControlResult(
                name=control.name,
                verdict="NOT VERIFIED",
                evidence_source=src or None,
                reason="Downgraded: requires dynamic runtime verification (Playwright/ZAP)",
            )
        if not src or scanner_status.get(src) != "ok":
            return ControlResult(
                name=control.name,
                verdict="NOT VERIFIED",
                evidence_source=src or None,
                reason=f"Downgraded: evidence source '{src or 'none'}' did not complete with status ok",
            )
        return control

    return control


def _deterministic_control_verdict(
    feature: BlueprintFeature,
    control: ControlResult,
    findings: list[Finding],
    scanner_status: dict[str, str],
) -> ControlResult:
    matched = _matching_findings(feature, control, findings)
    if matched:
        primary = matched[0]
        return ControlResult(
            name=control.name,
            verdict="FAIL",
            evidence_source=primary.tool,
            reason=f"Flagged by {primary.id} ({primary.severity}) in {primary.file}",
        )

    if _is_runtime_only_control(control.name):
        for dtool in ("dynamic", "playwright", "zap"):
            if scanner_status.get(dtool) == "ok":
                return ControlResult(
                    name=control.name,
                    verdict="PASS",
                    evidence_source=dtool,
                    reason=f"Verified dynamically by {dtool} with no matching issues",
                )
        return ControlResult(
            name=control.name,
            verdict="NOT VERIFIED",
            evidence_source=None,
            reason="Requires dynamic runtime verification (Docker sandbox / ZAP)",
        )

    required_tool = _infer_required_tool(control.name)
    if required_tool and scanner_status.get(required_tool) == "ok":
        return ControlResult(
            name=control.name,
            verdict="PASS",
            evidence_source=required_tool,
            reason=f"No matching issues found by {required_tool} (status: ok)",
        )

    return ControlResult(
        name=control.name,
        verdict="NOT VERIFIED",
        evidence_source=required_tool,
        reason=(
            f"Scanner '{required_tool}' did not complete cleanly"
            if required_tool
            else "Insufficient automated evidence for this control"
        ),
    )


def evaluate_blueprint(
    blueprint: list[BlueprintFeature],
    findings: list[Finding],
    scanner_runs: list[ScannerRun],
    llm_client: LLMClient | None = None,
) -> list[BlueprintFeature]:
    """Evaluate all blueprint controls and enforce strict evidence-backed verdicts."""
    if not blueprint:
        return []

    scanner_status = {r.tool.lower(): r.status for r in scanner_runs}

    # Build deterministic baseline first.
    evaluated: list[BlueprintFeature] = []
    for feat in blueprint:
        baseline_controls = [
            _deterministic_control_verdict(feat, ctrl, findings, scanner_status)
            for ctrl in feat.controls
        ]
        evaluated.append(
            BlueprintFeature(
                feature=feat.feature,
                detected_files=list(feat.detected_files),
                controls=baseline_controls,
            )
        )

    if llm_client is None:
        return [
            BlueprintFeature(
                feature=feat.feature,
                detected_files=feat.detected_files,
                controls=[
                    enforce_evidence_guardrail(feat, c, findings, scanner_status)
                    for c in feat.controls
                ],
            )
            for feat in evaluated
        ]

    payload = {
        "scanners": [r.model_dump() for r in scanner_runs],
        "findings": [
            {
                "id": f.id,
                "tool": f.tool,
                "severity": f.severity,
                "category": f.category,
                "file": f.file,
                "line": f.line,
                "title": f.title,
            }
            for f in findings[:40]
        ],
        "blueprint": [
            {
                "feature": f.feature,
                "detected_files": f.detected_files,
                "controls": [c.name for c in f.controls],
            }
            for f in evaluated
        ],
    }
    response = llm_client.generate_json(_EVAL_SYSTEM_PROMPT, json.dumps(payload))
    if not response or not isinstance(response.get("evaluations"), list):
        return evaluated

    llm_map: dict[tuple[str, str], ControlResult] = {}
    for entry in response["evaluations"]:
        if not isinstance(entry, dict):
            continue
        feat_name = str(entry.get("feature") or "").strip().lower()
        ctrl_name = str(entry.get("control") or "").strip().lower()
        verdict_raw = str(entry.get("verdict") or "NOT VERIFIED").strip().upper()
        verdict: Verdict
        if verdict_raw == "PASS":
            verdict = "PASS"
        elif verdict_raw == "FAIL":
            verdict = "FAIL"
        else:
            verdict = "NOT VERIFIED"
        raw_src = entry.get("evidence_source")
        evidence_source = str(raw_src).strip().lower() if raw_src else None
        reason = str(entry.get("reason") or "").strip()[:200]
        if feat_name and ctrl_name:
            llm_map[(feat_name, ctrl_name)] = ControlResult(
                name=str(entry.get("control") or "").strip(),
                verdict=verdict,
                evidence_source=evidence_source,
                reason=reason,
            )

    final: list[BlueprintFeature] = []
    for feat in evaluated:
        guarded_controls: list[ControlResult] = []
        for base_ctrl in feat.controls:
            candidate = llm_map.get((feat.feature.lower(), base_ctrl.name.lower()), base_ctrl)
            candidate_copy = ControlResult(
                name=base_ctrl.name,
                verdict=candidate.verdict,
                evidence_source=candidate.evidence_source,
                reason=candidate.reason or base_ctrl.reason,
            )
            guarded_controls.append(
                enforce_evidence_guardrail(feat, candidate_copy, findings, scanner_status)
            )
        final.append(
            BlueprintFeature(
                feature=feat.feature,
                detected_files=feat.detected_files,
                controls=guarded_controls,
            )
        )
    return final
