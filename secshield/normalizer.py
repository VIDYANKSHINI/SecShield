from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath

from secshield.schemas import (
    SEVERITY_RANK,
    Finding,
    OverallStatus,
    ScannerRun,
    SecShieldReport,
    Severity,
    Summary,
)

MAX_EVIDENCE_LEN = 240

_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
]

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "WARNING": "MEDIUM",
    "LOW": "LOW",
    "INFO": "LOW",
    "NOTE": "LOW",
}


def normalize_severity(raw: str | None, default: Severity = "MEDIUM") -> Severity:
    """Map scanner-specific severity names into CRITICAL|HIGH|MEDIUM|LOW."""
    if not raw:
        return default
    return _SEVERITY_MAP.get(raw.strip().upper(), default)


def normalize_path(raw_path: str | None, target_dir: Path | None = None) -> str:
    """Convert raw scanner paths into clean POSIX repo-relative paths."""
    if not raw_path:
        return ""
    cleaned = raw_path.strip().replace("\\", "/")
    if target_dir is not None:
        target_str = str(target_dir.resolve()).replace("\\", "/").rstrip("/")
        if cleaned.startswith(target_str + "/"):
            cleaned = cleaned[len(target_str) + 1 :]
        elif cleaned.lower().startswith(target_str.lower() + "/"):
            cleaned = cleaned[len(target_str) + 1 :]
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return str(PurePosixPath(cleaned)) if cleaned else ""


def redact_secret(value: str) -> str:
    """Mask a secret value so raw credentials never enter reports or prompts."""
    s = value.strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}****{s[-4:]}"


def redact_text(text: str) -> str:
    """Scrub known credential patterns from arbitrary snippet/evidence text."""
    result = text
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub(lambda m: redact_secret(m.group(0)), result)
    return result


def truncate_evidence(text: str, limit: int = MAX_EVIDENCE_LEN) -> str:
    """Collapse excessive whitespace, redact secrets, and cap evidence length."""
    compact = " ".join(text.split())
    redacted = redact_text(compact)
    if len(redacted) <= limit:
        return redacted
    return redacted[: limit - 3] + "..."


def make_fingerprint(
    file_path: str,
    category: str,
    rule_id: str,
    material: str,
) -> str:
    """Build a stable SHA-256 fingerprint independent of exact line numbers.

    For secret findings, pass the raw secret into `material` so two distinct
    secrets in the same file remain distinct without storing raw values.
    """
    normalized_material = " ".join(material.split())
    material_hash = hashlib.sha256(normalized_material.encode("utf-8")).hexdigest()[:16]
    payload = f"{file_path}|{category}|{rule_id}|{material_hash}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def parse_gitleaks(raw_items: list[dict], target_dir: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        file_path = normalize_path(item.get("File"), target_dir)
        rule_id = str(item.get("RuleID") or "hardcoded-secret")
        raw_secret = str(item.get("Secret") or item.get("Match") or "")
        match_line = str(item.get("Match") or "")
        evidence = redact_text(match_line.replace(raw_secret, redact_secret(raw_secret))) if raw_secret else redact_text(match_line)
        description = str(item.get("Description") or f"Potential secret detected ({rule_id})")
        line = int(item.get("StartLine") or 0)

        findings.append(
            Finding(
                id="",
                fingerprint=make_fingerprint(file_path, "Secrets", rule_id, raw_secret or description),
                tool="gitleaks",
                source_tools=["gitleaks"],
                rule_id=rule_id,
                severity="CRITICAL",
                category="Secrets",
                title=description,
                file=file_path,
                line=max(line, 0),
                evidence=truncate_evidence(evidence),
                why_it_matters="Exposed credentials allow unauthorized access to external services, APIs, or infrastructure.",
            )
        )
    return findings


def _read_source_line(target_dir: Path | None, file_path: str, line_no: int) -> str:
    """Safely read a single line from target_dir when a scanner omits the snippet."""
    if not target_dir or not file_path or line_no <= 0:
        return ""
    try:
        root = target_dir.resolve()
        candidate = (root / file_path).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
        return lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
    except OSError:
        return ""


def parse_semgrep(raw_items: list[dict], target_dir: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        file_path = normalize_path(item.get("path"), target_dir)
        rule_id = str(item.get("check_id") or "semgrep-rule")
        category = str(metadata.get("category") or "SAST")
        raw_sev = str(extra.get("severity") or "WARNING")
        severity = normalize_severity(raw_sev, default="MEDIUM")
        message = str(extra.get("message") or rule_id)
        snippet = str(extra.get("lines") or "")
        start_info = item.get("start") or {}
        line = int(start_info.get("line") or 0)
        if not snippet.strip() or snippet.strip().lower() == "requires login":
            snippet = _read_source_line(target_dir, file_path, line) or snippet

        findings.append(
            Finding(
                id="",
                fingerprint=make_fingerprint(file_path, category, rule_id, snippet or message),
                tool="semgrep",
                source_tools=["semgrep"],
                rule_id=rule_id,
                severity=severity,
                category=category,
                title=message.splitlines()[0][:160],
                file=file_path,
                line=max(line, 0),
                evidence=truncate_evidence(snippet),
                why_it_matters="Static analysis flagged a code pattern associated with a common web security vulnerability.",
            )
        )
    return findings


def parse_trivy(raw_results: list[dict], target_dir: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for result in raw_results:
        if not isinstance(result, dict):
            continue
        file_path = normalize_path(result.get("Target"), target_dir)

        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            rule_id = str(vuln.get("VulnerabilityID") or "trivy-vuln")
            pkg = str(vuln.get("PkgName") or "dependency")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = str(vuln.get("FixedVersion") or "no fix listed")
            title = str(vuln.get("Title") or f"Vulnerable dependency: {pkg}")
            severity = normalize_severity(vuln.get("Severity"), default="MEDIUM")
            evidence = f"{pkg}=={installed} (fixed: {fixed})"
            findings.append(
                Finding(
                    id="",
                    fingerprint=make_fingerprint(file_path, "Dependency", rule_id, f"{pkg}|{installed}"),
                    tool="trivy",
                    source_tools=["trivy"],
                    rule_id=rule_id,
                    severity=severity,
                    category="Dependency",
                    title=title[:160],
                    file=file_path,
                    line=0,
                    evidence=truncate_evidence(evidence),
                    why_it_matters="Known vulnerable dependencies can be exploited by attackers using public exploits.",
                )
            )

        for misconfig in result.get("Misconfigurations") or []:
            if not isinstance(misconfig, dict):
                continue
            rule_id = str(misconfig.get("ID") or "trivy-misconfig")
            title = str(misconfig.get("Title") or misconfig.get("Message") or rule_id)
            severity = normalize_severity(misconfig.get("Severity"), default="MEDIUM")
            resolution = str(misconfig.get("Resolution") or "")
            cause = misconfig.get("CauseMetadata") or {}
            line = int(cause.get("StartLine") or 0)
            evidence = str(misconfig.get("Message") or resolution)
            findings.append(
                Finding(
                    id="",
                    fingerprint=make_fingerprint(file_path, "IaC", rule_id, title),
                    tool="trivy",
                    source_tools=["trivy"],
                    rule_id=rule_id,
                    severity=severity,
                    category="IaC",
                    title=title[:160],
                    file=file_path,
                    line=max(line, 0),
                    evidence=truncate_evidence(evidence),
                    why_it_matters="Insecure container or infrastructure defaults widen the application's attack surface.",
                )
            )
    return findings


def parse_dynamic(raw_items: list[dict], target_dir: Path | None = None) -> list[Finding]:
    """Normalize runtime attack probe findings into unified Finding objects."""
    findings: list[Finding] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        file_path = normalize_path(item.get("file"), target_dir)
        rule_id = str(item.get("rule_id") or "dynamic-probe")
        category = str(item.get("category") or "Runtime")
        title = str(item.get("title") or rule_id)
        severity = normalize_severity(item.get("severity"), default="HIGH")
        evidence = str(item.get("evidence") or "")
        why = str(item.get("why_it_matters") or "Runtime attack probe verified an exploitable behavior.")
        findings.append(
            Finding(
                id="",
                fingerprint=make_fingerprint(file_path, category, rule_id, title),
                tool="dynamic",
                source_tools=["dynamic"],
                rule_id=rule_id,
                severity=severity,
                category=category,
                title=title[:160],
                file=file_path,
                line=0,
                evidence=truncate_evidence(evidence),
                why_it_matters=why,
            )
        )
    return findings


def parse_zap(raw_alerts: list[dict], target_dir: Path | None = None) -> list[Finding]:
    """Normalize OWASP ZAP baseline alert JSON objects into unified Finding objects."""
    risk_map = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "LOW"}
    findings: list[Finding] = []
    for alert in raw_alerts:
        if not isinstance(alert, dict):
            continue
        rule_id = str(alert.get("pluginid") or alert.get("alertRef") or "zap-alert")
        title = str(alert.get("name") or alert.get("alert") or rule_id)
        risk_code = str(alert.get("riskcode") or "1")
        severity = normalize_severity(risk_map.get(risk_code, "LOW"), default="LOW")
        instances = alert.get("instances") or []
        uri = ""
        if instances and isinstance(instances[0], dict):
            uri = str(instances[0].get("uri") or "")
        desc = str(alert.get("desc") or "")
        clean_desc = re.sub(r"<[^>]+>", "", desc)
        findings.append(
            Finding(
                id="",
                fingerprint=make_fingerprint(uri or "/", "DAST", rule_id, title),
                tool="zap",
                source_tools=["zap"],
                rule_id=rule_id,
                severity=severity,
                category="DAST",
                title=title[:160],
                file=normalize_path(uri, target_dir) or "/",
                line=0,
                evidence=truncate_evidence(clean_desc or uri),
                why_it_matters="Dynamic baseline scanning identified a runtime web security weakness.",
            )
        )
    return findings


def deduplicate_findings(items: list[Finding]) -> list[Finding]:
    """Deduplicate overlapping alerts while merging source tool attribution.

    Matches either by exact stable fingerprint or by (file, category, line)
    when line > 0 so overlapping scanners collapse into a single finding.
    """
    by_fingerprint: dict[str, Finding] = {}
    by_location: dict[tuple[str, str, int], str] = {}

    for item in items:
        loc_key = (item.file, item.category, item.line) if item.line > 0 else None
        existing_fp: str | None = None
        if item.fingerprint in by_fingerprint:
            existing_fp = item.fingerprint
        elif loc_key and loc_key in by_location:
            existing_fp = by_location[loc_key]

        if existing_fp is None:
            copy = item.model_copy(deep=True)
            by_fingerprint[copy.fingerprint] = copy
            if loc_key:
                by_location[loc_key] = copy.fingerprint
            continue

        existing = by_fingerprint[existing_fp]
        for tool in item.source_tools:
            if tool not in existing.source_tools:
                existing.source_tools.append(tool)
        if SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]:
            existing.severity = item.severity
            existing.tool = item.tool
            existing.title = item.title
        if not existing.evidence and item.evidence:
            existing.evidence = item.evidence

    return list(by_fingerprint.values())


def build_report(
    run_id: str,
    commit_sha: str,
    scanner_runs: list[ScannerRun],
    raw_gitleaks: list[dict] | None = None,
    raw_semgrep: list[dict] | None = None,
    raw_trivy: list[dict] | None = None,
    raw_dynamic: list[dict] | None = None,
    raw_zap: list[dict] | None = None,
    target_dir: Path | None = None,
) -> SecShieldReport:
    """Normalize, redact, deduplicate, and assemble a validated SecShieldReport."""
    parsed: list[Finding] = []
    if raw_gitleaks:
        parsed.extend(parse_gitleaks(raw_gitleaks, target_dir))
    if raw_semgrep:
        parsed.extend(parse_semgrep(raw_semgrep, target_dir))
    if raw_trivy:
        parsed.extend(parse_trivy(raw_trivy, target_dir))
    if raw_dynamic:
        parsed.extend(parse_dynamic(raw_dynamic, target_dir))
    if raw_zap:
        parsed.extend(parse_zap(raw_zap, target_dir))

    deduped = deduplicate_findings(parsed)
    deduped.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))

    for idx, finding in enumerate(deduped, start=1):
        finding.id = f"SECSHIELD-{idx:03d}"

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in deduped:
        counts[finding.severity] += 1

    any_scanner_incomplete = any(run.status != "ok" for run in scanner_runs)
    status: OverallStatus
    if counts["CRITICAL"] > 0 or counts["HIGH"] > 0:
        status = "BLOCKED"
    elif counts["MEDIUM"] > 0 or counts["LOW"] > 0 or any_scanner_incomplete:
        status = "REVIEW_REQUIRED"
    else:
        status = "PASS"

    summary = Summary(
        status=status,
        failed=len(deduped),
        not_verified=sum(1 for run in scanner_runs if run.status != "ok"),
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
    )

    return SecShieldReport(
        run_id=run_id,
        commit_sha=commit_sha,
        summary=summary,
        scanners=scanner_runs,
        findings=deduped,
    )
