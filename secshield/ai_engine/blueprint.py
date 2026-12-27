from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from secshield.ai_engine.llm_client import LLMClient
from secshield.normalizer import normalize_path, redact_text
from secshield.schemas import BlueprintFeature, ControlResult

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".secshield-tmp",
    ".next",
    "dist",
    "build",
}

MAX_TREE_FILES = 200
MAX_DIFF_CHARS = 6000

# Heuristic feature definitions aligned with SecShield spec Module 4.
FEATURE_RULES: dict[str, tuple[tuple[str, ...], list[str]]] = {
    "Authentication": (
        ("auth", "login", "signup", "register", "session", "jwt", "oauth", "password"),
        ["No hardcoded auth secrets", "Input validation on auth endpoints"],
    ),
    "Admin Authorization": (
        ("admin", "rbac", "roles", "permission", "acl", "moderator"),
        ["Server-side role verification", "No unauthenticated /admin routes"],
    ),
    "Database": (
        ("db", "database", "sql", "prisma", "sequelize", "mongoose", "models", "schema", "query"),
        ["Parameterized database queries", "No exposed DB credentials"],
    ),
    "Payment": (
        ("payment", "stripe", "checkout", "billing", "invoice", "refund", "webhook"),
        ["No hardcoded payment API keys", "Server-side payment amount verification"],
    ),
    "Orders": (
        ("order", "cart", "coupon", "discount", "inventory", "price"),
        ["Server-side quantity and total validation"],
    ),
    "File Upload": (
        ("upload", "multer", "file_upload", "storage", "media", "attachment"),
        ["File extension and MIME allowlist", "Safe filename/path handling"],
    ),
}

_BLUEPRINT_SYSTEM_PROMPT = """You are a senior application security engineer building an Application Security Blueprint.
Analyze the provided repository file tree and redacted git diff to identify security-sensitive features.

Return ONLY a JSON object with this exact shape:
{
  "features": [
    {
      "feature": "Authentication | Admin Authorization | Database | Payment | Orders | File Upload",
      "detected_files": ["exact/path/from/file_tree"],
      "controls": ["Short concrete security control name"]
    }
  ]
}

Rules:
- Only include files that actually appear in the provided file tree.
- Do not invent features with zero supporting files.
- Keep control names concise (3-7 words).
"""


def collect_file_tree(target_dir: Path, max_files: int = MAX_TREE_FILES) -> list[str]:
    """Collect a sorted, bounded list of POSIX repo-relative file paths."""
    files: list[str] = []
    for root, dirs, filenames in os.walk(target_dir):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        for name in sorted(filenames):
            full = Path(root) / name
            rel = normalize_path(str(full), target_dir)
            if rel:
                files.append(rel)
            if len(files) >= max_files:
                return files
    return files


def collect_git_diff(target_dir: Path, max_chars: int = MAX_DIFF_CHARS) -> str:
    """Collect a bounded, secret-redacted git diff for context (best effort)."""
    base_ref = os.getenv("GITHUB_BASE_REF", "").strip()
    diff_targets: list[list[str]] = []
    if base_ref:
        diff_targets.append(["git", "-C", str(target_dir), "diff", "--no-color", f"origin/{base_ref}...HEAD"])
    diff_targets.append(["git", "-C", str(target_dir), "diff", "--no-color", "HEAD~1", "HEAD"])
    diff_targets.append(["git", "-C", str(target_dir), "diff", "--no-color"])

    for cmd in diff_targets:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        if proc.returncode == 0 and proc.stdout.strip():
            # Always redact potential secrets BEFORE sending diffs to any LLM.
            redacted = redact_text(proc.stdout.strip())
            if len(redacted) <= max_chars:
                return redacted
            return redacted[:max_chars] + "\n... [diff truncated]"
    return ""


def detect_features_heuristic(file_tree: list[str], diff_text: str = "") -> list[BlueprintFeature]:
    """Deterministic feature detection that works offline with zero API calls."""
    detected: list[BlueprintFeature] = []
    diff_lower = diff_text.lower()

    for feature_name, (keywords, control_names) in FEATURE_RULES.items():
        token_re = re.compile(r"(?:^|[/_.\-])(?:" + "|".join(re.escape(k) for k in keywords) + r")(?:$|[/_.\-s])")
        matching_files = [p for p in file_tree if token_re.search(p.lower())]
        # Also detect newly added feature references inside the diff if tied to real paths.
        if not matching_files and diff_lower:
            for path in file_tree:
                if path.lower() in diff_lower and any(k in path.lower() for k in keywords):
                    matching_files.append(path)

        if not matching_files:
            continue

        controls = [
            ControlResult(name=cname, verdict="NOT VERIFIED", reason="Pending evidence evaluation")
            for cname in control_names
        ]
        detected.append(
            BlueprintFeature(
                feature=feature_name,
                detected_files=sorted(set(matching_files))[:15],
                controls=controls,
            )
        )
    return detected


def build_blueprint(
    target_dir: Path,
    llm_client: LLMClient | None = None,
) -> tuple[list[BlueprintFeature], str]:
    """Build Application Security Blueprint from file tree + redacted git diff.

    Returns (features, mode_label) where mode_label describes whether LLM or
    heuristic detection produced the blueprint.
    """
    file_tree = collect_file_tree(target_dir)
    diff_text = collect_git_diff(target_dir)
    baseline = detect_features_heuristic(file_tree, diff_text)

    if llm_client is None or not file_tree:
        return baseline, "heuristic"

    user_prompt = (
        f"File tree ({len(file_tree)} files):\n"
        + "\n".join(file_tree)
        + "\n\nRedacted git diff:\n"
        + (diff_text or "(no diff available)")
    )
    response = llm_client.generate_json(_BLUEPRINT_SYSTEM_PROMPT, user_prompt)
    if not response or not isinstance(response.get("features"), list):
        return baseline, "heuristic-fallback"

    valid_files = set(file_tree)
    merged: dict[str, BlueprintFeature] = {f.feature: f for f in baseline}

    for entry in response["features"]:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("feature") or "").strip()
        if not name:
            continue
        raw_files = entry.get("detected_files") or []
        verified_files = sorted(
            {
                normalize_path(str(p))
                for p in raw_files
                if normalize_path(str(p)) in valid_files
            }
        )
        if not verified_files:
            # Reject hallucinated features backed by nonexistent files.
            continue

        raw_controls = entry.get("controls") or []
        controls = [
            ControlResult(
                name=str(c).strip()[:100],
                verdict="NOT VERIFIED",
                reason="Pending evidence evaluation",
            )
            for c in raw_controls
            if str(c).strip()
        ]
        if not controls and name in merged:
            controls = merged[name].controls
        elif not controls:
            controls = [
                ControlResult(
                    name=f"{name} security validation",
                    verdict="NOT VERIFIED",
                    reason="Pending evidence evaluation",
                )
            ]

        if name in merged:
            existing_files = sorted(set(merged[name].detected_files) | set(verified_files))[:15]
            existing_names = {c.name.lower() for c in merged[name].controls}
            for c in controls:
                if c.name.lower() not in existing_names:
                    merged[name].controls.append(c)
                    existing_names.add(c.name.lower())
            merged[name].detected_files = existing_files
        else:
            merged[name] = BlueprintFeature(
                feature=name,
                detected_files=verified_files[:15],
                controls=controls[:6],
            )

    return list(merged.values()), f"llm:{llm_client.provider_label}"
