# SecShield

An AI-powered, GitHub-native security control verification platform for AI-generated ("vibe-coded") web applications.

SecShield orchestrates industry-standard scanners (`Gitleaks`, `Semgrep`, `Trivy`, and later `OWASP ZAP` + `Playwright`) inside GitHub Actions, normalizes and deduplicates findings into a unified JSON schema with secret redaction, and reports a single clean updatable PR comment, Checks API gate, and Actions Job Summary.

## Phase 1 & Phase 2 Status
- **Unified Schema (`secshield/schemas.py`):** Pydantic v2 models including `ScannerRun` health tracking, stable line-independent `fingerprint`, and `source_tools` attribution.
- **Scanner Runners (`secshield/scanners/`):** Graceful wrappers for `gitleaks` (with default cache/VCS allowlist), `semgrep` (+ custom rules in `rules/ai_web_security.yml`), and `trivy`.
- **Normalizer (`secshield/normalizer.py`):** POSIX path normalization, secret redaction before reporting, deduplication, and strict summary gating (`PASS` only when all scanners run cleanly with zero findings).
- **AI Engine (`secshield/ai_engine/`):**
  - `llm_client.py`: Provider-agnostic JSON-mode client supporting **Gemini** (`GEMINI_API_KEY` sent via `x-goog-api-key` header) and **OpenAI-compatible** APIs (`SECSHIELD_LLM_API_KEY` / `OPENAI_API_KEY`, `SECSHIELD_LLM_BASE_URL`, `SECSHIELD_LLM_MODEL`), with clean fallback on missing keys or HTTP `429`.
  - `blueprint.py`: Detects `Authentication`, `Admin Authorization`, `Database`, `Payment`, `Orders`, and `File Upload` from bounded file trees and redacted git diffs, rejecting hallucinated filenames.
  - `evaluator.py`: Hard Python guardrail enforcing Rule 2 — downgrades any unsupported or runtime-only `PASS` claim to **`NOT VERIFIED`**, and forces `FAIL` whenever a matching finding exists.
  - `prompt_generator.py`: Generates copy-pasteable Cursor / Claude Code / Copilot fix prompts with deterministic offline templates.
- **Reporter & CLI (`secshield/reporter.py`, `secshield/main.py`):** Size-capped Markdown PR comments updated in-place via HTML marker, Blueprint Controls table, collapsible AI fix prompts, graceful `403` fallback to Job Summary, and Checks API status gate.
- **CI Workflow (`.github/workflows/secshield.yml`):** Automated `push` and `pull_request` execution on `ubuntu-latest` with Semgrep rule validation.

## Quick Start

```bash
python -m venv .venv
# Windows CMD:
.venv\Scripts\activate.bat
# Linux / macOS / WSL:
source .venv/bin/activate

pip install -r requirements.txt
pytest -q
```

### Run CLI
```bash
# Automatic: uses GEMINI_API_KEY / OPENAI_API_KEY if set, otherwise free heuristic fallback
python -m secshield --target . --rules-dir rules --output secshield-report.json

# Force offline deterministic mode (zero API calls)
python -m secshield --target . --rules-dir rules --no-ai --output secshield-report.json
```

### Run Dynamic Sandbox Verification (Phase 3)
```bash
# Spins up target/docker-compose.yml with CPU/RAM caps and runs dynamic attack probes
python -m secshield --target demo-app --rules-dir rules --dynamic --output demo-app-report.json

# Include OWASP ZAP baseline scan inside Docker
python -m secshield --target demo-app --rules-dir rules --dynamic --zap --output demo-app-report.json
```

### GitHub Secrets Setup (Optional for Live AI Mode)
Add `GEMINI_API_KEY` (free tier via Google AI Studio) under **Settings → Secrets and variables → Actions**. Never commit API keys to Git. If omitted (e.g., on forked PRs), SecShield gracefully runs in deterministic fallback mode.

### Run Offline With Fixtures
```bash
python -m secshield --target . --fixtures-dir path/to/fixtures --no-ai --output secshield-report.json
```

## Roadmap
- [x] **Phase 1:** Core static pipeline, secret redaction, normalizer, GitHub reporter, tests, and Actions workflow (verified green on GitHub Actions)
- [x] **Phase 2:** AI Application Blueprint analyzer, strict `PASS | FAIL | NOT VERIFIED` evaluator guardrail, and copy-paste remediation prompt generator (merged via PR #1)
- [x] **Phase 3:** Deliberately vulnerable `demo-app/` in an isolated Docker sandbox with dynamic attack probes + optional OWASP ZAP baseline checks
- [ ] **Phase 4:** Automated re-verification metrics and end-to-end PR walkthrough
