# SecShield

An AI-powered, GitHub-native security control verification platform for AI-generated ("vibe-coded") web applications.

SecShield orchestrates industry-standard scanners (`Gitleaks`, `Semgrep`, `Trivy`, and later `OWASP ZAP` + `Playwright`) inside GitHub Actions, normalizes and deduplicates findings into a unified JSON schema with secret redaction, and reports a single clean updatable PR comment, Checks API gate, and Actions Job Summary.

## Phase 1 Status (Core Static Pipeline)
- **Unified Schema (`secshield/schemas.py`):** Pydantic v2 models including `ScannerRun` health tracking, stable line-independent `fingerprint`, and `source_tools` attribution.
- **Scanner Runners (`secshield/scanners/`):** Graceful wrappers for `gitleaks`, `semgrep` (+ custom rules in `rules/ai_web_security.yml`), and `trivy`.
- **Normalizer (`secshield/normalizer.py`):** POSIX path normalization, secret redaction before reporting, deduplication, and strict summary gating (`PASS` only when all scanners run cleanly with zero findings).
- **Reporter & CLI (`secshield/reporter.py`, `secshield/main.py`):** Size-capped Markdown PR comments updated in-place via HTML marker, graceful `403` fallback to Job Summary, and Checks API status gate.
- **CI Workflow (`.github/workflows/secshield.yml`):** Automated `push` and `pull_request` execution on `ubuntu-latest`.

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
python -m secshield --target . --rules-dir rules --output secshield-report.json
```

### Run Offline With Fixtures
```bash
python -m secshield --target . --fixtures-dir path/to/fixtures --output secshield-report.json
```

## Roadmap
- [x] **Phase 1:** Core static pipeline, secret redaction, normalizer, GitHub reporter, tests, and Actions workflow
- [ ] **Phase 2:** AI Application Blueprint analyzer, strict `PASS | FAIL | NOT VERIFIED` evaluator, and copy-paste remediation prompt generator
- [ ] **Phase 3:** Deliberately vulnerable `demo-app/` in an isolated Docker sandbox with Playwright + OWASP ZAP baseline checks
- [ ] **Phase 4:** Automated re-verification metrics and end-to-end PR walkthrough
