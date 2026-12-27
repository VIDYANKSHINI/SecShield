# SecShield

An AI-powered, GitHub-native security control verification platform for AI-generated ("vibe-coded") web applications.

SecShield orchestrates industry-standard scanners (`Gitleaks`, `Semgrep`, `Trivy`, hardened Docker dynamic probes, and optional `OWASP ZAP`) inside GitHub Actions, evaluates application security controls strictly as **`PASS`**, **`FAIL`**, or **`NOT VERIFIED`**, redacts secrets before reporting, and delivers copy-paste remediation prompts tailored for Cursor, Claude Code, and GitHub Copilot.

```text
Detect → Understand → Scan & Verify → Report → Guide (AI Fix Prompt) → Retest
```

## Architecture

```mermaid
flowchart TD
    A["GitHub Push / Pull Request"] --> B["GitHub Actions Runner (.github/workflows/secshield.yml)"]
    B --> C["Static Layer: Gitleaks, Semgrep (+ custom rules), Trivy"]
    B --> D["Optional Docker Sandbox: Attack Probes + OWASP ZAP"]
    C --> E["Normalizer (POSIX paths, Secret Redaction, Dedup, Stable Fingerprint)"]
    D --> E
    E --> F["AI Engine (Blueprint + Strict Rule 2 Guardrail + Fix Prompts)"]
    F --> G["Metrics & Retest Delta (Fixed / Still Open / New)"]
    G --> H["GitHub Feedback (Single PR Comment, Check Run Gate, Job Summary, Artifact)"]
```

## Verified Live Results (GitHub Actions)
- **Self-Check (`secshield/`):** `PASS` — `gitleaks`, `semgrep` (+ rule validation), and `trivy` all `ok` with zero findings.
- **Benchmark Target (`demo-app/`):** `BLOCKED` (**6 HIGH** findings, **0 Not Verified**) — `semgrep` caught unauthenticated `/admin` + SQLi, while live Docker `dynamic` probes exploited `/api/admin/users`, negative `/api/orders`, dangerous `.php` `/api/upload`, and reflected XSS on `/profile`.

## Key Modules
- `secshield/schemas.py` — Pydantic v2 models (`SecShieldReport`, `Summary`, `Finding`, `BlueprintFeature`, `ControlResult`, `ScannerRun`, `RunMetrics`, `RetestDelta`).
- `secshield/scanners/` — Graceful wrappers for `gitleaks`, `semgrep`, `trivy`, and the isolated Docker `sandbox_runner` (non-root, `read_only`, CPU/RAM/PIDs capped, host secrets stripped).
- `secshield/normalizer.py` — POSIX relative paths, secret redaction before reporting, path-traversal-safe source line lookup (when Semgrep OSS returns `requires login`), line-independent SHA-256 `fingerprint`, and cross-tool deduplication.
- `secshield/ai_engine/` — Provider-agnostic JSON-mode client (**Gemini** via `x-goog-api-key` header + OpenAI-compatible fallback), blueprint detector, Python-enforced **zero-hallucination guardrail** (`PASS` downgraded to `NOT VERIFIED` without verified evidence), and tailored remediation prompt generator (`--no-ai` supported).
- `secshield/metrics.py` — Scan latency, scanner health ratio, control coverage, and fingerprint-based retest delta (`New / Still Open / Fixed`).
- `secshield/reporter.py` & `secshield/main.py` — CLI entrypoint, 60KB-capped Markdown renderer, single updatable PR comment (`<!-- secshield-report -->`) with `403` fallback, Checks API gate, and Job Summary output.
- `rules/ai_web_security.yml` — Custom Semgrep rules targeting AI-coded web flaws.
- `demo-app/` — Deliberately vulnerable Express benchmark app in a hardened Docker Compose sandbox.

## Quick Start

```bash
python -m venv .venv
# Windows CMD:
.venv\Scripts\activate.bat
# Linux / macOS / WSL:
source .venv/bin/activate

pip install -r requirements.txt
pytest -v
```

### CLI Usage

```bash
# Static scan (uses GEMINI_API_KEY / OPENAI_API_KEY if set, otherwise free heuristic fallback)
python -m secshield --target . --rules-dir rules --output secshield-report.json

# Offline deterministic mode (zero API calls)
python -m secshield --target . --rules-dir rules --no-ai --output secshield-report.json

# Dynamic Docker sandbox verification (+ optional OWASP ZAP baseline)
python -m secshield --target demo-app --rules-dir rules --dynamic --output demo-app-report.json
python -m secshield --target demo-app --rules-dir rules --dynamic --zap --output demo-app-report.json

# Retest delta against a previous run (Fixed / Still Open / New)
python -m secshield --target . --baseline-report prev-report.json --output secshield-report.json
```

### GitHub Secrets Setup (Optional for Live AI Mode)
Add `GEMINI_API_KEY` (free tier via Google AI Studio) under **Settings → Secrets and variables → Actions**. Never commit API keys or `.env` files. When omitted (e.g., on forked PRs), SecShield gracefully runs in deterministic fallback mode.

## Security & Design Principles
1. **No Overengineering** — Stateless GitHub Actions CLI; no Redis, Celery, PostgreSQL, Kubernetes, or separate web frontend.
2. **Zero Hallucinated Verdicts** — Python enforces `PASS → NOT VERIFIED` whenever evidence or scanner health (`status == "ok"`) is missing, or when a runtime-only control lacks dynamic testing.
3. **Zero Secret Leaks** — Redaction runs before JSON serialization, LLM requests, PR comments, and Job Summaries; API keys use headers only (never URL query strings).
4. **Safe Sandboxing** — Target containers run non-root with `read_only: true`, CPU/RAM/PIDs limits, `cap_drop: [ALL]`, `no-new-privileges`, loopback-only ports, and stripped host secrets.
5. **Graceful Degradation** — Failed, timed-out, or missing tools are logged cleanly in Scanner Health and force `REVIEW_REQUIRED` (never a false `PASS`).

## Roadmap
- [x] **Phase 1:** Core static pipeline, secret redaction, normalizer, GitHub reporter, tests, and Actions workflow
- [x] **Phase 2:** AI Application Blueprint analyzer, strict `PASS | FAIL | NOT VERIFIED` evaluator guardrail, and copy-paste remediation prompt generator
- [x] **Phase 3:** Deliberately vulnerable `demo-app/` in a hardened Docker sandbox with live dynamic attack probes + optional OWASP ZAP baseline checks
- [x] **Phase 4:** Verification metrics, fingerprint-based retest delta (`Fixed / Still Open / New`), Semgrep snippet lookup, sharp prompt templates, and final portfolio README
