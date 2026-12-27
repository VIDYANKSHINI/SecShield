<div align="center">

# 🛡️ SecShield

**An AI-Powered, GitHub-Native Security Control Verification Platform for AI-Generated Web Applications**

[![SecShield Security Verification](https://github.com/VIDYANKSHINI/SecShield/actions/workflows/secshield.yml/badge.svg)](https://github.com/VIDYANKSHINI/SecShield/actions/workflows/secshield.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-E92063?logo=pydantic&logoColor=white)
![Docker](https://img.shields.io/badge/Sandbox-Docker-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-24%20passing-2ea44f)

*`Detect → Understand → Scan & Verify → Report → Guide (AI Fix Prompt) → Retest`*

[Why SecShield?](#why-secshield) • [Use on Your Repo](#use-secshield-on-your-own-repo-60-seconds) • [Screenshots](#screenshots) • [Architecture](#architecture) • [CLI Reference](#cli-reference) • [Roadmap](#roadmap)

</div>

---

## Why SecShield?

Today, anyone can build a full website in minutes using AI coding tools (Cursor, Claude Code, GitHub Copilot, Lovable, Bolt). The app **looks great and works when you click around** — but AI often forgets hidden security locks:

- 🔑 **Exposed secrets:** Leaving an API key or `.env` password right inside the code where anyone can steal it.
- 🚪 **Fake admin protection:** Hiding the "Admin" button on the screen, while leaving the backend URL (`/api/admin/users`) open to everyone.
- 💸 **Broken payment/order math:** Allowing someone to order **`-5` items** and get a negative bill (free credit).
- 📎 **Unsafe uploads & scripts:** Accepting dangerous files like `shell.php` or unescaped `<script>` tags (XSS).

**SecShield acts like an automatic security inspector built right into GitHub.** Every time you push code or open a Pull Request, it:
1. **Runs trusted scanners** (`Gitleaks`, `Semgrep`, `Trivy`) + optional **live attack tests** inside a safe, locked-down Docker container.
2. **Checks real security controls** and labels each one honestly as **`PASS`**, **`FAIL`**, or **`NOT VERIFIED`** (never guessing!).
3. **Posts one clean report inside your PR**, blocks risky merges, and gives you a **copy-paste fix prompt** so your AI editor can fix the bug immediately.
4. **Re-checks on your next push** to prove what is **`Fixed`**, **`Still Open`**, or **`New`**.

| Without SecShield (or Raw Scanners) | With SecShield |
| :--- | :--- |
| Confusing, noisy alerts scattered across multiple tools | One clean, ranked report right inside your GitHub Pull Request |
| Printing error snippets can accidentally leak secrets | Masks secrets **before** saving JSON, calling AI, or posting comments |
| A crashed scanner quietly looks like "0 bugs found" | Flags failed/skipped tools clearly and never fakes a `PASS` |
| Static checks miss open `/admin` URLs & negative-price bugs | Attacks your running app safely inside an isolated Docker sandbox |
| You have to figure out how to fix every alert yourself | Gives copy-paste fix prompts built for Cursor, Claude Code & Copilot |
| Every commit restarts from scratch | Tracks **`New` / `Still Open` / `Fixed`** automatically across commits |

> **Simple & Lightweight:** Runs completely inside **GitHub Actions** — no extra dashboard, database, Redis, Celery, or Kubernetes to set up.

---

## Use SecShield on Your Own Repo (60 Seconds)

Built an app with Cursor, Copilot, Lovable, or Bolt and want to check it on GitHub? **You don't need to copy any SecShield code.**

1. In **your project's repository**, create one file: **`.github/workflows/security.yml`**
2. Paste this YAML:

```yaml
name: SecShield Security Check

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  pull-requests: write
  checks: write

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: VIDYANKSHINI/SecShield@main
        with:
          target: .
          fail-on-high: "true"
          # Optional: add a free-tier GEMINI_API_KEY in Repo Settings -> Secrets -> Actions
          # SecShield still works at $0 even without any API key!
          gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
```

3. **Push to GitHub or open a Pull Request.** SecShield automatically installs `Gitleaks`, `Semgrep`, and `Trivy`, runs custom AI-code rules, builds your Security Blueprint, posts **one clean PR comment** with copy-paste fix prompts, and blocks PRs with `CRITICAL`/`HIGH` findings.

> **Have a `docker-compose.yml`?** Add `dynamic: "true"` (and optionally `zap: "true"`) under `with:` to also run live attack probes inside a locked-down container!
> **Want to test locally without GitHub?** See [Quick Start](#quick-start) below.

---

## Screenshots

### 1. Live GitHub Actions Run — Original Screenshot ([Run #52152758431](https://github.com/VIDYANKSHINI/SecShield/actions/runs/52152758431))

![Original GitHub Actions screenshot showing both CI jobs passing and both artifacts uploaded](docs/assets/github-actions-run.png)

### 2. Visual Report Previews *(rendered from verified live CI outputs — GitHub hides Actions Job Summaries from signed-out viewers)*

#### Catching & Blocking Seeded Vulnerabilities (`demo-app/` — [Run #52152758431](https://github.com/VIDYANKSHINI/SecShield/actions/runs/52152758431))

![SecShield BLOCKED report for demo-app showing 6 HIGH findings and 4/4 scanners OK](docs/assets/demo-app-blocked-report.svg)

#### Clean PR Check & Verification Metrics (PR #3 — [Run #52154947733](https://github.com/VIDYANKSHINI/SecShield/actions/runs/52154947733))

![SecShield PASS PR comment showing 3/3 scanners OK and 14816 ms scan time](docs/assets/secshield-pass-report.svg)

---

## Architecture

```mermaid
flowchart TD
    A["GitHub Push / Pull Request"] --> B["GitHub Actions Runner (.github/workflows/secshield.yml)"]
    B --> C["Static Layer: Gitleaks · Semgrep (+ custom rules) · Trivy"]
    B --> D["Optional Docker Sandbox (--dynamic / --zap): Live Attack Probes · OWASP ZAP"]
    C --> E["Normalizer (POSIX paths · Secret Redaction · Dedup · Stable SHA-256 Fingerprint)"]
    D --> E
    E --> F["AI Engine (Blueprint · Python Rule-2 Guardrail · Fix Prompts)"]
    F --> G["Metrics & Retest Delta (Latency · Health Ratio · Fixed / Still Open / New)"]
    G --> H["GitHub Feedback (Single PR Comment · Check Run Gate · Job Summary · JSON Artifact)"]
```

---

## Verified Live Results

SecShield is continuously verified against both **itself** and a deliberately vulnerable Express benchmark app (`demo-app/`) on GitHub Actions:

| CI Job | Target | Verdict | Scanners OK | Key Result |
| :--- | :--- | :---: | :---: | :--- |
| [`Static Security Verification`](https://github.com/VIDYANKSHINI/SecShield/actions/runs/52154947733) | `secshield/` | **PASS** | `3 / 3` | `0` findings · `14,816 ms` total scan time (`gitleaks` 73 ms, `semgrep` 1,978 ms, `trivy` 12,765 ms) |
| [`Demo App Dynamic Sandbox Verification`](https://github.com/VIDYANKSHINI/SecShield/actions/runs/52152758431) | `demo-app/` | **BLOCKED** | `4 / 4` | **6 HIGH** findings, **0 Not Verified** — caught unauthenticated `/admin`, SQLi, negative order total, dangerous `.php` upload, and reflected XSS |

<details>
<summary><b>Sample PR Comment Output (Live from <code>demo-app/</code> Run 52152758431)</b></summary>

```markdown
## SecShield Security Check — **BLOCKED**

| Status | Critical | High | Medium | Low | Not Verified |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **BLOCKED** | 0 | 6 | 0 | 0 | 0 |

### Application Security Blueprint
| Feature | Control | Verdict | Evidence |
| :--- | :--- | :--- | :--- |
| Admin Authorization | Server-side role verification | **FAIL** | `dynamic` |
| Admin Authorization | No unauthenticated /admin routes | **FAIL** | `dynamic` |
| Orders | Server-side quantity and total validation | **FAIL** | `dynamic` |
| File Upload | File extension and MIME allowlist | **FAIL** | `dynamic` |
| File Upload | Safe filename/path handling | **FAIL** | `dynamic` |

### Findings (6)
- SECSHIELD-001 (HIGH · Authorization) — Unauthenticated access to /api/admin/users [dynamic]
- SECSHIELD-002 (HIGH · Authorization) — Missing /admin auth/role middleware [semgrep]
- SECSHIELD-003 (HIGH · Business Logic) — Negative quantity yields negative total [dynamic]
- SECSHIELD-004 (HIGH · Injection) — SQL template-literal interpolation [semgrep]
- SECSHIELD-005 (HIGH · File Upload) — Accepts dangerous .php executable filename [dynamic]
- SECSHIELD-006 (HIGH · XSS) — Reflected <script> rendered unescaped on /profile [dynamic]
```

Each finding includes redacted evidence details and a collapsible copy-paste **AI Fix Prompt** for Cursor, Claude Code, or GitHub Copilot.

</details>

---

## Security & Engineering Guarantees

1. **Zero Hallucinated Verdicts (Rule 2):** Enforced in **Python code** (`evaluator.py`), not just LLM prompts. Any `PASS` claim lacking concrete evidence from a scanner with `status == "ok"` — or any runtime-only control lacking dynamic verification — is automatically downgraded to **`NOT VERIFIED`**. Matching findings always force **`FAIL`**.
2. **Zero Secret Leaks:** Credentials are redacted **before** JSON serialization, LLM API calls, PR comments, and Job Summaries. Gemini API keys are transmitted strictly via the `x-goog-api-key` HTTP header (never in URL query strings) and are never logged.
3. **Hardened Dynamic Sandboxing:** `demo-app/` runs as non-root `USER node` on a loopback-only port (`127.0.0.1:3000`) with `read_only: true`, `/tmp` tmpfs, `0.50` CPU / `256m` RAM / `64` PIDs limits, `cap_drop: [ALL]`, `no-new-privileges:true`, zero host volume mounts, and zero Docker socket access. `sandbox_runner.py` strips host secrets before invoking Docker and always tears down containers in `finally:`.
4. **Path-Traversal Safe Snippet Lookup:** When Semgrep OSS returns `"requires login"`, `normalizer.py` loads the actual source line from disk **only** after verifying `candidate.is_relative_to(target_root)`.
5. **Graceful Degradation:** Missing binaries, timeouts, HTTP `429` rate limits, corrupt baseline files, and forked-PR `403` comment errors are all handled cleanly without crashing the pipeline.
6. **Single Updatable PR Comment:** Re-runs update the existing comment via a hidden HTML marker (`<!-- secshield-report -->`) and cap output at `60,000` characters to stay safely within GitHub's limit.

---

## Repository Layout

```text
SecShield/
├── .github/workflows/secshield.yml   # CI: self-check + demo-app Docker sandbox verification
├── action.yml                        # Reusable Composite GitHub Action for any external repo
├── docs/assets/                      # Visual report previews rendered from live CI runs
├── secshield/
│   ├── main.py                       # CLI orchestration entrypoint
│   ├── __main__.py                   # Enables `python -m secshield`
│   ├── schemas.py                    # Pydantic v2 models (Report, Finding, Metrics, RetestDelta)
│   ├── normalizer.py                 # Path norm, secret redaction, dedup, stable fingerprinting
│   ├── metrics.py                    # Scan latency, control coverage, Fixed/Still Open/New delta
│   ├── reporter.py                   # Markdown formatter, PR comment upsert, Check Run, Job Summary
│   ├── scanners/
│   │   ├── gitleaks_runner.py        # Secrets & .env leaks (with default VCS/cache allowlist)
│   │   ├── semgrep_runner.py         # SAST + custom YAML rules
│   │   ├── trivy_runner.py           # Dependency CVEs & IaC misconfigurations
│   │   └── sandbox_runner.py         # Hardened Docker Compose probes + optional OWASP ZAP
│   └── ai_engine/
│       ├── llm_client.py             # Provider-agnostic JSON client (Gemini / OpenAI-compatible)
│       ├── blueprint.py              # Bounded file-tree & redacted-diff feature detector
│       ├── evaluator.py              # Evidence-backed control evaluator + Rule 2 guardrail
│       └── prompt_generator.py       # Copy-paste remediation prompts + category templates
├── rules/
│   └── ai_web_security.yml           # Custom Semgrep rules targeting AI-coded flaws
├── demo-app/                         # Deliberately vulnerable Express target + hardened Compose
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── package.json
│   └── src/                          # 6 seeded flaws (config, admin, orders, search, upload, server)
├── tests/                            # 24 unit tests (normalizer, reporter, AI, sandbox, metrics)
├── pyproject.toml                    # Pytest configuration
└── requirements.txt                  # Lean deps: pydantic, requests, pytest
```

---

## Quick Start

### 1. Local Setup

```bash
git clone https://github.com/VIDYANKSHINI/SecShield.git
cd SecShield

python -m venv .venv
# Windows CMD:
.venv\Scripts\activate.bat
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1
# Linux / macOS / WSL:
# source .venv/bin/activate

pip install -r requirements.txt
pytest -v
```

### 2. Common Usage Examples

```bash
# Static scan (auto-uses GEMINI_API_KEY / OPENAI_API_KEY if set; free heuristic fallback otherwise)
python -m secshield --target . --rules-dir rules --output secshield-report.json

# Force deterministic offline mode (zero API calls)
python -m secshield --target . --rules-dir rules --no-ai --output secshield-report.json

# Full dynamic sandbox verification against demo-app (+ optional OWASP ZAP baseline)
python -m secshield --target demo-app --rules-dir rules --dynamic --output demo-app-report.json
python -m secshield --target demo-app --rules-dir rules --dynamic --zap --output demo-app-report.json

# Compute Retest Delta (New / Still Open / Fixed) against a previous report
python -m secshield --target demo-app --baseline-report prev-report.json --output demo-app-report.json

# Offline end-to-end run using raw scanner JSON fixtures
python -m secshield --target . --fixtures-dir path/to/fixtures --no-ai --output secshield-report.json
```

---

## CLI Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--target` | `.` | Target repository directory to scan |
| `--output` | `secshield-report.json` | Output path for the unified JSON report |
| `--tmp-dir` | `.secshield-tmp` | Temporary directory for raw scanner JSON outputs |
| `--rules-dir` | `rules` | Directory containing custom Semgrep YAML rules |
| `--semgrep-config` | `[]` | Additional Semgrep config (repeatable, e.g. `p/owasp-top-ten`) |
| `--timeout` | `180` | Per-scanner timeout in seconds |
| `--run-id` | `GITHUB_RUN_ID` / UUID | Custom run identifier |
| `--commit-sha` | `GITHUB_SHA` / `git rev-parse` | Commit SHA stamped into the report |
| `--fixtures-dir` | `None` | Load raw `gitleaks.json`, `semgrep.json`, `trivy.json` instead of running tools |
| `--dynamic` | `false` | Run isolated Docker Compose attack probes when `docker-compose.yml` exists |
| `--zap` | `false` | Run OWASP ZAP baseline scan inside Docker (requires `--dynamic`) |
| `--sandbox-url` | `http://127.0.0.1:3000` | Base URL exposed by the target sandbox container |
| `--no-ai` | `false` | Disable LLM calls and use deterministic blueprint/template fallbacks |
| `--baseline-report` | `None` | Previous unified JSON report used to compute `New` / `Still Open` / `Fixed` delta |
| `--post-github` | `false` | Upsert PR comment and create Check Run using GitHub Actions env vars |
| `--fail-on-high` | `false` | Exit with code `1` when overall status is `BLOCKED` (`CRITICAL` or `HIGH` findings) |

---

## AI Configuration (Optional — Works at $0)

SecShield works **100% free with zero API key** using deterministic blueprint heuristics and category-specific remediation templates. To enable live LLM enrichment, set one of the following via **GitHub → Settings → Secrets and variables → Actions** (never commit keys to Git):

| Environment Variable | Purpose | Default |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | Free-tier Google Gemini API key (sent via `x-goog-api-key` header) | *optional* |
| `SECSHIELD_LLM_API_KEY` / `OPENAI_API_KEY` | Any OpenAI-compatible API key (OpenAI, Groq, OpenRouter) | *optional* |
| `SECSHIELD_LLM_MODEL` | Override model name | `gemini-2.5-flash` / `gpt-4o-mini` |
| `SECSHIELD_LLM_BASE_URL` | Override base URL for OpenAI-compatible providers | `https://api.openai.com/v1` |

> **Forked PR Safety:** When GitHub withholds repository secrets on forked PRs, SecShield automatically falls back to deterministic mode without failing the job.

---

## Testing & Verification

All **24 unit tests** run in under a second with zero external network calls or API charges:

| Test Suite | Coverage |
| :--- | :--- |
| `tests/test_normalizer.py` | Windows/POSIX paths, secret redaction, line-independent fingerprints, deduplication, scanner degradation, Semgrep snippet lookup & traversal guard |
| `tests/test_reporter.py` | 60KB truncation cap, marker-based PR comment `POST`/`PATCH`, `403` fallback, Job Summary output, fixture CLI run |
| `tests/test_ai_engine.py` | Provider priority, header-only key auth, HTTP `429` safety, hallucinated file rejection, `PASS → NOT VERIFIED` guardrail, prompt generation |
| `tests/test_sandbox.py` | Live attack probe detection, graceful skip without Compose, ZAP alert parsing, dynamic evidence flipping runtime controls to `FAIL` |
| `tests/test_metrics.py` | Total scan latency, control coverage, `New / Still Open / Fixed` delta across shifted line numbers, corrupt baseline safety |

In CI, rules are additionally validated with `semgrep --validate --config rules` on every push and pull request.

---

## Roadmap

- [x] **Phase 1 — Core Static Pipeline & GitHub Reporting:** Gitleaks, Semgrep (+ custom rules), Trivy, secret redaction, deduplication, single PR comment, Check Run gate, Job Summary
- [x] **Phase 2 — AI Blueprint & Remediation Engine:** Provider-agnostic LLM client (Gemini / OpenAI-compatible), blueprint analyzer, Python Rule-2 guardrail, copy-paste fix prompts
- [x] **Phase 3 — Sandboxed Dynamic Verification & Demo:** Vulnerable `demo-app/` (6 seeded flaws) in a hardened Docker Compose sandbox with live attack probes & optional OWASP ZAP baseline
- [x] **Phase 4 — Metrics, Retest Delta & Polish:** Verification metrics, fingerprint-based `Fixed / Still Open / New` delta, path-traversal-safe snippet lookup, specialized prompt templates

### Possible Future Enhancements
- Optional SARIF export for native GitHub Code Scanning / Security tab integration
- Automated baseline artifact lookup across consecutive PR commits
- Additional language-specific custom Semgrep rules (Go, Java, PHP)
