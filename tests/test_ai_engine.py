from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secshield.ai_engine.blueprint import (
    build_blueprint,
    collect_file_tree,
    detect_features_heuristic,
)
from secshield.ai_engine.evaluator import enforce_evidence_guardrail, evaluate_blueprint
from secshield.ai_engine.llm_client import LLMClient, LLMConfig, load_llm_config
from secshield.ai_engine.prompt_generator import populate_remediation_prompts
from secshield.reporter import format_markdown_report
from secshield.schemas import (
    BlueprintFeature,
    ControlResult,
    Finding,
    ScannerRun,
    SecShieldReport,
    Summary,
)


class _FakeLLMResponse:
    def __init__(self, status_code: int, data: dict[str, Any]) -> None:
        self.status_code = status_code
        self._data = data

    def json(self) -> dict[str, Any]:
        return self._data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import requests

            err = requests.HTTPError(f"HTTP {self.status_code}")
            err.response = self  # type: ignore[assignment]
            raise err


class _FakeHTTPSession:
    def __init__(self, response: _FakeLLMResponse) -> None:
        self.response = response
        self.last_url = ""
        self.last_headers: dict[str, str] = {}

    def post(self, url: str, headers: dict[str, str], json: dict[str, Any], timeout: int) -> _FakeLLMResponse:  # noqa: A002
        self.last_url = url
        self.last_headers = dict(headers)
        return self.response


class _StubLLMClient:
    provider_label = "stub:test"

    def __init__(self, payload: dict[str, Any] | None) -> None:
        self.payload = payload

    def generate_json(self, _system: str, _user: str) -> dict[str, Any] | None:
        return self.payload


def test_load_llm_config_prefers_gemini_and_respects_disabled(monkeypatch: Any) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-gem-value")
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-oai-value")
    cfg = load_llm_config()
    assert cfg is not None
    assert cfg.provider == "gemini"
    assert load_llm_config(disabled=True) is None

    monkeypatch.delenv("GEMINI_API_KEY")
    cfg2 = load_llm_config()
    assert cfg2 is not None
    assert cfg2.provider == "openai_compatible"


def test_gemini_client_sends_key_in_header_not_url() -> None:
    secret_val = "".join(["TEST", "_KEY_", "VALUE"])
    cfg = LLMConfig(provider="gemini", api_key=secret_val, model="gemini-2.5-flash")
    resp = _FakeLLMResponse(
        200,
        {"candidates": [{"content": {"parts": [{"text": '```json\n{"ok": true}\n```'}]}}]},
    )
    sess = _FakeHTTPSession(resp)
    client = LLMClient(cfg, session=sess)  # type: ignore[arg-type]

    result = client.generate_json("sys", "user")
    assert result == {"ok": True}
    assert secret_val not in sess.last_url
    assert sess.last_headers["x-goog-api-key"] == secret_val


def test_llm_client_handles_429_without_leaking_key() -> None:
    secret_val = "".join(["SUPER", "_SECRET_", "KEY"])
    cfg = LLMConfig(provider="gemini", api_key=secret_val, model="gemini-2.5-flash")
    sess = _FakeHTTPSession(_FakeLLMResponse(429, {}))
    client = LLMClient(cfg, session=sess)  # type: ignore[arg-type]

    assert client.generate_json("sys", "user") is None
    assert client.last_error == "HTTP 429"
    assert secret_val not in (client.last_error or "")


def test_blueprint_heuristic_and_rejects_hallucinated_files(tmp_path: Path) -> None:
    (tmp_path / "src" / "api" / "admin").mkdir(parents=True)
    (tmp_path / "src" / "api" / "admin" / "users.ts").write_text("export {}", encoding="utf-8")
    (tmp_path / "src" / "payments").mkdir(parents=True)
    (tmp_path / "src" / "payments" / "checkout.ts").write_text("export {}", encoding="utf-8")

    tree = collect_file_tree(tmp_path)
    heuristic = detect_features_heuristic(tree)
    names = {f.feature for f in heuristic}
    assert "Admin Authorization" in names
    assert "Payment" in names

    stub = _StubLLMClient(
        {
            "features": [
                {
                    "feature": "GhostFeature",
                    "detected_files": ["does/not/exist.ts"],
                    "controls": ["Fake control"],
                }
            ]
        }
    )
    features, mode = build_blueprint(tmp_path, llm_client=stub)  # type: ignore[arg-type]
    assert mode == "llm:stub:test"
    assert all(f.feature != "GhostFeature" for f in features)


def test_evaluator_guardrail_downgrades_hallucinated_pass() -> None:
    feat = BlueprintFeature(
        feature="Admin Authorization",
        detected_files=["src/api/admin/users.ts"],
        controls=[
            ControlResult(name="Server-side role verification", verdict="PASS", evidence_source="semgrep"),
            ControlResult(name="No hardcoded auth secrets", verdict="PASS", evidence_source="gitleaks"),
        ],
    )
    scanner_status = {"semgrep": "ok", "gitleaks": "failed"}

    # Runtime-only control cannot PASS from static semgrep alone.
    c1 = enforce_evidence_guardrail(feat, feat.controls[0], [], scanner_status)
    assert c1.verdict == "NOT VERIFIED"
    assert "dynamic" in c1.reason.lower()

    # Static control cannot PASS if gitleaks failed.
    c2 = enforce_evidence_guardrail(feat, feat.controls[1], [], scanner_status)
    assert c2.verdict == "NOT VERIFIED"

    # Finding forces FAIL even if LLM tries to claim PASS.
    finding = Finding(
        id="SECSHIELD-001",
        fingerprint="abc",
        tool="semgrep",
        source_tools=["semgrep"],
        rule_id="admin-missing-auth",
        severity="HIGH",
        category="Authorization",
        title="Missing role check",
        file="src/api/admin/users.ts",
        line=10,
    )
    evaluated = evaluate_blueprint(
        [feat],
        [finding],
        [
            ScannerRun(tool="semgrep", status="ok", findings_count=1),
            ScannerRun(tool="gitleaks", status="ok", findings_count=0),
        ],
        llm_client=_StubLLMClient(  # type: ignore[arg-type]
            {
                "evaluations": [
                    {
                        "feature": "Admin Authorization",
                        "control": "Server-side role verification",
                        "verdict": "PASS",
                        "evidence_source": "semgrep",
                        "reason": "Looks fine",
                    }
                ]
            }
        ),
    )
    assert evaluated[0].controls[0].verdict == "FAIL"
    assert evaluated[0].controls[0].evidence_source == "semgrep"


def test_prompt_generator_template_and_llm_override() -> None:
    f1 = Finding(
        id="SECSHIELD-001",
        fingerprint="fp1",
        tool="semgrep",
        source_tools=["semgrep"],
        rule_id="sqli",
        severity="HIGH",
        category="Injection",
        title="SQL injection",
        file="src/db.py",
        line=12,
        evidence="cursor.execute(f'SELECT * FROM users WHERE id={uid}')",
    )
    populate_remediation_prompts([f1], llm_client=None)
    assert "parameterized" in f1.remediation_prompt.lower()
    assert "SECSHIELD-001" in f1.remediation_prompt

    stub = _StubLLMClient(
        {
            "prompts": [
                {
                    "id": "SECSHIELD-001",
                    "prompt": "Update src/db.py:12 to use bound SQL parameters and add a regression test.",
                }
            ]
        }
    )
    populate_remediation_prompts([f1], llm_client=stub)  # type: ignore[arg-type]
    assert "bound SQL parameters" in f1.remediation_prompt

    # Verify reporter renders both Blueprint table and collapsible AI Fix Prompts.
    report = SecShieldReport(
        run_id="r1",
        commit_sha="1234567890ab",
        summary=Summary(status="BLOCKED", high=1, failed=1),
        scanners=[ScannerRun(tool="semgrep", status="ok", findings_count=1)],
        blueprint=[
            BlueprintFeature(
                feature="Database",
                detected_files=["src/db.py"],
                controls=[
                    ControlResult(
                        name="Parameterized database queries",
                        verdict="FAIL",
                        evidence_source="semgrep",
                        reason="Flagged by SECSHIELD-001",
                    )
                ],
            )
        ],
        findings=[f1],
    )
    md = format_markdown_report(report)
    assert "### Application Security Blueprint" in md
    assert "AI Fix Prompts (Cursor / Claude Code / Copilot)" in md
    assert "bound SQL parameters" in md
    assert json.loads(report.model_dump_json())["blueprint"][0]["feature"] == "Database"
