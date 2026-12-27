from __future__ import annotations

from pathlib import Path
from typing import Any

from secshield.ai_engine.blueprint import detect_features_heuristic
from secshield.ai_engine.evaluator import evaluate_blueprint
from secshield.normalizer import build_report, parse_zap
from secshield.scanners.sandbox_runner import run_attack_probes, run_sandbox
from secshield.schemas import BlueprintFeature, ControlResult, ScannerRun


class _FakeProbeResp:
    def __init__(self, status_code: int, text: str = "", data: dict[str, Any] | None = None) -> None:
        self.status_code = status_code
        self.text = text
        self._data = data or {}

    def json(self) -> dict[str, Any]:
        return self._data


class _FakeProbeSession:
    def get(self, url: str, params: dict[str, str] | None = None, timeout: int = 5) -> _FakeProbeResp:
        if url.endswith("/api/admin/users"):
            return _FakeProbeResp(200, '{"users":[{"email":"admin@demo.local"}]}')
        if url.endswith("/profile"):
            name = (params or {}).get("name", "")
            return _FakeProbeResp(200, f"<h1>Profile: {name}</h1>")
        return _FakeProbeResp(404, "")

    def post(self, url: str, json: dict[str, Any] | None = None, timeout: int = 5) -> _FakeProbeResp:  # noqa: A002
        if url.endswith("/api/orders"):
            return _FakeProbeResp(201, "", {"status": "created", "total": -500})
        if url.endswith("/api/upload"):
            return _FakeProbeResp(201, "", {"accepted": True, "stored_as": "/uploads/shell.php"})
        return _FakeProbeResp(404, "")


def test_run_attack_probes_detects_all_seeded_flaws() -> None:
    hits = run_attack_probes("http://127.0.0.1:3000", session=_FakeProbeSession())  # type: ignore[arg-type]
    rule_ids = {h["rule_id"] for h in hits}
    assert rule_ids == {
        "dynamic-admin-unauthenticated",
        "dynamic-reflected-xss",
        "dynamic-negative-order-total",
        "dynamic-insecure-file-upload",
    }


def test_run_sandbox_skips_when_compose_missing(tmp_path: Path) -> None:
    runs, dyn, zap = run_sandbox(tmp_path, tmp_path / "tmp")
    assert len(runs) == 1
    assert runs[0].tool == "dynamic"
    assert runs[0].status == "skipped"
    assert dyn == []
    assert zap == []


def test_parse_zap_normalizes_alerts() -> None:
    raw_alerts = [
        {
            "pluginid": "10021",
            "name": "X-Content-Type-Options Header Missing",
            "riskcode": "1",
            "desc": "<p>Missing nosniff header.</p>",
            "instances": [{"uri": "http://127.0.0.1:3000/"}],
        }
    ]
    findings = parse_zap(raw_alerts)
    assert len(findings) == 1
    assert findings[0].tool == "zap"
    assert findings[0].severity == "LOW"
    assert "<p>" not in findings[0].evidence


def test_dynamic_findings_flip_runtime_controls_to_fail() -> None:
    raw_dynamic = run_attack_probes("http://127.0.0.1:3000", session=_FakeProbeSession())  # type: ignore[arg-type]
    runs = [ScannerRun(tool="dynamic", status="ok", findings_count=len(raw_dynamic))]
    report = build_report("dyn-1", "abc123", runs, raw_dynamic=raw_dynamic)
    assert report.summary.status == "BLOCKED"
    assert report.summary.high == 4

    blueprint = [
        BlueprintFeature(
            feature="Admin Authorization",
            detected_files=["src/routes/admin.js"],
            controls=[ControlResult(name="Server-side role verification", verdict="NOT VERIFIED")],
        ),
        BlueprintFeature(
            feature="Orders",
            detected_files=["src/routes/orders.js"],
            controls=[ControlResult(name="Server-side quantity and total validation", verdict="NOT VERIFIED")],
        ),
        BlueprintFeature(
            feature="File Upload",
            detected_files=["src/routes/upload.js"],
            controls=[ControlResult(name="File extension and MIME allowlist", verdict="NOT VERIFIED")],
        ),
    ]
    evaluated = evaluate_blueprint(blueprint, report.findings, runs)
    for feat in evaluated:
        assert feat.controls[0].verdict == "FAIL"
        assert feat.controls[0].evidence_source == "dynamic"


def test_schemas_py_not_falsely_tagged_as_database() -> None:
    features = detect_features_heuristic(["secshield/schemas.py", "secshield/main.py"])
    assert all(f.feature != "Database" for f in features)
