from pathlib import Path
from typing import Any

from secshield.main import main
from secshield.normalizer import build_report
from secshield.reporter import (
    COMMENT_MARKER,
    format_markdown_report,
    upsert_pr_comment,
    write_job_summary,
)
from secshield.schemas import ScannerRun


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeSession:
    def __init__(self, get_resp: _FakeResponse, write_status: int = 200) -> None:
        self.get_resp = get_resp
        self.write_status = write_status
        self.calls: list[tuple[str, str]] = []

    def get(self, url: str, **_kwargs: Any) -> _FakeResponse:
        self.calls.append(("GET", url))
        return self.get_resp

    def post(self, url: str, **_kwargs: Any) -> _FakeResponse:
        self.calls.append(("POST", url))
        return _FakeResponse(self.write_status, {"id": 99})

    def patch(self, url: str, **_kwargs: Any) -> _FakeResponse:
        self.calls.append(("PATCH", url))
        return _FakeResponse(self.write_status, {"id": 42})


def test_format_markdown_truncates_safely() -> None:
    raw_semgrep = [
        {
            "check_id": f"rule-{i}",
            "path": f"src/file_{i}.ts",
            "start": {"line": i + 1},
            "extra": {
                "severity": "WARNING",
                "message": "A" * 160,
                "lines": "B" * 240,
                "metadata": {"category": "SAST"},
            },
        }
        for i in range(60)
    ]
    runs = [ScannerRun(tool="semgrep", status="ok", findings_count=60)]
    report = build_report("run-big", "1234567890abcdef", runs, raw_semgrep=raw_semgrep)
    md = format_markdown_report(report, max_chars=2500)
    assert len(md) <= 2500
    assert COMMENT_MARKER in md
    assert "truncated" in md.lower()


def test_upsert_pr_comment_creates_updates_and_handles_403() -> None:
    create_sess = _FakeSession(_FakeResponse(200, []))
    assert upsert_pr_comment("o/r", 1, "tok", "hello", session=create_sess) == "created"
    assert [m for m, _ in create_sess.calls] == ["GET", "POST"]

    update_sess = _FakeSession(
        _FakeResponse(200, [{"id": 42, "body": f"{COMMENT_MARKER}\nold report"}])
    )
    assert upsert_pr_comment("o/r", 1, "tok", "new", session=update_sess) == "updated"
    assert [m for m, _ in update_sess.calls] == ["GET", "PATCH"]

    forbidden_sess = _FakeSession(_FakeResponse(403, {}))
    assert upsert_pr_comment("o/r", 1, "tok", "new", session=forbidden_sess) == "skipped:forbidden"


def test_write_job_summary(tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    assert write_job_summary("## SecShield", summary_path=str(summary)) is True
    assert "## SecShield" in summary.read_text(encoding="utf-8")


def test_cli_end_to_end_with_fixtures(tmp_path: Path, monkeypatch: Any) -> None:
    summary_file = tmp_path / "job_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    fdir = tmp_path / "fixtures"
    fdir.mkdir()
    secret = "".join(["ghp_", "1234567890", "abcdefghijklmnopqrstuvwxyz"])
    (fdir / "gitleaks.json").write_text(
        f'[{{"File":".env","StartLine":1,"RuleID":"gh-token","Description":"GitHub Token","Secret":"{secret}","Match":"TOKEN={secret}"}}]',
        encoding="utf-8",
    )
    (fdir / "semgrep.json").write_text('{"results": []}', encoding="utf-8")
    (fdir / "trivy.json").write_text('{"Results": []}', encoding="utf-8")

    out = tmp_path / "out.json"
    code = main(
        [
            "--target",
            str(tmp_path),
            "--fixtures-dir",
            str(fdir),
            "--output",
            str(out),
            "--run-id",
            "fixture-run",
            "--commit-sha",
            "abc123",
            "--no-ai",
            "--fail-on-high",
        ]
    )
    assert code == 1
    body = out.read_text(encoding="utf-8")
    assert secret not in body
    assert "SECSHIELD-001" in body
    assert secret not in summary_file.read_text(encoding="utf-8")
    assert "SECSHIELD-001" in summary_file.read_text(encoding="utf-8")
