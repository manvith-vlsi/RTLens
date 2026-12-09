"""Tests for standalone HTML report generation and XSS escaping (Phase 3B)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from rtl_triage.models import (
    AnalysisResult,
    Confidence,
    Finding,
    FindingCategory,
    RunMetadata,
    RunStatus,
    Severity,
    UnknownMessage,
)
from rtl_triage.parsers import VcsLogParser
from rtl_triage.report_html import (
    ReportWriteError,
    render_html_report,
    write_html_report,
)
from rtl_triage.status import evaluate_run_status

REAL_VCS_DIR = Path(__file__).parent / "fixtures" / "vcs_2025_06"


def test_html_report_for_real_pass_log() -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_pass.log")
    result = evaluate_run_status(parsed)
    html_out = render_html_report(result)

    assert "<!DOCTYPE html>" in html_out
    assert "status-pass" in html_out
    assert "PASS" in html_out
    assert "Synopsys VCS X-2025.06-SP1_Full64" in html_out
    assert "10 ns" in html_out
    assert "TEST_EXPLICIT_PASS" in html_out
    assert "http://" not in html_out and "https://" not in html_out


def test_html_report_for_real_compile_fail_log() -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log")
    result = evaluate_run_status(parsed)
    html_out = render_html_report(result)

    assert "status-fail" in html_out
    assert "FAIL" in html_out
    assert "VCS_COMP_ERROR" in html_out
    assert "testbench.sv:4" in html_out
    assert "RUNNER_EXIT_CODE" in html_out
    assert "1 error" in html_out


def test_html_report_for_real_runtime_fail_log() -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_runtime_fail.log")
    result = evaluate_run_status(parsed)
    html_out = render_html_report(result)

    assert "status-fail" in html_out
    assert "VCS_RUNTIME_FATAL" in html_out
    assert "testbench.sv:17" in html_out
    assert "5 ns" in html_out


def test_html_report_escapes_adversarial_log_strings() -> None:
    xss_payload = '<script>alert(1)</script><img src=x onerror="alert(\'xss\')"> & "quotes"'
    result = AnalysisResult(
        metadata=RunMetadata(
            log_file=f"logs/{xss_payload}.log",
            simulator_name=None,
            simulator_version=None,
            sim_time=None,
            test_name=None,
            appears_complete=False,
            line_count=5,
        ),
        status=RunStatus.INCONCLUSIVE,
        status_reason=f"Reason with {xss_payload}",
        findings=[
            Finding(
                rule_id="VCS_COMP_ERROR",
                category=FindingCategory.COMPILATION,
                severity=Severity.ERROR,
                message=f"Msg {xss_payload}",
                raw_line=f"Raw {xss_payload}",
                log_file="bad.log",
                line_number=3,
                confidence=Confidence.HIGH,
                provisional=False,
                source_file=f"rtl/{xss_payload}.sv",
                source_line=12,
            )
        ],
        unknown_messages=[
            UnknownMessage(
                raw_line=f"Unknown {xss_payload}",
                log_file="bad.log",
                line_number=4,
                reason="Suspicious",
            )
        ],
        conflicts=[f"Conflict {xss_payload}"],
        limitations=[f"Limitation {xss_payload}"],
    )

    html_out = render_html_report(
        result, generated_at=datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
    )

    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&amp; &quot;quotes&quot;" in html_out
    assert "Not available" in html_out


def test_write_html_report_creates_parent_dirs(tmp_path: Path) -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_pass.log")
    result = evaluate_run_status(parsed)
    out_file = tmp_path / "nested" / "dir" / "report.html"

    written = write_html_report(result, out_file)

    assert written == out_file
    assert out_file.is_file()
    assert "RTLens Simulation Triage Report" in out_file.read_text(encoding="utf-8")


def test_write_html_report_refuses_to_overwrite_input_log(tmp_path: Path) -> None:
    log_file = tmp_path / "sim.log"
    original = "TEST_PASSED\n$finish\n"
    log_file.write_text(original, encoding="utf-8")

    parsed = VcsLogParser().parse(log_file)
    result = evaluate_run_status(parsed)

    with pytest.raises(ReportWriteError, match="Refusing to overwrite input log"):
        write_html_report(result, log_file, source_log_path=log_file)

    assert log_file.read_text(encoding="utf-8") == original


def test_write_html_report_rejects_directory_target(tmp_path: Path) -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_pass.log")
    result = evaluate_run_status(parsed)

    with pytest.raises(ReportWriteError, match="is a directory"):
        write_html_report(result, tmp_path)
