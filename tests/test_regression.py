"""Tests for Phase 4 deterministic regression comparison, CLI, and HTML diff."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from rtl_triage.cli import main
from rtl_triage.models import (
    AnalysisResult,
    ComparisonReliability,
    Confidence,
    Finding,
    FindingCategory,
    RunMetadata,
    RunStatus,
    Severity,
    UnknownMessage,
)
from rtl_triage.parsers import VcsLogParser
from rtl_triage.regression import compare_runs
from rtl_triage.report_html import (
    ReportWriteError,
    render_regression_html_report,
    write_regression_html_report,
)
from rtl_triage.status import evaluate_run_status

REAL_VCS_DIR = Path(__file__).parent / "fixtures" / "vcs_2025_06"


def _make_finding(
    rule_id: str,
    severity: Severity,
    *,
    category: FindingCategory = FindingCategory.RUNTIME,
    message: str = "failure msg",
    source_file: str | None = "tb.sv",
    source_line: int | None = 10,
    line_number: int = 20,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        message=message,
        raw_line=message,
        log_file="run.log",
        line_number=line_number,
        confidence=Confidence.HIGH,
        provisional=False,
        source_file=source_file,
        source_line=source_line,
    )


def _make_result(
    log_file: str,
    status: RunStatus,
    findings: list[Finding] | None = None,
    *,
    simulator_version: str | None = "X-2025.06-SP1_Full64",
    test_name: str | None = "smoke_test",
    unknown_messages: list[UnknownMessage] | None = None,
) -> AnalysisResult:
    findings = findings or []
    return AnalysisResult(
        metadata=RunMetadata(
            log_file=log_file,
            simulator_name="Synopsys VCS",
            simulator_version=simulator_version,
            test_name=test_name,
            appears_complete=status in (RunStatus.PASS, RunStatus.FAIL),
            line_count=50,
        ),
        status=status,
        status_reason=f"Status is {status.value}",
        findings=findings,
        unknown_messages=unknown_messages or [],
        counts_by_severity={},
    )


def test_real_fail_to_pass_comparison() -> None:
    parser = VcsLogParser()
    base = evaluate_run_status(parser.parse(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log"))
    curr = evaluate_run_status(parser.parse(REAL_VCS_DIR / "vcs_2025_06_pass.log"))

    comp = compare_runs(base, curr)

    assert comp.status_transition == "FAIL -> PASS"
    assert comp.reliability == ComparisonReliability.PARTIAL  # baseline had "1 error" unknown
    assert len(comp.resolved_failures) == 2  # VCS_COMP_ERROR + RUNNER_EXIT_CODE
    assert comp.unverified_absent_failures == []
    assert comp.new_failures == []
    assert len(comp.persistent_warnings) == 1  # Warning-[LINX_KRNL]
    # Original statuses preserved
    assert base.status == RunStatus.FAIL
    assert curr.status == RunStatus.PASS


def test_real_pass_to_runtime_fail_comparison() -> None:
    parser = VcsLogParser()
    base = evaluate_run_status(parser.parse(REAL_VCS_DIR / "vcs_2025_06_pass.log"))
    curr = evaluate_run_status(parser.parse(REAL_VCS_DIR / "vcs_2025_06_runtime_fail.log"))

    comp = compare_runs(base, curr)

    assert comp.status_transition == "PASS -> FAIL"
    assert len(comp.new_failures) == 1
    assert comp.new_failures[0].rule_id == "VCS_RUNTIME_FATAL"
    assert comp.resolved_failures == []
    assert len(comp.persistent_warnings) == 1


def test_same_file_comparison_reports_persistent_and_warning() -> None:
    parser = VcsLogParser()
    path = REAL_VCS_DIR / "vcs_2025_06_runtime_fail.log"
    base = evaluate_run_status(parser.parse(path))
    curr = evaluate_run_status(parser.parse(path))

    comp = compare_runs(base, curr)

    assert comp.status_transition == "FAIL -> FAIL"
    assert len(comp.persistent_failures) == 1
    assert comp.new_failures == []
    assert comp.resolved_failures == []
    assert any("same log file" in w.lower() for w in comp.comparison_warnings)


def test_repeated_occurrences_are_matched_by_count() -> None:
    f1 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error")
    f2 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error", line_number=25)
    base = _make_result("base.log", RunStatus.FAIL, [f1])
    curr = _make_result("curr.log", RunStatus.FAIL, [f1, f2])

    comp = compare_runs(base, curr)

    assert len(comp.persistent_failures) == 1
    assert len(comp.new_failures) == 1
    assert comp.resolved_failures == []


def test_shifted_source_line_matches_uniquely_in_stage2() -> None:
    bf = _make_finding(
        "VCS_RUNTIME_FATAL",
        Severity.FATAL,
        message="tb: at time 5 ns",
        source_file="tb.sv",
        source_line=17,
    )
    cf = _make_finding(
        "VCS_RUNTIME_FATAL",
        Severity.FATAL,
        message="tb: at time 9 ns",
        source_file="tb.sv",
        source_line=19,
    )
    base = _make_result("base.log", RunStatus.FAIL, [bf])
    curr = _make_result("curr.log", RunStatus.FAIL, [cf])

    comp = compare_runs(base, curr)

    assert len(comp.persistent_failures) == 1
    assert comp.new_failures == []
    assert comp.resolved_failures == []
    assert any("shifted source line" in w.lower() for w in comp.comparison_warnings)


def test_ambiguous_stage2_candidates_are_not_silently_merged() -> None:
    b1 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error", source_line=10)
    b2 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error", source_line=20)
    c1 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error", source_line=10)
    c2 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error", source_line=30)
    c3 = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error", source_line=40)

    # b1<->c1 match in Stage 1; remaining b2 vs (c2, c3) have same weak fp -> ambiguous!
    base = _make_result("base.log", RunStatus.FAIL, [b1, b2])
    curr = _make_result("curr.log", RunStatus.FAIL, [c1, c2, c3])

    comp = compare_runs(base, curr)

    assert len(comp.persistent_failures) == 1
    assert len(comp.ambiguous_matches) == 1
    assert len(comp.resolved_failures) == 1
    assert len(comp.new_failures) == 2
    assert comp.reliability == ComparisonReliability.PARTIAL


def test_incomplete_current_run_never_marks_failures_resolved() -> None:
    bf = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message="Syntax error")
    bw = _make_finding("VCS_COMP_WARNING", Severity.WARNING, message="Kernel warn")
    base = _make_result("base.log", RunStatus.FAIL, [bf, bw])
    curr = _make_result("curr.log", RunStatus.INCOMPLETE, [])

    comp = compare_runs(base, curr)

    assert comp.reliability == ComparisonReliability.UNRELIABLE
    assert comp.resolved_failures == []
    assert len(comp.unverified_absent_failures) == 1
    assert comp.resolved_warnings == []
    assert len(comp.unverified_absent_warnings) == 1


def test_inconclusive_current_run_never_marks_failures_resolved() -> None:
    bf = _make_finding("VCS_RUNTIME_FATAL", Severity.FATAL, message="Fatal")
    base = _make_result("base.log", RunStatus.FAIL, [bf])
    curr = _make_result(
        "curr.log",
        RunStatus.INCONCLUSIVE,
        [],
        unknown_messages=[
            UnknownMessage("unrecognized failure", "curr.log", 10, "Suspicious")
        ],
    )

    comp = compare_runs(base, curr)

    assert comp.reliability == ComparisonReliability.UNRELIABLE
    assert comp.resolved_failures == []
    assert len(comp.unverified_absent_failures) == 1


def test_warning_changes_and_metadata_diffs_tracked() -> None:
    w_old = _make_finding("VCS_COMP_WARNING", Severity.WARNING, message="Old warn", source_line=1)
    w_new = _make_finding("VCS_COMP_WARNING", Severity.WARNING, message="New warn", source_line=2)
    base = _make_result("base.log", RunStatus.PASS, [w_old], test_name="test_a")
    curr = _make_result("curr.log", RunStatus.PASS, [w_new], test_name="test_b")

    comp = compare_runs(base, curr)

    assert len(comp.resolved_warnings) == 1
    assert len(comp.new_warnings) == 1
    assert "test_name" in comp.metadata_diffs
    assert comp.reliability == ComparisonReliability.PARTIAL


def test_regression_html_report_escapes_malicious_strings() -> None:
    xss = '<script>alert(1)</script><img src=x onerror="x">'
    bf = _make_finding("VCS_COMP_ERROR", Severity.ERROR, message=f"Err {xss}", source_file=f"{xss}.sv")
    base = _make_result(f"base_{xss}.log", RunStatus.FAIL, [bf])
    curr = _make_result(f"curr_{xss}.log", RunStatus.PASS, [])

    comp = compare_runs(base, curr)
    html_out = render_regression_html_report(
        comp, generated_at=datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
    )

    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_cli_compare_subcommand_and_html_report(capsys, tmp_path: Path) -> None:
    report_path = tmp_path / "diff.html"
    exit_code = main(
        [
            "compare",
            "--baseline",
            str(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log"),
            "--current",
            str(REAL_VCS_DIR / "vcs_2025_06_pass.log"),
            "--html-report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Status Transition : FAIL -> PASS" in captured.out
    assert "Resolved Failures : 2" in captured.out
    assert report_path.is_file()
    assert "RTLens Regression Comparison Report" in report_path.read_text(encoding="utf-8")


def test_cli_compare_missing_file_returns_exit_code_2(capsys, tmp_path: Path) -> None:
    exit_code = main(
        [
            "compare",
            "--baseline",
            str(tmp_path / "missing.log"),
            "--current",
            str(REAL_VCS_DIR / "vcs_2025_06_pass.log"),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Error:" in captured.err


def test_write_regression_html_report_refuses_to_overwrite_baseline_or_current(
    tmp_path: Path,
) -> None:
    base_log = tmp_path / "base.log"
    curr_log = tmp_path / "curr.log"
    base_orig = "Error-[SE] Syntax error\n"
    curr_orig = "TEST_PASSED\n$finish\n"
    base_log.write_text(base_orig, encoding="utf-8")
    curr_log.write_text(curr_orig, encoding="utf-8")

    parser = VcsLogParser()
    comp = compare_runs(
        evaluate_run_status(parser.parse(base_log)),
        evaluate_run_status(parser.parse(curr_log)),
    )

    with pytest.raises(ReportWriteError, match="Refusing to overwrite input log"):
        write_regression_html_report(
            comp, base_log, baseline_log_path=base_log, current_log_path=curr_log
        )
    with pytest.raises(ReportWriteError, match="Refusing to overwrite input log"):
        write_regression_html_report(
            comp, curr_log, baseline_log_path=base_log, current_log_path=curr_log
        )

    assert base_log.read_text(encoding="utf-8") == base_orig
    assert curr_log.read_text(encoding="utf-8") == curr_orig


def test_write_regression_html_report_rejects_directory_target(tmp_path: Path) -> None:
    parser = VcsLogParser()
    comp = compare_runs(
        evaluate_run_status(parser.parse(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log")),
        evaluate_run_status(parser.parse(REAL_VCS_DIR / "vcs_2025_06_pass.log")),
    )

    with pytest.raises(ReportWriteError, match="is a directory"):
        write_regression_html_report(comp, tmp_path)


def test_cli_compare_refuses_to_overwrite_input_logs(capsys, tmp_path: Path) -> None:
    base_log = tmp_path / "base.log"
    curr_log = tmp_path / "curr.log"
    base_log.write_text("Error-[SE] Syntax error\n", encoding="utf-8")
    curr_log.write_text("TEST_PASSED\n$finish\n", encoding="utf-8")

    exit_base = main(
        [
            "compare",
            "--baseline",
            str(base_log),
            "--current",
            str(curr_log),
            "--html-report",
            str(base_log),
        ]
    )
    err_base = capsys.readouterr().err
    assert exit_base == 2
    assert "Refusing to overwrite input log" in err_base

    exit_curr = main(
        [
            "compare",
            "--baseline",
            str(base_log),
            "--current",
            str(curr_log),
            "--html-report",
            str(curr_log),
        ]
    )
    err_curr = capsys.readouterr().err
    assert exit_curr == 2
    assert "Refusing to overwrite input log" in err_curr


def test_cli_compare_help_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["compare", "--help"])
    captured = capsys.readouterr()

    assert exc_info.value.code == 0
    assert "--baseline" in captured.out
    assert "--current" in captured.out
    assert "--html-report" in captured.out

