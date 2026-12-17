"""Tests for Phase 2 deterministic RunStatus classification engine."""

from __future__ import annotations

from pathlib import Path

from rtl_triage.models import (
    Confidence,
    Finding,
    FindingCategory,
    ParsedLog,
    RunMetadata,
    RunStatus,
    Severity,
    UnknownMessage,
)
from rtl_triage.parsers import VcsLogParser
from rtl_triage.status import evaluate_run_status

REAL_VCS_DIR = Path(__file__).parent / "fixtures" / "vcs_2025_06"


def _make_finding(
    rule_id: str,
    category: FindingCategory,
    severity: Severity,
    *,
    provisional: bool = False,
    line_number: int = 10,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        message=f"synthetic {rule_id}",
        raw_line=f"synthetic {rule_id}",
        log_file="unit_test.log",
        line_number=line_number,
        confidence=Confidence.PROVISIONAL if provisional else Confidence.HIGH,
        provisional=provisional,
    )


def _base_parsed(
    *,
    appears_complete: bool | None = True,
    line_count: int = 20,
    completion_markers: list[str] | None = None,
    findings: list[Finding] | None = None,
    unknown_messages: list[UnknownMessage] | None = None,
) -> ParsedLog:
    markers = (
        ["$finish called from file \"tb.sv\", line 10."]
        if completion_markers is None and appears_complete is True
        else (completion_markers or [])
    )
    return ParsedLog(
        metadata=RunMetadata(
            log_file="unit_test.log",
            simulator_name="Synopsys VCS",
            simulator_version="X-2025.06-SP1_Full64",
            appears_complete=appears_complete,
            line_count=line_count,
        ),
        findings=findings or [],
        unknown_messages=unknown_messages or [],
        completion_markers=markers,
    )


# --- Genuine VCS 2025.06 fixture integration tests ---


def test_real_vcs_pass_log_evaluates_to_pass() -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_pass.log")
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.PASS
    assert result.conflicts == []
    assert result.counts_by_severity == {"WARNING": 1, "INFO": 1}


def test_real_vcs_compile_fail_log_evaluates_to_fail() -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log")
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL
    assert "VCS_COMP_ERROR" in result.status_reason
    assert "RUNNER_EXIT_CODE" in result.status_reason


def test_real_vcs_runtime_fail_log_evaluates_to_fail() -> None:
    parsed = VcsLogParser().parse(REAL_VCS_DIR / "vcs_2025_06_runtime_fail.log")
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL
    assert "VCS_RUNTIME_FATAL" in result.status_reason
    assert len(result.limitations) >= 1  # notes $finish does not override failure


# --- Focused unit tests for status-policy rules ---


def test_warning_only_log_does_not_become_fail() -> None:
    parsed = _base_parsed(
        findings=[
            _make_finding("VCS_COMP_WARNING", FindingCategory.COMPILATION, Severity.WARNING)
        ]
    )
    result = evaluate_run_status(parsed)

    assert result.status != RunStatus.FAIL
    assert result.status == RunStatus.INCONCLUSIVE  # no pass marker


def test_test_passed_without_completion_is_incomplete() -> None:
    parsed = _base_parsed(
        appears_complete=False,
        completion_markers=[],
        findings=[
            _make_finding("TEST_EXPLICIT_PASS", FindingCategory.TEST_RESULT, Severity.INFO)
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCOMPLETE
    assert len(result.conflicts) == 1


def test_completed_log_without_pass_marker_is_inconclusive() -> None:
    parsed = _base_parsed(findings=[])
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCONCLUSIVE


def test_done_footer_without_vcs_completion_markers_is_incomplete() -> None:
    # VcsLogParser does not treat 'Done' as a completion marker -> appears_complete=False
    parsed = _base_parsed(appears_complete=False, completion_markers=[])
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCOMPLETE


def test_fatal_followed_by_finish_remains_fail() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("VCS_RUNTIME_FATAL", FindingCategory.RUNTIME, Severity.FATAL),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL


def test_nonzero_runner_exit_code_evaluates_to_fail() -> None:
    parsed = _base_parsed(
        appears_complete=False,
        completion_markers=[],
        findings=[
            _make_finding("RUNNER_EXIT_CODE", FindingCategory.SIMULATOR, Severity.ERROR)
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL
    assert "RUNNER_EXIT_CODE" in result.status_reason


def test_empty_log_with_no_evidence_is_inconclusive() -> None:
    parsed = _base_parsed(appears_complete=None, line_count=0, completion_markers=[])
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCONCLUSIVE


def test_unrecognized_error_like_message_prevents_pass() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("TEST_EXPLICIT_PASS", FindingCategory.TEST_RESULT, Severity.INFO)
        ],
        unknown_messages=[
            UnknownMessage(
                raw_line="CUSTOM_CHECK: unexpected failure",
                log_file="unit_test.log",
                line_number=15,
                reason="Contains failure keyword without matching a known rule.",
            )
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCONCLUSIVE
    assert len(result.conflicts) == 1


def test_conflicting_pass_and_failure_evidence_resolves_to_fail_with_conflict() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("TEST_EXPLICIT_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
            _make_finding("VCS_COMP_ERROR", FindingCategory.COMPILATION, Severity.ERROR),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL
    assert len(result.conflicts) == 1


def test_provisional_error_remains_inconclusive() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("TEST_EXPLICIT_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
            _make_finding("UVM_ERROR", FindingCategory.UVM, Severity.ERROR, provisional=True),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCONCLUSIVE
    assert "provisional" in result.status_reason.lower()


def test_unscoped_verified_error_does_not_blindly_become_fail() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("TEST_EXPLICIT_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
            _make_finding(
                "CUSTOM_TOOL_NOTICE",
                FindingCategory.SIMULATOR,
                Severity.ERROR,
                provisional=False,
            ),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.INCONCLUSIVE
    assert len(result.conflicts) == 1


def test_spi_scoreboard_pass_with_completion_evaluates_to_pass() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("SPI_SCOREBOARD_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.PASS
    assert "SPI_SCOREBOARD_PASS" in result.status_reason


def test_runtime_fatal_overrides_spi_scoreboard_pass() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("SPI_SCOREBOARD_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
            _make_finding("VCS_RUNTIME_FATAL", FindingCategory.RUNTIME, Severity.FATAL),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL
    assert len(result.conflicts) == 1


def test_compile_error_overrides_spi_scoreboard_pass() -> None:
    parsed = _base_parsed(
        appears_complete=True,
        findings=[
            _make_finding("SPI_SCOREBOARD_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
            _make_finding("VCS_COMP_ERROR", FindingCategory.COMPILATION, Severity.ERROR),
        ],
    )
    result = evaluate_run_status(parsed)

    assert result.status == RunStatus.FAIL
    assert len(result.conflicts) == 1


def test_uvm_error_or_fatal_prevents_pass_with_spi_scoreboard_pass() -> None:
    for rule_id, sev in (("UVM_ERROR", Severity.ERROR), ("UVM_FATAL", Severity.FATAL)):
        parsed = _base_parsed(
            appears_complete=True,
            findings=[
                _make_finding("SPI_SCOREBOARD_PASS", FindingCategory.TEST_RESULT, Severity.INFO),
                _make_finding(rule_id, FindingCategory.UVM, sev, provisional=True),
            ],
        )
        result = evaluate_run_status(parsed)
        assert result.status == RunStatus.INCONCLUSIVE
        assert len(result.conflicts) == 1
