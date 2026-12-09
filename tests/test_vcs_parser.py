"""Tests for VcsLogParser using clearly labeled synthetic fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from rtl_triage.models import FindingCategory, Severity
from rtl_triage.parsers import VcsLogParser

SYNTH_DIR = Path(__file__).parent / "fixtures" / "synthetic"


def test_parse_synthetic_passing_log_extracts_evidence_without_declaring_pass() -> None:
    parser = VcsLogParser()
    result = parser.parse(SYNTH_DIR / "synth_vcs_pass.log")

    assert result.metadata.simulator_name == "Synopsys VCS"
    assert result.metadata.simulator_version == "W-2025.06"
    assert result.metadata.test_name == "smoke_base_test"
    assert result.metadata.sim_time == "1250 ns"
    assert result.metadata.appears_complete is True
    assert len(result.completion_markers) >= 1
    assert result.uvm_summary_counts == {
        "UVM_INFO": 3,
        "UVM_WARNING": 0,
        "UVM_ERROR": 0,
        "UVM_FATAL": 0,
    }
    # Explicit pass marker is recorded as INFO evidence; parser does not set RunStatus.PASS.
    assert [f.rule_id for f in result.findings] == ["TEST_EXPLICIT_PASS"]
    assert not hasattr(result, "status")
    assert result.unknown_messages == []


def test_parse_synthetic_compile_error() -> None:
    parser = VcsLogParser()
    result = parser.parse(SYNTH_DIR / "synth_vcs_compile_error.log")

    assert any(
        f.rule_id == "VCS_COMP_ERROR" and f.severity == Severity.ERROR
        for f in result.findings
    )
    assert result.metadata.appears_complete is False


def test_parse_synthetic_elab_error() -> None:
    parser = VcsLogParser()
    result = parser.parse(SYNTH_DIR / "synth_vcs_elab_error.log")

    rule_ids = [f.rule_id for f in result.findings]
    assert "VCS_COMP_WARNING" in rule_ids
    assert "VCS_ELAB_ERROR" in rule_ids
    assert "VCS_COMP_ERROR" not in rule_ids


def test_parse_synthetic_assertion_failure_with_context() -> None:
    parser = VcsLogParser(context_lines=2)
    result = parser.parse(SYNTH_DIR / "synth_vcs_assert_fail.log")

    assert_findings = [
        f for f in result.findings if f.category == FindingCategory.ASSERTION
    ]
    assert len(assert_findings) == 1
    assert assert_findings[0].source_file == "rtl/fifo.sv"
    assert assert_findings[0].source_line == 42
    assert len(assert_findings[0].context_before) == 2
    assert len(assert_findings[0].context_after) == 2


def test_parse_synthetic_uvm_failure_counts_and_findings() -> None:
    parser = VcsLogParser()
    result = parser.parse(SYNTH_DIR / "synth_vcs_uvm_fail.log")

    rule_ids = [f.rule_id for f in result.findings]
    assert "UVM_WARNING" in rule_ids
    assert "UVM_ERROR" in rule_ids
    assert "UVM_FATAL" in rule_ids
    # UVM_FATAL line also mentions "watchdog timeout" at a non-overlapping span
    assert "SIM_TIMEOUT" in rule_ids
    assert result.uvm_summary_counts["UVM_ERROR"] == 1
    assert result.uvm_summary_counts["UVM_FATAL"] == 1


def test_parse_synthetic_truncated_log_marks_incomplete() -> None:
    parser = VcsLogParser()
    result = parser.parse(SYNTH_DIR / "synth_vcs_truncated.log")

    assert result.metadata.appears_complete is False
    assert result.completion_markers == []
    assert result.findings == []


def test_repeated_execution_produces_identical_json() -> None:
    parser = VcsLogParser()
    log_path = SYNTH_DIR / "synth_vcs_uvm_fail.log"

    first = parser.parse(log_path).to_json()
    second = parser.parse(log_path).to_json()

    assert first == second
    parsed_back = json.loads(first)
    assert parsed_back["metadata"]["test_name"] == "axi_burst_test"
