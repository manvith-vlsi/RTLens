"""Tests for deterministic VCS classification rules and false-positive avoidance."""

from __future__ import annotations

from rtl_triage.models import Confidence, FindingCategory, Severity
from rtl_triage.rules import classify_line


def test_vcs_comp_error_match() -> None:
    findings, unknown = classify_line("Error-[SE] Syntax error", "test.log", 5)
    assert unknown is None
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "VCS_COMP_ERROR"
    assert f.category == FindingCategory.COMPILATION
    assert f.severity == Severity.ERROR
    assert f.provisional is False
    assert f.confidence == Confidence.HIGH
    assert f.line_number == 5


def test_vcs_elab_error_does_not_duplicate_comp_error() -> None:
    findings, unknown = classify_line("Error-[UM] Undefined module", "test.log", 7)
    assert unknown is None
    assert len(findings) == 1
    assert findings[0].rule_id == "VCS_ELAB_ERROR"
    assert findings[0].category == FindingCategory.ELABORATION
    assert findings[0].provisional is True


def test_uvm_error_extracts_source_file_and_line() -> None:
    line = "UVM_ERROR tb/axi_scb.sv(212) @ 140ns: uvm_test_top.env.scb [SCB_MISMATCH] Expected 0xDEAD"
    findings, unknown = classify_line(line, "sim.log", 12)
    assert unknown is None
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "UVM_ERROR"
    assert f.category == FindingCategory.UVM
    assert f.severity == Severity.ERROR
    assert f.source_file == "tb/axi_scb.sv"
    assert f.source_line == 212


def test_sva_assertion_failure_extracts_source_location() -> None:
    line = '"rtl/fifo.sv", 42: Assertion tb_top.dut.sva_no_overflow failed at 120ns'
    findings, unknown = classify_line(line, "sim.log", 9)
    assert unknown is None
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "SVA_ASSERT_FAIL"
    assert f.category == FindingCategory.ASSERTION
    assert f.source_file == "rtl/fifo.sv"
    assert f.source_line == 42


def test_benign_informational_lines_not_misclassified() -> None:
    benign_lines = [
        "Note: error_count = 0 at reset",
        "Compiling module error_injector",
        "UVM_ERROR :    0",
        "UVM_FATAL :    0",
        "0 errors, 0 warnings",
    ]
    for idx, line in enumerate(benign_lines, start=1):
        findings, unknown = classify_line(line, "sim.log", idx)
        assert findings == [], f"Unexpected finding on benign line: {line}"
        assert unknown is None, f"Unexpected unknown message on benign line: {line}"


def test_unrecognized_suspicious_line_is_preserved() -> None:
    line = "CUSTOM_TB_CHECK: unexpected protocol failure on bus 0"
    findings, unknown = classify_line(line, "sim.log", 33)
    assert findings == []
    assert unknown is not None
    assert unknown.line_number == 33
    assert unknown.raw_line == line


def test_spi_zero_failed_counter_is_not_unknown_message() -> None:
    line = "UVM_INFO testbench.sv(1072) @ 3405: uvm_test_top.env.scoreboard [SPI_SCOREBOARD] FAILED              = 0"
    findings, unknown = classify_line(line, "spi.log", 709)
    assert findings == []
    assert unknown is None


def test_spi_nonzero_failed_counter_is_not_silently_ignored() -> None:
    line = "UVM_INFO testbench.sv(1072) @ 3405: uvm_test_top.env.scoreboard [SPI_SCOREBOARD] FAILED              = 3"
    findings, unknown = classify_line(line, "spi.log", 709)
    assert findings == []
    assert unknown is not None
    assert unknown.line_number == 709
    assert "FAILED" in unknown.raw_line


def test_spi_scoreboard_pass_marker_is_recognized() -> None:
    line = "UVM_INFO testbench.sv(1105) @ 3405: uvm_test_top.env.scoreboard [SPI_SCOREBOARD] ========== SPI SCOREBOARD PASSED =========="
    findings, unknown = classify_line(line, "spi.log", 712)
    assert unknown is None
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "SPI_SCOREBOARD_PASS"
    assert f.category == FindingCategory.TEST_RESULT
    assert f.severity == Severity.INFO
    assert f.confidence == Confidence.MEDIUM
    assert f.provisional is False
