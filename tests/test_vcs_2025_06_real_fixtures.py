"""Regression tests against genuine Synopsys VCS 2025.06 logs from EDA Playground."""

from __future__ import annotations

from pathlib import Path

from rtl_triage.models import Confidence, FindingCategory, RunStatus, Severity
from rtl_triage.parsers import VcsLogParser
from rtl_triage.spi import extract_spi_metrics
from rtl_triage.status import evaluate_run_status

REAL_VCS_DIR = Path(__file__).parent / "fixtures" / "vcs_2025_06"


def test_real_vcs_2025_06_pass_log_validation() -> None:
    parser = VcsLogParser()
    result = parser.parse(REAL_VCS_DIR / "vcs_2025_06_pass.log")

    # 1. Exact version extraction including architecture suffix
    assert result.metadata.simulator_name == "Synopsys VCS"
    assert result.metadata.simulator_version == "X-2025.06-SP1_Full64"
    assert result.metadata.sim_time == "10 ns"
    assert result.metadata.appears_complete is True
    assert result.metadata.line_count == 51

    # 2. LINX_KRNL is a warning, not an error/failure
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) == 1
    assert warnings[0].rule_id == "VCS_COMP_WARNING"
    assert warnings[0].message == "Unsupported Linux kernel"
    assert warnings[0].provisional is False
    assert warnings[0].confidence == Confidence.HIGH

    # 3. TEST_PASSED is captured as INFO evidence without declaring PASS
    pass_markers = [f for f in result.findings if f.rule_id == "TEST_EXPLICIT_PASS"]
    assert len(pass_markers) == 1
    assert pass_markers[0].category == FindingCategory.TEST_RESULT
    assert pass_markers[0].severity == Severity.INFO
    assert not hasattr(result, "status")

    # 4. $finish and VCS Simulation Report markers are captured; Done is not misclassified
    assert any("$finish called from file" in m for m in result.completion_markers)
    assert any("V C S   S i m u l a t i o n   R e p o r t" in m for m in result.completion_markers)

    # 5. No false-positive errors or unknown messages
    assert not any(
        f.severity in (Severity.ERROR, Severity.FATAL) for f in result.findings
    )
    assert result.unknown_messages == []
    assert result.parser_warnings == []


def test_real_vcs_2025_06_compile_fail_log_validation() -> None:
    parser = VcsLogParser()
    result = parser.parse(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log")

    # 1. Metadata & incomplete status (Done footer must NOT mark completion)
    assert result.metadata.simulator_name == "Synopsys VCS"
    assert result.metadata.simulator_version == "X-2025.06-SP1_Full64"
    assert result.metadata.appears_complete is False
    assert result.completion_markers == []
    assert result.metadata.line_count == 41

    # 2. Kernel warning remains a WARNING
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) == 1
    assert warnings[0].rule_id == "VCS_COMP_WARNING"
    assert warnings[0].message == "Unsupported Linux kernel"

    # 3. Syntax error extracted with file, line number, and message
    comp_errors = [f for f in result.findings if f.rule_id == "VCS_COMP_ERROR"]
    assert len(comp_errors) == 1
    err = comp_errors[0]
    assert err.category == FindingCategory.COMPILATION
    assert err.severity == Severity.ERROR
    assert err.line_number == 31
    assert err.source_file == "testbench.sv"
    assert err.source_line == 4
    assert "Syntax error" in err.message
    assert "token is 'logic'" in err.message
    assert err.provisional is False
    assert err.confidence == Confidence.HIGH

    # 4. Runner exit-code line is preserved as RUNNER_EXIT_CODE evidence
    exit_findings = [f for f in result.findings if f.rule_id == "RUNNER_EXIT_CODE"]
    assert len(exit_findings) == 1
    assert exit_findings[0].raw_line == "Exit code expected: 0, received: 255"
    assert exit_findings[0].line_number == 40

    # 5. Non-zero compile error summary ("1 error") remains visible in unknown_messages
    assert [u.raw_line for u in result.unknown_messages] == ["1 error"]


def test_real_vcs_2025_06_runtime_fail_log_validation() -> None:
    parser = VcsLogParser()
    result = parser.parse(REAL_VCS_DIR / "vcs_2025_06_runtime_fail.log")

    # 1. Metadata
    assert result.metadata.simulator_name == "Synopsys VCS"
    assert result.metadata.simulator_version == "X-2025.06-SP1_Full64"
    assert result.metadata.sim_time == "5 ns"
    assert result.metadata.appears_complete is True
    assert result.metadata.line_count == 51

    # 2. Compilation/link messages are not misclassified as failures; LINX_KRNL is WARNING
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) == 1
    assert warnings[0].rule_id == "VCS_COMP_WARNING"

    # 3. Runtime fatal extracted with file, line, and message
    fatals = [f for f in result.findings if f.severity == Severity.FATAL]
    assert len(fatals) == 1
    fatal = fatals[0]
    assert fatal.rule_id == "VCS_RUNTIME_FATAL"
    assert fatal.category == FindingCategory.RUNTIME
    assert fatal.line_number == 45
    assert fatal.source_file == "testbench.sv"
    assert fatal.source_line == 17
    assert "at time 5 ns" in fatal.message
    assert fatal.provisional is False
    assert fatal.confidence == Confidence.HIGH
    assert "RTLens test: intentional runtime failure" in fatal.context_after

    # 4. $finish and report markers are captured, but fatal evidence remains and no PASS status exists
    assert any("$finish called from file" in m for m in result.completion_markers)
    assert any("V C S   S i m u l a t i o n   R e p o r t" in m for m in result.completion_markers)
    assert not hasattr(result, "status")


def test_real_vcs_2025_06_spi_log_validation() -> None:
    spi_log = REAL_VCS_DIR / "spi.log"
    parsed = VcsLogParser().parse(spi_log)
    result = evaluate_run_status(parsed)

    assert parsed.metadata.simulator_name == "Synopsys VCS"
    assert parsed.metadata.simulator_version == "X-2025.06-SP1_Full64"
    assert parsed.metadata.sim_time == "3405 ns"
    assert parsed.metadata.appears_complete is True
    assert parsed.uvm_summary_counts == {
        "UVM_INFO": 333,
        "UVM_WARNING": 0,
        "UVM_ERROR": 0,
        "UVM_FATAL": 0,
    }
    assert parsed.unknown_messages == []

    pass_markers = [f for f in parsed.findings if f.rule_id == "SPI_SCOREBOARD_PASS"]
    assert len(pass_markers) == 1
    assert pass_markers[0].provisional is False
    assert pass_markers[0].confidence == Confidence.MEDIUM

    assert result.status == RunStatus.PASS

    spi_metrics = extract_spi_metrics(spi_log)
    assert spi_metrics is not None
    assert spi_metrics.master_transactions == 20
    assert spi_metrics.slave_transactions == 20
    assert spi_metrics.passed_transactions == 20
    assert spi_metrics.failed_transactions == 0
    assert spi_metrics.unmatched_master == 0
    assert spi_metrics.unmatched_slave == 0
    assert spi_metrics.functional_coverage_pct == 96.92
    assert spi_metrics.scoreboard_passed_banner is True
    assert spi_metrics.warnings == []


