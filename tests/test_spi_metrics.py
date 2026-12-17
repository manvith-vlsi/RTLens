"""Tests for deterministic SPI scoreboard and coverage metrics extraction."""

from __future__ import annotations

from pathlib import Path

from rtl_triage.spi import extract_spi_metrics

REAL_VCS_DIR = Path(__file__).parent / "fixtures" / "vcs_2025_06"


def test_non_spi_log_returns_none() -> None:
    assert extract_spi_metrics(REAL_VCS_DIR / "vcs_2025_06_pass.log") is None


def test_missing_metrics_distinguished_from_zero(tmp_path: Path) -> None:
    log_file = tmp_path / "partial_spi.log"
    log_file.write_text(
        "\n".join(
            [
                "UVM_INFO tb.sv(10) @ 100: uvm_test_top.env.scb [SPI_SCOREBOARD] PASSED = 5",
                "UVM_INFO tb.sv(11) @ 100: uvm_test_top.env.scb [SPI_SCOREBOARD] FAILED = 0",
            ]
        ),
        encoding="utf-8",
    )

    metrics = extract_spi_metrics(log_file)
    assert metrics is not None
    assert metrics.passed_transactions == 5
    assert metrics.failed_transactions == 0
    assert metrics.master_transactions is None
    assert metrics.slave_transactions is None
    assert metrics.unmatched_master is None
    assert metrics.unmatched_slave is None
    assert metrics.functional_coverage_pct is None


def test_conflicting_spi_metrics_marked_unavailable(tmp_path: Path) -> None:
    log_file = tmp_path / "conflict_spi.log"
    log_file.write_text(
        "\n".join(
            [
                "UVM_INFO tb.sv(10) @ 100: uvm_test_top.env.scb [SPI_SCOREBOARD] PASSED = 20",
                "UVM_INFO tb.sv(11) @ 200: uvm_test_top.env.scb [SPI_SCOREBOARD] PASSED = 19",
                "UVM_INFO tb.sv(12) @ 200: uvm_test_top.env.cov [SPI_COVERAGE] SPI Functional Coverage = 105.00%",
            ]
        ),
        encoding="utf-8",
    )

    metrics = extract_spi_metrics(log_file)
    assert metrics is not None
    assert metrics.passed_transactions is None
    assert metrics.functional_coverage_pct is None
    assert len(metrics.warnings) == 2
