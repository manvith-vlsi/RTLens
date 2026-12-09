"""Tests for Phase 3A CLI (`python -m rtl_triage`)."""

from __future__ import annotations

from pathlib import Path

from rtl_triage.cli import main

REAL_VCS_DIR = Path(__file__).parent / "fixtures" / "vcs_2025_06"


def test_cli_real_pass_log(capsys) -> None:
    exit_code = main([str(REAL_VCS_DIR / "vcs_2025_06_pass.log")])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Run Status      : PASS" in captured.out
    assert "Synopsys VCS X-2025.06-SP1_Full64" in captured.out
    assert "10 ns" in captured.out
    assert "TEST_EXPLICIT_PASS" in captured.out


def test_cli_real_compile_fail_log(capsys) -> None:
    exit_code = main([str(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log")])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Run Status      : FAIL" in captured.out
    assert "VCS_COMP_ERROR" in captured.out
    assert "testbench.sv:4" in captured.out
    assert "Unknown Suspicious Messages:" in captured.out
    assert "1 error" in captured.out


def test_cli_real_runtime_fail_log(capsys) -> None:
    exit_code = main([str(REAL_VCS_DIR / "vcs_2025_06_runtime_fail.log")])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Run Status      : FAIL" in captured.out
    assert "VCS_RUNTIME_FATAL" in captured.out
    assert "testbench.sv:17" in captured.out
    assert "5 ns" in captured.out
    assert "Limitations & Parser Warnings:" in captured.out


def test_cli_missing_file_returns_exit_code_2(capsys, tmp_path: Path) -> None:
    missing = tmp_path / "missing.log"
    exit_code = main([str(missing)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Error:" in captured.err
    assert "does not exist" in captured.err


def test_cli_directory_path_returns_exit_code_2(capsys, tmp_path: Path) -> None:
    exit_code = main([str(tmp_path)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Error:" in captured.err
    assert "not a regular file" in captured.err


def test_cli_windows_path_with_spaces(capsys, tmp_path: Path) -> None:
    spaced_dir = tmp_path / "sim logs"
    spaced_dir.mkdir()
    log_file = spaced_dir / "my run.log"
    log_file.write_text("TEST_PASSED\n$finish\n", encoding="utf-8")

    exit_code = main([str(log_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Run Status      : PASS" in captured.out


def test_cli_with_html_report_writes_file_and_preserves_exit_code(
    capsys, tmp_path: Path
) -> None:
    report_path = tmp_path / "reports" / "compile_fail.html"
    exit_code = main(
        [
            str(REAL_VCS_DIR / "vcs_2025_06_compile_fail.log"),
            "--html-report",
            str(report_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Run Status      : FAIL" in captured.out
    assert "HTML Report     :" in captured.out
    assert report_path.is_file()
    assert "VCS_COMP_ERROR" in report_path.read_text(encoding="utf-8")


def test_cli_html_report_refusing_input_overwrite_returns_exit_code_2(
    capsys, tmp_path: Path
) -> None:
    log_file = tmp_path / "sim.log"
    log_file.write_text("TEST_PASSED\n$finish\n", encoding="utf-8")

    exit_code = main([str(log_file), "--html-report", str(log_file)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Refusing to overwrite input log" in captured.err

