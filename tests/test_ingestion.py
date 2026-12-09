"""Tests for streaming log ingestion and file/encoding edge cases."""

from __future__ import annotations

from pathlib import Path

import pytest

from rtl_triage.ingestion import IngestionStats, LogIngestionError, stream_log_lines


def test_missing_file_raises_ingestion_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.log"
    with pytest.raises(LogIngestionError, match="does not exist"):
        list(stream_log_lines(missing))


def test_directory_path_raises_ingestion_error(tmp_path: Path) -> None:
    with pytest.raises(LogIngestionError, match="not a regular file"):
        list(stream_log_lines(tmp_path))


def test_empty_file_records_warning_and_zero_lines(tmp_path: Path) -> None:
    empty_log = tmp_path / "empty.log"
    empty_log.write_text("", encoding="utf-8")

    stats = IngestionStats()
    lines = list(stream_log_lines(empty_log, stats=stats))

    assert lines == []
    assert stats.line_count == 0
    assert stats.is_empty is True
    assert any("empty" in w.lower() for w in (stats.warnings or []))


def test_malformed_bytes_are_replaced_with_warning(tmp_path: Path) -> None:
    bad_log = tmp_path / "malformed.log"
    bad_log.write_bytes(b"line one\nbad bytes: \xff\xfe\xfd\nline three\n")

    stats = IngestionStats()
    lines = list(stream_log_lines(bad_log, stats=stats))

    assert len(lines) == 3
    assert lines[0].line_number == 1
    assert lines[0].text == "line one"
    assert "\ufffd" in lines[1].text
    assert stats.had_decoding_replacements is True
    assert any("U+FFFD" in w for w in (stats.warnings or []))


def test_windows_path_with_spaces(tmp_path: Path) -> None:
    spaced_dir = tmp_path / "run logs with spaces"
    spaced_dir.mkdir()
    log_file = spaced_dir / "my test 01.log"
    log_file.write_text("UVM_INFO @ 0: ok\n", encoding="utf-8")

    stats = IngestionStats()
    lines = list(stream_log_lines(log_file, stats=stats))

    assert len(lines) == 1
    assert lines[0].text == "UVM_INFO @ 0: ok"
    assert stats.line_count == 1
