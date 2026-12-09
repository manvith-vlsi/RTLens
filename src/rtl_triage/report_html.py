"""Standalone, self-contained HTML report generator for RTLens (Phase 3B)."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from pathlib import Path

from rtl_triage import __version__
from rtl_triage.models import (
    AnalysisResult,
    ComparisonReliability,
    Finding,
    RegressionComparison,
    RunStatus,
)


class ReportWriteError(Exception):
    """Raised when an HTML report cannot be safely written to the target path."""


_STATUS_CLASS_MAP: dict[RunStatus, str] = {
    RunStatus.PASS: "status-pass",
    RunStatus.FAIL: "status-fail",
    RunStatus.INCOMPLETE: "status-incomplete",
    RunStatus.INCONCLUSIVE: "status-inconclusive",
}

_EMBEDDED_CSS = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --pass-bg: #dcfce7;
  --pass-fg: #166534;
  --pass-bd: #86efac;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --fail-bd: #fca5a5;
  --inc-bg: #fef3c7;
  --inc-fg: #92400e;
  --inc-bd: #fcd34d;
  --unk-bg: #e2e8f0;
  --unk-fg: #334155;
  --unk-bd: #94a3b8;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container {
  max-width: 1080px;
  margin: 0 auto;
  display: grid;
  gap: 20px;
}
header, section, footer {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 18px 22px;
}
header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}
h1 { margin: 0; font-size: 1.35rem; }
h2 { margin: 0 0 12px 0; font-size: 1.05rem; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
.subtitle { margin: 4px 0 0 0; color: var(--muted); font-size: 0.9rem; }
.badge {
  display: inline-block;
  padding: 6px 14px;
  border-radius: 999px;
  font-weight: 700;
  font-size: 0.95rem;
  border: 1px solid transparent;
}
.status-pass { background: var(--pass-bg); color: var(--pass-fg); border-color: var(--pass-bd); }
.status-fail { background: var(--fail-bg); color: var(--fail-fg); border-color: var(--fail-bd); }
.status-incomplete { background: var(--inc-bg); color: var(--inc-fg); border-color: var(--inc-bd); }
.status-inconclusive { background: var(--unk-bg); color: var(--unk-fg); border-color: var(--unk-bd); }
.kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.kv-item {
  background: #f1f5f9;
  padding: 10px 12px;
  border-radius: 6px;
}
.kv-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kv-val { font-weight: 600; word-break: break-word; margin-top: 2px; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th { background: #f1f5f9; font-weight: 600; }
code, pre {
  font-family: Consolas, "Courier New", monospace;
  font-size: 0.85rem;
}
pre {
  margin: 4px 0 0 0;
  padding: 8px;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 4px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.sev-FATAL, .sev-ERROR { color: #991b1b; font-weight: 700; }
.sev-WARNING { color: #92400e; font-weight: 700; }
.sev-INFO { color: #166534; font-weight: 600; }
ul { margin: 6px 0 0 0; padding-left: 20px; }
.notice {
  background: #eff6ff;
  border: 1px solid #bfdbfe;
  color: #1e3a8a;
  padding: 10px 14px;
  border-radius: 6px;
  font-size: 0.9rem;
}
footer { font-size: 0.85rem; color: var(--muted); }
""".strip()


def _esc(value: object) -> str:
    return escape(str(value), quote=True)


def _render_findings_rows(findings: list[Finding]) -> str:
    if not findings:
        return "<p>No findings recorded.</p>"

    rows: list[str] = []
    for f in findings:
        src = "Not available"
        if f.source_file is not None:
            src = _esc(f.source_file)
            if f.source_line is not None:
                src = f"{src}:{_esc(f.source_line)}"

        prov_label = "provisional" if f.provisional else "verified"
        sev_cls = f"sev-{_esc(f.severity.value)}"
        rows.append(
            "<tr>"
            f"<td><span class=\"{sev_cls}\">{_esc(f.severity.value)}</span></td>"
            f"<td><code>{_esc(f.rule_id)}</code><br><small>{_esc(f.category.value)}</small></td>"
            f"<td>{_esc(f.line_number)}</td>"
            f"<td><code>{src}</code></td>"
            f"<td>{_esc(f.confidence.value)} ({prov_label})</td>"
            f"<td>{_esc(f.message)}<pre>{_esc(f.raw_line)}</pre></td>"
            "</tr>"
        )

    return (
        "<table>"
        "<thead><tr>"
        "<th>Severity</th><th>Rule / Category</th><th>Log Line</th>"
        "<th>Source Location</th><th>Confidence</th><th>Message &amp; Evidence</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table>"
    )


def _render_counts_list(counts: dict[str, int], empty_text: str) -> str:
    if not counts:
        return f"<p>{_esc(empty_text)}</p>"
    items = "".join(
        f"<li><strong>{_esc(k)}</strong>: {_esc(v)}</li>"
        for k, v in sorted(counts.items())
    )
    return f"<ul>{items}</ul>"


def _render_text_list(items: list[str], empty_text: str) -> str:
    if not items:
        return f"<p>{_esc(empty_text)}</p>"
    lis = "".join(f"<li>{_esc(item)}</li>" for item in items)
    return f"<ul>{lis}</ul>"


def render_html_report(
    result: AnalysisResult,
    generated_at: datetime | None = None,
) -> str:
    """Render a self-contained, XSS-safe HTML report from an AnalysisResult."""
    timestamp = (generated_at or datetime.now(timezone.utc)).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )
    status_cls = _STATUS_CLASS_MAP.get(result.status, "status-inconclusive")

    sim_parts = [
        p for p in (result.metadata.simulator_name, result.metadata.simulator_version) if p
    ]
    simulator_display = " ".join(sim_parts) if sim_parts else "Not available"
    sim_time_display = result.metadata.sim_time or "Not available"
    test_name_display = result.metadata.test_name or "Not available"
    complete_display = (
        "Yes"
        if result.metadata.appears_complete is True
        else ("No" if result.metadata.appears_complete is False else "Not available")
    )

    findings_to_display = result.findings
    unknown_items = [
        f"Line {u.line_number}: {u.raw_line} ({u.reason})"
        for u in result.unknown_messages
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>RTLens Triage Report — {_esc(result.status.value)}</title>
  <style>
{_EMBEDDED_CSS}
  </style>
</head>
<body>
  <main class="container">
    <header>
      <div>
        <h1>RTLens Simulation Triage Report</h1>
        <p class="subtitle">Deterministic log evidence &amp; status analysis (no root-cause claim beyond log evidence)</p>
      </div>
      <span class="badge {status_cls}">{_esc(result.status.value)}</span>
    </header>

    <section aria-labelledby="summary-heading">
      <h2 id="summary-heading">1. Run Summary</h2>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">Log File</div><div class="kv-val"><code>{_esc(result.metadata.log_file)}</code></div></div>
        <div class="kv-item"><div class="kv-label">Simulator</div><div class="kv-val">{_esc(simulator_display)}</div></div>
        <div class="kv-item"><div class="kv-label">Test Name</div><div class="kv-val">{_esc(test_name_display)}</div></div>
        <div class="kv-item"><div class="kv-label">Simulation Time</div><div class="kv-val">{_esc(sim_time_display)}</div></div>
        <div class="kv-item"><div class="kv-label">Lines Parsed</div><div class="kv-val">{_esc(result.metadata.line_count)}</div></div>
        <div class="kv-item"><div class="kv-label">Completion Markers Present</div><div class="kv-val">{_esc(complete_display)}</div></div>
      </div>
    </section>

    <section aria-labelledby="status-heading">
      <h2 id="status-heading">2. Status Explanation</h2>
      <p><strong>Status Reason:</strong> {_esc(result.status_reason)}</p>
      <p><strong>Conflicts:</strong></p>
      {_render_text_list(result.conflicts, "None detected.")}
      <p><strong>Limitations:</strong></p>
      {_render_text_list(result.limitations, "None recorded.")}
    </section>

    <section aria-labelledby="counts-heading">
      <h2 id="counts-heading">3. Finding Summary</h2>
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-label">Counts by Severity</div>
          {_render_counts_list(result.counts_by_severity, "No findings.")}
        </div>
        <div class="kv-item">
          <div class="kv-label">Counts by Category</div>
          {_render_counts_list(result.counts_by_category, "No findings.")}
        </div>
      </div>
    </section>

    <section aria-labelledby="evidence-heading">
      <h2 id="evidence-heading">4. Extracted Findings &amp; Evidence</h2>
      {_render_findings_rows(findings_to_display)}
    </section>

    <section aria-labelledby="unknown-heading">
      <h2 id="unknown-heading">5. Parser Warnings &amp; Unrecognized Suspicious Messages</h2>
      <p><strong>Parser Warnings:</strong></p>
      {_render_text_list(result.parser_warnings, "None.")}
      <p><strong>Unknown Suspicious Messages:</strong></p>
      {_render_text_list(unknown_items, "None.")}
    </section>

    <footer>
      <div class="notice">
        Generated by <strong>RTLens v{_esc(__version__)}</strong> (parser <code>{_esc(result.parser_version)}</code>) at {_esc(timestamp)}.
        This report reflects deterministic classification of observed log lines and does not establish an RTL root cause unless directly proven by the log evidence.
      </div>
    </footer>
  </main>
</body>
</html>
"""


def write_html_report(
    result: AnalysisResult,
    output_path: str | Path,
    *,
    source_log_path: str | Path | None = None,
) -> Path:
    """Safely write a standalone HTML report to `output_path`.

    Creates parent directories if needed and refuses to overwrite `source_log_path`
    or write into a directory path.
    """
    target = Path(output_path)
    if target.exists() and target.is_dir():
        raise ReportWriteError(f"HTML report path is a directory: {target}")

    if source_log_path is not None:
        try:
            if target.resolve() == Path(source_log_path).resolve():
                raise ReportWriteError(
                    f"Refusing to overwrite input log file with HTML report: {target}"
                )
        except OSError as exc:
            raise ReportWriteError(f"Invalid report output path {target}: {exc}") from exc

    html_content = render_html_report(result)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(html_content, encoding="utf-8")
    except OSError as exc:
        raise ReportWriteError(f"Failed to write HTML report to {target}: {exc}") from exc

    return target


_RELIABILITY_CLASS_MAP: dict[ComparisonReliability, str] = {
    ComparisonReliability.RELIABLE: "status-pass",
    ComparisonReliability.PARTIAL: "status-incomplete",
    ComparisonReliability.UNRELIABLE: "status-fail",
}


def render_regression_html_report(
    comparison: RegressionComparison,
    generated_at: datetime | None = None,
) -> str:
    """Render a self-contained, XSS-safe HTML regression comparison report."""
    timestamp = (generated_at or datetime.now(timezone.utc)).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )
    rel_cls = _RELIABILITY_CLASS_MAP.get(
        comparison.reliability, "status-inconclusive"
    )
    base_cls = _STATUS_CLASS_MAP.get(comparison.baseline.status, "status-inconclusive")
    curr_cls = _STATUS_CLASS_MAP.get(comparison.current.status, "status-inconclusive")

    delta_items = {
        k: v for k, v in comparison.severity_deltas.items()
    }
    delta_list_html = (
        "<ul>"
        + "".join(
            f"<li><strong>{_esc(k)}</strong>: {_esc(f'{v:+d}')}</li>"
            for k, v in sorted(delta_items.items())
        )
        + "</ul>"
        if delta_items
        else "<p>No findings in either run.</p>"
    )

    meta_diff_items = [
        f"{k}: {b_val or 'Not available'} -> {c_val or 'Not available'}"
        for k, (b_val, c_val) in comparison.metadata_diffs.items()
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>RTLens Regression Comparison — {_esc(comparison.status_transition)}</title>
  <style>
{_EMBEDDED_CSS}
  </style>
</head>
<body>
  <main class="container">
    <header>
      <div>
        <h1>RTLens Regression Comparison Report</h1>
        <p class="subtitle">Deterministic symptom diff (disappearing log messages do not prove RTL root-cause fix)</p>
      </div>
      <span class="badge {rel_cls}">Reliability: {_esc(comparison.reliability.value)}</span>
    </header>

    <section>
      <h2>1. Status Transition &amp; Runs</h2>
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-label">Status Transition</div>
          <div class="kv-val">{_esc(comparison.status_transition)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">Baseline Run</div>
          <div class="kv-val"><span class="badge {base_cls}">{_esc(comparison.baseline.status.value)}</span> <code>{_esc(comparison.baseline.log_file)}</code></div>
        </div>
        <div class="kv-item">
          <div class="kv-label">Current Run</div>
          <div class="kv-val"><span class="badge {curr_cls}">{_esc(comparison.current.status.value)}</span> <code>{_esc(comparison.current.log_file)}</code></div>
        </div>
      </div>
      <p><strong>Reliability Reasons:</strong></p>
      {_render_text_list(comparison.reliability_reasons, "None.")}
    </section>

    <section>
      <h2>2. Failure Changes</h2>
      <p><strong>New Failures ({_esc(len(comparison.new_failures))}):</strong></p>
      {_render_findings_rows(comparison.new_failures)}
      <p><strong>Resolved Failures ({_esc(len(comparison.resolved_failures))}):</strong></p>
      {_render_findings_rows(comparison.resolved_failures)}
      <p><strong>Unverified Absent Failures ({_esc(len(comparison.unverified_absent_failures))}):</strong></p>
      {_render_findings_rows(comparison.unverified_absent_failures)}
      <p><strong>Persistent Failures ({_esc(len(comparison.persistent_failures))}):</strong></p>
      {_render_findings_rows(comparison.persistent_failures)}
    </section>

    <section>
      <h2>3. Warning Changes</h2>
      <p><strong>New Warnings ({_esc(len(comparison.new_warnings))}):</strong></p>
      {_render_findings_rows(comparison.new_warnings)}
      <p><strong>Resolved Warnings ({_esc(len(comparison.resolved_warnings))}):</strong></p>
      {_render_findings_rows(comparison.resolved_warnings)}
      <p><strong>Unverified Absent Warnings ({_esc(len(comparison.unverified_absent_warnings))}):</strong></p>
      {_render_findings_rows(comparison.unverified_absent_warnings)}
      <p><strong>Persistent Warnings ({_esc(len(comparison.persistent_warnings))}):</strong></p>
      {_render_findings_rows(comparison.persistent_warnings)}
    </section>

    <section>
      <h2>4. Severity Deltas, Metadata Diffs &amp; Caveats</h2>
      <p><strong>Severity Count Deltas (Current - Baseline):</strong></p>
      {delta_list_html}
      <p><strong>Metadata Differences:</strong></p>
      {_render_text_list(meta_diff_items, "None.")}
      <p><strong>Ambiguous Matches:</strong></p>
      {_render_text_list(comparison.ambiguous_matches, "None.")}
      <p><strong>Comparison Warnings:</strong></p>
      {_render_text_list(comparison.comparison_warnings, "None.")}
    </section>

    <footer>
      <div class="notice">
        Generated by <strong>RTLens v{_esc(__version__)}</strong> at {_esc(timestamp)}.
        This comparison tracks changes in logged diagnostics and does not claim RTL root-cause proof.
      </div>
    </footer>
  </main>
</body>
</html>
"""


def write_regression_html_report(
    comparison: RegressionComparison,
    output_path: str | Path,
    *,
    baseline_log_path: str | Path | None = None,
    current_log_path: str | Path | None = None,
) -> Path:
    """Safely write a standalone HTML regression comparison report."""
    target = Path(output_path)
    if target.exists() and target.is_dir():
        raise ReportWriteError(f"HTML report path is a directory: {target}")

    for src_path in (baseline_log_path, current_log_path):
        if src_path is not None:
            try:
                if target.resolve() == Path(src_path).resolve():
                    raise ReportWriteError(
                        f"Refusing to overwrite input log file with HTML report: {target}"
                    )
            except OSError as exc:
                raise ReportWriteError(
                    f"Invalid report output path {target}: {exc}"
                ) from exc

    html_content = render_regression_html_report(comparison)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(html_content, encoding="utf-8")
    except OSError as exc:
        raise ReportWriteError(
            f"Failed to write HTML report to {target}: {exc}"
        ) from exc

    return target
