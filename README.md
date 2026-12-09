# RTLens — RTL Regression & Failure Triage Tool

A deterministic Python 3.11 tool for parsing, classifying, and comparing RTL simulation logs (targeting **Synopsys VCS 2025.06**).

RTLens works completely offline without an LLM, vector database, or external network calls.

## What RTLens Does (and Does Not Do)

**What it does:**
- Streams Synopsys VCS 2025.06 logs line-by-line with encoding fallback (`utf-8-sig`, `errors="replace"`).
- Extracts structured evidence (compilation errors, runtime `$fatal`, warnings, runner exit codes, `$finish`/report completion markers, and unrecognized suspicious lines).
- Assigns a deterministic `RunStatus` (`PASS`, `FAIL`, `INCOMPLETE`, `INCONCLUSIVE`) using explicit precedence rules.
- Generates self-contained, XSS-escaped standalone HTML reports (no external CSS/JS/CDN).
- Compares baseline vs. current runs to identify new, resolved, unverified-absent, and persistent failures/warnings.

**What it does NOT do:**
- Does **not** prove RTL root causes (logged diagnostics are symptoms; a disappearing message in a diff does not prove an RTL bug was fixed).
- Does **not** treat absence of known errors or an EDA Playground `Done` footer as proof of `PASS`.
- Does **not** support Questa/ModelSim, Cadence Xcelium, static timing analysis, or AI/LLM inference.

## Windows Setup (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
.\.venv\Scripts\pytest.exe -v
```

## Usage (Windows PowerShell)

### 1. Analyze a Single VCS Log

```powershell
# Console summary
.\.venv\Scripts\python.exe -m rtl_triage "tests\fixtures\vcs_2025_06\vcs_2025_06_pass.log"

# Console summary + standalone HTML report
.\.venv\Scripts\python.exe -m rtl_triage "tests\fixtures\vcs_2025_06\vcs_2025_06_compile_fail.log" --html-report "reports\compile_fail.html"
```

### 2. Compare Baseline vs. Current Regression Runs

```powershell
# Terminal comparison summary
.\.venv\Scripts\python.exe -m rtl_triage compare --baseline "tests\fixtures\vcs_2025_06\vcs_2025_06_compile_fail.log" --current "tests\fixtures\vcs_2025_06\vcs_2025_06_pass.log"

# Comparison summary + standalone HTML regression report
.\.venv\Scripts\python.exe -m rtl_triage compare --baseline "tests\fixtures\vcs_2025_06\vcs_2025_06_compile_fail.log" --current "tests\fixtures\vcs_2025_06\vcs_2025_06_pass.log" --html-report "reports\regression_diff.html"
```

## Run Status Meanings

| Status | Meaning |
| :--- | :--- |
| **`PASS`** | Normal VCS completion markers (`$finish` / VCS Simulation Report) AND verified `TEST_EXPLICIT_PASS` marker present, with zero error/fatal findings and zero unrecognized suspicious messages. |
| **`FAIL`** | At least one verified failure finding (`VCS_COMP_ERROR`, `VCS_RUNTIME_FATAL`, `RUNNER_EXIT_CODE`, or verified `TEST_EXPLICIT_FAIL`). Never overridden by `$finish` or `TEST_PASSED`. |
| **`INCOMPLETE`** | Non-empty log lacking normal VCS completion markers (and no confirmed `FAIL`). An EDA Playground `Done` footer alone does not count as completion. |
| **`INCONCLUSIVE`** | Empty log, missing explicit pass evidence, unrecognized suspicious messages, or unvalidated `provisional` error/fatal findings. |

## CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| **`0`** | Single-log mode: `RunStatus.PASS`. Compare mode: current run is `PASS` with `0` new failures. |
| **`1`** | Single-log mode: `FAIL`, `INCOMPLETE`, or `INCONCLUSIVE`. Compare mode: current run is not `PASS` or has new failures. |
| **`2`** | Invalid CLI arguments, missing/unreadable log file (`LogIngestionError`), or unsafe/unwritable report path (`ReportWriteError`, e.g., refusing to overwrite an input log). |

## Current Limitations

- **Verified vs. provisional rules**: `VCS_COMP_WARNING`, `VCS_COMP_ERROR`, `VCS_RUNTIME_FATAL`, `TEST_EXPLICIT_PASS`, and `RUNNER_EXIT_CODE` are validated against genuine VCS `X-2025.06-SP1_Full64` logs from EDA Playground. Rules for UVM diagnostics, SVA assertion failures, elaboration errors, and timeouts remain `provisional=True` until validated against genuine logs.
- **Comparison reliability**: When the current run is `INCOMPLETE` or `INCONCLUSIVE`, absent baseline failures are reported under `unverified_absent_failures` rather than `resolved_failures`, and overall reliability is marked `UNRELIABLE`.
- **Two-stage matching**: Shifted source line numbers match only when a unique 1-to-1 candidate exists; multi-candidate collisions are left unmatched and reported in `ambiguous_matches`.
