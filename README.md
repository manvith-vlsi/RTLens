# RTLens — RTL Regression & Failure Triage Tool

A deterministic Python 3.11 tool for parsing, classifying, and comparing RTL simulation logs, targeting **Synopsys VCS 2025.06**.

RTLens works completely offline without an LLM, vector database, or external network calls.

## What RTLens Does (and Does Not Do)

**What it does:**

- Streams Synopsys VCS 2025.06 logs line-by-line with encoding fallback (`utf-8-sig`, `errors="replace"`).
- Extracts structured evidence, including compilation errors, runtime `$fatal`, warnings, runner exit codes, `$finish`/report completion markers, and unrecognized suspicious lines.
- Assigns a deterministic `RunStatus` (`PASS`, `FAIL`, `INCOMPLETE`, `INCONCLUSIVE`) using explicit precedence rules.
- Generates self-contained, XSS-escaped HTML reports with no external CSS, JavaScript, or CDN dependencies.
- Compares baseline and current runs to identify new, resolved, unverified-absent, and persistent failures and warnings:

**What it does not do:**

- Prove RTL root causes. Logged diagnostics are symptoms; a disappearing message in a diff does not prove an RTL bug was fixed.
- Treat the absence of known errors or an EDA Playground `Done` footer as proof of `PASS`.
- Support Questa/ModelSim, Cadence Xcelium, static timing analysis, or AI/LLM inference.

## Windows Setup (PowerShell)

Run these commands from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
.\.venv\Scripts\pytest.exe -v
```

## Usage (Windows PowerShell)

### 1. Analyze a Single VCS Log

**Console summary:**

```powershell
.\.venv\Scripts\python.exe -m rtl_triage "tests\fixtures\vcs_2025_06\vcs_2025_06_pass.log"
```

**Console summary plus standalone HTML report:**

```powershell
.\.venv\Scripts\python.exe -m rtl_triage "tests\fixtures\vcs_2025_06\vcs_2025_06_compile_fail.log" --html-report "reports\compile_fail.html"
```

### 2. Compare Baseline vs. Current Regression Runs

**Terminal comparison summary:**

```powershell
.\.venv\Scripts\python.exe -m rtl_triage compare --baseline "tests\fixtures\vcs_2025_06\vcs_2025_06_compile_fail.log" --current "tests\fixtures\vcs_2025_06\vcs_2025_06_pass.log"
```

**Comparison summary plus standalone HTML regression report:**

```powershell
.\.venv\Scripts\python.exe -m rtl_triage compare --baseline "tests\fixtures\vcs_2025_06\vcs_2025_06_compile_fail.log" --current "tests\fixtures\vcs_2025_06\vcs_2025_06_pass.log" --html-report "reports\regression_diff.html"
```

## Run Status Meanings

| Status | Meaning |
| :--- | :--- |
| **`PASS`** | Normal VCS completion markers (`$finish` / VCS Simulation Report) and a verified pass marker (`TEST_EXPLICIT_PASS` or `SPI_SCOREBOARD_PASS`), with zero error/fatal findings and zero unrecognized suspicious messages. |
| **`FAIL`** | At least one verified failure finding (`VCS_COMP_ERROR`, `VCS_RUNTIME_FATAL`, `RUNNER_EXIT_CODE`, or verified `TEST_EXPLICIT_FAIL`). Never overridden by `$finish` or `TEST_PASSED`. |
| **`INCOMPLETE`** | A non-empty log lacking normal VCS completion markers, with no confirmed `FAIL`. An EDA Playground `Done` footer alone does not count as completion. |
| **`INCONCLUSIVE`** | Empty log, missing explicit pass evidence, unrecognized suspicious messages, or unvalidated provisional error/fatal findings. |

## CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| **`0`** | Single-log mode: `RunStatus.PASS`. Compare mode: current run is `PASS` with zero new failures. |
| **`1`** | Single-log mode: `FAIL`, `INCOMPLETE`, or `INCONCLUSIVE`. Compare mode: current run is not `PASS` or has new failures. |
| **`2`** | Invalid CLI arguments, missing/unreadable log file (`LogIngestionError`), or unsafe/unwritable report path (`ReportWriteError`), such as refusing to overwrite an input log. |

## Current Limitations

- **Verified vs. provisional rules:** `VCS_COMP_WARNING`, `VCS_COMP_ERROR`, `VCS_RUNTIME_FATAL`, `TEST_EXPLICIT_PASS`, `SPI_SCOREBOARD_PASS`, and `RUNNER_EXIT_CODE` are validated against genuine VCS `X-2025.06-SP1_Full64` logs from EDA Playground (`SPI_SCOREBOARD_PASS` is `MEDIUM` confidence, scoped to `[SPI_SCOREBOARD] ... SPI SCOREBOARD PASSED ...`). Rules for UVM diagnostics, SVA assertion failures, elaboration errors, and timeouts remain `provisional=True` until validated against genuine logs.
- **Comparison reliability:** When the current run is `INCOMPLETE` or `INCONCLUSIVE`, absent baseline failures are reported under `unverified_absent_failures` rather than `resolved_failures`, and overall reliability is marked `UNRELIABLE`.
- **Two-stage matching:** Shifted source line numbers match only when a unique one-to-one candidate exists. Multi-candidate collisions remain unmatched and are reported in `ambiguous_matches`.