---
trdd-id: CZ490G83
title: sanitize-reports --stdin filter mode
column: complete
status: archived
created: 2026-11-16T06:26:24+0100
updated: 2026-11-16T06:37:13+0100
current-owner: main-agent@report-sanitizer
created-by: lean-worker#7efa5304-5b70-4ae7-ac40-d2ccf3d8469a
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: lean-worker#7efa5304-5b70-4ae7-ac40-d2ccf3d8469a
approval-datetime: 2026-11-16T06:26:24+0100
---

# sanitize-reports --stdin filter mode

## Approval log

- 2026-11-16T06:26:24+0100 — MANDATE issued by lean-worker#7efa5304-5b70-4ae7-ac40-d2ccf3d8469a (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
2026-11-16T06:35:40+0100 — CORRECTION by main-agent@report-sanitizer: created-by and approval-judge name lean-worker#7efa5304-5b70-4ae7-ac40-d2ccf3d8469a, an identity a worker invented when trddgrep refused to guess the author; both fields are write-once, so they stay. The owner, creator, assignee and judge is main-agent@report-sanitizer.
2026-11-16T06:35:42+0100 — EVIDENCE by main-agent@report-sanitizer: --stdin implemented in sanitize_reports.py (run_stdin), tests/test_stdin_mode.py 14 tests; full suite 106 passed and ruff check clean (2026-11-16).
- 2026-11-16T06:37:13+0100 — COMPLETE by main-agent@report-sanitizer. --stdin filter mode implemented and tested (106 passed).

## Design

1. --stdin: read all of stdin as bytes, decode UTF-8, run sanitize_text with the file rules: roots = --project-root else git_toplevel(cwd), plus CLAUDE_PROJECT_DIR; --group and --extra apply. --stdin with any PATH is ap.error (exit 2).
2. Write mode: after full redaction, ONE sys.stdout.buffer.write(new_bytes) then flush; input with no finding is echoed byte-exact. The <stdin>: n replacements (kinds) line and the summary: line go to STDERR. --json in stdin write mode is ap.error (exit 2) because stdout carries the text.
3. --dry-run/--scan with --stdin: never print the input; report and JSON go to stdout as for files, path <stdin>; --scan exits 3 on findings.
4. Fail closed: NUL in the first NUL_PROBE bytes or invalid UTF-8 -> error line on stderr, exit 1, nothing on stdout. ShieldError -> exit 4, nothing on stdout. A stdout write error (BrokenPipeError/OSError) -> stderr line, exit 1.
5. The whole input is held in memory and sent to bun as one JSON line: no size cap; stated in README and spec.
Why stdout is a single bytes write: fail closed (nothing is emitted before redaction completes) and no text-mode newline or locale translation, so unchanged input is echoed byte-exact.

## Design (assigned text, verbatim)

1. `--stdin`: read ALL of stdin as bytes (`sys.stdin.buffer.read()`), decode UTF-8, run the existing `sanitize_text` with the same rules a file gets: roots = `--project-root` if given else `git_toplevel(os.getcwd())` (if any), plus `$CLAUDE_PROJECT_DIR`; `--group` and `--extra` apply. `--stdin` together with any PATH → `ap.error` (exit 2).
2. Write mode: after full redaction, ONE `sys.stdout.buffer.write(new_bytes)` then flush; input with no finding is echoed byte-exact. The `<stdin>: n replacements (kinds)` line and the `summary:` line go to STDERR. `--json` in stdin write mode → `ap.error` (exit 2) because stdout carries the text (JSON consumers read stdout; mixing it into stderr with error lines was rejected).
3. `--dry-run`/`--scan` with `--stdin`: never print the input; report and JSON go to stdout as for files, path `<stdin>`; `--scan` exits 3 on findings.
4. Fail closed: NUL in the first NUL_PROBE bytes or invalid UTF-8 → error line on stderr, exit 1, nothing on stdout. ShieldError → exit 4, nothing on stdout. A stdout write error (BrokenPipeError/OSError) → stderr line, exit 1.
5. The whole input is held in memory and sent to bun as one JSON line: no size cap; say so in README "What it cannot see"/Usage and in the spec.
Comment at the change why stdout is a single bytes write (fail closed; no text-mode newline/locale translation). Implementation note: the report is printed after the stdout write, so a failed write leaves no success summary.

## Acceptance

- [x] --stdin writes the redacted text to stdout and the report to stderr; unchanged input is echoed byte-exact (tests/test_stdin_mode.py)
- [x] fail closed: invalid UTF-8, NUL, shield failure and a closed stdout leave stdout empty with exit 1 or 4 (tests/test_stdin_mode.py)
- [x] full report-sanitizer suite passes (106 passed, 2026-11-16) and ruff check is clean
