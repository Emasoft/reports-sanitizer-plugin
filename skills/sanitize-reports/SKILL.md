---
name: sanitize-reports
description: Redacts secrets, API tokens, credentials, emails, home paths, the account name, the host name and terminal control characters from report files, folders or a stdin stream with a plain script, and scans folders for leaked secrets with the secrets-shield scanner. Use when a report, log or reports folder must be cleaned before it is committed, shared or published, or when a folder must be checked for secrets. Trigger with "sanitize reports", "redact secrets in reports", "scan for leaked secrets".
---

# sanitize-reports

## Overview

This plugin ships two commands that cost no model tokens:

- `sanitize_reports.py` rewrites text files in place, replacing secrets, tokens, credential values (also in cookie headers, Markdown, tables, YAML blocks, curl and docker login options and JSON strings), emails, payment card numbers, the home prefix of paths, the account name, the host name and terminal control or invisible characters with markers. Matched values are never printed.
- `shield_scan_cli.py` runs the vendored secrets-shield folder scanner (`vendor/secrets-shield-core/scan/scan.ts`).

Both use the same secrets-shield engine as ai-maestro-janitor, vendored from Emasoft/secrets-shield-core under `vendor/secrets-shield-core/` and pinned by `UPSTREAM.json`. It is a backstop, not a gate: it matches shapes, not meaning.

## Prerequisites

- [uv](https://docs.astral.sh/uv/) on PATH (runs the Python scripts).
- [bun](https://bun.sh) on PATH (runs the shield engine). Without bun, `sanitize_reports.py` exits 4 and changes nothing, and `shield_scan_cli.py` exits 4.

## Instructions

1. Pick the target: a file, a folder (recursed, symlinks not followed, `.git` skipped, folder or file), or text on stdin. A path that is itself a symbolic link is an error (exit 1): give the real path. With no path the script sanitizes `<git toplevel of the current folder>/reports`.
2. Check first without writing: `uv run "${CLAUDE_PLUGIN_ROOT}/src/sanitize_reports.py" --scan <path>`. Exit 3 means at least one file would change.
3. Redact in place: `uv run "${CLAUDE_PLUGIN_ROOT}/src/sanitize_reports.py" <path>...`. Writes are atomic, keep the file mode, and a rerun normally changes nothing; if `--scan` still reports a finding right after a run, run it once more (text glued to a hidden place can need a second run).
4. Filter a stream: `<command> | uv run "${CLAUDE_PLUGIN_ROOT}/src/sanitize_reports.py" --stdin > out.txt`. The redacted text goes to stdout, the report to stderr. `--stdin` takes no path.
5. Machine-readable report: add `--json` (counts and kinds only, never a value; skipped files in a `skipped` list of `{"path", "reason"}`, present only when there are some). Not allowed with `--stdin` in write mode.
6. Options: `--dry-run` (report, write nothing), `--extra TERM` (repeatable, extra terms to hide), `--user NAME` and `--host NAME` (replace the detected account and host names), `--group ssh-login` (opt-in: hide the user of `user@host` on ssh/scp/rsync lines), `--group uuid` (opt-in: hide UUID-shaped ids such as session and message ids). `SANITIZE_REPORTS_EXTRA` takes comma-separated extra terms. `--extra-file FILE` (repeatable, every file is loaded) combines file terms with `--extra` and the environment entries. Use a private UTF-8 file outside the repository and report inputs, with one literal term per line; outer whitespace is trimmed and blank lines are skipped. An unreadable or non-UTF-8 file, an invalid term, or a file with no term (empty or blank lines only) exits 2 before any report is processed, without printing the private path or terms. Only the file path goes in the command arguments. Environment terms stay out of the sanitizer’s command arguments but can still be exposed by inline shell history, environment inspection, or inheritance by child processes. With `--extra-file`, every term (identities and `--extra` too) is bounded only on an edge where the term starts or ends with a letter, digit or `_` (`alpha-` hides the start of `alpha-beta`); the terms run in rounds until the text stops changing, and a text not settled after 8 rounds is a file error (exit 1, nothing written). The other rules run before the extra terms and can rewrite a part of one (user `john`: the term `John Smith` becomes `USER Smith`; a home path in a term becomes `~`), so as a last step the rewritten form of each term is hidden too, as `[REDACTED]`. When extra terms were given, a PATH that does not exist is named by its number, not its text. Known limits: a term is rewritten on its own, and its surroundings in a text can change the result, so some leftovers may stay (`<name>/plan` in `/home/<name>/plan` leaves `~/plan`): read the result. Two overlapping extra terms are not merged (`ab-cd` and `cd-ef` on `ab-cd-ef` leave `-ef`).
7. Scan a folder for secrets: `uv run --no-project "${CLAUDE_PLUGIN_ROOT}/src/shield_scan_cli.py" [scan.ts options] [root]`. With no root it scans the current folder; `--out PATH` must be outside any git work tree. Options are documented in the header of `vendor/secrets-shield-core/scan/scan.ts`.
8. Review what matters by hand before publishing: the script cannot see secrets without a recognisable shape. A private-key header that is only mentioned, and the text after it, stays; a cut key is hidden with the key-like lines after it. The other parameters of a URL stay after a hidden value, but only those with a harmless name (`page`, `redirect_uri`) keep their own value; a second secret without a digit stays visible there under such a name, and in a kept link or behind a kept closing tag. A value without a digit or under 8 characters stays in the newer forms, and the part of a password after a comma can stay visible; README.md lists the limits.
9. Know the file limits: invisible joiners in emoji, Persian and Indic text become visible `<U+...>` marks; a rewrite keeps the file mode but not extended attributes, ACLs or the owner; only the first 8 KB decide whether a file is binary; a file another program still writes to is not supported (a file that changed while it was read is left alone, exit 1); a file with a second hard link is redacted under the given name only and reported (exit 1), because the other name keeps the old text.

## Output

- `sanitize_reports.py`: one line per changed file, `path: n replacements (kinds)`, then a `summary:` line; with `--json` one JSON document `{"mode", "files", "summary"}`. Error lines, and one `path: skipped: reason` line per skipped file, go to stderr.
- `shield_scan_cli.py`: the scan.ts report and summary line, and the path of its findings file on stdout; `--out PATH` chooses where the file goes.

## Error Handling

`sanitize_reports.py` exit codes (from its docstring): 0 ok, 1 file error, 2 bad usage, 3 findings (`--scan` only), 4 shield core unavailable or failed. When several hold, the first of 2, 4, 1, 3, 0 wins. Exit 4: install bun when the message says bun is required; repair the bun install when it says bun cannot be started; reinstall the plugin when it says the shield bridge is missing; a bridge that did not answer within its deadline is reported as such. With `--json` in write mode, a shield failure part-way lists the files already rewritten on stderr (`{"aborted": true, "files": [...]}`). Exit 2 also covers an empty path argument (an unset shell variable; pass `.` for the current folder) and a `--user`, `--host` or `--extra` value under 3 characters or a reserved name (root, user, runner, localhost).

`shield_scan_cli.py` exit codes: 0 complete with no findings, 1 findings, 2 usage or fatal error (also when scan.ts or pyproject.toml cannot be read), 3 incomplete scan, 4 bun not on PATH; a child killed by a signal exits 128 plus the signal.

## Examples

```bash
# Does the reports folder hold anything to redact?
uv run "${CLAUDE_PLUGIN_ROOT}/src/sanitize_reports.py" --scan reports/

# Redact a final report before committing it
uv run "${CLAUDE_PLUGIN_ROOT}/src/sanitize_reports.py" reports/cpv/20261126_120000+0100-audit.md

# Redact a command output on the fly
git log -5 | uv run "${CLAUDE_PLUGIN_ROOT}/src/sanitize_reports.py" --stdin

# Scan a project folder for leaked secrets
uv run --no-project "${CLAUDE_PLUGIN_ROOT}/src/shield_scan_cli.py" /path/to/project
```

## Resources

- `${CLAUDE_PLUGIN_ROOT}/README.md`: full list of what is redacted and what is not.
- `KNOWN-MISSES.md` of [secrets-shield-core](https://github.com/Emasoft/secrets-shield-core), at the tag that `UPSTREAM.json` names: shapes the shield engine does not catch.
