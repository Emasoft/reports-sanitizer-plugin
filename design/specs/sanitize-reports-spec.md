# sanitize-reports spec (plan of record)

Purpose: backstop script that redacts paths, tokens, credentials, emails and identity terms in text report files, in place, with no agent tokens spent.

CLI: `sanitize-reports [--dry-run | --scan] [--json] [--project-root DIR] [--extra TERM]... [--group NAME]... [PATH...]`. PATH = files or dirs (recursed, symlinks not followed, .git skipped). Default PATH = `<git toplevel of cwd>/reports`. Text files only (skip: NUL in first 8 KB, or not valid UTF-8; counted as skipped). Atomic in-place write (temp file in same dir + os.replace, mode kept). Idempotent. One line per changed file `<path>: <n> replacements (<kinds>)` then a summary; matched values are never printed.

Requirement: bun on PATH (the shield core in `core/` runs in bun); without it the tool exits 4 and changes nothing.

`--scan`: writes nothing; a finding is a change the redactor would make; text output as `--dry-run`; exit 3 when at least one file has a finding. Exclusive with `--dry-run`. `--json` (any mode; write mode still writes): one JSON document on stdout instead of the per-file text lines, `{"mode": "write"|"dry-run"|"scan", "files": [{"path", "replacements", "kinds": {kind: count}}], "summary": {"changed", "replacements", "skipped", "errors"}}`; counts only, no values, no line numbers or positions; not printed on exit 2 or 4; error lines stay on stderr. The shield's stderr text is never copied into a message (it can quote scanned text); a shield failure message carries bun's exit status only.

Exit codes: 0 ok, 1 file error, 2 bad usage, 3 findings (`--scan` only), 4 shield core unavailable or failed. Precedence when several apply: 2, then 4, then 1, then 3, then 0.

Replacements, most specific first:
a. PEM private key blocks -> `[REDACTED PRIVATE KEY]`.
b. Tokens (sk-ant-, sk-or-v1-, sk-/sk-proj- 20+, gh[pousr]_, github_pat_, glpat-, xox[abprs]-, AKIA, AIza, hf_, npm_, dckr_pat_/dckr_oat_ 20+, JWT) -> `[REDACTED TOKEN]`; `Bearer x` -> `Bearer [REDACTED]`; SSH public keys -> `[REDACTED SSH KEY]`.
c. Credential assignments (key exactly password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|client_secret|auth_token|cookie|session_key, case-insensitive, _/- variants; k=v, k: v, "k": "v") keep key, value -> `[REDACTED]`; only when value is 8+ non-space chars and quoted or mixing letters and digits.
d. URL logins `scheme://user:pass@host` -> `scheme://[REDACTED]@host`.
d2. Maven settings.xml `<password>`/`<passphrase>` literals (6+ non-space chars, not starting with `$`, `{` or `[`) -> tags kept, value `[REDACTED]`; `.npmrc` `:_authToken=` literals (16+ chars, not starting with `$` or `[`) -> value `[REDACTED]`. Both count as kind cred.
e. Emails -> `[REDACTED EMAIL]`, except *@users.noreply.github.com, noreply@anthropic.com, @example.com|org.
f. Paths, longest first: project root (+ realpath and symlink aliases) -> `$CLAUDE_PROJECT_DIR`; `$CLAUDE_PLUGIN_ROOT`/`$CLAUDE_PLUGIN_DATA` env values -> those names; Claude projects slug of the project -> `<project-slug>`, other `-Users-<name>-` -> `-Users-USER-`; macOS /var/folders temp -> `$TMPDIR`; /private/tmp/claude-<uid> -> /tmp/claude-UID; real $HOME and /Users/<name>, /home/<name> -> `~` (/Users/Shared untouched); other /Volumes/<name> -> /Volumes/VOLUME.
g. Whole-word username -> USER; hostname (minus .local, plus scutil LocalHostName/ComputerName) -> HOST; --extra and SANITIZE_REPORTS_EXTRA (comma-separated) -> `[REDACTED]`. Terms under 3 chars skipped.
h. Opt-in groups, off by default, enabled by a repeatable `--group NAME` (choices pii, windows-home, ssh-login; allowed in every mode and with `--json`); they run after the shield and before rules a-g, so the markers they write are never re-matched. `pii` (kind `card`): 13 to 19 ASCII digits, at most one space or dash between digits, not inside a longer digit or word run, Luhn-valid AND starting with a known issuer prefix of the matching length (Visa 4: 13/16/19; Mastercard 51-55, 2221-2720: 16; Amex 34, 37: 15; Discover 6011, 644-649, 65: 16-19; JCB 3528-3589: 16-19; Diners 300-305, 36, 38: 14-19), because Luhn alone passes about 1 in 10 random digit runs; -> `[REDACTED CARD]`. `windows-home` (kind `home`): `<drive>:` then `\`, `\\` or `/`, `Users` (any case), separator, user segment -> `~` like the Unix rule; `Public`, `Default`, `Default User`, `All Users` stay for this group (the always-on Unix `/Users/<name>` rule, rule f, is not drive-aware and still rewrites the forward-slash form `c:/Users/Default/x` to `c:~/x`). `ssh-login` (kind `ssh-user`): in a line segment (up to newline, `;`, `|`, `&`) holding the word ssh, scp, sftp, rsync or mosh, every `user@host` -> `[REDACTED]@host`, except user `git`; covers ssh:// URLs; counted once per segment.

Tests: real files in tmp_path, one per rule a-g, idempotence, binary/non-UTF-8 skip, dry-run, mode kept, stdout never leaks, false-positive guards, then gitleaks on sanitized fixtures. Real-data check on a COPY of apple-docs-mcp/reports only.

Limits: a backstop, not a gate. Cannot see system state or quoted configuration that does not match a pattern.
