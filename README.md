# Reports Sanitizer

<!--BADGES-START-->
![version](https://img.shields.io/badge/version-0.3.3-blue)
<!--BADGES-END-->

`reports-sanitizer` is the Claude plugin name; `report-sanitizer` is the Python project name. The CLI command, `sanitize-reports`, redacts paths, secrets, emails and identity terms in text report files, in place, with a plain script (no LLM tokens). Use it as a backstop over `reports/` folders.

CI runs on Linux and macOS. Running the command on Windows is untested; parsing Windows paths in report text is separate from running on Windows.

## Installation

```text
/plugin marketplace add Emasoft/emasoft-plugins
/plugin install reports-sanitizer@emasoft-plugins
```

The plugin needs [bun](https://bun.sh) on PATH for the TypeScript engine.

## Usage

    sanitize-reports [--dry-run | --scan] [--json] [--extra TERM]... [--extra-file FILE]... [--user NAME]... [--host NAME]... [--group NAME]... [PATH... | --stdin]

PATH is a file or directory (recursed, symlinks not followed, `.git` skipped). With no PATH it sanitizes `<git toplevel of cwd>/reports`. Writes are atomic and keep the file mode; reruns change nothing. It prints one line per changed file (`path: n replacements (kinds)`) and a summary, never a matched value. `SANITIZE_REPORTS_EXTRA` takes comma-separated extra terms.

Requires [bun](https://bun.sh) on PATH: the shield core (`vendor/secrets-shield-core/core/`) runs in bun. Without it the tool exits 4 and changes nothing.

- `--dry-run` reports what would change and writes nothing.
- `--scan` writes nothing and exits 3 when at least one file has a finding (a change the redactor would make); its text output is the dry-run output. It cannot be combined with `--dry-run`.
- `--json` prints one JSON document on stdout instead of the per-file text lines, in any mode (write mode still writes): `{"mode": "write"|"dry-run"|"scan", "files": [{"path", "replacements", "kinds": {kind: count}}], "summary": {"changed", "replacements", "skipped", "errors"}}`. It holds counts only, never a value or a position, and is not printed on exit 2 or 4. Error lines stay on stderr.
- `--stdin` is a filter: it reads all of stdin as bytes, redacts it with the same rules a file gets (`--group` and `--extra` apply) and writes the result to stdout in one write after redaction is complete; input with no finding comes back byte for byte (CRLF and BOM kept). The `<stdin>: n replacements (kinds)` line and the `summary:` line go to stderr. It takes no PATH (exit 2) and refuses `--json` in write mode (exit 2), because stdout carries the text. With `--dry-run` or `--scan` the input is never printed: the report (or `--json`) goes to stdout with the path `<stdin>`, and `--scan` exits 3 on a finding. Input with a NUL byte in its first 8 KB or invalid UTF-8 exits 1 with nothing on stdout; a shield failure exits 4 with nothing on stdout; a stdout write error exits 1. The whole input is held in memory and sent to bun as one JSON line: no size cap.
- `--user NAME` and `--host NAME` (each repeatable) name the account and the host to redact as `USER` and `HOST`. They REPLACE the detected names, they do not add to them: with `--user` the account name and the home-folder name are not detected, with `--host` `gethostname` and `scutil` are not called, and with neither flag detection runs as before. A value under 3 characters or a reserved name (root, user, runner, localhost) would never be redacted, so it is bad usage: the run exits 2 and names the flag, never the value. The same rule applies to every `--extra` value and to every non-empty `SANITIZE_REPORTS_EXTRA` entry (the exit-2 message then names `SANITIZE_REPORTS_EXTRA`); empty entries, from a trailing or doubled comma, are skipped. Use them on a fixture or a parity run, so the real identity of the machine is never loaded. `--extra` still adds terms. The home-path rewrite to `~` is not affected by them: it reads the home from the HOME environment variable (USERPROFILE on Windows), so a fixture run also sets HOME to a fixture folder to keep the real home out of the process.
- `--extra-file FILE` (repeatable: every file is loaded) combines file terms with `--extra` arguments and `SANITIZE_REPORTS_EXTRA` entries. Use UTF-8 text with one literal term per line; outer whitespace is trimmed and blank lines are skipped. An unreadable or non-UTF-8 file, an invalid term, or a file that holds no term (empty or blank lines only) exits 2 before any report is processed; the diagnostic omits the private path and terms, and with several files it gives the number of the file on the command line. Keep the files private and outside both the repository and the report inputs: only their paths, not their terms, go in the command arguments. Comma-separated `SANITIZE_REPORTS_EXTRA` terms stay out of the sanitizer’s command arguments, but inline assignments can still enter shell history, and environment variables can be inspected or inherited by child processes.
- With `--extra-file`, a term checks a word boundary only on an edge that is a letter, digit or `_` (so `alpha-` also hides the start of `alpha-beta`); without it a term needs a non-word character on both sides. With it the terms are applied in rounds, and a file needing more than 8 rounds is an error and is left unwritten; a place rewritten in several rounds is counted once.
- Two overlapping extra terms are not merged (`ab-cd` and `cd-ef` on `ab-cd-ef` leave `-ef`). The other rules run before the extra terms and can rewrite a part of one, and the rest stays visible.
- A command-line parsing error never repeats an argument value: an unknown or ambiguous option is named up to its `=`, and a stray word is only counted. A PATH that does not exist is named in its own error, or, when extra terms were given (from any source), by its number among the PATHs.

Exit codes: 0 ok, 1 file error, 2 bad usage, 3 findings (`--scan` only), 4 shield core unavailable or failed (bun not on PATH, the shield bridge missing from an incomplete copy, or no answer from the bridge within its deadline: 120 s plus about 1 s per million characters of the request). When several apply, the first of 2, 4, 1, 3, 0 wins. With `--json` in write mode, a shield failure part-way prints `{"aborted": true, "files": [...]}` on stderr, listing the files already rewritten.

Install globally from a clone: `ln -s <clone>/sanitize_reports.py ~/.local/bin/sanitize-reports`. In a plugin install run it as `uv run "${CLAUDE_PLUGIN_ROOT}/sanitize_reports.py"`: the installed plugin folder carries its version and changes on every update, so a link into it goes stale. The script starts with a uv script header (Python 3.12+), so a link needs uv on PATH; the same holds for shield_scan_cli.py and gitignore_audit.py. Tests: `uv run --with pytest pytest -q`.

## shield-scan

`shield-scan [scan.ts options] [root]` runs the vendored secrets-shield scanner (`vendor/secrets-shield-core/scan/scan.ts`) under [bun](https://bun.sh): a separate command with its own exit codes; `sanitize-reports` output and exit codes do not change. Every argument goes to scan.ts as given (`--out PATH`, `--redact`, `--passes`, `--all`, ...; see the header of `vendor/secrets-shield-core/scan/scan.ts`), except that a relative root or `--out` path is made absolute against the folder you ran it from, and with no root that folder is passed as the root. It sets `SHIELD_SCAN_VERSION` to the `version` in this repo `pyproject.toml`, which is the `plugin_version` of the summary line. `--out` must be outside any git work tree.

Exit codes: scan.ts own, passed through: 0 complete with no findings, 1 findings, 2 usage or fatal error, 3 incomplete scan. The wrapper adds 4: bun not on PATH. It exits 2 when `vendor/secrets-shield-core/scan/scan.ts` or `pyproject.toml` cannot be read. A child killed by a signal exits 128 plus the signal.

bun runs from this repo folder, never from the scanned one: bun loads `bunfig.toml` (a `preload` runs code) and `.env` from its working folder, so a scan run from inside an untrusted tree would otherwise execute that tree own `bunfig.toml`.

Install globally from a clone: `ln -s <clone>/shield_scan_cli.py ~/.local/bin/shield-scan`. In a plugin install run it as `uv run --no-project "${CLAUDE_PLUGIN_ROOT}/shield_scan_cli.py"`: the installed plugin folder carries its version and changes on every update, so a link into it goes stale. Tests: `uv run --with pytest pytest -q tests/test_shield_scan_cli.py`.

## gitignore-audit

`gitignore-audit` (skill `skills/gitignore-audit/SKILL.md`, script `gitignore_audit.py`) lists the files and folders a repo `.gitignore` should cover and does not: env files, keys and certificates, credentials, logs, editor litter, dependency and build output, caches and `*_dev` folders (the table is the `CLASS_TABLE` constant), plus untracked files in which the vendored scanner finds a secret (path and kind only, never a value; files over 1 MiB, binary files and files in the listed folders are not scanned; without bun the secret check is skipped with a warning). It prints a numbered list; `--apply SELECTION` appends only the chosen patterns to the `.gitignore` of the target repo and prints the `git rm --cached -- <path>` lines for tracked matches, which it never runs. SELECTION is `all`, numbers and ranges to include (`--apply '1,3,5-7'`), or one `!` followed by numbers to leave out (`--apply '!2,4'` adds every row but 2 and 4). Always put it in single quotes: an unquoted `!` is history expansion in an interactive zsh or bash.

`uv run --no-project gitignore_audit.py [--repo PATH] [--json] [--apply SELECTION [--expect ID]] [--no-secret-scan]`. The list ends with a `list id: <id>` line (`list_id` in `--json`); pass it to `--apply` as `--expect <id>` and the run refuses with exit 2, writing nothing, when the repo changed and the fresh list has another id, so the numbers you chose cannot land on other rows. Without `--expect` `--apply` maps the numbers onto a fresh scan as before; `--expect` without `--apply` is exit 2. File names are printed with control, bidi and zero-width characters made visible; a tracked file whose name has them gets a "not runnable as shown" line instead of a `git rm` command. Exit codes: 0 nothing to add (or applied), 1 git, file or scanner error, 2 usage error, 3 candidates exist. Tests: `uv run --with pytest pytest -q tests/test_gitignore_audit.py`.

## What it redacts

- PEM private keys; API tokens (Anthropic, OpenRouter, OpenAI, GitHub, GitLab, Slack, AWS, Google, Hugging Face, npm, Docker Hub `dckr_pat_`/`dckr_oat_`, JWT); Bearer values; SSH public keys.
- Credential assignments (`password`, `secret`, `token`, `api_key`, `cookie`, ... also with a prefix such as `GITHUB_TOKEN`): value only, when it is 8+ non-space chars and quoted or mixes letters and digits. A JSON-escaped quoted value (`\"...\"`) is hidden with its escapes kept, also when the value itself holds escapes because JSON text stands inside a JSON string (`\\n`, `\\\"`, `\\u00e4`), and a redaction never ends inside a JSON escape, so a JSONL line still parses (escapes are read one JSON string deep: a value nested deeper stays visible); a code call after the key (`token = randomBytes(32)`) is redacted like any value.
- Maven `settings.xml` `<password>`/`<passphrase>` literals (6+ chars; `${env.X}` and `{encrypted}` values stay) and `.npmrc` `:_authToken=` literals (16+ chars; `${NPM_TOKEN}` stays): value only.
- Usernames and passwords in URL logins; emails (except noreply and example addresses).
- Payment card numbers (kind `card`) -> `[REDACTED CARD]`, on every run with no flag, by the shared shield core rule (`vendor/secrets-shield-core/core/cards.ts`). A bare run of 13 to 16 digits, or a run of 17 to 19 digits with a card word (card, credit, debit, visa, mastercard, amex) before it on the same line, or a standard grouping (4-4-4-4, 4-6-5, 4-6-4, 4-4-4-4-3, joined by one space or one dash), not inside a longer digit or word run, passing the Luhn check AND starting with a known issuer prefix of the right length (Visa, Mastercard, American Express, Discover, JCB, Diners Club). Luhn alone passes about 1 in 10 random digit runs, so a millisecond timestamp would be hidden. It hides LESS than the former Python rule, which only ran under `--group pii`: a bare 17 to 19 digit run with no card word, or a non-standard grouping, stays visible (the misses are listed in `KNOWN-MISSES.md` of [secrets-shield-core](https://github.com/Emasoft/secrets-shield-core), at the tag that `vendor/secrets-shield-core/UPSTREAM.json` names).
- Paths: only the home prefix is masked, by the shield core home rewrite: the real home, `/Users/<name>`, `/home/<name>`, Git Bash `/c/Users/<name>` and WSL `/mnt/c/Users/<name>` -> `~`; a Windows home `C:\Users\<name>` (any drive letter, any letter case of `Users`, separators `\`, `\\` or `/`, names with `@` or `$`) -> `%USERPROFILE%`, with the separator after the name kept. A Windows name may hold single inner spaces (`C:\Users\Your Name\x` -> `%USERPROFILE%\x`) when a separator follows it; without one it stops at the first space. `Public`, `Default`, `Default User` and `All Users` stay (under `/Users` and `/home` too), and so does `/Users/Shared`. Every other path (project root, plugin roots, `/Volumes/<name>`, temp dirs, `/private/tmp/...`) stays as written, because it carries no account name. A Claude project slug of another user, `-Users-<name>-` (or `-home-<name>-` after a slash), -> `-Users-USER-` (`-home-USER-`).
- Username -> `USER`, hostname -> `HOST`, `--extra` terms -> `[REDACTED]`. The username and hostname are detected from this machine, or given with `--user` and `--host` (see above), which replace the detection.

## Opt-in groups

Off by default (they hide forms that are ordinary text in many reports); enable with a repeatable `--group NAME`, also with `--scan`, `--dry-run` and `--json`. The groups are `ssh-login` and `uuid`: `ssh-login` runs after the secret shield call and before the rules above; `uuid` runs after the secret, credential, email and home-path rules above and before the username, hostname and `--extra` terms, and never inside a secret-shield marker. `--json` names their kinds. The former `pii` group is retired: payment card numbers are always hidden (see above), and `--group pii` is bad usage (exit 2, nothing on stdout, file unchanged), like the retired `windows-home` group.

- `ssh-login` (kind `ssh-user`): the user of `user@host` on a line (up to `;`, `|` or `&`) that holds the word `ssh`, `scp`, `sftp`, `rsync` or `mosh`, options between included, and in `ssh://` URLs -> `[REDACTED]@host`. The user `git` stays (a service account). One replacement is counted per command line.
- `uuid` (kind `uuid`): an id of 8-4-4-4-12 hex digits, any version and either letter case, such as a Claude session or message id (`id=<uuid>:0`, `agent-<uuid>.jsonl`) -> `[REDACTED UUID]`, when no letter or digit touches it on either side; a dash or an underscore may, so in a longer dashed hex chain only an 8-4-4-4-12 run is hidden and the rest stays. The ID inside a secret-shield marker stays, because restore reads it. A UUID that an earlier rule already hid (the value of `token: <uuid>`, for example) counts under that rule's kind. It is opt-in so that a report citing a public UUID can keep it.

## What it cannot see

It matches shapes, not meaning. It cannot know system state (a hostname or account name outside the listed terms), secrets without a recognisable shape or key name, quoted configuration with free-form values, or text in binary / non-UTF-8 files (skipped). It is a backstop, not a gate: review reports that matter before publishing.

With `--stdin` the whole input is held in memory and sent to bun as one JSON line: there is no size cap, so a very large stream costs memory in proportion.

A Windows home path in prose is read by the shield core, which takes a name with single inner spaces when a separator follows it directly: `C:\Users\user and/or` becomes `%USERPROFILE%/or`, so the two words `user and` are hidden as one name and the rest of the word stays visible.

Windows home limits, all from the core rules: a name stops at the first character that is not a letter, digit, `_`, `.`, `@`, `$` or `-`, so for the path tail `Aa&Bb\x` under `C:\Users\` the part after the `&` stays visible (the same holds for `! # % ~ ( ) { } ^`); a drive letter glued to a name character, a dot, a backslash or a slash that follows a name (`dir-C:\Users\user`, `/foo/C:\Users\user`) is not read as a drive and the path stays unchanged.

## License

MIT, see [LICENSE](LICENSE).
