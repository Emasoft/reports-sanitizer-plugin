# Handoff

State on 2027-01-02, written for the Claude that continues this project from the GitHub repository alone. The old work folder and its clones are gone.

**Everything is merged into `main` with pull request #25**, on the owner's order "merge everything" of 2027-01-02. That brought in the pull requests #11 and #17 to #22 and the fixes for the issues #12 to #16, #23, #24 and #26, and it approved the rules of the cards `TRDD-JTJ5SG3T` and `TRDD-Z0IDIVUU` and both hooks. No release was made: the last tag is 0.3.3. **But the marketplace entry names no tag, so a new install takes `main` as it is, under the version number 0.3.3.** An installed copy sees no update, because the number did not change. So treat `main` as public, and make the release soon.

One branch is left with work that is not in `main`: `wip/canonical-pipeline`, see below. It is unfinished and must not be merged as it is.

Kept on purpose: the test rows under the name `passwords`, commit c7f7c48 with split test literals in the history, and made-up secrets in the tests that are put together at run time.

## What the next release changes for users

- Exit 1 for a PATH that is itself a symbolic link, for a second hard link of a changed file, and for a file that changed while it was read. Links inside folders are only skipped.
- `gitignore-audit` exits 3 for tracked files that are already ignored, refuses a linked `.gitignore`, and exits 128 plus the signal when it is stopped.
- The push hook refuses a push under another branch name, and scans the whole history when the default branch of the remote is unknown; that scan stops at two old fake values. A run of CPV `standardize` would undo the hook.
- More is hidden: about 25 lines of 2,214 local reports were false alarms (measured with an older core).
- The scripts moved from the root folder to `src/`. Old links to the root files break; the `SessionStart` hook makes new ones.
- Releases are slower: the build caches are off in CI.

## Open work, in this order

1. **A review of the last changes.** Three independent reviews ran on issue #13 (`reports/review/`). What came after the third one had none: the separator before a dash and an at sign in JSON strings, the rule for key blocks that an earlier run masked in part (found by the review bot on #25), the end of `curl` and `docker login` lines, the lists of places for each rule (`PLACES`), extra terms with an underscore before the names, calls behind a semicolon. One known cost: a password of 4 or 5 characters before a call (`password=Sum3;Go("x")`) stays visible, as on `main`; commit 48139c8 hid it.
2. **Whole runs of the final code** are not measured: `scripts/dev/cpu_whole_run.py`. The credential step alone took 0.35 to 0.60 times the processor time of `main` on commit 49c03f5 (50 KB, 1 MB and real files), 0.41 to 0.95 times with the new steps around it. The figures in the text of #22 come from the older commit 48139c8.
3. **Publishing pipeline** in the strict CPV form: card `TRDD-NYQANK3P`, work so far on branch `wip/canonical-pipeline`. `reports/publish-review/` holds the faults found in the present `publish.py`, a CPV template. Blocked by `Emasoft/claude-plugins-validation` #400 and #409 and `Emasoft/secrets-shield-core` #37, all open on 2027-01-02.
4. **Release:** a decision of its own. The path is in card `TRDD-D1IUJ3M3`: prepare the version on a branch, merge its pull request, then publish the reviewed commit. Never publish from an unmerged branch. The commands `sanitize-reports` and `shield-scan` of the owner's machine pointed into the deleted folder and come back with this release.

## Known limits

They are in the README under "What it redacts" and in the text of #22. The ones that are easy to forget:

- Code behind a semicolon with a number in its brackets (`;render(app,1)`), `;return!0` and `;if(!ok)stop()` loses a part. Looser exceptions leaked twice, so this stays.
- Hidden without need: `DB_PASS=~/secrets/db2.txt`, `password=None,maxLength8`, prose after `Cookie:`, a folder of a site after an encoded `/home/`.
- In `12-@app.post` (`grep -n -A`) the number is taken for the name of an address.
- A provider key right behind a single backslash still gives a JSON line that does not parse, as on `main`.
- A piece of a password can stay readable when it looks like a harmless URL parameter (`&SCA=`), as its name.
- Behind a bare private-key header and a label, checksums and long random strings are hidden although they are no key, for up to 100 lines; sentences, paths, code, ids and UUIDs stay (`scripts/dev/compare_lost_text.py`). Version 0.3.3 hides all text there.
- `compare_masked_keys.py` counts pieces of 12 characters and more; shorter pieces beside a label are not measured.
- In an array of objects that is printed over several lines, a bare card number becomes a label without quotes.
- Windows is not tested.

## Traps

- On the owner's machine a tool commits by itself at the end of a turn (`Auto-commit: claude-autocommit`). It can commit a part of what is staged.
- CPV takes a list of shell commands inside one regex for command injection. `COMMANDS` is a word list for that reason; do not fold it back into the pattern.
- Ultimate Bug Scanner stops with exit 2 and no reason in the hook output when one function is too long for its data-flow analysis. Run its Python module directly to see the cause, and split the function. This is why `main()` of the sanitizer has helper functions.
- A commit on a loaded machine can take ten minutes in the gate. Read the new HEAD afterwards: the exit code of a command chain says nothing about the commit.
- `PLACES` in `sanitize_reports.py` lists where a match of each rule can begin. A new word in a pattern needs its place there, or values stay visible. `test_the_place_lists_miss_no_match` checks it.
- The `jsonl` form matters: a word behind `\n` in a JSON string is glued to the letter `n`. `add_separators` and `drop_separators` handle it.
- `tests/test_drive_guard_timing.py` measures wall time and can fail on a loaded machine. Repeat it alone before you look for a fault.
- CI runs `bun test core scan` in the checkout of the core, no longer all of its tests: the one in `tools/` builds the package of the core and needs its dev packages. The 1,595 library tests still run.
- Ten branches on GitHub are merged and can go (`git branch -r --merged origin/main`). The push hook refuses to delete them; the owner can do it on the web page.
- Long lines: every pattern has to stay linear. `tests/test_regex_linear_time.py` and `scripts/dev/worst_case_speed.py`.
