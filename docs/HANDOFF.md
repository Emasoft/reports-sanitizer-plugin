# Handoff

State on 2027-01-02, written for the Claude that continues this project from the GitHub repository alone. The old work folder and its clones are gone. Released version: 0.3.3. Nothing of the work below is merged or released.

## Where the code is

Branch `chore/cloud-migration` holds everything: `main`, all open pull requests and the move to the new layout. Continue there, or on `main` once the owner has merged it.

| Pull request | Branch | Content | State |
| --- | --- | --- | --- |
| #17 | `fix/audit-findings` | issue #14: file handling | ready |
| #18 | `fix/audit-smaller` | issue #16: workflows, tests, documents | ready |
| #19 | `fix/gitignore-audit` | issue #15 | ready |
| #20 | `fix/push-scan` | issue #16: push hook scans what is pushed | ready, the owner wants to look at `git-hooks/` |
| #11 | `feat/core-v0.4.1` | core v0.4.2 | comes in with #21; the migration branch moves the pin on to v0.4.4 |
| #21 | `fix/text-loss` | issue #12, points 1 and 2; contains #11 and #17 to #20 | **do not merge alone**: key lines beside a label stay readable there, fixed in 3921efc on the migration branch. Rule to approve. GitGuardian is red: false alarm on a code comment in commit 50ad69f |
| #22 | `fix/missed-secrets` | issue #13 and point 3 of #12; contains #21 | draft, 12 rules to approve. The branch on GitHub stands on the faulty commit 3d250ad: do not use it. The corrected commits are in the migration branch |
| none | none | issue #23: decorator lines of a diff | fixed and tested in the migration branch |

Merging the migration branch brings all of them in at once. Then close the pull requests and the issues #12 to #16, #23, #24 and #26.

## Decisions that wait for the owner

1. May `chore/cloud-migration` be merged into `main`? It includes every pull request above, so it also needs the answers below.
2. The rule for text around keys and credentials: card `TRDD-JTJ5SG3T`.
3. The 12 rules for missed secrets: card `TRDD-Z0IDIVUU`.
4. The new push hook in `git-hooks/pre-push`.
5. For #22: keep the test rows under the name `passwords`, keep commit c7f7c48 (it holds split test literals, against the rule in `CLAUDE.md`) in the history, and approve the rules before the merge, not before the pull request.
6. The tests hold made-up secrets that are put together at run time (`"rk" + "_live_" + ...`). Twelve test files on `main` already did so. The owner was asked whether that is right and has not answered; the values went to GitHub with this migration, because the owner ordered all work to be moved there.

## What a merge changes for users

- Exit 1 for a PATH that is itself a symbolic link, for a second hard link of a changed file, and for a file that changed while it was read. Links inside folders are only skipped.
- `gitignore-audit` exits 3 for tracked files that are already ignored, refuses a linked `.gitignore`, and exits 128 plus the signal when it is stopped.
- The push hook refuses a push under another branch name, and scans the whole history when the default branch of the remote is unknown; that scan stops at two old fake values. A run of CPV `standardize` would undo the hook.
- More is hidden: about 25 lines of 2,214 local reports were false alarms (measured with an older core).
- The scripts moved from the root folder to `src/`. Old links to the root files break; the `SessionStart` hook makes new ones.
- Releases are slower: the build caches are off in CI.

## Open work, in this order

1. **Issues #24 and #26: core v0.4.4.** Done in the migration branch. On 22,001 made-up lines every output line is the same as with v0.4.3 and with v0.4.2. Close both issues with the merge.
2. **A review of the last changes.** Three independent reviews ran on issue #13 (`reports/review/`). What came after the third one had none: the separator before a dash and an at sign in JSON strings, the rule for key blocks that an earlier run masked in part (found by the review bot on #25), the end of `curl` and `docker login` lines, the lists of places for each rule (`PLACES`), extra terms with an underscore before the names, calls behind a semicolon. One known cost: a password of 4 or 5 characters before a call (`password=Sum3;Go("x")`) stays visible, as on `main`; commit 48139c8 hid it.
3. **Whole runs of the final code** are not measured: `scripts/dev/cpu_whole_run.py`. The credential step alone took 0.35 to 0.60 times the processor time of `main` on commit 49c03f5 (50 KB, 1 MB and real files), 0.41 to 0.95 times with the new steps around it. The figures in the text of #22 come from the older commit 48139c8.
4. **Issue 30 of secrets-shield-core:** report there when issue #13 is merged and tested. In v0.4.2 its bridge operation `jsonl` hides values behind `\n`, `\t`, `\r` and `\u003c`, except an assignment right behind `\u003c`; repaired for 0.6.0.
5. **Publishing pipeline** in the strict CPV form: card `TRDD-NYQANK3P`, work so far on branch `wip/canonical-pipeline`. `reports/publish-review/` holds the faults found in the present `publish.py`, a CPV template. Blocked by `Emasoft/claude-plugins-validation` #400 and #409 and `Emasoft/secrets-shield-core` #37, all open on 2027-01-02.
6. **Cards:** after the merges close the cards in `human_review` (1U5EVBSL, EJGV306W, AIIPFGVJ, LMW9LHXZ, 2SVDBTAT, 3CT5ATK4, 6YSS62CV, 7U61LEO0) and bring RBN29LYO, D1IUJ3M3 and B9TH95IR up to date.
7. **Release:** a decision of its own. The path is in card `TRDD-D1IUJ3M3`: prepare the version on a branch, merge its pull request, then publish the reviewed commit. Never publish from an unmerged branch.

## Known limits

They are in the README under "What it redacts" and in the text of #22. The ones that are easy to forget:

- Code behind a semicolon with a number in its brackets (`;render(app,1)`), `;return!0` and `;if(!ok)stop()` loses a part. Looser exceptions leaked twice, so this stays.
- Hidden without need: `DB_PASS=~/secrets/db2.txt`, `password=None,maxLength8`, prose after `Cookie:`, a folder of a site after an encoded `/home/`.
- In `12-@app.post` (`grep -n -A`) the number is taken for the name of an address.
- A provider key right behind a single backslash still gives a JSON line that does not parse, as on `main`.
- A piece of a password can stay readable when it looks like a harmless URL parameter (`&SCA=`), as its name.
- Windows is not tested.

## Traps

- On the owner's machine a tool commits by itself at the end of a turn (`Auto-commit: claude-autocommit`). It can commit a part of what is staged.
- CPV takes a list of shell commands inside one regex for command injection. `COMMANDS` is a word list for that reason; do not fold it back into the pattern.
- Ultimate Bug Scanner stops with exit 2 and no reason in the hook output when one function is too long for its data-flow analysis. Run its Python module directly to see the cause, and split the function. This is why `main()` of the sanitizer has helper functions.
- A commit on a loaded machine can take ten minutes in the gate. Read the new HEAD afterwards: the exit code of a command chain says nothing about the commit.
- `PLACES` in `sanitize_reports.py` lists where a match of each rule can begin. A new word in a pattern needs its place there, or values stay visible. `test_the_place_lists_miss_no_match` checks it.
- The `jsonl` form matters: a word behind `\n` in a JSON string is glued to the letter `n`. `add_separators` and `drop_separators` handle it.
- `tests/test_drive_guard_timing.py` measures wall time and can fail on a loaded machine. Repeat it alone before you look for a fault.
- Long lines: every pattern has to stay linear. `tests/test_regex_linear_time.py` and `scripts/dev/worst_case_speed.py`.
