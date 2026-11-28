---
trdd-id: URPQJEEF
title: fix the CPV validation and security findings before the v0.1.4 publish
column: complete
status: archived
created: 2026-11-28T05:28:14+0100
updated: 2026-11-28T10:44:10+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-28T05:28:14+0100
implementation-commits: [90d820b, ffb5471, afbc72f, 9cf6c34, 139033b, afc95bf, dbb5a39, c269dce, 14be5c5]
---

# fix the CPV validation and security findings before the v0.1.4 publish

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-11-28

NEXT ACTION (2026-11-28 07:10): stage 5 (remote CPV v5.23.2) passes 0 blocking; a clean clone passes ci-preflight 12/12 (139033b bandit+cspell, afc95bf cspell). The only blocker left: publish.py stage 8 runs on the dirty tree, where checkov and trivy flag gitignored scratch (CPV#293). The owner chose (verbatim answer) "Wait for CPV#293" and asked to urge the CPV session, which was messaged. Then run publish.py --minor (0.1.3 -> 0.2.0, the new gitignore-audit skill). The janitor session decided the shared mechanism (its TRDD-030OUBEO): it matches D1, and it handed this session the core side (tools/vendor_into.py, core issues #1-#3, tag v0.1.2, re-pin), proposed to the owner. Older status: done and committed (90d820b fixtures, ffb5471 gitignore, afbc72f README/drift/test). CPV 5.28.0 validate_plugin --strict now: CRITICAL 0, MAJOR 1 (RC-164 sync_core.py, on hold per D1), WARNING 5 (4 by design for the remote-validation profile; notify-marketplace.yml keeps vendor/** instead of hooks/**). Security: RC-164 plus semgrep MINOR #287 and tirith WARNING #288 upstream. Open: wait for the ai-maestro-janitor session's install-mechanism decision, then implement D1 or take the new option to the owner; the strict gate stays blocked until RC-164 and #287 clear. Push and release wait for the owner.

## Approval log

- 2026-11-28T05:28:14+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-28T10:44:10+0100 — COMPLETE by main-agent@report-sanitizer. archived as complete (from column dev).

## Owner order (verbatim, 2026-11-28)

"fix all issues. use the cpv agent to devitalize the secrets patterns if they won't pass the cpv security scan."

## Findings (CPV 5.28.0 by hand, tirith 0.5.0 on a git archive export, 2026-11-28)

- MAJOR RC-164 scripts/sync_core.py:86: --pull writes fetched .ts files into the shipped tree (vendor/). A true positive: it is the threat the rule names. Not suppressed (owner rule: never bypass validation).
- MINOR semgrep dynamic-urllib scripts/publish.py:3578: CPV canon code with a fixed https constant; report upstream to Emasoft/claude-plugins-validation, do not edit canon.
- WARNING tirith: CPV parsed 0 of 299 self-reported findings; the 299 are in gitignored reports_dev/ and scripts_dev/ (tirith schema 5). A CPV defect; report upstream.
- tirith on tracked files: private_key_exposed x2 in tests/test_sanitize_reports.py (lines 61, 276, fake fixtures), sent to cpv-plugin-devitalizer-agent; 3 HIGH analysis_incomplete on workflow run blocks (not code findings). The vendored core patterns raised no finding in any scanner.
- WARNINGs: README has no installation section and no version badge; skills/sanitize-reports/SKILL.md named by no test; pipeline drift in .ruff.toml and .mega-linter.yml (comments only) and notify-marketplace.yml (checkout gate, vendor/** path filter); publish.py, pre-push, ci.yml and release.yml drift is by design for the remote-validation profile.
- Janitor proposal ZDNQY0T4: 5 private file classes not covered by .gitignore.

## Scope

In scope: every finding above in this repo. Out of scope here: core issues Emasoft/secrets-shield-core#1 and #2 (the ai-maestro-janitor session is asked who takes them), janitor proposals IVP6QVRK, 51HQU30C and 7R6M6PLL (they clear by a publish or are janitor-side), TRDD-G3MYQGZ3 and TRDD-S9Y7FUSR (not assigned). Push and release wait for the owner.

## Decisions

- D1 (owner, 2026-11-28, AskUserQuestion answer verbatim): RC-164 -> "Move the writer to core (Recommended)": the plugin keeps only the read-only sync_core.py --check; the --pull writer moves to Emasoft/secrets-shield-core, writing into a consumer repo. ON HOLD: the ai-maestro-janitor session asked (2026-11-28) that neither the core repo nor this vendoring change until it compares install options (vendored copy plus core-side writer, plugin dependency, submodule, package) against CPV 5.28.0; one mechanism will serve both plugins (its TRDD-030OUBEO). If it picks another mechanism, take it back to the owner.
- D2 (owner, 2026-11-28, verbatim): gitignore -> "Append all 5 (Recommended)"; committed as ffb5471.
- D3: PEM fixtures devitalized by cpv-plugin-devitalizer-agent (90d820b); runtime strings equal the HEAD literals, checked by parsing the HEAD blob.
- D4: upstream CPV issues filed instead of editing canon or suppressing: Emasoft/claude-plugins-validation#287 (semgrep MINOR in canon publish.py) and #288 (tirith scans gitignored folders, schema 5 not parsed).
- D5: core issues Emasoft/secrets-shield-core#1 and #2 stay unassigned until the janitor session's install decision.
- D6 (owner, 2026-11-28, verbatim): "so, fix all issues and publish the plugin new version". This overrides the janitor session's hold for the plugin side: sync_core.py keeps --check only, --pull is removed (clears RC-164); the core repo stays untouched and the shared install mechanism stays with the janitor session. The janitor's untracked proposal cards in design/proposals/ are committed as they are, because publish.py stage 2 needs a clean tree and design/ is tracked.
- D7 (2026-11-28, CPV session): CPV#293 ships in v5.29.0 (ci-preflight's checkov and trivy will scan a tracked-files copy). Consumers pick it up only by changing the literal pin @v5.23.2 to @v5.29.0 by hand; no re-standardize. Measured sites (2026-11-28): scripts/publish.py lines 795, 1635, 2015, 2085 and the docstring at 1995; .github/workflows/ci.yml 171 (comment) and 197; release.yml 67 (comment) and 95. The bump swaps the whole validator, so stages 5 and 8 and validate_plugin (drift) are measured again on v5.29.0 and may raise new findings. #288 (tirith) is not in that release. The CPV session will message when v5.29.0 is tagged.
- D8 (2026-11-28): pins moved to v5.29.0 (dbb5a39). Stage 5 on v5.29.0: 0 blocking. Stage 8 on the working tree still fails: cspell reads gitignored scripts_dev/ (#293 covered only checkov and trivy) and shfmt checks the extensionless canon git-hooks/pre-push, which CI's Mega-Linter v8.8.0 never lints (0 shfmt lines in the last green CI log; hook unchanged since v0.1.3). Both are CPV defects, filed as Emasoft/claude-plugins-validation#296; the hook is not reformatted to please a check CI does not run. Publish waits for the CPV fix, per the owner's choice.

## Acceptance checklist

- [x] publish.py stage 5 (remote CPV v5.29.1 --strict): CRITICAL 0, MAJOR 0, MINOR 0, NIT 0, WARNING 5 (4 by design, notify vendor/** path)
- [x] publish.py stage 8 ci-preflight: PARITY-CLEAN 12/12
- [x] v0.2.0 released (tag v0.2.0, commit 14be5c5), CI, Notify Marketplace and Release green, install smoke clean, marketplace entry at 0.2.0
- [x] upstream defects filed instead of suppressed: CPV #287 #288 #293 #296, core #3
