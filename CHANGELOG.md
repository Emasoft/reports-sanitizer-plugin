# Changelog

All notable changes to this project will be documented in this file.

## [0.3.3] — 2026-11-29

### Bug Fixes

- **hooks:** Fail the commit when the janitor is installed but its gate stub is missing (3e4ee64)
- **hooks:** Tell a non-executable janitor stub apart from a missing one (7599103)
- **sanitize:** Linear-time cred, url and key rules; bridge deadline; safer output (3898ec6)
- **audit:** 3.12 headers, scanner errors as messages, --expect list id, safe names (f365c35)

### Documentation

- **sanitize:** Cite the transferred issue, the old repo is deleted (09e0d29)
- Refuse janitor proposal TRDD-0YC74610, unreleased commits are intended (92a8f6e)
- **memory:** Publish.py needs cpv_network_resilience.py (4fb4945)
- **memory:** Drop the PROJECT page link down to a LOCAL page (15b0d0e)
- **readme:** Exit 4 causes, aborted JSON, install from a clone, --expect list id (5a1ad22)
- **skill:** Sanitize-reports exit 4 causes and the scan findings file (b86ff01)
- **skill:** Gitignore-audit passes the list id to --apply as --expect (7b856bb)
- Cancel janitor proposal TRDD-ONMZLICE, its condition is resolved (5196875)
- **memory:** Record the linear-time regex fix and the rejected candidates (590c07d)
- **skill:** Do not claim every scan run writes a findings file (853d73a)
- **readme:** The bridge deadline grows with request characters, not input MB (d9ef6aa)

### Miscellaneous Tasks

- **hooks:** Run the janitor secret-shield gate in pre-commit (428e746)
- **cspell:** Words of the new tests and a cut-off word in a janitor card (b61086c)

### Styling

- **hooks:** Indent pre-commit with tabs (shfmt) (18a7325)

### Testing

- **sanitize:** Pin the missing-bridge message and the getuser fallback (d099c1c)
- **sanitize:** Make the url and key timing tests fail on the old code (303b2ae)
- **sanitize:** Keep real identity out of the missing-bridge test (d89b46c)

### Build

- Drop the shield-scan entry point that was never installed (e239955)
## [0.3.2] — 2026-11-29

### Bug Fixes

- **publish:** Ship cpv_network_resilience.py so release pushes retry (c7e3398)
- **cspell:** Ignore git-cliff commit hashes in parentheses (b7826bb)

### Documentation

- Close TRDD-W8HNAI93, released in v0.3.1 and legacy issue 1 closed (b10a504)
- Withdraw janitor proposal 7R6M6PLL, the memorize-nudge finding is gone (1ca039a)

### Miscellaneous Tasks

- Bump version to 0.3.2 (45e9656)
## [0.3.1] — 2026-11-29

### Bug Fixes

- **sanitize:** Cred rule keeps JSONL valid and skips code calls (TRDD-W8HNAI93) (392ce4b)
- **sanitize:** Drop the code-call skip from the cred rule (TRDD-W8HNAI93) (29b83ab)

### Documentation

- Close TRDD-MRU56J4R, released in v0.3.0 and issue 1 closed (df37a25)
- Close janitor proposal 7R6M6PLL in the withdrawal form (315b598)
- 7R6M6PLL stays open with measured progress; track janitor card 0YC74610 (9f10b47)
- Track PROJECT-scope memory, first page on the sanitize_text order (8176152)
- TRDD-7R6M6PLL note now states the measured PROJECT-scope result (a2dc2a5)
- Janitor split the oversized PROJECT memory atom in two (b6152af)
- TRDD-HFJT8QHV and S9Y7FUSR point at the transferred specgrep issue (4ebdaaf)
- Add TRDD-W8HNAI93, the cred rule breaks JSONL (legacy issue 1) (9aa2f2b)
- **spec:** Vendored core paths and the uuid group (TRDD-HFJT8QHV) (d4defe3)
- TRDD-W8HNAI93 takes the reviewed cred-rule design (26808bd)
- Close TRDD-HFJT8QHV, spec edited through specgrep edit --path (720ebf8)
- **spec:** Rule c covers JSON-escaped values and code calls (TRDD-W8HNAI93) (d2dfac6)
- TRDD-W8HNAI93 to human_review, four of five boxes met (cadcdda)
- Close TRDD-S9Y7FUSR, the vendored scanner goal shipped (c54ba28)
- **spec:** Rule c redacts a code call like any value (TRDD-W8HNAI93) (e3776a4)
- TRDD-W8HNAI93 matches the dropped code-call skip (2b3ec17)
- PROJECT memory pages for publish, vendor sync, scanner, audit and core (ba9f9e8)
- Drop a memgrep atom id from the TRDD-7R6M6PLL note (cspell) (3a9ebbf)

### Miscellaneous Tasks

- WHY comment on the .claude/ ignore lines (28680f6)
- Correct the .claude/ ignore comment to what was measured (998fa17)
- Bump version to 0.3.1 (b37264e)
## [0.3.0] — 2026-11-29

### Documentation

- Close TRDD-G3MYQGZ3, its release box verified (2752864)
- TRDD-HFJT8QHV blocked on the missing specgrep verb, target corrected (d92b47a)
- Close five of the six janitor advisory proposals on verified state (c8fc67e)
- Close five janitor advisory proposals in the janitor's own forms (9c9bbb2)
- TRDD-MRU56J4R to human_review, TRDD-S9Y7FUSR parked behind its docs child (3c7447a)
- TRDD-MRU56J4R STATE and release path, README typo (TRDD-MRU56J4R) (0127278)
- TRDD-MRU56J4R STATE records that complete stays open under release-via publish (b9322f7)
- TRDD-MRU56J4R NEXT ACTION releases before the move to complete (c155308)

### Features

- **sanitize:** Opt-in --group uuid hides UUID-shaped ids (TRDD-MRU56J4R) (eca9896)

### Miscellaneous Tasks

- Bump version to 0.3.0 (751b082)
## [0.2.1] — 2026-11-28

### Documentation

- Close TRDD-URPQJEEF, v0.2.0 released (6985c1d)
- Add TRDD-AQL6D12F (re-pin secrets-shield-core to v0.1.2) and the janitor card N2NIFU9C (ec97dbb)
- Record the v0.1.2 tag, the re-pin commits and the push blocker on TRDD-AQL6D12F (2a1b5fc)
- TRDD-AQL6D12F core v0.1.2 pushed, core issues #1-#3 closed, box 3 ticked (d259cf2)
- Close TRDD-AQL6D12F, core v0.1.2 out and the janitor session told (bdf0b0e)
- TRDD-X0AU0JV7 shipped in v0.2.0, box 3 still open on UBS findings (4dbbaaa)
- TRDD-X0AU0JV7 mark the 2026-11-27 STATE text as history (7b0962b)
- TRDD-X0AU0JV7 record the UBS result on the vendored v0.1.2 core, box 3 open (b544c5f)
- Close TRDD-X0AU0JV7 with its UBS box struck, and keep the janitor proposal 0IK68M4Y (7708b05)

### Miscellaneous Tasks

- **cspell:** Learn untick, from the CHANGELOG entry of 6b1c5c8 (9863316)
- **core:** Re-pin vendor/secrets-shield-core to core 52f5c35 with the core's vendor_into.py (TRDD-AQL6D12F) (57dd65d)
- **core:** Pin vendor/secrets-shield-core to tag v0.1.2 (TRDD-AQL6D12F) (aad815c)
- Bump version to 0.2.1 (9081a20)
## [0.2.0] — 2026-11-28

### Bug Fixes

- Clear the CPV README, drift and test-coverage warnings (TRDD-URPQJEEF) (afbc72f)
- **core:** Drop the --pull writer from sync_core.py, keep only --check (TRDD-URPQJEEF) (9cf6c34)
- Clear the CI-parity bandit and cspell failures (TRDD-URPQJEEF) (139033b)
- Add the vendored fixture fragment Ojua to the cspell words (TRDD-URPQJEEF) (afc95bf)

### Documentation

- Add TRDD-X0AU0JV7 to vendor secrets-shield-core v0.1.1 (f306f16)
- Record the TRDD-X0AU0JV7 commit, issues and janitor report (41932b4)
- Untick box 3 of TRDD-X0AU0JV7, the vendor bun test still has 3 timing failures (6b1c5c8)
- Tick box 3 of TRDD-X0AU0JV7, the vendor bun suite passes at normal load (ee1d2df)
- Add TRDD-URPQJEEF to fix the CPV findings before v0.1.4 (ea2ecae)
- Record the CPV findings and scope on TRDD-URPQJEEF (773146f)
- Record the owner decisions on TRDD-URPQJEEF (097caaa)
- Add the STATE block to TRDD-URPQJEEF (adef7b0)
- Add TRDD-2H7DI602 for a gitignore-audit skill with numbered selection (c9400d7)
- Record approval and verified review decisions on TRDD-2H7DI602 (d5824c0)
- Park TRDD-MRU56J4R for issue 1, an opt-in uuid redaction group (34161d9)
- Close TRDD-2H7DI602, gitignore-audit skill shipped in e63187f (e7b7936)
- Track the janitor proposal cards and record the publish order on TRDD-URPQJEEF (0c0daf6)
- Update TRDD-URPQJEEF state, publish waits on CPV#293 (b8935cf)
- Record the CPV v5.29.0 plan on TRDD-URPQJEEF (6a50555)
- List every CPV pin site on TRDD-URPQJEEF D7 (9656927)
- Record the v5.29.0 gate results on TRDD-URPQJEEF (3bfdb23)

### Features

- Add the gitignore-audit skill, a numbered list of patterns the .gitignore should hold (TRDD-2H7DI602) (e63187f)

### Miscellaneous Tasks

- Ignore the private file classes .env.*, id_rsa*, *.pem, *.key, *.log (TRDD-URPQJEEF) (ffb5471)
- **ci:** Pin CPV to v5.29.0 in publish.py, ci.yml and release.yml (TRDD-URPQJEEF) (dbb5a39)
- **ci:** Pin CPV to v5.29.1 in publish.py, ci.yml and release.yml (TRDD-URPQJEEF) (c269dce)
- Bump version to 0.2.0 (14be5c5)

### Refactor

- **core:** Vendor Emasoft/secrets-shield-core v0.1.1 as one pinned directory (TRDD-X0AU0JV7) (2ea8952)

### Testing

- Build the PEM fixtures at runtime so scanners see no key block (TRDD-URPQJEEF) (90d820b)
## [0.1.3] — 2026-11-27

### Bug Fixes

- Bound subprocess waits and close the leaked devnull descriptor (UBS findings) (fa5c3fd)

### Documentation

- **reports:** CPV agent final report for the reports-sanitizer 0.1.2 publish (2efd961)
- **reports:** Clear the two markdownlint nits that blocked the 0.1.3 publish (d984ea5)

### Miscellaneous Tasks

- **cspell:** Learn ctcompare and shutil for the UBS verdict report (416e135)
- Bump version to 0.1.3 (b7b2d6f)
## [0.1.2] — 2026-11-27

### Bug Fixes

- **ci:** Check out the repo before notify-marketplace reads plugin.json (9c8530c)

### Miscellaneous Tasks

- Bump version to 0.1.2 (3e0d50c)
## [0.1.1] — 2026-11-27

### Bug Fixes

- **cli:** Count unreadable directories as file errors (TRDD-ZADXHV6W) (ddc7a50)
- **bearer:** The Bearer rule stops at a line break; re-pin core to janitor e05a7f19 (TRDD-L1I0FP5T) (27671e3)
- **paths:** Re-pin the core to janitor 09d5d5e6, a home after } or ) is hidden again (TRDD-L1I0FP5T) (aec2cf5)
- **paths:** Re-pin the core to janitor 5edc66b3, a long path in JSON text is hidden again (TRDD-L1I0FP5T) (ef2a78f)
- **core:** Drop baseUrl from core/tsconfig.json, which tsc 7 refuses (TRDD-L1I0FP5T) (e3ba831)
- **sanitize:** Term rules never rewrite inside a shield or janitor marker (TRDD-RMZBXBU1) (3b3cb85)
- **plugin:** Clear the CPV --strict lint and path findings; install bun in CI (04f7b0e)
- **secrets:** Write three fake test values and two kind ids so trufflehog does not read them as tokens (ffae450)
- **lint:** Stop ruff from parsing the POSIX-sh pre-push hook as Python (CPV#272) (ae80b4e)
- **ci:** Clear the bandit and cspell CI-parity gates; install gitleaks in the test jobs (326f581)
- **ci:** Fetch gitleaks over https only, URL on its own line (6f7b7f8)
- **tests:** Neutral ids for the fake-token cases; two cspell words (1d484f3)

### Documentation

- **card:** ZADXHV6W STATE records increments 1-3 (TRDD-ZADXHV6W) (b56aba3)
- **card:** ZADXHV6W STATE records increments 4-5b; README and spec name the Windows inner-space rule (TRDD-ZADXHV6W) (878bcdf)
- **card:** ZADXHV6W records the swap and its evidence (TRDD-ZADXHV6W) (28851b3)
- **card:** Close ZADXHV6W - merged shield core is live in main (TRDD-ZADXHV6W) (224c7da)
- **cli:** Say why --project-root is still accepted (TRDD-L1I0FP5T) (58668bf)
- **cards:** Plan the vendoring of the janitor secrets-shield scanner (TRDD-S9Y7FUSR) (bc614ab)
- **cards:** Record decision D2, the scanner version from the environment (TRDD-S9Y7FUSR) (b32d96e)
- **cards:** Record the landed commits of TRDD-B2V8X1U8 and TRDD-UJNN6NN1 (568ab6e)
- **cards:** Archive UJNN6NN1, B2V8X1U8 and KCU6MPCK; add HFJT8QHV and the parity report (TRDD-S9Y7FUSR) (21c510d)
- **cards:** Close RMZBXBU1, IJ9C8MBE and MQBHELFC (TRDD-S9Y7FUSR) (a6ba2fb)
- **reports:** CPV agent publish status for the reports-sanitizer plugin (84d4e76)
- **reports:** Refresh the CPV agent publish status after the final-tree checks (ace0017)
- **reports:** Cite the --strict run on the current tree (validate-6) (f169228)
- **reports:** Record the publish.py trufflehog gate as the second blocker (c2bbd16)
- **reports:** State how each trufflehog finding was judged (88ecd47)
- **reports:** The trufflehog gate blocker is resolved; only CPV#285 remains (4c1c4ea)
- **cards:** Rewrite two example home paths in archived card ZADXHV6W (CPV#285) (fa4def2)
- **reports:** CPV#285 resolved; publish blocked by the ruff/pre-push canon defect (CPV#272) (b38547c)
- **tests:** Reword the ids comment (cspell) (562a10b)

### Features

- Sanitize-reports, a script that redacts secrets, paths and identity in report folders (d6fe6d2)
- **core:** Vendor the janitor secret shield core, pinned by hash (TRDD-ZADXHV6W) (37ba5ec)
- **shield:** Redact through the vendored secret shield core first (TRDD-ZADXHV6W) (bd2382e)
- **cli:** --scan and --json, exit 3 on findings (TRDD-ZADXHV6W) (077a894)
- Opt-in redaction groups pii, windows-home, ssh-login (TRDD-ZADXHV6W) (2f9c74c)
- Hide Docker Hub tokens, Maven XML passwords, npmrc authTokens; full Windows names with spaces (TRDD-ZADXHV6W) (54ce571)
- **core:** Re-pin the shield core to janitor 9dcaa0a3; drop three Python rules it now covers (fb4320d)
- **cli:** Add --stdin filter mode (TRDD-CZ490G83) (70217f5)
- **paths:** Mask only the home prefix, keep every other path as written (TRDD-L1I0FP5T) (8039916)
- **cli:** Remove the --project-root flag (TRDD-L1I0FP5T) (8d7b2a6)
- **core:** Re-pin the shared rule core to janitor 49a9d171 (TRDD-L1I0FP5T) (953ec92)
- **paths:** Home paths go through the shield core redactHome; Windows homes always on (TRDD-L1I0FP5T) (6dd9a74)
- **identity:** --user and --host replace the detected names; a name it would drop is bad usage (TRDD-L1I0FP5T) (37a685b)
- **identity:** --extra and SANITIZE_REPORTS_EXTRA fail fast too, through one predicate (TRDD-L1I0FP5T) (6b4a6aa)
- **core:** Re-pin to janitor 2b72f4f6 and pin the DRIVE_START guard with a bun-run timing test (TRDD-L1I0FP5T) (bdcfc10)
- **core:** Re-pin to janitor b58bd206 (TRDD-L1I0FP5T) (12837bb)
- **core:** Re-pin to janitor b2217fc6, vendoring the card pass (TRDD-L1I0FP5T) (85bda98)
- **pii:** --group pii uses the shared core card rule through bridge op cards (TRDD-L1I0FP5T) (f2def51)
- **cards:** The core card rule runs on every run; --group pii is retired (TRDD-L1I0FP5T) (1c5d0e5)
- **core:** Re-pin to janitor f5f0e04a, vendoring the email pass (TRDD-L1I0FP5T) (5cd08ff)
- **core:** Re-pin to janitor 988720bb, home.ts spaced-name hand loop (TRDD-L1I0FP5T) (ede330d)
- **core:** Re-pin to janitor e870610e, vendoring the pass pipeline (TRDD-L1I0FP5T) (b8d9224)
- **bridge:** Every op is one redactAll call, the pass order lives in the core (TRDD-L1I0FP5T) (1ab8670)
- **core:** Re-pin to janitor 8b5fe69f, vendoring the email option and redactJsonLine (TRDD-L1I0FP5T) (1ad71fb)
- **email:** The email rule is the shared core pass through bridge op email (TRDD-L1I0FP5T) (8eaa0b8)
- **core:** Re-pin to janitor 507c5f7c, vendoring stringSpans and the json-line test (TRDD-UJNN6NN1) (4ae7fbf)
- **scan:** Vendor the janitor scanner scripts/shield_scan at aac4efb4 under a second pin (TRDD-KCU6MPCK) (cac940d)
- **shield-scan:** A shield-scan command runs the vendored scanner, never in the scanned folder (TRDD-IJ9C8MBE) (8ea5028)
- **sanitize:** Neutralize terminal control and invisible characters (TRDD-G3MYQGZ3) (405fecc)
- **plugin:** Add the reports-sanitizer plugin manifest and the sanitize-reports skill (dd60143)

### Miscellaneous Tasks

- MIT license and CODEOWNERS (16c9a12)
- Dev project file and the merge plan card (TRDD-ZADXHV6W) (8764b3b)
- **core:** Re-pin the vendored shield core to janitor 058979bf (TRDD-ZADXHV6W) (492aafe)
- Ignore .trashcan and .janitor state (6edb531)
- **pipeline:** Add the CPV canonical pipeline (standardize --fix) (bac2939)
- **core:** Re-pin the vendored secrets-shield core to janitor 4153503e; SHIELD_SCAN_VERSION (52500ea)
- **reports:** Move tracked reports to docs/reports and ignore /reports/ for CPV --strict (a098d15)
- **core:** Re-pin the vendored secrets-shield core to janitor e3f0db83e (3fd7f37)
- Bump version to 0.1.1 (f429a6e)

### Refactor

- **core:** Move the vendored shield core to hooks/secret-shield, the janitor layout (TRDD-B2V8X1U8) (cbb7bfc)

### Testing

- **core-pin:** Do not count macOS .DS_Store; ignore it in git (TRDD-ZADXHV6W) (2721071)
- **core:** Vendor the pass pipeline tests from janitor e870610e (TRDD-L1I0FP5T) (053e17b)
---
*Generated by [git-cliff](https://git-cliff.org)*
