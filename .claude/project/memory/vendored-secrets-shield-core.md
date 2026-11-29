---
name: vendored-secrets-shield-core
description: "what is the vendored shield core folder / where does the shield core come from / which tag is vendored / can I edit a file under the vendor folder / how do I fix a bug in the vendored core / what does UPSTREAM.json pin / which file holds the token rules / where is the payment card pass / where is the email pass / where is the home path rewrite / what does pipeline.ts do / what does redact_bridge.ts do / where is the vault code / what does scan.ts do / what is claude-code-testing.ts for / why is probe.load.ts not run by the test gate / what does KNOWN-MISSES.md hold / which tests cover the shield core / where did string-spans.test.ts go / why does the vendored folder have a package.json and bun.lock"
ocd: 2026-11-29
lmd: 2026-11-29
publish-globally: false
metadata:
  node_type: memory
  type: reference
  tier: hub
  functionality: the vendored secrets-shield core: redaction passes, rules, scanner, vault and their tests
  globs: [vendor/secrets-shield-core/**]
---

# vendored-secrets-shield-core



^ATOM-2PBO-EZTS [desc: "core/ holds the passes (patterns, known, cards, email, home, rows, marker, pipeline, redact_bridge) and core/rules/ the token rule files", keywords: patterns.ts known.ts cards.ts email.ts home.ts rows.ts marker.ts pipeline.ts redact_bridge.ts rule.ts ai.ts cloud.ts code-hosts.ts dev-services.ts key-material.ts messaging-payments.ts token_rules redaction_passes pass_order core_folder, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

Detection passes in core/: patterns.ts holds the token redaction (redact, mark, countOf) and runs the rule files in its own set order; known.ts is the known-value index (Aho-Corasick, no RegExp) that hides the exact values a vault keeps; cards.ts is the payment-card pass (candidate runs checked by issuer and Luhn); email.ts is the email pass; home.ts is the home-directory rewrite (the caller passes the home literals); rows.ts decides which conversation rows get scanned and what row is stored instead; marker.ts is the one grammar of the vault marker [REDACTED-BY-SECRET-SHIELD. Type: kind. ID: uuid]. pipeline.ts is the single entry point that owns the pass order (secrets, cards, email, home); redact_bridge.ts is the line-JSON bridge (one request per stdin line) that lets Python callers use the core. Rule files under core/rules/, moved verbatim from patterns.ts: ai.ts (AI provider keys), cloud.ts (cloud credentials), code-hosts.ts (code host tokens), dev-services.ts (package registry and developer service tokens), key-material.ts (key material and generic credentials), messaging-payments.ts (messaging and payment credentials); rule.ts is the shape of one token rule.


^ATOM-757S-6724 [desc: "scan/ holds the scanner driver, worker, planners, vault and guards; test-support and core/tests/load hold the test shim and the timing tools", keywords: scan.ts fileset.ts worker.ts jsonl.ts redact.ts restore.ts vault.ts writeguard.ts claude-code-testing.ts timing.ts old-quadratic.ts probe.load.ts scanner_folder load_harness bun:test_shim vault_sqlite, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

Scanner files in scan/: scan.ts is the driver (scans a folder, one JSON line per finding, with --redact replaces secrets by markers); fileset.ts decides which files a scan reads (git ls-files in a repo, every file otherwise) and counts what it skipped; worker.ts is the child process that reads one file at a time, so the driver can SIGKILL it at the per-file limit; jsonl.ts is the pure planner of a JSONL file; redact.ts is the pure part of redacting a text file (plan, sweep, final text); restore.ts puts vaulted values back, for a person at a terminal only; vault.ts is the SQLite vault keyed by marker uuid, whose CLI list and delete never print a value; writeguard.ts holds the write-target guard and the atomic write. Test support: test-support/claude-code-testing.ts maps the claude-code/testing API, which only the claude binary provides, onto bun:test. Load tools in core/tests/load/: timing.ts is a super-linear-time check judged on a ratio of two timings, old-quadratic.ts keeps known-quadratic regexes as fixtures it must reject, probe.load.ts is a probe the release gate never collects because it is not named .test.ts.


^ATOM-K35Q-04AU [desc: "the core test files and what each pins; bun test is run by hand in the vendored folder", keywords: known.test.ts patterns.test.ts cards.test.ts email.test.ts home.test.ts incident.test.ts json-line.test.ts jsonl.test.ts known-misses.test.ts over-bound-json.test.ts pipeline.test.ts string-spans.test.ts url-password-walk.test.ts vault.test.ts bun_test, type: reference, trdd: TRDD-X0AU0JV7, ocd: 2026-11-29, lmd: 2026-11-29]

Tests of the vendored core, run by hand with bun test inside the vendored folder (no gate runs them, TRDD-X0AU0JV7 D3). In core/tests/: known.test.ts covers known.ts; patterns.test.ts covers patterns.ts; cards.test.ts, email.test.ts and home.test.ts cover each pass with one test per rule and a timing pin, building card numbers and addresses at run time so no literal stands in a tracked file; pipeline.test.ts covers pass order and idempotence; incident.test.ts replays the 2026-11-03 pm2 jlist leak of PyPI and Dropbox secrets; json-line.test.ts pins the measured outcome per escape form of redactJsonLine; known-misses.test.ts pins each secret listed in KNOWN-MISSES.md so a fix turns it red; over-bound-json.test.ts and url-password-walk.test.ts import the bounds JSON_ESCAPE_BOUND and URL_PASSWORD_BOUND from patterns.ts; string-spans.test.ts calls stringSpans directly (moved here from this repo, secrets-shield-core#2). In scan/tests/: jsonl.test.ts tests the JSONL planner with no file or vault, and vault.test.ts uses a real SQLite file under the temp folder and never touches the real vault.



^ATOM-9HUP-UA49 [desc: "vendor/secrets-shield-core is pinned at tag v0.1.2 of Emasoft/secrets-shield-core (50 hashed files); files are re-synced, never edited here", keywords: vendored_secrets-shield-core UPSTREAM.json tag_v0.1.2 never_edit_vendored_files fix_upstream Emasoft/secrets-shield-core pinned_folder KNOWN-MISSES.md re-pin sync_core.py_check vendor_into.py sha256_per_file, type: reference, trdd: TRDD-X0AU0JV7, ocd: 2026-11-29, lmd: 2026-11-29]

vendor/secrets-shield-core/ is vendored from the GitHub repo Emasoft/secrets-shield-core: its UPSTREAM.json records source Emasoft/secrets-shield-core, tag v0.1.2, commit 52f5c35144eb1383622a43a5ff80b50660088b91 and a sha256 for each of 50 files (counted 2026-11-29). The folder is the whole upstream repo at that tag plus UPSTREAM.json, in one piece with no per-file exceptions (TRDD-X0AU0JV7 D1), so core/ and scan/ sit side by side and import each other unedited. Files are NEVER edited here, only re-synced: a fix belongs upstream as an issue or PR on Emasoft/secrets-shield-core, then a tag, then the pin moves (TRDD-X0AU0JV7 state block; TRDD-AQL6D12F did the re-pin to v0.1.2 with the upstream tool vendor_into.py). scripts/sync_core.py --check CORE_ROOT verifies the pinned hashes against an upstream checkout; this repo ships no writer. Other non-code files in the folder: KNOWN-MISSES.md (secrets the shield knowingly does not hide, each pinned by a test), README.md, LICENSE, NOTICE, package.json, bun.lock, tsconfig.json.

## Superseded


^ATOM-OAB1-QCP9 [desc: "vendor/secrets-shield-core is pinned at tag v0.1.2 of Emasoft/secrets-shield-core; files are re-synced, never edited here", keywords: vendored_secrets-shield-core UPSTREAM.json tag_v0.1.2 never_edit_vendored_files fix_upstream Emasoft/secrets-shield-core pinned_folder KNOWN-MISSES.md re-pin sync_core.py_check vendor_into.py sha256_per_file, type: reference, trdd: TRDD-X0AU0JV7, ocd: 2026-11-29, lmd: 2026-11-29, status: superseded, superseded-by: ATOM-9HUP-UA49]

vendor/secrets-shield-core/ is vendored from the GitHub repo Emasoft/secrets-shield-core: its UPSTREAM.json records source Emasoft/secrets-shield-core, tag v0.1.2, commit 52f5c35144eb1383622a43a5ff80b50660088b91 (read 2026-11-29) and a sha256 for each of 45 files. The folder is the whole upstream repo at that tag plus UPSTREAM.json, in one piece with no per-file exceptions (TRDD-X0AU0JV7 D1), so core/ and scan/ sit side by side and import each other unedited. Files are NEVER edited here, only re-synced: a fix belongs upstream as an issue or PR on Emasoft/secrets-shield-core, then a tag, then the pin moves (TRDD-X0AU0JV7 state block; TRDD-AQL6D12F did the re-pin to v0.1.2 with the upstream tool vendor_into.py). scripts/sync_core.py --check CORE_ROOT verifies the pinned hashes against an upstream checkout; this repo ships no writer. Other non-code files in the folder: KNOWN-MISSES.md (secrets the shield knowingly does not hide, each pinned by a test), README.md, LICENSE, NOTICE, package.json, bun.lock, tsconfig.json.
## Notes and lessons learned
