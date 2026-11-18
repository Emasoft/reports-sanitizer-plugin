---
trdd-id: MQBHELFC
title: the vendored scanner gets its version without a plugin manifest
column: complete
status: archived
created: 2026-11-18T10:13:08+0100
updated: 2026-11-18T17:16:37+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:13:08+0100
parent-trdd: S9Y7FUSR
implementation-commits: [8ea5028]
---

# the vendored scanner gets its version without a plugin manifest

Increment 3, decision D2 (decided 2026-11-18 by the main agent). scan.ts lines 175-177 read .claude-plugin/plugin.json under the plugin root, which this repo does not have, so a scan exits 2. Preferred: a janitor-side change of the version source, then a re-pin, so the vendored file stays byte-identical; the alternatives are a minimal .claude-plugin/plugin.json here or one recorded local patch (superseded by ## Decision, 2026-11-18). Check: a parity run of the janitor scan.ts and this repo scan.ts on one fixture tree under scripts_dev/, comparing only core_sha256 and the per-kind counts of the summary; both exit 0 or 1, never 2. Decision D2: see ## Decision.

## Approval log

- 2026-11-18T10:13:08+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-18T17:16:37+0100 — COMPLETE by main-agent@report-sanitizer. archived as complete (from column todo).

## Decision

D2 decided 2026-11-18 by the main agent. (1) The vendored scan.ts reads its version from the environment variable SECRETS_SHIELD_SCAN_VERSION when it is set, instead of .claude-plugin/plugin.json. (2) A set value that is empty, longer than 64 characters, or contains whitespace or a control character makes the scan exit 2 with the fixed text "SECRETS_SHIELD_SCAN_VERSION is set but empty or malformed"; there is no fallback to the manifest, and the check runs before any file, findings file or vault is touched. (3) Unset, the janitor behaviour is unchanged. (4) Rejected: a version_source field in the summary JSON (a schema change every consumer would have to follow). (5) The scanner pin for TRDD-KCU6MPCK can use janitor commit aac4efb4, which also contains vault fix 3b77af8d (secure_delete ON with readback, WAL checkpoint after delete).

## Acceptance checklist

- [x] the vendored scan.ts reads SECRETS_SHIELD_SCAN_VERSION and shield-scan sets it from pyproject.toml (8ea5028)
- [x] parity: janitor and vendored scan.ts on one fixture in --all and default scope both exit 1, equal core_sha256, findings files identical after masking plugin_version and timing (by main-agent run: diff exit 0; by worker report reports/cheap-worker/20261118_165055+0100-mqbhelfc-parity.md)

## Notes

with SECRETS_SHIELD_SCAN_VERSION unset the vendored scan exits 2 with the generic text "the scan stopped on an internal error" (plugin.json is absent); a fixed message belongs in the janitor scan.ts and a re-pin.
