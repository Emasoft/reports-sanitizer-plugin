---
trdd-id: NMY0NXBR
title: Move the development to the cloud and install the commands at session start
column: complete
status: archived
created: 2027-01-02T11:35:46+0100
updated: 2027-01-02T12:47:47+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: infra
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2027-01-02T11:35:46+0100
---

# Move the development to the cloud and install the commands at session start

Owner orders, 2027-01-02 (verbatim):

- "stop all activities and prepare to migrate on the cloud. add all necessary files to git (even some files from *_dev folders if are necessary for the development), and ignore all files not useful for development or obsolete or redownloadable/regenerable (like dependencies, projects from github, logs, db, artifacts, targets, etc.). Pass the janitor secrets-shield scanner over everything git tracked and redact all secrets. then update the CLAUDE.md with the state of the project so you can resume once in the cloud using only the github repo as source for development. this project folder will be deleted as soon you migrated to github."
- "move scripts under scripts/ and sources under src/ ."
- "add to CLAUDE.md the instruction to regenerate the binaries for all platforms. correct all paths that refer to this machine disks and volumes specifically" and "Make sure all paths are relative to the plugin $CLAUDE_PLUGIN_ROOT."
- On the commands sanitize-reports and shield-scan: "those commands should be installed by the plugin on the on start claude code event, so every user has them installed and pointing to the right path"

Done on branch chore/cloud-migration:

- The sources stand in src/, the scripts in scripts/. vendor/ stays in the root folder: it is the pinned copy of another project.
- hooks/hooks.json runs scripts/install_commands.sh at each new session. Design: links and not copies, because both scripts find the core beside their own resolved path; a link is replaced only when it is broken or points to another version of this plugin; a foreign file and a working link to a clone stay; the script never fails a session. Tests in tests/test_install_commands.py.
- CLAUDE.md and docs/HANDOFF.md hold the state, the setup, the checks and the pending decisions. The plugin has no compiled binaries; CLAUDE.md says so and how they would be built.
- The comparison scripts that found leaks stand in scripts/dev/, one merged report of the three reviews in reports/review/.

NEXT ACTION: the owner decides on the merge into main, see docs/HANDOFF.md.

## Approval log

- 2027-01-02T11:35:46+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2027-01-02T12:47:47+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Acceptance checklist

- [x] A fresh clone from GitHub installs and runs both commands
- [x] No path of the old machine stands in the files outside the tests
