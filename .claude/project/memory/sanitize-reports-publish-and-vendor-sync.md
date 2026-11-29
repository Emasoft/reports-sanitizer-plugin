---
name: sanitize-reports-publish-and-vendor-sync
description: "how do I release this plugin / what does scripts/publish.py do / how many stages does the publish pipeline have / how do I list the gates without running them / what does publish.py --print-gates print / how is the bump type chosen / why did git-cliff fall back to patch / why did publish abort with forbidden env vars / why does publish say working tree is dirty / can I skip the tests when publishing / is there a --skip-tests flag / how do I check the vendored core against upstream / what does sync_core.py --check do / why does sync_core.py have no --pull / how do I re-pin secrets-shield-core / sync_core.py reports a file changed / sync_core.py reports a file missing / what is the interrupted publish recovery / which version is the bump baseline, local or remote"
ocd: 2026-11-29
lmd: 2026-11-29
publish-globally: false
metadata:
  node_type: memory
  type: reference
  tier: component
---

# sanitize-reports-publish-and-vendor-sync


^ATOM-41ZP-KOEO [desc: "publish.py runs 15 fail-fast stages; --print-gates lists them with no side effects; --gate, --install-hook, --dry-run are the other modes", keywords: publish.py publish_pipeline_stages print-gates 15_stages how_to_release release_pipeline _PIPELINE_STAGES gate_mode install-hook dry-run post-release_stages pre-push_gate, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

scripts/publish.py is the release pipeline of this plugin, read in the code on 2026-11-29. With no flag it runs 15 numbered fail-fast stages in this order: bypass guard, clean working tree, lint plus type-check, tests, remote CPV validate, trufflehog secret scan, Linux fork-parity probe, CI-parity preflight, marketplace-registration check, version consistency, bump, README badge, git-cliff changelog, commit-tag-push, GitHub release. Two post-release stages, verify CI green and install smoke, are unnumbered and never abort the publish. The stage list _PIPELINE_STAGES is the single source for the [N/M] labels, the docstring and the flag --print-gates, which prints the numbered list and exits 0 with no side effects, before any repo lookup, so it works on a dirty tree or offline. Other modes: --gate (quality gate for the pre-push hook, no bump or push), --install-hook, --install-branch-rules, --canon-version, --dry-run (preview, no changes).


^ATOM-4BFD-2FBI [desc: "publish.py picks the bump from git-cliff --bumped-version against the remote version; any failure means patch; remote version is the baseline", keywords: bump_type auto-detect_bump git-cliff bumped-version falls_back_to_patch detect_bump_type interrupted_publish double_bump remote_baseline --patch --minor --major conventional_commits, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

Bump type in scripts/publish.py: with no --patch, --minor or --major flag, detect_bump_type runs git-cliff --bumped-version (60 s timeout) and compares the predicted version with the current one: a higher major gives major, a higher minor gives minor, anything else gives patch. It falls back to patch when git-cliff is not installed, exits non-zero, prints nothing, predicts the same version, or the version cannot be parsed, so every push is a bump. The baseline is the REMOTE plugin version (origin) when readable, else the local one, so an interrupted publish (bumped and committed but not pushed) recomputes the same target instead of double-bumping; main() prints a notice when local and remote differ. The three flags are mutually exclusive with each other and with --gate, --install-hook and --install-branch-rules.


^ATOM-6LL2-CQEN [desc: "publish.py aborts on SKIP_/CPV_SKIP_/PLUGIN_SKIP_/NO_VERIFY env vars and on a dirty tree (except a lone modified uv.lock); no skip-tests flag", keywords: forbidden_env_vars SKIP__env_var NO_VERIFY bypass_guard working_tree_is_dirty uv.lock_carve-out no_skip-tests_flag publish_aborted cannot_read_version plugin.json cornerstone_rule BLOCKED_forbidden_env_vars, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

What scripts/publish.py refuses: (1) stage_bypass_guard aborts with exit 1 when any env var set to a non-empty value starts with PLUGIN_SKIP_, CPV_SKIP_ or SKIP_, or is named NO_VERIFY; exempt are PLUGIN_SKIP_GITHUB_INTEGRITY, CPV_SKIP_GITHUB_INTEGRITY, CPV_SKIP_GH_AUTH_CHECK and PLUGIN_SKIP_INSTALL_SMOKE. (2) stage_check_clean aborts on a dirty working tree; the only carve-out is a tree whose single dirty path is a modified uv.lock, which is auto-committed as chore: re-resolve uv.lock; an untracked or conflicted uv.lock still aborts. (3) There is no skip-tests flag: the cornerstone rule in the docstring says a push needs validation with 0 issues, with no bypass flags. (4) Cannot read the version from .claude-plugin/plugin.json, or cannot parse the baseline, exits 1.


^ATOM-3OT9-7C7S [desc: "sync_core.py --check CORE_ROOT compares pinned sha256 with an upstream checkout, exit 0 or 1; re-pinning is done upstream with vendor_into.py", keywords: sync_core.py --check UPSTREAM.json re-pin vendor_into.py sha256_pin file_changed file_missing no_--pull RC-164 vendored_core_check secrets-shield-core_checkout TRDD-AQL6D12F, type: reference, trdd: TRDD-X0AU0JV7, ocd: 2026-11-29, lmd: 2026-11-29]

scripts/sync_core.py only verifies; it never writes. Its one option is --check CORE_ROOT (required): for every file listed in the files map of vendor/secrets-shield-core/UPSTREAM.json it reads the same relative path under a secrets-shield-core checkout, compares sha256, prints the relative path followed by missing or changed, and exits 0 when all match, 1 otherwise. The pin is one folder, no per-file exceptions: the folder is the whole upstream repo at the pinned tag plus UPSTREAM.json. There is no --pull or re-pin command here: CPV rule RC-164 forbids a shipped script that writes source files into the plugin tree (TRDD-URPQJEEF D1 and D6). Re-pin from a checkout of Emasoft/secrets-shield-core with its own tools/vendor_into.py --into this repo --dir vendor/secrets-shield-core --ref a tag (TRDD-AQL6D12F). TRDD-X0AU0JV7 created the single pinned directory.


^ATOM-PXUK-0QBA [desc: "publish.py needs scripts/cpv_network_resilience.py; without it, it falls back to shims with no retry and no timeout (fixed in v0.3.2, c7e3398)", keywords: cpv_network_resilience.py_missing publish_has_no_retry release_push_not_retried network_blip_during_publish gh_with_retry git_with_retry publish.py_fallback_shims subprocess_has_no_timeout_in_publish cpv_standardize_template_refresh claude-plugins-validation_306 ubs_subprocess-timeout_publish.py, ocd: 2026-11-29, lmd: 2026-11-29]

scripts/publish.py imports gh_with_retry and git_with_retry from scripts/cpv_network_resilience.py. When that module is absent, publish.py does not fail: it prints one stderr WARNING at import time and falls back to plain subprocess.run shims, with no retry on a network blip and no per-attempt timeout on the release push or gh release create. This repo ran on the shims until v0.3.2, because the module had never been shipped. The module is a verbatim copy of the claude-plugins-validation template (copied from CPV 5.32.1 in commit c7e3398, released in v0.3.2): refresh it from the installed CPV rather than editing it, and after any cpv standardize check that it still exists. The real module adds a 600 s per-attempt timeout and requires cmd[0] to be the literal "git" for git_with_retry, so a call site that passes an absolute git path would raise ValueError. Upstream detection gap: Emasoft/claude-plugins-validation#306.

## Notes and lessons learned
