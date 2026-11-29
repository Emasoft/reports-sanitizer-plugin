---
name: shield-scan-cli
description: "what is shield-scan / what does shield_scan_cli.py do / how do I scan a folder for secrets / what are the shield-scan exit codes / why does shield-scan exit 4 / why does shield-scan exit 2 / what does exit 3 incomplete scan mean / why must shield-scan run bun from the repo folder / can a scanned folder bunfig.toml run code / where does SHIELD_SCAN_VERSION come from / why is the scan summary plugin_version the pyproject version / how do I install shield-scan globally / does shield-scan print the secret value / where does --redact keep the replaced values / why is --out refused inside a git work tree / why does a relative root become absolute / what happens when shield-scan is killed by a signal"
ocd: 2026-11-29
lmd: 2026-11-29
publish-globally: false
metadata:
  node_type: memory
  type: reference
  tier: component
---

# shield-scan-cli


^ATOM-LKRM-R6EP [desc: "shield-scan wraps scan.ts under bun: exit 0 clean, 1 findings, 2 usage or fatal, 3 incomplete, 4 bun missing (wrapper only)", keywords: shield-scan shield_scan_cli.py scan.ts exit_4_bun_not_on_PATH exit_3_incomplete_scan exit_code_1_findings exit_code_2 scan_exit_codes bun_required symlink_install 128_plus_signal secrets_scan_command, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

shield_scan_cli.py is the second command of this repo, called shield-scan. It runs the vendored scanner vendor/secrets-shield-core/scan/scan.ts under bun and passes every argument through to scan.ts untouched, so the options (--out, --redact, --passes, --all, --jobs and others) are scan.ts own. Exit codes are scan.ts own and passed through: 0 complete with no findings, 1 findings, 2 usage or fatal error, 3 incomplete scan. The wrapper adds exit 4 when bun is not on PATH (the same code sanitize-reports uses for a missing shield runtime) and exit 2 when scan.ts is missing or pyproject.toml cannot be read (so a broken repo copy is not told to install bun). A child killed by a signal exits 128 plus the signal, not a negative status. The output and exit codes of sanitize-reports are a separate contract and are not touched. Install globally with a symlink to a shield-scan name on PATH; the script resolves its own symlink to find the repo.


^ATOM-7CUL-HPGA [desc: "bun runs from the repo, never the scanned folder, so an untrusted bunfig.toml cannot run; root and --out are made absolute; version comes from pyproject.toml", keywords: bunfig.toml_preload untrusted_tree anchor_args cwd_is_repo_folder SHIELD_SCAN_VERSION plugin_version pyproject.toml_version relative_root_absolute --out_path CRED_ENV_READ dangling_option scan_root_default, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

Why shield_scan_cli.py runs bun from the repo folder and not from the scanned one: bun loads bunfig.toml (a preload runs code) and .env from its working folder, and scan.ts starts its workers there too, so a scan run from inside an untrusted tree would execute that tree own bunfig.toml (measured per the code comment: --config on the bun command line does not reach the workers). So anchor_args makes the root and the --out value absolute against the caller folder, and appends the caller folder as the root when none is given; every other argument goes through as given. A value flag left dangling (no value after it) goes last with no root appended, so scan.ts reports the missing value itself. The wrapper sets SHIELD_SCAN_VERSION from the version in pyproject.toml, the only version source with no fallback, because the vendored scan.ts has no plugin.json to read; the name avoids the word SECRET, which the CPV rule CRED_ENV_READ blocks.


^ATOM-ZH49-QHPC [desc: "shield-scan records never hold a matched value; --out outside a git tree; --redact keeps values in the scan.ts vault, not in the wrapper", keywords: never_prints_secret_value findings_file --out_outside_git_work_tree --redact vault vault.db restore_human_only finding_records summary_line stdout_stderr_inherited secret_values_never_shown SQLite_vault, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

What shield-scan prints and keeps: scan.ts writes one JSON line per finding to the --out file with type, path, kind, line and count, plus skip and summary records, and the header of scan.ts states that a matched value or any text of a scanned file is never written to a record; stdout carries the summary line and the findings file path, stderr a fixed error text, both inherited unchanged by the wrapper. --out must be outside any git work tree (scan.ts refuses otherwise). With --redact, scan.ts replaces each secret in the files with a vault marker and keeps the value in its vault (scan/vault.ts, a SQLite file); the wrapper itself has no vault and holds no value, and the vault CLI list never prints a value. Restoring values is scan/restore.ts, for a person at a terminal only, never run by an agent.

## Notes and lessons learned
