---
name: gitignore-audit
description: "what does gitignore_audit.py do / how do I find files my .gitignore should cover / how does gitignore-audit --apply select rows / what does --apply with an exclamation mark mean / why quote the apply selection / what are the gitignore-audit exit codes / why exit 3 candidates exist / does gitignore-audit untrack files / does it run git rm --cached / what is CLASS_TABLE / which classes of files does the audit propose / how does it find secrets in untracked files / why was a big file not scanned for secrets / why was the secret check skipped without bun / why is the pattern an exact path with a leading slash / does it change the git index / what does --no-secret-scan do / how do I get the candidates as JSON"
ocd: 2026-11-29
lmd: 2026-11-29
publish-globally: false
metadata:
  node_type: memory
  type: reference
  tier: component
---

# gitignore-audit


^ATOM-JAJQ-NEIQ [desc: "gitignore_audit.py lists uncovered private or generated files from CLASS_TABLE; exit 0 nothing, 1 error, 2 usage, 3 candidates", keywords: gitignore_audit.py gitignore-audit CLASS_TABLE numbered_list exit_3_candidates_exist --json --repo --no-secret-scan env-file_class scratch-folder__dev untracked_not_ignored gitignore_candidates, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

gitignore_audit.py lists files a git repo .gitignore does not cover and should, as a numbered list (exit 3 when candidates exist, 0 when nothing to add). Candidates are files git does not ignore (tracked plus untracked-not-ignored, from git ls-files) that match a class of the CLASS_TABLE constant: env files (.env, .env.* with templates .env.example, .env.sample, .env.template kept tracked by negation lines), keys and certificates, credential files, logs, OS and editor litter, dependency and build output, caches, and *_dev scratch folders. A pattern already present as an exact line in .gitignore is skipped (a folder pattern x/ is also covered by a line x). Options: --repo PATH (default the git toplevel of the current folder), --json (print the list as JSON, not combinable with --apply, which exits 2), --apply SELECTION, --no-secret-scan. Exit codes: 0 nothing to add or applied, 1 git, file or scanner error, 2 usage error, 3 candidates exist.


^ATOM-CNWQ-YCE6 [desc: "gitignore-audit never runs git rm --cached or edits the index; secret rows show only path and kind; files over 1 MiB or binary are not scanned", keywords: git_rm_--cached never_untracks index_not_touched secret-finding exact_path_pattern 1_MiB_cap binary_file_skipped bun_missing_skipped shield_scan_cli.py temp_folder_copy never_shows_value tracked_files_already_published, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]
What gitignore_audit.py never does: it never runs git rm --cached and never touches the git index; for a chosen pattern that matches tracked files it only prints git rm --cached -- <path> lines (shell-quoted) for the caller to run after confirming, and adding a pattern does not untrack them. It writes only the .gitignore of the target repo, and only on --apply. Secret check: untracked files outside the CLASS_TABLE folders, not binary (no NUL in the first 8 KiB) and at most 1 MiB, are copied into a temp folder and scanned by shield_scan_cli.py; a finding adds an exact-path row with a leading slash (glob characters escaped) classed secret-finding, showing only the path and the kind, never a value. Without bun the secret check is skipped with a warning; an incomplete scan warns; a file whose name holds a newline is skipped. The git child has a 60 s timeout and the scan 900 s.


^ATOM-6XYB-1SKH [desc: "the apply flag takes all, 1,3,5-7 or one leading ! to exclude; quote it; a bad item or range exits 2", keywords: apply_flag apply_selection_grammar quote_exclamation_mark history_expansion select_1_3_5-7 select_all leave_out_rows bad_selection_item out_of_range append_to_.gitignore negation_lines parse_selection, type: reference, ocd: 2026-11-29, lmd: 2026-11-29]

The --apply SELECTION grammar of gitignore_audit.py: all (every row), numbers and ranges to include such as 1,3,5-7, or one leading exclamation mark followed by numbers and ranges to leave out, where --apply with !2,4 means every row but 2 and 4. A mix such as 1,!2 is rejected (one leading ! only, no per-item !), as are a bad item, a reversed range and a number outside 1 to the list size: all exit 2 as usage errors. Always quote the selection in single quotes: an unquoted ! is history expansion in an interactive zsh or bash. Apply appends only the chosen patterns, plus their negation lines, to the .gitignore of the target repo (a missing final newline is handled so lines are not glued), and prints appended lines, or says nothing was appended when all were already present.

## Notes and lessons learned
