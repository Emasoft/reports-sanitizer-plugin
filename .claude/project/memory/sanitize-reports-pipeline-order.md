---
name: sanitize-reports-pipeline-order
description: "why does sanitize-reports redact in this order / where does a new rule go in sanitize_reports.py / how do I add a new opt-in group / why is the UUID label [REDACTED UUID] with a space / why not [REDACTED-UUID] with a dash / why --group uuid is a post rule / why does the uuid group skip shield markers / shield marker restore broke after a new rule / second run of sanitize-reports changed the file again / is sanitize-reports idempotent / which rule runs first, the shield or the tokens / where is the home path rewrite in the order / when do --extra and identity terms run / why are card numbers hidden without a flag / apply_rules_outside_markers what does it do / agent-uuid.jsonl id not redacted / what is the last step after the extra terms / why is a private extra term still partly visible / password with JSON escapes still visible / does URL_LOGIN cap the scheme at 32 characters / password in a url with a long scheme or dotted chain / why is a regex slow on one long line"
ocd: 2026-11-29
lmd: 2026-12-26
publish-globally: false
metadata:
  node_type: memory
  type: reference
  tier: component
---

# sanitize-reports-pipeline-order


^ATOM-JOVP-CAS3 [desc: "sanitize_text stage order: controls, shield redact and cards, pre rules, email op, home op, post rules outside markers, marker labels last", keywords: sanitize_text_order which_rule_runs_first shield_before_tokens home_path_rewrite_order email_op_order apply_rules_outside_markers build_rules_pre_post group_rules_feeds_pre_list card_numbers_hidden_every_run sanitize_reports_redaction_order, type: reference, trdd: TRDD-MRU56J4R, ocd: 2026-11-29, lmd: 2026-11-29]


Order in sanitize_reports.py sanitize_text, read in the code on 2026-11-29 (lines 440-485; build_rules lines 230-271): (1) control characters are neutralized; (2) the shield core redact call, through the bun bridge op cards, so card numbers are hidden on every run, with existing labels and markers swapped for nonce sentinels first; shield hits are parked as [REDACTED-<nonce>-N]; (3) the pre rules of build_rules: the opt-in pre groups from group_rules (ssh-login), then PEM keys, tokens, Bearer, SSH public keys, credential assignments, URL logins; (4) the shield email op; (5) the shield home op (home prefix to ~); (6) the post rules, applied by apply_rules_outside_markers so they never touch a marker span: the opt-in uuid group first (so an --extra term inside a UUID cannot split it), then the user and host identity terms, then --extra; (7) the parked markers become their final labels. [^1]

^ATOM-3YAI-PYMH [desc: "opt-in sanitize-reports group: add a name to the GROUPS tuple and a stage placement; uuid group runs as a post rule that skips shield markers", keywords: add_new_opt-in_group where_does_a_new_rule_go why_uuid_group_is_post_rule why_uuid_group_skips_shield_markers why_label_has_space_not_dash second_run_fixed_point shield_marker_restore_broke parked_marker_nonce_looks_like_uuid GROUPS_tuple_stage_list idempotent_second_run, type: reference, trdd: TRDD-MRU56J4R, ocd: 2026-11-29, lmd: 2026-11-29]

A new opt-in group is a name in the GROUPS tuple plus a Rule in the stage list where it must run: group_rules feeds the pre list, while uuid is added to the post list. Carried from TRDD-MRU56J4R decisions (1) and (2), not re-read in the code: a secret-shield marker in input text carries a UUID in its id field that restore parses, which is why uuid must skip marker spans; and the label is [REDACTED UUID] with a space because PROTECT matches only the space form, so a second run is a fixed point. A letter or digit next to the id stops the match, a dash or underscore does not. The parked-marker nonce secrets.token_hex(6) must never look like a UUID.



^ATOM-QFQ6-EYIP [desc: "sanitize-reports regex slow on a long line: CRED, URL_LOGIN and PEM were quadratic; fixed by caps and a PEM cut at the last END marker", keywords: sanitize-reports_hangs_on_a_long_line regex_slow_on_one_long_line quadratic_backtracking redos_in_cred_rule url_login_slow_on_dotted_chain pem_slow_with_many_begin_lines pem_cut_at_last_end_marker cred_prefix_cap_32 url_scheme_cap_32 test_regex_linear_time fix_that_stops_redacting lookbehind_loses_credential, ocd: 2026-11-29, lmd: 2026-11-29]

Measured 2026-11-29: CRED took 14 s on one 16 KB line of a_ repeats (one run, loaded host). Fixed in 3898ec6: the CRED key prefix is capped at 32 segments (a quoted key with more segments before the keyword is no longer hidden, accepted); the URL_LOGIN scheme is capped at 32 characters with \b kept (the start of a long chain stays visible, the credential is still hidden); PEM keeps its pattern and apply_rules runs it only up to the end of the last END marker, which gives the same matches. Two rejected candidates, both tested: a lookbehind anchor on URL_LOGIN stops hiding a credential after a long dotted chain, and a PEM body that cannot cross a second BEGIN leaves a truncated key block visible. tests/test_regex_linear_time.py pins speed and these cases; its fixtures are built at run time because a literal key header or user:password URL trips the commit secret gate. [^2]

## See also

- (none yet)

## Notes and lessons learned

[^1]: [id: ATOM-RQUQ-NBN0, status: valid, desc: "stage order gained CRED_ESCAPED and the leftover step", keywords: "stage_order_outdated hide_leftovers_last_step CRED_ESCAPED_after_CRED sanitize_text_line_numbers_stale private_extra_term_leftover which_rule_runs_last rewritten_term_stays_visible new_rule_placement extra_term_partly_visible_after_a_run password_with_JSON_escapes_still_visible", ocd: 2026-12-26, lmd: 2026-12-26] DO NOT describe the stage order from the 2026-11-29 text, BECAUSE a second credential rule and a last step were added in December 2026. DO read sanitize_text: after the post rules, hide_leftovers hides the rewritten form of private extra terms, then the parked markers become labels; CRED is followed by CRED_ESCAPED for values with JSON escapes. Line numbers in the old text are stale.
[^2]: [id: ATOM-3DGZ-3FES, status: valid, desc: "the URL_LOGIN scheme cap no longer exists", keywords: "url_scheme_cap_32_removed URL_LOGIN_scans_backward long_scheme_missed whole_login_masked no_scheme_length_limit url_login_linear_time separator_first_search scheme_prefix_visible password_in_a_url_with_a_long_scheme_stays dotted_chain_before_a_login", ocd: 2026-12-26, lmd: 2026-12-26] DO NOT look for a 32 character cap on the scheme of URL_LOGIN, BECAUSE the cap missed long schemes and was removed in December 2026. DO read URL_LOGIN: it searches the fixed separator first and scans backward for the scheme, which stays linear and leaves no start of a long chain visible.

