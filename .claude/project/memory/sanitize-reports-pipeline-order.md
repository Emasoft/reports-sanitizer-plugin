---
name: sanitize-reports-pipeline-order
description: "why does sanitize-reports redact in this order / where does a new rule go in sanitize_reports.py / how do I add a new opt-in group / why is the UUID label [REDACTED UUID] with a space / why not [REDACTED-UUID] with a dash / why --group uuid is a post rule / why does the uuid group skip shield markers / shield marker restore broke after a new rule / second run of sanitize-reports changed the file again / is sanitize-reports idempotent / which rule runs first, the shield or the tokens / where is the home path rewrite in the order / when do --extra and identity terms run / why are card numbers hidden without a flag / apply_rules_outside_markers what does it do / agent-uuid.jsonl id not redacted"
ocd: 2026-11-29
lmd: 2026-11-29
publish-globally: false
metadata:
  node_type: memory
  type: reference
  tier: component
---

# sanitize-reports-pipeline-order


^ATOM-JOVP-CAS3 [desc: "sanitize_text order: controls, shield redact+cards, pre rules (ssh-login, keys, tokens, creds, urls), email op, home op, post rules (uuid, identity, --extra) outside markers", keywords: sanitize_reports.py_rule_order sanitize_text_order apply_rules_outside_markers GROUPS_tuple group_rules build_rules_pre_post group_uuid REDACTED_UUID_label shield_marker_uuid PROTECT_space_form new_opt-in_group ssh-login_group idempotent_second_run shield_email_op shield_home_op, type: reference, trdd: TRDD-MRU56J4R, ocd: 2026-11-29, lmd: 2026-11-29]


Order in sanitize_reports.py sanitize_text, read in the code on 2026-11-29 (lines 440-485; build_rules lines 230-271): (1) control characters are neutralized; (2) the shield core redact call, through the bun bridge op cards, so card numbers are hidden on every run, with existing labels and markers swapped for nonce sentinels first; shield hits are parked as [REDACTED-<nonce>-N]; (3) the pre rules of build_rules: the opt-in pre groups from group_rules (ssh-login), then PEM keys, tokens, Bearer, SSH public keys, credential assignments, URL logins; (4) the shield email op; (5) the shield home op (home prefix to ~); (6) the post rules, applied by apply_rules_outside_markers so they never touch a marker span: the opt-in uuid group first (so an --extra term inside a UUID cannot split it), then the user and host identity terms, then --extra; (7) the parked markers become their final labels. A new opt-in group is a name in the GROUPS tuple plus a Rule in the stage list where it must run: group_rules feeds the pre list, while uuid is added to the post list. Carried from TRDD-MRU56J4R decisions (1) and (2), not re-read in the code: a secret-shield marker in input text carries a UUID in its id field that restore parses, which is why uuid must skip marker spans; and the label is [REDACTED UUID] with a space because PROTECT matches only the space form, so a second run is a fixed point. A letter or digit next to the id stops the match, a dash or underscore does not. The parked-marker nonce secrets.token_hex(6) must never look like a UUID.


## See also

- [[sanitize-reports-rule-order]]

## Notes and lessons learned

