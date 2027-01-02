---
trdd-id: Z0IDIVUU
title: Hide the secrets and names that stay visible
column: complete
status: archived
created: 2026-12-27T04:52:23+0100
updated: 2027-01-02T12:47:43+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: user
approved: true
approval-judge: user
approval-datetime: 2027-01-02T12:46:01+0100
---

# Hide the secrets and names that stay visible

Issue 13 of the plugin repository: secrets and names that stay visible although the README promises to hide them. The main agent set the rules below on 2026-12-27. THE OWNER HAS NOT APPROVED THEM YET. They go to the owner with the measured effects before anything is merged.

"Qualifies" means 8 or more characters with a letter and a digit.

## Rules

1. JSON escapes: a value or a name right after an escape for a line break, a tab or a sign is seen like one at the start of a word. Private keys are looked for before this step.
2. Cookies: what main hides in the first pair after the header stays hidden. Every other pair keeps its name, and a value that qualifies is hidden.
3. URL logins: a password without a user name is hidden on any host. A user part without a password is hidden from 16 characters on when it qualifies.
4. The slug of the own account name (each sign becomes a hyphen) is hidden after -Users- and -home-. Names of others cannot be known.
5. More names: pass, passphrase, passwords, secrets, up to three digits after a name, Authorization with token or Basic, curl -u, docker login -p. Not the word tokens.
6. Formatting between name and value: bold, italic, backticks, quotes, => and :=, a table row, a YAML block. Never a path, a call, a URL or a constant name. In every form code stays when each word in it is letters with at most one digit at the end (args.passphrase2, load_secrets_v2()).
7. A value that starts with a dollar sign, a brace or < is a placeholder only in the usual forms, among them $NAME, ${...}, {name}, {name.other}, $env:NAME, <word> and <your-token>.
8. An unquoted value goes on after a comma only after an equals sign, when the part before the comma does not qualify and the part after it does. After a semicolon it goes on unless a new name or code follows (a keyword such as return, a call of plain words, a closing brace). Such code stays only when each word in it is letters with at most one digit at the end; a call whose first argument is a quoted text or an arrow function (;print('x')) stays too. A lower-case word behind None or null stays (password=None,validators2).
9. Account and host names are hidden beside an underscore too. Labels of an earlier run are never changed. Without --extra-file an extra term of one word with an underscore (john_x for the user john) is looked for before the names, so it is hidden whole.
10. Percent-encoded home folders and mail addresses are hidden; %2E, %2D, %5F and %40 belong to the name of the folder. Names of files such as icon%402x.png and icon%40dark.min.js stay.
11. SSH public keys of FIDO devices are hidden.
12. An extra term in the name of a processed file is hidden in the output of the tool.

## Limits to tell the owner

Values without a digit or under 8 characters in the new forms, $name1, <...> with a hyphen or underscore, the rest of a password after a comma, short tokens as URL user, and names of other people in slugs stay visible.
- Processor time of the credential step against main, final code: 0.36 to 0.55 times, 0.43 to 0.84 times with the new steps around it (real files and made-up text of 50 KB). Whole runs of commit 48139c8, before the speed change, took 25 to 33 percent more at 50 KB and 30 to 69 percent more at 1 MB; the final code is not measured there.
- Hidden without need: words with a digit behind such a name, a folder of a site after an encoded /home/, prose after a Cookie header, and an account name that is a common word (max_size for the user max).
- Behind => and in the other formatted forms a secret that starts like a path or a call (./<v>, ~/<v>, name(<v>) stays visible, as on main. So does a value that holds a quote inside its quotes.
- Also hidden without need: PHP class names behind =>, a value between &quot; signs, and text such as 100%40min.value.

## Conditions before a merge

- No value that main hides shows a letter or digit more: scratch check with 6000 made-up values, seeds 1 to 4.
- Every change on public documents, code, JSONL and log lines is read and listed by kind.
- The credential step costs at most 1.3 times the CPU time of before.
- The owner approves the rules.

## Approval log
- 2027-01-02T12:46:01+0100 — APPROVED by user (min-approval-requirement: user). Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything, in answer to the question whether the owner approves these rules and the merge.
- 2027-01-02T12:47:43+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Acceptance checklist

- [x] The owner approved the twelve rules with the merge
- [x] No made-up value is shown that main hides, 6,000 in each of four scripts
- [x] The credential step takes less processor time than on main
