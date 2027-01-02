---
trdd-id: JTJ5SG3T
title: Keep the text around private keys and credentials
column: complete
status: archived
created: 2026-12-27T05:34:08+0100
updated: 2027-01-02T12:47:37+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: user
approved: true
approval-judge: user
approval-datetime: 2027-01-02T12:45:57+0100
---

# Keep the text around private keys and credentials

Issue 12 of the plugin repository: hiding a private key or a credential removed other text. The change is built in pull request 21. THE OWNER HAS NOT APPROVED THE RULE YET.

## Rule

1. A private-key header that is only mentioned stays, with all the text after it.
2. After a real header, the key and the lines that look like key text are hidden, up to 100 lines after the last such line. Foreign lines in between stay.
3. Behind an unquoted credential these stay: a closing bracket, backtick or bold mark whose opener stands right before the name, a closing HTML tag, a name=value parameter of a URL query, and the end of a Markdown link. Of the text behind the tag only more tags and words without a digit stay. A parameter stays only when its name is made of words; its value stays only when each word of the name is on a short list of harmless ones (page, sort, redirect_uri, utm_source, token_type) and its value holds no digit, or is one number of at most three digits or a date, and holds no mail address or home folder, also when these are encoded. A name that is not made of words is hidden with its value. A link address stays only when what follows its host obeys the same rule; otherwise the whole address is hidden. Everything else up to the next space, quote, comma or semicolon is hidden with the credential.
- A label inside a key block stands for some of its lines and does not end the block: the lines beside it are hidden. Text after a label that stands alone, or after a header that is only mentioned, stays.

## Limits to tell the owner

- A short last key line that looks like a name (DFG, HK9) stays visible when a foreign line separates it from a cut key: 1 to 3 in 3000 made-up texts of that kind.
- Weak values, and values that start like a placeholder, that main hid only through a key header before them, are readable: 77 in 2600 made-up texts on commit 98acda0, 2 of them with 8 or more characters, a letter and a digit; before, on commit 50ad69f, 187 in 5200, 5 of them with 8 or more characters, a letter and a digit. Main shows each of these 2 and 5 when its line stands alone.
- The 100 lines count again from every key-like line, such as a hash, and can carry the range through a whole report.
- A single word or path right after a cut key is hidden with it.
- In a sample of 433 real report files nothing more is readable than on main. 28 places more are hidden, among them version numbers behind a credential name, which are false alarms of the newer core.
- Behind a hidden credential, a second value without a digit stays readable, signs included: as a URL parameter under any name of the harmless words (q=, page=, search=, query=, redirect= and more), in the path or fragment of a kept link, and as text behind a kept closing tag. As a URL parameter 156 of 8000 made-up pairs; the script draws from eight names, of which only q and page are harmless ones. Main hides them.
- Ids, hashes, years, ports and link addresses with a digit in the path (/v2/) are hidden when they stand directly behind a credential. Main hides them too.
- A password that itself holds &word= in a URL query shows this word, because it looks like the name of the next parameter: 1 of 36000 made-up values. Under a harmless word the text behind it shows too, when it has no digit. Main hides it.

## Conditions

- The owner approves the rule.
- Pull requests 11, 17, 18, 19 and 20 are merged first.

## Approval log
- 2027-01-02T12:45:57+0100 — APPROVED by user (min-approval-requirement: user). Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything, in answer to the question whether the owner approves these rules and the merge.
- 2027-01-02T12:47:37+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Acceptance checklist

- [x] The owner approved the rule with the merge
- [x] No made-up key text is shown that main hides: 17,526 documents, pieces of 12 characters and more
