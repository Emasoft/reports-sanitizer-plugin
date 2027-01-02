# The three reviews of issue 13

Independent reviewers ran the rules for missed secrets with their own inputs on 2026-12-27. Each one compared the change with `main` and with the state before. This is the merged result; the raw tables are not published.

## Review 1, commit 3d250ad

| Finding | Result |
| --- | --- |
| Crash on a cookie header behind a backtick or two stars; every file of the run stayed unredacted | fixed in 9412c85 |
| An extra term made of the account name, an underscore and one or two characters showed those characters | fixed in 49c03f5 for terms of one word |
| A Stripe key right behind a single backslash stayed visible in text that parses as JSON | fixed, but the JSON line then no longer parses, as on `main` |
| The table rule was quadratic on a long run of backslashes | fixed, test added |
| Quoted value with a space, table without a leading bar, YAML value behind an anchor or a tag | README limits |

## Review 2, commit b81d347

| Finding | Result |
| --- | --- |
| The rule for an encoded at sign was quadratic | fixed |
| The rule for encoded home folders took encoded text behind the name | fixed |
| A curl or docker login line ended at any sign, so the password behind it stayed visible | fixed in 48139c8, which caused the first finding of review 3 |
| Exceptions for code (members, calls, paths, keywords behind a semicolon) kept real values | made strict: each word is letters with at most one digit at the end |
| Files named like an image kept real addresses | fixed |

## Review 3, commit 48139c8

| Finding | Result |
| --- | --- |
| A curl or docker login line ended at a sign inside a quoted argument, so the password behind it stayed visible | fixed in 49c03f5: a next command counts only outside quotes |
| A call with quoted text behind a semicolon lost a part | fixed; a call with a number in its brackets still loses one, a limit |
| Names of built files were taken for addresses | fixed |
| The loop over file endings was quadratic | fixed, test added |

The reviewers found no output that a second run changes and no JSON record that the change breaks and `main` keeps. What came after review 3 has had no independent review, see `docs/HANDOFF.md`.
