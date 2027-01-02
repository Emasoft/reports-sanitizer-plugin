"""Which characters of made-up values can be read in one version and not in another? Usage: compare_strict.py OLD NEW SEED...

A character of a value counts as readable when it stands in a piece of 3 or more characters of the value that the output line holds.
Leak: a letter or digit that only NEW leaves readable. Exactly right: the line is the input with only the value replaced by the label.
Not covered: private keys, values with spaces or quotes, names, home folders, mail addresses, provider tokens, pieces of 1 or 2 characters.
"""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from clones import random_source, run_lines, script

old, new, *seeds = sys.argv[1:]
LETTERS = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SIGNS = "&|<>#()[]{}!$%*+/?@^~`\\:=.-_,;"
NAMES = [
    "password",
    "PASSWORD",
    "db_password",
    "pwd",
    "secret",
    "token",
    "API_TOKEN",
    "api_key",
    "access_key",
    "client_secret",
    "session_key",
    "cookie",
    "AUTH_TOKEN",
]
PLACES = [
    ("", ""),
    ("use ", " now"),
    ("(", ")"),
    ("[", "] done"),
    ("{", "}"),
    ("`", "`"),
    ("**", "** and"),
    ("<td>", "</td>"),
    ("GET /x?", "&page=2 HTTP"),
    ("x; ", "; y"),
    ("- ", ", next"),
    ("export ", ""),
    ("[", "](https://example.com/help) x"),
]
FIXED = ["`cookie: @_KatWsxDi)}$=D=w57}RSjTyh`"]

for clone in (old, new):
    print(clone.rstrip("/").rsplit("/", 1)[-1], hashlib.sha256(Path(script(clone)).read_bytes()).hexdigest()[:16])


def readable(v, line):
    line, seen = line.replace("\\\\", "\\"), set()
    for i in range(len(v) - 2):
        if v[i : i + 3] in line:
            seen.update((i, i + 1, i + 2))
    return {i for i in seen if v[i].isalnum()}


print("the line that leaked before:\n  old", run_lines(old, FIXED)[0], "\n  new", run_lines(new, FIXED)[0])
for seed in seeds:
    rng = random_source(int(seed))
    items, lines = [], []
    for i in range(6000):
        v = "".join(
            rng.choice(LETTERS) if rng.random() < 0.85 else rng.choice(SIGNS) for _ in range(rng.randint(8, 28))
        )
        before, after = rng.choice(PLACES)
        head = f"{before}{rng.choice(NAMES)}{rng.choice(['=', ': ', ':', ' = '])}"
        texts = [head + v + after, head + "[REDACTED]" + after]
        if rng.random() < 0.2:
            texts = [json.dumps({"id": i, "t": f"see\n{text}"}, ensure_ascii=False) for text in texts]
        items.append((v, after, texts[1]))
        lines.append(texts[0])
    a, b = run_lines(old, lines), run_lines(new, lines)
    leaks: list[tuple[str, str, str]] = []
    lost: list[tuple[str, str, str]] = []
    whole: Counter[str] = Counter()
    gained: Counter[str] = Counter()
    better = 0
    for (v, after, want), x, y in zip(items, a, b):
        p, q = readable(v, x), readable(v, y)
        if q - p:
            leaks.append((v, x, y))
        better += bool(p - q)
        # Exact: only the value is replaced, and everything around it stays.
        whole["old"] += x == want
        whole["new"] += y == want
        if x == want != y:
            lost.append((v, x, y))
        if y == want != x:
            gained[after or "(nothing)"] += 1
    print(
        f"seed {seed}: values with a character that only new shows: {len(leaks)}; that only old shows: {better}; exactly right lines: old {whole['old']}, new {whole['new']} of {len(lines)}; right only in old: {len(lost)}"
    )
    print("  right only in new, by what follows the value:", dict(gained.most_common()))
    for title, cases in (("LEAK", leaks), ("RIGHT ONLY IN OLD", lost)):
        for w in cases[:12]:
            print(f"  {title}", *w, sep="\n     ")
