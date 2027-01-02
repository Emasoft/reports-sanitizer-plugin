"""What does the new version show that the old one hides? Random made-up values in many places. Usage: compare_random.py OLD NEW SEED"""

import json
import sys
from collections import Counter

from clones import random_source, run_lines

old, new, seed = sys.argv[1], sys.argv[2], int(sys.argv[3])
rng = random_source(seed)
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
    "{a}",
    "use {a} now",
    "({a})",
    "`{a}`",
    "**{a}** and",
    "export {a}",
    "GET /x?{a}&page=2 HTTP",
    "x; {a}; y",
    "- {a}, next",
    "<td>{a}</td>",
    "2026-12-27 01:02:03 INFO {a} ok",
    "[{a}] done",
    "JSON",
    "JSON2",
    "COOKIES",
]


def value():
    n = rng.randint(8, 28)
    out = [rng.choice(LETTERS) if rng.random() < 0.85 else rng.choice(SIGNS) for _ in range(n)]
    return "".join(out)


items, lines = [], []
for i in range(6000):
    v, place = value(), rng.choice(PLACES)
    pair = f"{rng.choice(NAMES)}{rng.choice(['=', ': ', ':', ' = '])}{v}"
    if place == "JSON":
        line = json.dumps({"id": i, "t": f"see {pair} here"})
    elif place == "COOKIES":
        line = f"Cookie: theme=dark; sid={v}; lang=en"
    elif place == "JSON2":
        line = json.dumps({"id": i, "t": f"see\n{pair}\nhere"})
    else:
        line = place.format(a=pair)
    items.append((v, place))
    lines.append(line)


def shown(v, line):
    """The longest piece of the value that can be read in the line."""
    line = line.replace("\\\\", "\\")
    for n in range(len(v), 0, -1):
        for i in range(len(v) - n + 1):
            if v[i : i + n] in line:
                return v[i : i + n]
    return ""


a, b = run_lines(old, lines), run_lines(new, lines)
worse, better, bracket, broken = [], 0, 0, 0
for (v, place), src, x, y in zip(items, lines, a, b):
    if place.startswith("JSON"):
        try:
            json.loads(x)
            old_ok = True
        except ValueError:
            old_ok = False
        try:
            json.loads(y)
        except ValueError:
            broken += old_ok
    p, q = shown(v, x), shown(v, y)
    # Letters and digits count: a lone sign before a comma stays by design, and main shows what follows the comma too.
    if len(q) >= 4 and sum(c.isalnum() for c in q) > sum(c.isalnum() for c in p):
        worse.append((place, v, x, y))
    elif len(p) >= 4 and len(q) < 4:
        better += 1
    if y.endswith(tuple(")]}")) != x.endswith(tuple(")]}")):
        bracket += 1
print(
    f"seed {seed}: {len(items)} values; 4 or more characters shown only by the new version: {len(worse)}; hidden only by the new one: {better}; closing bracket kept only by one: {bracket}; JSON newly broken: {broken}"
)
print(Counter(p for p, *_ in worse))
for w in worse[:25]:
    print(*w, sep="\n   ")
