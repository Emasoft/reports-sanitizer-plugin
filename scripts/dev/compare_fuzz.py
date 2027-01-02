"""A second made-up credential inside random debris behind the first: readable only in the new version? Usage: compare_fuzz.py OLD NEW SEED..."""

import json
import sys
from urllib.parse import quote

from clones import random_source, run_lines

old, new, *seeds = sys.argv[1:]
LETTERS = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
BITS = [
    "&",
    "=",
    "?",
    "#",
    "/",
    "](",
    "](https://h.example/",
    "](./",
    ")",
    "]",
    "}",
    "`",
    "**",
    "</td>",
    "<td>",
    "<br>",
    "</a>",
    "<a",
    "|",
    ":",
    "@",
    "%26",
    "%3D",
    "%2F",
    "page=2",
    "x=",
    "jwt=",
    "next=",
    "user[a]=",
    "id",
    "a.b=",
    "--",
    "+",
    "~",
    "\\",
    "$",
    "{",
    "(",
    "[",
    "&amp;",
    "%22",
    "docs",
    "-",
    "_",
    "!",
]
STARTS = [
    "GET /a?",
    "GET /a?x=1&",
    "[",
    "<td>",
    "(",
    "`",
    "**",
    "{",
    "",
    "[a](https://h/?",
    "<a>",
    "see ",
    "* [",
    "<td><b>",
]
NAMES = [
    "password=",
    "token=",
    "password: ",
    "api_key=",
    "secret:",
    "session_key=",
    "cookie=",
    "PGPASSWORD=",
    "--password ",
]
ENDS = ["", ")", "]", "</td>", "`", "**", "}", "&page=2", ") more", "</b></td>"]


def strong(rng):
    # Three kinds: anything; pure letters and pure digits parted by signs (summer/2024); digits alone (a code or a PIN).
    kind = rng.random()
    if kind < 0.5:
        n = rng.randint(8, 22)
        return "".join(
            rng.choice(LETTERS) if rng.random() < 0.85 else rng.choice("/=&#-_.+!$%~:@?") for _ in range(n - 1)
        ) + rng.choice("23456789")
    if kind < 0.85:
        words = [
            "".join(rng.choice(LETTERS[:48]) for _ in range(rng.randint(3, 7))),
            "".join(rng.choice("0123456789") for _ in range(rng.randint(2, 6))),
        ]
        rng.shuffle(words)
        return rng.choice("/=&#-_.+!:@?").join(
            [*words, *(["".join(rng.choice(LETTERS[:48]) for _ in range(4))] if rng.random() < 0.4 else [])]
        )
    return "".join(rng.choice("0123456789") for _ in range(rng.randint(5, 12)))


def pieces(value, line):
    """The characters of the value that stand in a piece of 4 or more of its characters in the line, with a digit in it."""
    seen = set()
    for i in range(len(value) - 3):
        p = value[i : i + 4]
        if p in line and any(c.isdigit() for c in p):
            seen.update(range(i, i + 4))
    return {i for i in seen if value[i].isalnum()}


for seed in seeds:
    rng = random_source(int(seed))
    items, lines = [], []
    for i in range(6000):
        b = strong(rng)
        debris = "".join(rng.choice(BITS) for _ in range(rng.randint(1, 5)))
        tail = "".join(rng.choice(BITS) for _ in range(rng.randint(0, 3)))
        # The first value is a plain credential, so that both versions hide it.
        first = "k7" + "".join(rng.choice(LETTERS) for _ in range(rng.randint(8, 18)))
        line = f"{rng.choice(STARTS)}{rng.choice(NAMES)}{first}{debris}{b}{tail}{rng.choice(ENDS)} end"
        if rng.random() < 0.15:
            line = json.dumps({"id": i, "t": line})
        elif rng.random() < 0.1:
            line = "GET /a?token=" + strong(rng) + "&next=" + quote(line.split(" ")[0] or "x", safe="") + " end"
        items.append(b)
        lines.append(line)
    a, c = run_lines(old, lines), run_lines(new, lines)
    worse = [(line, x, y) for b, line, x, y in zip(items, lines, a, c) if pieces(b, y) - pieces(b, x)]
    better = sum(1 for b, x, y in zip(items, a, c) if pieces(b, x) - pieces(b, y))
    second = run_lines(new, c[:-1])
    unstable = sum(1 for y, z in zip(c, second) if y != z)
    print(
        f"seed {seed}: second credential readable only in new: {len(worse)}; only in old: {better}; lines a second run changes: {unstable}; of {len(lines)}"
    )
    for w in worse[:8]:
        print(*("     " + p for p in w), sep="\n")
        print()
