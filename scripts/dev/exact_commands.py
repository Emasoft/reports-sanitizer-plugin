"""Command lines with known right answers: the value is hidden, every other character stays. Usage: exact_commands.py CLONE SEED SECONDS"""

import json
import shutil
import sys
import time
from collections import Counter

from clones import load, random_source

clone, seed, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
m = load(clone)
sh = m.Shield(shutil.which("bun"))
rules = m.build_rules((["synthuser"], ["synthhost"], []), ())
r = random_source(seed)
F = "Zq7" + "Lm4Xw9Kt2"
B = "\\"
Q = [
    "a=1; id=abc",
    "q=x;sort=asc",
    "ls | grep a",
    "a=1&&id=5",
    "text/csv;date=1",
    "a||diff b",
    "m; ssh",
    "X11; Linux x86",
    "it's | sort x",
    "say " + B + '"hi' + B + '"; date',
    "",
    "x && mkdir -p a",
    "$A;id",
    "a" + B * 2 + "b; ps",
]


def arg():
    q = r.choice(Q)
    k = r.choice('""\'')
    if k == "'":
        q = q.replace("'", "").replace(B, "")
    return r.choice(["-H ", "-d ", "--data ", "-A "]) + k + q + k


PLAIN = ["-s", "-sSL", "-o out.txt", "-X POST", "https://h.io/a?b=c&d=e", "--retry 3", "it" + "s", "-d @x.json"]
NEXT = [
    "",
    "",
    " | grep -o abc",
    " && mkdir -p build/v12345678",
    "; date",
    " | sort -u file:abc12345",
    " || ssh -p 2222 h",
    "; sudo tar xzf a.tgz",
    " | jq .",
    " # done",
    " && id",
]


def value():
    k = r.choice(["", "", '"', "'"])
    t = r.choice(["", "", ";date", "|sort", "&&id", "!x"]) if k else ""
    return k, F + t


def line():
    a = " ".join(r.choice([arg, lambda: r.choice(PLAIN)])() for _ in range(r.randint(0, 4)))
    a2 = " ".join(r.choice(PLAIN) for _ in range(r.randint(0, 2)))
    k, v = value()
    a = a + " " if a else ""
    a2 = " " + a2 if a2 else ""
    if r.random() < 0.6:
        t = "curl " + a + r.choice(["-u ", "--user ", "-u"]) + k + "me:{}" + k + a2
    else:
        t = "docker login " + a + r.choice(["-p ", "--password "]) + k + "{}" + k + a2
    n = r.choice(NEXT)
    return t.replace("{}", v) + n, t.replace("{}", "[REDACTED]") + n


wraps = {
    "plain": lambda x: x,
    "json": lambda x: json.dumps({"c": x}),
    "json in json": lambda x: json.dumps({"c": json.dumps({"d": x})}),
    "tick": lambda x: "`" + x + "`",
    "line": lambda x: "$ " + x + "\nnext line",
}
n: Counter[object] = Counter()
end = time.time() + seconds
shown: Counter[str] = Counter()
while time.time() < end:
    a, b = line()
    w = r.choice(list(wraps))
    x, y = wraps[w](a), wraps[w](b)
    o = m.sanitize_text(x, rules, sh, "abcdefabcdef")[0]
    n["lines"] += 1
    kind = None if o == y else "VALUE SHOWN" if F in o else "other text changed"
    if kind:
        n[kind, w] += 1
        shown[kind] += 1
        if shown[kind] <= 5:
            print(kind, w, "\n   ", x.replace(F, "<S>"), "\n   ", o.replace(F, "<S>"))
sh.close()
print(seed, dict(n))
