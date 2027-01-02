"""Old and new output on made-up text: the only allowed difference is a run of signs and @ at the start of a word. Usage: compare_diff_signs.py OLD NEW SEED SECONDS"""

import re
import shutil
import sys
import time

from clones import load, random_source


def loaded(c):
    m = load(c)
    m.sh = m.Shield(shutil.which("bun"))
    m.r = m.build_rules((["synthuser"], ["synthhost"], []), ())
    return m


a, b = loaded(sys.argv[1]), loaded(sys.argv[2])
r = random_source(int(sys.argv[3]))
end = time.time() + float(sys.argv[4])


def go(m, t):
    return m.sanitize_text(t, m.r, m.sh, "abcdefabcdef")[0]


P = [
    "+",
    "-",
    "_",
    ".",
    "%",
    "@",
    "@",
    "@app.post",
    "@corp.io",
    "@example.com",
    "ann",
    "john.doe",
    "x1",
    "é",
    "ж",
    " ",
    " ",
    "\n",
    "\n",
    "\t",
    "/",
    "//",
    "https://",
    ":",
    "(",
    "[",
    "{",
    "<",
    ">",
    "|",
    "`",
    '"',
    "'",
    "]",
    ")",
    "=",
    ",",
    ";",
    "&",
    "\\",
    "\\n",
    "[REDACTED]",
    "[REDACTED EMAIL]",
    "password=",
    "Zq7Lm4Xw9",
    "git",
    "app.get",
    ".io",
    "~",
    "$",
    "#",
    "*",
]
DEC = re.compile(r"(?<![^\s\"\x27`(\[{|>])[+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*")
n = diff = bad = unstable = 0
while time.time() < end:
    t = "".join(r.choice(P) for _ in range(r.randint(2, 14)))
    n += 1
    o, w = go(a, t), go(b, t)
    if go(b, w) != w:
        unstable += 1
        print("UNSTABLE", repr(t), repr(w)) if unstable < 4 else None
    if o != w:
        diff += 1
        # With every decorator place taken out of the text, nothing that the old version hides may be seen.
        if not DEC.search(t):
            bad += 1
            print("BAD", repr(t), repr(o), repr(w))
        names = [x for x in ("ann", "john.doe", "x1", "Zq7Lm4Xw9") if w.count(x) > o.count(x)]
        if names:
            print("SHOWN", names, repr(t), repr(o), repr(w)) if bad < 6 else None
            bad += 1
print(f"seed {sys.argv[3]}: {n} texts, {diff} differ, {bad} wrong, {unstable} changed by a second run")
a.sh.close()
b.sh.close()
