"""Whole output of two clones on real files and on their JSON form. Usage: compare_real_text.py OLD NEW PART OF ROOT..."""

import json
import shutil
import sys
import time
from pathlib import Path

from clones import load

old, new, part, of, *roots = sys.argv[1:]
files = sorted(
    {
        p
        for r in roots
        for p in Path(r).rglob("*")
        if p.is_file()
        and not p.is_symlink()
        and p.suffix in (".md", ".txt", ".jsonl", ".json", ".log", ".py", ".sh", ".yml", ".diff")
        and 0 < p.stat().st_size <= 60000
        and "vault" not in p.parts
    }
)[int(part) :: int(of)]


def loaded(c):
    m = load(c)
    m.r = m.build_rules((["synthuserzz", "max"], ["synthhostzz"], ["plan"]), ("ssh-login",))
    m.sh = m.Shield(shutil.which("bun"))
    return m


a, b = loaded(old), loaded(new)
n = bad = size = changed = 0

end = time.time() + 75
for p in files:
    if time.time() > end:
        print("stopped at 75 s")
        break
    try:
        t = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    if "\0" in t:
        continue
    for x in (t, json.dumps({"text": t})):
        x1 = a.sanitize_text(x, a.r, a.sh, "abcdefabcdef")
        x2 = b.sanitize_text(x, b.r, b.sh, "abcdefabcdef")
        n += 1
        size += len(x)
        changed += x1[0] != x
        if x1[0] != x2[0]:
            bad += 1
            import difflib

            q = difflib.SequenceMatcher(None, x1[0].split(), x2[0].split(), autojunk=False) if len(x) < 200000 else None
            for tag, i, j, k, m in q.get_opcodes() if q else []:
                if tag != "equal" and x is t:
                    print("  -", " ".join(x1[0].split()[i:j])[:160], "\n  +", " ".join(x2[0].split()[k:m])[:160])
a.sh.close()
b.sh.close()
print(
    f"part {part}: {len(files)} files in this part, {n} texts read, {size} characters, {changed} changed by the tool, {bad} different"
)
