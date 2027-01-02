"""CPU time of the credential step (all rules before the email pass) and of the steps #13 added around it. Usage: cpu_credential_step.py OLD NEW COUNT ROOT..."""

import json
import shutil
import sys
import time
from pathlib import Path

from clones import load

old, new, count, *roots = sys.argv[1:]
files = sorted(
    {
        p
        for r in roots
        for p in Path(r).rglob("*")
        if p.is_file()
        and not p.is_symlink()
        and p.suffix in (".md", ".txt", ".jsonl", ".json", ".log")
        and 0 < p.stat().st_size <= 100000
    }
)
real = []
for p in files[:: max(1, len(files) // int(count))]:
    try:
        real.append(p.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        pass
lines = (Path(old) / "README.md").read_text().splitlines() + (Path(old) / "CHANGELOG.md").read_text().splitlines()


def fill(text, size):
    return (text * (size // len(text) + 1))[:size]


md = "\n".join(lines) + "\n"
jl = "".join(
    json.dumps({"id": i, "type": "message", "text": f"{x}\nand more", "ok": True}) + "\n" for i, x in enumerate(lines)
)
lg = "".join(
    f"2026-12-27T01:{i // 60 % 60:02}:{i % 60:02}Z INFO worker-{i % 7} step={i} {x[:90]}\n"
    for i, x in enumerate(lines * 4)
)
sets = {
    "real files": real,
    "markdown 50 KB": [fill(md, 50000)],
    "jsonl 50 KB": [fill(jl, 50000)],
    "log 50 KB": [fill(lg, 50000)],
    "markdown 1 MB": [fill(md, 1000000)],
    "jsonl 1 MB": [fill(jl, 1000000)],
    "log 1 MB": [fill(lg, 1000000)],
}


def loaded(clone):
    m = load(clone)
    m.cost = {"cred": 0.0, "around": 0.0, "all": 0.0}
    m.r = m.build_rules((["synthuserzz"], ["synthhostzz"], []), ())
    run = m.apply_rules

    def timed(text, rules):
        t = time.process_time()
        out = run(text, rules)
        if rules is m.r.pre:
            m.cost["cred"] += time.process_time() - t
        return out

    m.apply_rules = timed
    for name in ("add_separators", "hide_bold_values", "quote_bare_cards", "drop_separators"):
        if hasattr(m, name):

            def wrap(f):
                def g(*a, **k):
                    t = time.process_time()
                    out = f(*a, **k)
                    m.cost["around"] += time.process_time() - t
                    return out

                return g

            setattr(m, name, wrap(getattr(m, name)))
    m.sh = m.Shield(shutil.which("bun"))
    return m


mods = {c: loaded(c) for c in (old, new)}
for name, texts in sets.items():
    best: dict[str, dict[str, float]] = {}
    for c in (old, new, new, old, old, new):
        m = mods[c]
        m.cost.update(cred=0.0, around=0.0, all=0.0)
        t = time.process_time()
        for x in texts:
            m.sanitize_text(x, m.r, m.sh, "abcdefabcdef")
        m.cost["all"] = time.process_time() - t
        b = best.setdefault(c, dict(m.cost))
        for k, v in m.cost.items():
            b[k] = min(b[k], v)
    a, b = best[old], best[new]
    print(
        f"{name:15} cred {a['cred']:.3f} -> {b['cred']:.3f} s = {b['cred'] / a['cred']:.2f} times; with the new steps around it {(b['cred'] + b['around']) / (a['cred'] + a['around']):.2f} times; all Python {b['all'] / a['all']:.2f} times",
        flush=True,
    )
for m in mods.values():
    m.sh.close()
