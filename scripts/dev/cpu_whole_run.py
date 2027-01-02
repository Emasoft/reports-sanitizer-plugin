"""CPU seconds of a whole run (Python and bun) on three kinds of made-up or public text. Usage: cpu_whole_run.py MAIN COMBINED"""

import json
import resource
import sys
from pathlib import Path

from clones import run_text

clones = sys.argv[1:]
lines = (
    Path(clones[0], "README.md").read_text(encoding="utf-8").splitlines()
    + Path(clones[0], "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
)
kinds = {
    "markdown": "\n".join(lines) + "\n",
    "jsonl": "".join(
        json.dumps({"id": i, "type": "message", "text": f"{line}\nand more", "ok": True}) + "\n"
        for i, line in enumerate(lines)
    ),
    "log": "".join(
        f"2026-12-27T01:{i // 60 % 60:02}:{i % 60:02}Z INFO worker-{i % 7} step={i} {line[:90]}\n"
        for i, line in enumerate(lines * 4)
    ),
}


def spent(clone, body):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    run_text(clone, body)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime


for name, text in kinds.items():
    for label, size in (("50 KB", 50_000), ("1 MB", 1_000_000)):
        body = (text * (size // len(text) + 1))[:size]
        runs = [[spent(clone, body) for clone in clones] for _ in range(5)]
        a, b = (min(run[i] for run in runs) for i in (0, 1))
        print(f"{name:9} {label:6} main {a:6.3f} s   combined {b:6.3f} s   {b / a:4.2f} times", flush=True)
