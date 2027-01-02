"""Every change that only the new code makes on ordinary text. Usage: compare_public_text.py OLD NEW OUT FOLDER...

Texts: the Python library, documents and configuration files from the folders given (for example the global node_modules), and made-up JSONL and log lines built from the documents.
Each group runs with a user name that no text holds; documents, JSONL and logs also run with the ordinary word "builder" as the user name.
A changed place is written with its whole text and 60 characters around it. SHOWS MORE marks a value that only the new code leaves visible.
"""

import difflib
import json
import re
import subprocess
import sys
import sysconfig
from collections import Counter
from pathlib import Path

from clones import random_source, run_text

old, new, out, *folders = sys.argv[1:]
MARK = "@@@ file {} @@@"
stdlib = Path(sysconfig.get_paths()["stdlib"])
found = {
    "python": [p for p in stdlib.rglob("*.py") if "site-packages" not in p.parts and "test" not in p.parts],
    "docs": [p for root in folders for p in Path(root).rglob("*") if p.suffix in (".md", ".txt", ".rst")],
    "config": [p for root in folders for p in Path(root).rglob("*") if p.suffix in (".json", ".yml", ".yaml", ".toml")],
}


def texts(name):
    files = sorted(p for p in found[name] if p.is_file() and p.stat().st_size < 150_000)
    random_source(13).shuffle(files)
    size = 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        size += len(text)
        yield str(path), text
        if size > 1_400_000:
            return


def batches(items, limit=250_000):
    # WHY batches: one run per file costs mostly start-up time. The key rule can reach over a mark, so a key header starts a batch of its own.
    batch, size = [], 0
    for path, text in items:
        alone = "PRIVATE KEY" in text
        if batch and (alone or size + len(text) > limit):
            yield batch
            batch, size = [], 0
        batch.append((path, text))
        size += len(text)
        if alone:
            yield batch
            batch, size = [], 0
    if batch:
        yield batch


def clean(clone, text, user):
    return run_text(clone, text, ["--user", user, "--host", "synthhost"])


TOKEN = re.compile(r"\[[A-Z][A-Z ]*\]|\w+|\s+|[^\w\s]")


def places(a, b):
    """(old piece, new piece, text around it) for each difference inside a changed block of lines."""
    x, y = a.split("\n"), b.split("\n")
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, x, y, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        left, right = TOKEN.findall("\n".join(x[i1:i2])), TOKEN.findall("\n".join(y[j1:j2]))
        for tag2, k1, k2, m1, m2 in difflib.SequenceMatcher(None, left, right, autojunk=False).get_opcodes():
            if tag2 != "equal":
                yield (
                    "".join(left[k1:k2]),
                    "".join(right[m1:m2]),
                    "".join(left[max(0, k1 - 12) : k1]),
                    "".join(left[k2 : k2 + 6]),
                )


docs = list(texts("docs"))
lines = [line for _, text in docs for line in text.split("\n") if line.strip()][:12_000]
groups = {
    "python": list(texts("python")),
    "docs": docs,
    "config": list(texts("config")),
    "jsonl": [
        ("made-up jsonl", "\n".join(json.dumps({"id": i, "text": f"{line}\nnext {i}"}) for i, line in enumerate(lines)))
    ],
    "log": [
        (
            "made-up log",
            "\n".join(
                f"2026-12-27 01:{i // 60 % 60:02}:{i % 60:02} INFO w{i % 7}: {line}" for i, line in enumerate(lines)
            ),
        )
    ],
}
with open(out, "w", encoding="utf-8") as report:
    for user in ("synthuser", "builder"):
        for name, items in groups.items():
            if user == "builder" and name in ("python", "config"):
                continue
            changed, more, failed, size = 0, 0, 0, 0
            kinds: Counter[str] = Counter()
            for batch in batches(items):
                body = "\n".join(MARK.format(path) + "\n" + text for path, text in batch) + "\n"
                size += len(body)
                try:
                    a, b = clean(old, body, user), clean(new, body, user)
                except (RuntimeError, subprocess.TimeoutExpired) as e:
                    failed += len(batch)
                    report.write(f"FAILED {name} {user} {[p for p, _ in batch]}: {e}\n")
                    continue
                for was, now, before, after in places(a, b):
                    changed += 1
                    shows = "[REDACTED" in was and "[REDACTED" not in now
                    more += shows
                    kinds[re.sub(r"[a-z]+", "a", re.sub(r"\d+", "9", before.strip()[-24:]))] += 1
                    report.write(
                        f"{'SHOWS MORE ' if shows else ''}{name} {user}\n  around {before!r} ... {after!r}\n  old {was!r}\n  new {now!r}\n"
                    )
            print(
                f"{name:7} user {user:9} {size / 1e6:4.1f} MB  {changed:5} places changed only by the new code, {more} show more, {failed} files failed",
                flush=True,
            )
