"""Key blocks that an earlier run masked in part: which key text shows only the new version? Usage: compare_masked_keys.py OLD NEW SEED SECONDS"""

import json
import shutil
import sys
import time

from clones import load, random_source

old, new, seed, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
rng = random_source(seed)
BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" + "0123456789+/"
DASHES = "-" * 5
LABELS = ["[REDACTED PRIVATE KEY]"] * 4 + ["[JANITOR-REDACTED:private-key]", "[REDACTED TOKEN]", "[REDACTED]"]
TEXT = [
    "The server started.",
    "",
    "see the docs",
    "2026-12-27 01:02:03 INFO ok",
    "- item one",
    "const x = 1;",
    "commit 1234567",
]


def made_up(length):
    return "".join(rng.choice(BASE64) for _ in range(length))


def block():
    """The lines of one key, some of them masked, and its key text."""
    kind = rng.choice(["RSA PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY"])
    keys = [made_up(64) for _ in range(rng.randint(1, 5))] + [made_up(rng.randint(14, 50))]
    lines = []
    for key in keys:
        where = rng.random()
        if where < 0.25:
            lines.append(rng.choice(LABELS))
        elif where < 0.35:
            cut = rng.randint(0, len(key))
            lines.append(key[:cut] + rng.choice(LABELS) + (key[cut:] if rng.random() < 0.5 else ""))
        else:
            lines.append(key)
        if rng.random() < 0.05:
            lines.append("")
    lines = [f"{DASHES}BEGIN {kind}{DASHES}", *lines]
    if rng.random() < 0.7:
        lines.append(f"{DASHES}END {kind}{DASHES}")
    return lines, keys


def document():
    lines, keys = [], []
    for _ in range(rng.randint(1, 3)):
        lines += [rng.choice(TEXT) for _ in range(rng.randint(0, 3))]
        if rng.random() < 0.2:
            lines.append(f"a line with {DASHES}BEGIN PRIVATE KEY{DASHES} in it")
        if rng.random() < 0.2:
            lines.append(rng.choice(LABELS))
        more, found = block()
        lines += more
        keys += found
    text = "\n".join([*lines, *(rng.choice(TEXT) for _ in range(2))]) + "\n"
    return (json.dumps({"t": text}) if rng.random() < 0.4 else text), keys


def shown(keys, text):
    """How many pieces of 12 characters of the keys can be read."""
    text = text.replace("\\/", "/")
    return sum(key[i : i + 12] in text for key in keys for i in range(len(key) - 11))


versions = []
for clone in (old, new):
    module = load(clone)
    versions.append(
        (module, module.Shield(shutil.which("bun")), module.build_rules((["synthuser"], ["synthhost"], []), ()))
    )


def clean(version, text):
    module, shield, rules = version
    return module.sanitize_text(text, rules, shield, "abcdefabcdef")[0]


count = worse = better = unstable = 0
end = time.time() + seconds
while time.time() < end:
    source, secrets = document()
    before, after = (clean(version, source) for version in versions)
    count += 1
    if shown(secrets, after) > shown(secrets, before):
        worse += 1
        if worse <= 5:
            print("MORE SHOWN", repr(source))
    better += shown(secrets, after) < shown(secrets, before)
    if clean(versions[1], after) != after:
        unstable += 1
        if unstable <= 3:
            print("A SECOND RUN CHANGES", repr(source))
for _, shield, _ in versions:
    shield.close()
print(
    f"seed {seed}: {count} documents; more key text shown only by the new version: {worse}; less: {better}; changed by a second run: {unstable}"
)
