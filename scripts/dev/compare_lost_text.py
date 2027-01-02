"""Ordinary lines behind a mentioned key header or a label, with no key in the text: how many does each version hide? Usage: compare_lost_text.py OLD NEW"""

import hashlib
import shutil
import sys
import uuid

from clones import load, random_source

rng = random_source(5)
DASHES = "-" * 5
HEADER, LABEL = f"{DASHES}BEGIN PRIVATE KEY{DASHES}", "[REDACTED PRIVATE KEY]"
WORDS = "the server started user log report build step check value table index parser error".split()
BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" + "0123456789+/"


def word():
    return rng.choice(WORDS)


def digest():
    return hashlib.sha256(str(rng.random()).encode()).hexdigest()


def made_up(length):
    return "".join(rng.choice(BASE64) for _ in range(length))


KINDS = {
    "sentence": lambda: " ".join(word() for _ in range(6)) + ".",
    "sha256": digest,
    "checksum line": lambda: digest()[:40] + "  src/a.py",
    "uuid": lambda: str(uuid.UUID(int=rng.getrandbits(128))),
    "short id": lambda: "id " + digest()[:10],
    "integrity": lambda: "sha512-" + made_up(86) + "==",
    "path": lambda: f"src/{word()}/{word()}42.py:12",
    "code": lambda: f"const {word()} = {word()}({rng.randint(1, 99)});",
    "64 random characters": lambda: made_up(64),
}
STARTS = {
    "mention, text, label": [f"see {HEADER} in the docs", "some text here.", LABEL],
    "header, label": [HEADER, LABEL],
    "label": [LABEL],
    "mention": [f"see {HEADER} in the docs"],
}
versions = []
for label, clone in zip(("old", "new"), sys.argv[1:3], strict=True):
    module = load(clone)
    versions.append(
        (label, module, module.Shield(shutil.which("bun")), module.build_rules((["synthuser"], ["synthhost"], []), ()))
    )
for start, head in STARTS.items():
    lost = {name: dict.fromkeys(KINDS, 0) for name, *_ in versions}
    for _ in range(40):
        for kind, make in KINDS.items():
            lines = [make() for _ in range(3)]
            text = "\n".join([*head, KINDS["sentence"](), *lines]) + "\n"
            for name, module, shield, rules in versions:
                out = module.sanitize_text(text, rules, shield, "abcdefabcdef")[0]
                lost[name][kind] += sum(line not in out for line in lines)
    for version, counts in lost.items():
        print(
            f"{start:22} {version}: hidden of 120 per kind: {({kind: n for kind, n in counts.items() if n}) or 'none'}"
        )
for version_parts in versions:
    version_parts[2].close()
