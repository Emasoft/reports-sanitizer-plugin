#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Keep hooks/secret-shield/ (the vendored janitor secret-shield core) pinned to its upstream commit.

  sync_core.py --check <janitor-root>                  exit 0 when every pinned file is unchanged upstream
  sync_core.py --pull <janitor-root> --commit <sha>    re-import the pinned files from that commit and re-pin
"""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

CORE = Path(__file__).resolve().parent.parent / "hooks" / "secret-shield"
PIN_FILE = CORE / "UPSTREAM.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_pin() -> dict:
    return json.loads(PIN_FILE.read_text(encoding="utf-8"))


def check(janitor_root: Path) -> int:
    pin = load_pin()
    upstream = janitor_root / pin["path"]
    differing = 0
    for rel, expected in pin["files"].items():
        file = upstream / rel
        if not file.is_file():
            print(f"{rel} missing")
            differing += 1
        elif sha256(file.read_bytes()) != expected:
            print(f"{rel} changed")
            differing += 1
    return 1 if differing else 0


def pull(janitor_root: Path, commit: str) -> int:
    pin = load_pin()
    # WHY resolve first: the pin must record a full sha, never a branch name that moves.
    full = subprocess.run(["git", "-C", str(janitor_root), "rev-parse", "--verify", f"{commit}^{{commit}}"], check=True, capture_output=True, text=True).stdout.strip()
    fetched: dict[str, bytes] = {}
    for rel in pin["files"]:
        fetched[rel] = subprocess.run(["git", "-C", str(janitor_root), "show", f"{full}:{pin['path']}/{rel}"], check=True, capture_output=True).stdout
    # WHY write only after every file was fetched: one failing git call must leave hooks/secret-shield/ untouched.
    for rel, data in fetched.items():
        target = CORE / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    pin["commit"] = full
    pin["files"] = {rel: sha256(data) for rel, data in fetched.items()}
    PIN_FILE.write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", type=Path, metavar="JANITOR_ROOT", help="compare the pinned files with <janitor-root>/hooks/secret-shield")
    mode.add_argument("--pull", type=Path, metavar="JANITOR_ROOT", help="copy the pinned files from a janitor commit (needs --commit)")
    parser.add_argument("--commit", help="janitor commit to pull from")
    args = parser.parse_args(argv)
    if args.check is not None:
        return check(args.check)
    if not args.commit:
        parser.error("--pull needs --commit")
    return pull(args.pull, args.commit)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
