#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Keep every vendored janitor folder (hooks/secret-shield/, scripts/shield_scan/) pinned to its upstream commit.

  sync_core.py --check <janitor-root>                  exit 0 when every pinned file of every pin is unchanged upstream
  sync_core.py --pull <janitor-root> --commit <sha>    re-import the pinned files of every pin from that commit and re-pin them all
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

# WHY a timeout on every git call: a git that hangs (an index lock, a stalled filesystem) must stop the sync with an error,
# never wait forever. The TimeoutExpired surfaces the same way a failing git call already does under check=True.
GIT_TIMEOUT_S = 60

ROOT = Path(__file__).resolve().parent.parent
# WHY a list of pin folders: the secret-shield core and the shield_scan scanner are two upstream folders, each with its own
# UPSTREAM.json. --check compares each pin's recorded hashes with the janitor working tree, and --pull moves them all to one commit so the
# scanner is never left on a janitor commit different from the core it imports.
PIN_FOLDERS = [ROOT / "hooks" / "secret-shield", ROOT / "scripts" / "shield_scan"]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_pin(folder: Path) -> dict:
    return json.loads((folder / "UPSTREAM.json").read_text(encoding="utf-8"))


def check(janitor_root: Path) -> int:
    differing = 0
    for folder in PIN_FOLDERS:
        pin = load_pin(folder)
        upstream = janitor_root / pin["path"]
        for rel, expected in pin["files"].items():
            file = upstream / rel
            if not file.is_file():
                print(f"{pin['path']}/{rel} missing")
                differing += 1
            elif sha256(file.read_bytes()) != expected:
                print(f"{pin['path']}/{rel} changed")
                differing += 1
    return 1 if differing else 0


def pull(janitor_root: Path, commit: str) -> int:
    # WHY resolve first: the pin must record a full sha, never a branch name that moves.
    # WHY shutil.which: bandit B607 flags a bare program name; no git on PATH is a hard error, never a partial pull.
    git = shutil.which("git")
    if git is None:
        sys.exit("sync_core: git is not on PATH")
    full = subprocess.run([git, "-C", str(janitor_root), "rev-parse", "--verify", f"{commit}^{{commit}}"], check=True, capture_output=True, text=True, timeout=GIT_TIMEOUT_S).stdout.strip()
    pins = {folder: load_pin(folder) for folder in PIN_FOLDERS}
    fetched: dict[Path, dict[str, bytes]] = {}
    for folder, pin in pins.items():
        fetched[folder] = {
            rel: subprocess.run([git, "-C", str(janitor_root), "show", f"{full}:{pin['path']}/{rel}"], check=True, capture_output=True, timeout=GIT_TIMEOUT_S).stdout
            for rel in pin["files"]
        }
    # WHY write only after every file of every pin was fetched: one failing git call must leave every pin folder untouched.
    for folder, files in fetched.items():
        for rel, data in files.items():
            target = folder / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        pin = pins[folder]
        pin["commit"] = full
        pin["files"] = {rel: sha256(data) for rel, data in files.items()}
        (folder / "UPSTREAM.json").write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", type=Path, metavar="JANITOR_ROOT", help="compare the pinned files with their folders in <janitor-root>")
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
