#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Keep vendor/secrets-shield-core/ pinned to its upstream commit in Emasoft/secrets-shield-core.

  sync_core.py --check <core-root>                 exit 0 when every pinned file is unchanged in the secrets-shield-core checkout
  sync_core.py --pull <core-root> --ref <tag|sha>  re-import every tracked file of that tag or commit and re-pin the folder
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
# WHY one pin for the whole folder: the vendored folder is the whole upstream repo (git archive of the pinned tag) plus
# UPSTREAM.json, so there is no per-file exception and no sub-path to record.
PIN_DIR = ROOT / "vendor" / "secrets-shield-core"
SOURCE = "Emasoft/secrets-shield-core"
PIN_FILE = "UPSTREAM.json"
# WHY these never count as vendored content: .DS_Store is macOS Finder metadata and node_modules is the regenerable output
# of a bun install run by hand in the folder; neither is upstream, so --pull must not delete them.
IGNORED_NAMES = {".DS_Store"}
IGNORED_DIRS = {"node_modules"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_pin() -> dict:
    return json.loads((PIN_DIR / PIN_FILE).read_text(encoding="utf-8"))


def check(core_root: Path) -> int:
    differing = 0
    for rel, expected in load_pin()["files"].items():
        file = core_root / rel
        if not file.is_file():
            print(f"{rel} missing")
            differing += 1
        elif sha256(file.read_bytes()) != expected:
            print(f"{rel} changed")
            differing += 1
    return 1 if differing else 0


def vendored_files() -> set[str]:
    """Relative posix paths of every file under PIN_DIR that belongs to the vendored copy."""
    found = set()
    for file in PIN_DIR.rglob("*"):
        rel = file.relative_to(PIN_DIR)
        if file.is_file() and file.name not in IGNORED_NAMES and not IGNORED_DIRS.intersection(rel.parts) and rel.as_posix() != PIN_FILE:
            found.add(rel.as_posix())
    return found


def pull(core_root: Path, ref: str) -> int:
    # WHY shutil.which: bandit B607 flags a bare program name; no git on PATH is a hard error, never a partial pull.
    git = shutil.which("git")
    if git is None:
        sys.exit("sync_core: git is not on PATH")
    # WHY resolve first: the pin must record a full sha, never a branch name that moves.
    full = subprocess.run([git, "-C", str(core_root), "rev-parse", "--verify", f"{ref}^{{commit}}"], check=True, capture_output=True, text=True, timeout=GIT_TIMEOUT_S).stdout.strip()
    # WHY a tag is recorded only when the ref is one: a raw sha or branch name has no tag to record.
    is_tag = subprocess.run([git, "-C", str(core_root), "rev-parse", "--verify", "--quiet", f"refs/tags/{ref}"], check=False, capture_output=True, timeout=GIT_TIMEOUT_S).returncode == 0
    # WHY the file list comes from the commit tree: every tracked file is vendored, so a file new upstream is picked up and the folder equals the tag.
    listing = subprocess.run([git, "-C", str(core_root), "ls-tree", "-r", "--name-only", "-z", full], check=True, capture_output=True, text=True, timeout=GIT_TIMEOUT_S).stdout
    rels = sorted(rel for rel in listing.split("\0") if rel)
    fetched = {rel: subprocess.run([git, "-C", str(core_root), "show", f"{full}:{rel}"], check=True, capture_output=True, timeout=GIT_TIMEOUT_S).stdout for rel in rels}
    # WHY write only after every file was fetched: one failing git call must leave the folder untouched.
    # WHY plain write_bytes: file modes and symlinks are not reproduced. Every entry of v0.1.1 is mode 100644 (checked with git ls-tree),
    # so nothing is lost today; a later tag that adds an executable or a symlink needs handling here before it is pulled.
    for rel, data in fetched.items():
        target = PIN_DIR / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    # WHY delete the files the new commit no longer has: they are git-tracked, so git restores them, and the folder must equal the tag.
    for rel in vendored_files() - set(fetched):
        (PIN_DIR / rel).unlink()
    for directory in sorted((d for d in PIN_DIR.rglob("*") if d.is_dir()), key=lambda d: len(d.parts), reverse=True):
        if not any(directory.iterdir()):
            directory.rmdir()
    pin: dict[str, object] = {"source": SOURCE}
    if is_tag:
        pin["tag"] = ref
    pin["commit"] = full
    pin["files"] = {rel: sha256(data) for rel, data in fetched.items()}
    (PIN_DIR / PIN_FILE).write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", type=Path, metavar="CORE_ROOT", help="compare the pinned files with their copies in a secrets-shield-core checkout")
    mode.add_argument("--pull", type=Path, metavar="CORE_ROOT", help="copy every tracked file from a secrets-shield-core tag or commit (needs --ref)")
    parser.add_argument("--ref", help="secrets-shield-core tag or commit to pull from")
    args = parser.parse_args(argv)
    if args.check is not None:
        return check(args.check)
    if not args.ref:
        parser.error("--pull needs --ref")
    return pull(args.pull, args.ref)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
