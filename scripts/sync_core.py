#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Verify the files pinned in vendor/secrets-shield-core/UPSTREAM.json, in the vendored copy and in a secrets-shield-core checkout.

  sync_core.py --check <core-root>   exit 0 when every pinned file has its pinned sha256 both in vendor/secrets-shield-core/ and under <core-root>, 1 when one is missing or changed, 2 on a usage error

This plugin ships no re-pinning tool: CPV RC-164 forbids a shipped script that writes source files into the plugin tree
(owner decisions TRDD-URPQJEEF D1 and D6). Re-pin from a checkout of Emasoft/secrets-shield-core with its own writer:
tools/vendor_into.py --into <this repo> --dir vendor/secrets-shield-core --ref <tag> (TRDD-AQL6D12F), with one --only per file
of core/*.ts, core/rules/*.ts, scan/*.ts, licenses/*, LICENSE and NOTICE: only what runs and its licence texts ship (TRDD-RBN29LYO).
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# WHY one pin for the whole folder: the vendored folder is the runtime part of the upstream repo at the pinned tag plus
# UPSTREAM.json, so there is no per-file exception and no sub-path to record. The upstream tests are not shipped: CI runs them
# from a checkout of the pinned commit (.github/workflows/ci.yml).
PIN_DIR = ROOT / "vendor" / "secrets-shield-core"
PIN_FILE = "UPSTREAM.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_pin() -> dict:
    return json.loads((PIN_DIR / PIN_FILE).read_text(encoding="utf-8"))


def check(core_root: Path) -> int:
    differing = 0
    for rel, expected in load_pin()["files"].items():
        # WHY the vendored copy too: it is what runs; a checkout equal to the pin proves nothing about an edited copy here.
        for prefix, file in (("", core_root / rel), ("vendored ", PIN_DIR / rel)):
            if not file.is_file():
                print(f"{prefix}{rel} missing")
                differing += 1
            elif sha256(file.read_bytes()) != expected:
                print(f"{prefix}{rel} changed")
                differing += 1
    return 1 if differing else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", metavar="CORE_ROOT", required=True, help="check the pinned sha256 of every pinned file, in the vendored copy and in this secrets-shield-core checkout")
    args = parser.parse_args(argv)
    # WHY refused: Path("") is the current folder, so an unset shell variable would check the wrong tree.
    if not args.check:
        parser.error("--check is empty")
    return check(Path(args.check))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
