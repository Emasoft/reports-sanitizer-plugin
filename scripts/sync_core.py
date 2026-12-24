#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Verify vendor/secrets-shield-core/ against its UPSTREAM.json pin and a secrets-shield-core checkout.

  sync_core.py --check <core-root>   exit 0 when every pinned file is unchanged in the secrets-shield-core checkout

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
        file = core_root / rel
        if not file.is_file():
            print(f"{rel} missing")
            differing += 1
        elif sha256(file.read_bytes()) != expected:
            print(f"{rel} changed")
            differing += 1
    return 1 if differing else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", type=Path, metavar="CORE_ROOT", required=True, help="compare the pinned files with their copies in a secrets-shield-core checkout")
    args = parser.parse_args(argv)
    return check(args.check)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
