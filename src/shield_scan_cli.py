#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# WHY this header: a stock macOS python3 (3.9) died on this file with ModuleNotFoundError and exit 1, which this command defines as "findings"; uv picks a 3.12+ python.
"""shield-scan: runs the vendored secrets-shield scanner (vendor/secrets-shield-core/scan/scan.ts) under bun.

Every argument goes to scan.ts untouched and the exit code is its own: 0 clean, 1 findings, 2 usage or fatal error, 3 incomplete scan.
Exit 4 is this wrapper only: bun is not on PATH (the same code sanitize-reports uses for a missing shield runtime).
The output and exit codes of sanitize-reports are a separate contract and are not touched here."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

# WHY resolve(): a symlink install (ln -s .../shield_scan_cli.py ~/.local/bin/shield-scan) must still find the repo, its pyproject.toml and scan.ts.
ROOT = Path(__file__).resolve().parent.parent
SCAN = ROOT / "vendor" / "secrets-shield-core" / "scan" / "scan.ts"
PYPROJECT = ROOT / "pyproject.toml"


def project_version() -> str:
    # WHY pyproject.toml is the only version source and there is no fallback: the vendored scan.ts has no .claude-plugin/plugin.json to read
    # (it would exit 2 on every run), so it reads SHIELD_SCAN_VERSION, and the summary line must name the version of this repo.
    # WHY not SECRETS_SHIELD_SCAN_VERSION: janitor a98fc716 renamed it, the CPV rule CRED_ENV_READ blocks env names that contain SECRET.
    return str(tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["version"])

# Options of scan.ts that take a value (its parseArgs, pinned in vendor/secrets-shield-core/UPSTREAM.json); only --out and the root are paths.
VALUE_FLAGS = {
    "--passes", "--jobs", "--out", "--max-file-mb", "--max-large-mb", "--file-timeout-base", "--file-timeout-per-mb", "--min-age-minutes",
}


def anchor_args(args: list[str], caller_cwd: str) -> list[str]:
    """Make the root and the --out value absolute against the caller folder, and add the caller folder as the root when none is given.

    WHY: bun runs scan.ts from the repo folder, never from the scanned one. bun loads bunfig.toml (a preload runs code) and .env from its
    working folder, and scan.ts starts its workers there too, so a scan run from inside an untrusted tree would execute that tree own
    bunfig.toml (measured: --config on the bun command line does not reach the workers). The scan root defaults to the working folder, so
    the default has to be spelled out here, and a relative path means what the caller meant."""
    out: list[str] = []
    root_seen = False
    dangling = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in VALUE_FLAGS and i + 1 < len(args):
            value = args[i + 1]
            out += [arg, os.path.abspath(os.path.join(caller_cwd, value)) if arg == "--out" else value]
            i += 2
            continue
        if arg in VALUE_FLAGS:
            # WHY the dangling option goes last with no root after it: scan.ts must see it last to report "<flag> needs a value";
            # a root appended after it would be handed to the option as its value.
            out.append(arg)
            dangling = True
            break
        if arg.startswith("-"):
            out.append(arg)  # --all, --redact, or an unknown option: scan.ts accepts or rejects it with its own exit 2
        else:
            root_seen = True
            out.append(os.path.abspath(os.path.join(caller_cwd, arg)))
        i += 1
    if not root_seen and not dangling:
        out.append(caller_cwd)
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    # WHY here and not in scan.ts: anchor_args joins the caller folder with "", so scan.ts would receive the caller folder and, with
    # --redact, rewrite it (issue #9). No option of scan.ts accepts an empty value, so any empty argument is an error.
    if "" in args:
        print("shield-scan: an argument is empty (an unset shell variable?); pass . for the current folder", file=sys.stderr)
        return 2
    # WHY a separate exit 2 for a missing scan.ts: exit 4 says "install bun", and telling that to someone whose copy of the repo is broken sends them the wrong way.
    if not SCAN.is_file():
        print(f"shield-scan: the scanner is missing: {SCAN}", file=sys.stderr)
        return 2
    bun = shutil.which("bun")
    if bun is None:
        print("shield-scan: bun is required (the scanner runs in bun): https://bun.sh", file=sys.stderr)
        return 4
    try:
        version = project_version()
    except (OSError, tomllib.TOMLDecodeError, KeyError) as e:
        # Exit 2, never an uncaught traceback: Python exits 1 on a traceback and 1 means "findings" for this command.
        print(f"shield-scan: cannot read the project version from {PYPROJECT} ({type(e).__name__})", file=sys.stderr)
        return 2
    env = dict(os.environ)
    env["SHIELD_SCAN_VERSION"] = version
    # cwd=ROOT keeps bun out of the scanned folder (see anchor_args); stdio is inherited because scan.ts prints the summary line and the
    # findings file path on stdout and its fixed error text on stderr, and both must reach the caller as they are.
    # ubs:ignore -- no outer timeout on purpose: scan.ts limits each file itself (runLimitMs), and a whole-tree scan has no fixed length
    code = subprocess.run([bun, str(SCAN), *anchor_args(args, os.getcwd())], env=env, cwd=ROOT, check=False).returncode
    # A child killed by a signal has a negative status; sys.exit would turn -9 into 247, so report it the way a shell does.
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main())
