"""Shared by the scripts of this folder: find, load and run the sanitizer of a clone. Releases up to 0.3.3 hold it in the root folder."""

import importlib.util
import os
import random
import string
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType

# The characters of made-up values, without the ones that look alike.
LETTERS = "".join(c for c in string.ascii_letters + string.digits if c not in "loIO01")
NAMES = ["--user", "synthuser", "--host", "synthhost"]
# No run may touch the vault of the person who starts it.
VAULT = tempfile.mkdtemp()


def script(clone: str) -> str:
    """The path of sanitize_reports.py in a clone, old or new layout."""
    for place in ("src/sanitize_reports.py", "sanitize_reports.py"):
        path = Path(clone) / place
        if path.is_file():
            return str(path)
    raise SystemExit(f"no sanitize_reports.py in {clone}")


def load(clone: str) -> ModuleType:
    """The sanitizer of a clone as a module of its own."""
    spec = importlib.util.spec_from_file_location("sanitizer", script(clone))
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load the sanitizer of {clone}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_text(clone: str, text: str, names: list[str] | None = None) -> str:
    """The text as a whole run with --stdin prints it."""
    done = subprocess.run(
        [sys.executable, script(clone), "--stdin", *(names or NAMES)],
        input=text,
        capture_output=True,
        text=True,
        env={**os.environ, "SECRETS_SHIELD_VAULT_DIR": VAULT},
        timeout=900,
        check=False,
    )
    if done.returncode:
        raise RuntimeError(done.stderr[-500:])
    return done.stdout


def run_lines(clone: str, lines: list[str]) -> list[str]:
    """run_text on lines; a run that joins or splits one ends the comparison."""
    out = run_text(clone, "\n".join(lines) + "\n").split("\n")
    if len(out) != len(lines) + 1:
        raise SystemExit(f"{clone}: {len(lines)} lines became {len(out) - 1}")
    return out


def random_source(seed: int) -> random.Random:
    """Made-up test values that the same seed repeats."""
    return random.Random(seed)  # nosec B311 - test data, never a secret
