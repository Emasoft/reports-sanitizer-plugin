"""Timing test of the DRIVE_START drive-letter guard of vendor/secrets-shield-core/core/home.ts, run through the real bridge in standalone bun, no mocks."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BRIDGE = ROOT / "src" / "shield_bridge.ts"


def test_long_backslash_run_before_a_home_is_rewritten_in_linear_time() -> None:
    """40,000 backslashes, a space and a Windows home are rewritten to %USERPROFILE%\\x in under 2 s."""
    # WHY this test lives here: without the (?=[A-Za-z]:) guard in DRIVE_START the long-path lookbehind runs at every position of a
    # backslash run, which is superlinear in standalone bun (6 s at 40,000 backslashes unguarded, 0.04 s guarded, measured 2026-11-17). The runner of claude plugin test
    # does not slow down without the guard, so the janitor test cannot pin it; this bun-run test does (janitor 2b72f4f6).
    bun = shutil.which("bun")
    assert bun is not None
    text = "\\" * 40000 + " C:\\Users\\runner\\x"
    request = json.dumps({"op": "home", "t": text, "homes": []}) + "\n"
    start = time.perf_counter()
    try:
        res = subprocess.run([bun, "run", str(BRIDGE)], input=request, capture_output=True, text=True, cwd=ROOT, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("bridge did not answer within 60 s: the DRIVE_START drive-letter guard is missing")
    elapsed = time.perf_counter() - start
    assert res.returncode == 0
    assert json.loads(res.stdout) == {"t": "\\" * 40000 + " %USERPROFILE%\\x", "h": {"home-path": 1}}
    assert elapsed < 2.0, f"bridge call took {elapsed:.2f} s, the DRIVE_START drive-letter guard is missing"
