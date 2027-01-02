"""Tests of the secret-shield marker [REDACTED-BY-SECRET-SHIELD. Type: <kind>. ID: <uuid>] in sanitize-reports (TRDD-RMZBXBU1): real subprocess runs of sanitize_reports.py, no mocks."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "src" / "sanitize_reports.py"
SCAN = ROOT / "vendor" / "secrets-shield-core" / "scan" / "scan.ts"
sys.path.insert(0, str(ROOT / "src"))
from sanitize_reports import LEGACY_KINDS, MARKER_SPAN, SHIELD_MARKER_SOURCE

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

# Fake values, assembled at runtime so no scanner flags this test file itself.
UUIDS = ("3f2a9c1e-7b4d-4e8a-9c3b-5d6e7f8a9b0c", "00000000-1111-4222-8333-444455556666")
# Every kind label the tool maps (LEGACY_KINDS lists every kind the core can emit), so no real kind name can reach a rule inside a marker.
KINDS = tuple(sorted(LEGACY_KINDS))
MARKERS = [f"[REDACTED-BY-SECRET-SHIELD. Type: {k}. ID: {UUIDS[i % 2]}]" for i, k in enumerate(KINDS)]
MARKER_TEXT = "".join(f"line {i}: {m} end\n" for i, m in enumerate(MARKERS))
EMAIL = "dana.reyes" + "@" + "globex-mail" + ".io"


# WHY fixed names: with the detected ones, an account or host called like a word of a fixture fails the tests on that machine only.
FIXED_NAMES = ("--user", "synthuser", "--host", "synthhost")


def run(*args: str) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    return subprocess.run([sys.executable, str(SCRIPT), *FIXED_NAMES, *args], capture_output=True, text=True, env=e, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def test_a_markers_get_zero_replacements(tmp_path: Path) -> None:
    """A dry run over a file holding only shield markers of several kinds reports 0 replacements."""
    f = tmp_path / "report.md"
    f.write_text(MARKER_TEXT, encoding="utf-8")
    res = run("--dry-run", str(f))
    assert res.returncode == 0, res.stderr
    assert "summary: would change 0 files, 0 replacements, 0 skipped, 0 errors" in res.stdout


def test_b_second_run_changes_nothing(tmp_path: Path) -> None:
    """A write run beside a real address hides only the address; every marker stays byte for byte and a second run changes nothing."""
    f = tmp_path / "report.md"
    f.write_text(MARKER_TEXT + f"mail {EMAIL}\n", encoding="utf-8")
    first = run(str(f))
    assert first.returncode == 0, first.stderr
    assert "summary: changed 1 files, 1 replacements, 0 skipped, 0 errors" in first.stdout
    after_first = f.read_bytes()
    assert after_first.decode("utf-8") == MARKER_TEXT + "mail [REDACTED EMAIL]\n"
    second = run(str(f))
    assert second.returncode == 0, second.stderr
    assert "summary: changed 0 files, 0 replacements, 0 skipped, 0 errors" in second.stdout
    assert f.read_bytes() == after_first


def scan_email_findings(root: Path, passes: str) -> int:
    """Findings of the vendored scanner over root with the given passes (it needs bun and a findings file outside any git work tree)."""
    out = root.parent / f"findings-{passes}.jsonl"
    env = dict(os.environ, SHIELD_SCAN_VERSION="0.0.0")
    # WHY shutil.which: bandit B607 (CI Mega-Linter) flags a bare program name; a missing tool fails the test loudly.
    bun = shutil.which("bun")
    if bun is None:
        raise RuntimeError("bun is not on PATH")
    res = subprocess.run([bun, "run", str(SCAN), "--passes", passes, "--out", str(out), str(root)], capture_output=True, text=True, env=env, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode in (0, 1), res.stderr
    summary = json.loads(out.read_text(encoding="utf-8").splitlines()[-1])
    return int(summary["findings"])


@pytest.mark.skipif(shutil.which("bun") is None, reason="bun is not installed")
def test_c_email_gap_between_scanner_and_sanitizer(tmp_path: Path) -> None:
    """RECORDED GAP: the scanner shows an address only when its email pass runs (the default passes secrets,cards miss it), while sanitize-reports always hides it; after sanitize-reports the email pass finds nothing."""
    root = tmp_path / "scanroot"
    root.mkdir()
    f = root / "report.md"
    f.write_text(f"mail {EMAIL}\n", encoding="utf-8")
    assert scan_email_findings(root, "secrets,cards") == 0
    assert scan_email_findings(root, "email") == 1
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == "mail [REDACTED EMAIL]\n"
    assert scan_email_findings(root, "email") == 0

@pytest.mark.parametrize(
    ("flag", "term", "label"),
    [("--extra", "stripe", "[REDACTED]"), ("--extra", UUIDS[0][:8], "[REDACTED]"), ("--user", "stripe", "USER"), ("--host", "stripe", "HOST")],
)
def test_d_term_rules_leave_markers_alone(tmp_path: Path, flag: str, term: str, label: str) -> None:
    """An --extra, --user or --host term that occurs inside a shield marker or a janitor marker leaves it byte for byte (a changed Type or ID breaks restore) while the same term outside a marker is still redacted."""
    shield = f"[REDACTED-BY-SECRET-SHIELD. Type: stripe-key. ID: {UUIDS[0]}]"
    janitor = "[JANITOR-REDACTED:stripe-key]"
    f = tmp_path / "report.md"
    f.write_text(f"{shield} {term} {janitor}\n", encoding="utf-8")
    res = run(flag, term, str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == f"{shield} {label} {janitor}\n"

def test_e_marker_pattern_equals_marker_ts() -> None:
    """The Python shield-marker pattern is the same pattern as SHIELD_MARKER in vendor/secrets-shield-core/core/marker.ts (it must stay equal: the term-rule guard relies on it), and it matches a marker built from that source."""
    # WHY marker.ts and not vendor/secrets-shield-core/scan/redact.ts: since janitor 4153503e the marker grammar lives in the core and redact.ts imports it.
    src = (ROOT / "vendor" / "secrets-shield-core" / "core" / "marker.ts").read_text(encoding="utf-8")
    uuid_line = next(line for line in src.splitlines() if line.startswith("export const UUID_V4 = String.raw`"))
    marker_line = next(line for line in src.splitlines() if line.startswith("export const SHIELD_MARKER = String.raw`"))
    uuid_src = uuid_line.split("`")[1]
    ts_pattern = marker_line.split("`")[1].replace("${UUID_V4}", uuid_src).replace("(", "").replace(")", "")
    assert SHIELD_MARKER_SOURCE == ts_pattern
    marker = f"[REDACTED-BY-SECRET-SHIELD. Type: stripe-key. ID: {UUIDS[0]}]"
    assert re.fullmatch(ts_pattern, marker)
    assert MARKER_SPAN.fullmatch(marker)
