"""Tests of the control-character pass (TRDD-G3MYQGZ3): the pure function, and real bun-backed runs of sanitize_reports.py, no mocks."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"
_SPEC = importlib.util.spec_from_file_location("sanitize_reports_under_test", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
sr = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(sr)

ESC = "\x1b"
# Built with chr() so this file holds no literal invisible character (the Trojan-source hazard under test).
RLO = chr(0x202E)  # right-to-left override
ZWSP = chr(0x200B)  # zero-width space
# A fake value, assembled at runtime so no scanner flags this test file itself.
SHIELD_ONLY = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"


# WHY fixed names: with the detected ones, an account or host called like a word of a fixture fails the tests on that machine only.
FIXED_NAMES = ("--user", "synthuser", "--host", "synthhost")


def run(*args: str, stdin: bytes, cwd: Path) -> subprocess.CompletedProcess[bytes]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    return subprocess.run([sys.executable, str(SCRIPT), *FIXED_NAMES, *args], input=stdin, capture_output=True, env=e, cwd=cwd, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def test_ansi_sequences_are_removed() -> None:
    """Two CSI colour codes, two OSC hyperlink parts and ESC 7 (save cursor) leave no trace: 5 sequences removed."""
    text = f"{ESC}[1;31mred{ESC}[0m {ESC}]8;;https://x.test{ESC}\\link{ESC}]8;;{ESC}\\ {ESC}7end"
    assert sr.neutralize_controls(text) == ("red link end", 5)


def test_other_controls_become_visible() -> None:
    """A bell, a backspace, DEL, a C1 control, a bidi override and a zero-width space are shown, not removed."""
    text = f"a\x07b\x08c\x7fd\x85e{RLO}f{ZWSP}g"
    assert sr.neutralize_controls(text) == ("a\\x07b\\x08c\\x7fd\\x85e<U+202E>f<U+200B>g", 6)


def test_ordinary_whitespace_and_bom_are_kept() -> None:
    """Tab, LF, CR and a BOM are ordinary text and pass unchanged."""
    text = chr(0xFEFF) + "col1\tcol2\r\nnext\n"
    assert sr.neutralize_controls(text) == (text, 0)


def test_the_pass_is_idempotent() -> None:
    """A second pass over the output changes nothing, so re-running the tool on a report is safe."""
    once, _ = sr.neutralize_controls(f"x{ESC}[32my\x07z{RLO}")
    assert sr.neutralize_controls(once) == (once, 0)


def test_stdin_write_mode_cleans_controls(tmp_path: Path) -> None:
    """A real run removes colour codes and shows the bell; the report counts them under the kind control."""
    res = run("--stdin", stdin=f"colored {ESC}[31mtext{ESC}[0m bell\x07\n".encode(), cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert res.stdout.decode() == "colored text bell\\x07\n"
    assert "control" in res.stderr.decode()


def test_an_escape_inside_a_token_no_longer_hides_it(tmp_path: Path) -> None:
    """The control pass runs before the shield, so a colour code splitting a token cannot keep the token from being redacted."""
    split = SHIELD_ONLY[:3] + f"{ESC}[0m" + SHIELD_ONLY[3:]
    res = run("--stdin", stdin=f"key {split} end\n".encode(), cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    out = res.stdout.decode()
    assert out == "key [REDACTED TOKEN] end\n"
    assert SHIELD_ONLY not in out


def test_scan_reports_controls_as_findings(tmp_path: Path) -> None:
    """--scan exits 3 when the only change would be a control character; as for every scan (test_stdin_mode test_c) the report is on stdout and the input is never printed."""
    res = run("--stdin", "--scan", stdin=b"bell\x07\n", cwd=tmp_path)
    assert res.returncode == 3, res.stderr
    out = res.stdout.decode()
    assert "<stdin>: 1 replacements (control)" in out
    assert "bell" not in out
