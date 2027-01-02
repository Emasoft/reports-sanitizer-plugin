"""Tests of --stdin: real bun, real subprocess runs of sanitize_reports.py with piped input, no mocks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"

# Fake values, assembled at runtime so no scanner flags this test file itself.
SHIELD_ONLY = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"  # a family only the shield core knows (stripe shape)
PYTHON_ONLY = "carol.vance" + "@" + "acme-mail" + ".io"  # an email: only the Python rules redact it
CARD = "4" + "111" + " 1111" + " 1111" + " 1111"  # Luhn-valid, Visa prefix, 16 digits
FINDING_TEXT = f"stripe {SHIELD_ONLY} mail {PYTHON_ONLY} end\n"


# WHY fixed names: with the detected ones, an account or host called like a word of a fixture fails the tests on that machine only.
FIXED_NAMES = ("--user", "synthuser", "--host", "synthhost")


def run(*args: str, stdin: bytes, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    return subprocess.run([sys.executable, str(SCRIPT), *FIXED_NAMES, *args], input=stdin, capture_output=True, env=e, cwd=cwd, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def test_a_write_mode_redacts_stdout_and_reports_on_stderr(tmp_path: Path) -> None:
    """Write mode puts the redacted text on stdout and the report and summary on stderr, and no value leaks to either."""
    res = run("--stdin", stdin=FINDING_TEXT.encode(), cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    out = res.stdout.decode()
    assert out == "stripe [REDACTED TOKEN] mail [REDACTED EMAIL] end\n"
    err = res.stderr.decode()
    assert "<stdin>: 2 replacements (email, token)" in err
    assert "summary: changed 1 files, 2 replacements, 0 skipped, 0 errors" in err
    for value in (SHIELD_ONLY, PYTHON_ONLY):
        assert value not in out
        assert value not in err


def test_b_unchanged_input_is_echoed_byte_exact(tmp_path: Path) -> None:
    """Input with no finding comes back byte for byte, CRLF line ends and a UTF-8 BOM included."""
    data = b"\xef\xbb\xbfline one\r\nline two \xc3\xa9\r\n\r\nno newline at the end"
    res = run("--stdin", stdin=data, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert res.stdout == data
    assert b"summary: changed 0 files, 0 replacements, 0 skipped, 0 errors" in res.stderr


def test_c_scan_exits_3_on_findings_and_prints_no_input(tmp_path: Path) -> None:
    """--scan reports on stdout as for files (path <stdin>), exits 3, and never prints the input."""
    res = run("--stdin", "--scan", stdin=FINDING_TEXT.encode(), cwd=tmp_path)
    assert res.returncode == 3, res.stderr
    out = res.stdout.decode()
    assert "<stdin>: 2 replacements (email, token)" in out
    assert "summary: would change 1 files, 2 replacements, 0 skipped, 0 errors" in out
    assert "stripe" not in out
    assert res.stderr == b""


def test_d_scan_exits_0_when_clean(tmp_path: Path) -> None:
    """--scan on input with nothing to redact exits 0 and prints only the summary."""
    res = run("--stdin", "--scan", stdin=b"nothing secret\n", cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert res.stdout.decode() == "summary: would change 0 files, 0 replacements, 0 skipped, 0 errors\n"


def test_e_json_refused_in_write_mode(tmp_path: Path) -> None:
    """--json with --stdin in write mode is bad usage (exit 2) because stdout carries the text; nothing is written to stdout."""
    res = run("--stdin", "--json", stdin=FINDING_TEXT.encode(), cwd=tmp_path)
    assert res.returncode == 2
    assert res.stdout == b""
    assert b"--json" in res.stderr


def test_f_json_accepted_with_dry_run_and_scan(tmp_path: Path) -> None:
    """--json with --dry-run or --scan prints one document naming the path <stdin>, counts and kinds only."""
    for flag, code in (("--dry-run", 0), ("--scan", 3)):
        res = run("--stdin", "--json", flag, stdin=FINDING_TEXT.encode(), cwd=tmp_path)
        assert res.returncode == code, res.stderr
        doc = json.loads(res.stdout)
        assert doc["mode"] == flag.lstrip("-")
        assert doc["files"] == [{"path": "<stdin>", "replacements": 2, "kinds": dict(email=1, token=1)}]
        assert doc["summary"] == {"changed": 1, "replacements": 2, "skipped": 0, "errors": 0}
        assert SHIELD_ONLY.encode() not in res.stdout


def test_g_path_with_stdin_is_bad_usage(tmp_path: Path) -> None:
    """--stdin together with a PATH is bad usage: exit 2 and nothing on stdout."""
    f = tmp_path / "report.md"
    f.write_text("x\n", encoding="utf-8")
    res = run("--stdin", str(f), stdin=b"x\n", cwd=tmp_path)
    assert res.returncode == 2
    assert res.stdout == b""


def test_h_invalid_utf8_fails_closed(tmp_path: Path) -> None:
    """Input that is not valid UTF-8 exits 1 with an error line on stderr and nothing on stdout."""
    res = run("--stdin", stdin=b"caf\xe9 " + FINDING_TEXT.encode(), cwd=tmp_path)
    assert res.returncode == 1
    assert res.stdout == b""
    assert b"not valid UTF-8" in res.stderr


def test_i_nul_byte_fails_closed(tmp_path: Path) -> None:
    """Input with a NUL byte in the first bytes exits 1 with an error line on stderr and nothing on stdout."""
    res = run("--stdin", stdin=b"abc\x00" + FINDING_TEXT.encode(), cwd=tmp_path)
    assert res.returncode == 1
    assert res.stdout == b""
    assert b"NUL" in res.stderr


def test_j_empty_stdin_gives_empty_stdout(tmp_path: Path) -> None:
    """Empty stdin is valid input: empty stdout, exit 0."""
    res = run("--stdin", stdin=b"", cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert res.stdout == b""


def test_k_a_card_number_is_hidden_with_no_flag(tmp_path: Path) -> None:
    """Stdin hides a Luhn-valid Visa-prefix number in the 4-4-4-4 grouping (the shared core card rule) with no --group flag."""
    data = f"card {CARD} end\n".encode()
    res = run("--stdin", stdin=data, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert res.stdout == b"card [REDACTED CARD] end\n"
    assert b"<stdin>: 1 replacements (card)" in res.stderr



def test_l_closed_stdout_is_a_write_error(tmp_path: Path) -> None:
    """When the reader of stdout has gone away the run exits 1 with a stderr line and no success summary."""
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    big = (b"filler line with no secret in it\n" * 40000) + FINDING_TEXT.encode()
    proc = subprocess.Popen([sys.executable, str(SCRIPT), "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e, cwd=tmp_path)
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    proc.stdout.close()
    try:
        proc.stdin.write(big)
    finally:
        proc.stdin.close()
    err = proc.stderr.read()
    proc.stderr.close()
    assert proc.wait(timeout=60) == 1
    assert b"<stdout>: error:" in err
    assert b"summary:" not in err



def test_m_shield_failure_exits_4_with_empty_stdout(tmp_path: Path) -> None:
    """A shield core that dies (a bun that exits 1) gives exit 4, an error line on stderr and nothing on stdout, never the input."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    bun = bindir / "bun"
    bun.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    bun.chmod(0o755)
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e["PATH"] = str(bindir)
    res = subprocess.run([sys.executable, str(SCRIPT), "--stdin"], input=FINDING_TEXT.encode(), capture_output=True, env=e, cwd=tmp_path, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 4
    assert res.stdout == b""
    assert b"shield core failed" in res.stderr


def test_n_missing_bun_exits_4_with_empty_stdout(tmp_path: Path) -> None:
    """Without bun on PATH --stdin exits 4 and prints nothing on stdout."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    e = dict(os.environ)
    e["PATH"] = str(bindir)
    res = subprocess.run([sys.executable, str(SCRIPT), "--stdin"], input=FINDING_TEXT.encode(), capture_output=True, env=e, cwd=tmp_path, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 4
    assert res.stdout == b""
    assert b"bun" in res.stderr
