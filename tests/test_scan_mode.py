"""Tests of --scan and --json: real bun, real subprocess runs of sanitize_reports.py, no mocks."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"

# Fake values, assembled at runtime so no scanner flags this test file itself. One value per layer of the tool.
SHIELD_ONLY = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"  # a family only the shield core knows (stripe shape)
PYTHON_ONLY = "carol.vance" + "@" + "acme-mail" + ".io"  # an email: only the Python rules redact it
EXTRA_TERM = "quasar" + "-mango-" + "7741"  # passed with --extra
VALUES = (SHIELD_ONLY, PYTHON_ONLY, EXTRA_TERM)
FINDING_TEXT = f"stripe {SHIELD_ONLY} mail {PYTHON_ONLY} project {EXTRA_TERM} end\n"


# WHY fixed names: with the detected ones, an account or host called like a word of a fixture fails the tests on that machine only.
FIXED_NAMES = ("--user", "synthuser", "--host", "synthhost")


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    e.update(env or {})
    return subprocess.run([sys.executable, str(SCRIPT), *FIXED_NAMES, *args], capture_output=True, text=True, env=e, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def test_a_clean_file_exits_0(tmp_path: Path) -> None:
    """A scan of a file with nothing to redact exits 0, reports zero changes and leaves the bytes alone."""
    f = tmp_path / "report.md"
    f.write_text("nothing secret in this line\n", encoding="utf-8")
    before = f.read_bytes()
    res = run("--scan", str(f))
    assert res.returncode == 0, res.stderr
    assert "summary: would change 0 files, 0 replacements, 0 skipped, 0 errors" in res.stdout
    assert f.read_bytes() == before


def test_b_findings_exit_3_and_write_nothing(tmp_path: Path) -> None:
    """A scan that finds something exits 3, prints the dry-run style lines, and writes neither the file nor a temp file."""
    f = tmp_path / "report.md"
    f.write_text(FINDING_TEXT, encoding="utf-8")
    before = f.read_bytes()
    res = run("--scan", "--extra", EXTRA_TERM, str(f))
    assert res.returncode == 3, res.stderr
    assert f"{f}: 3 replacements (email, extra, token)" in res.stdout
    assert "summary: would change 1 files, 3 replacements, 0 skipped, 0 errors" in res.stdout
    assert f.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["report.md"]


def test_c_json_shape_and_kinds(tmp_path: Path) -> None:
    """--json prints exactly one document with mode, per-file counts by kind and a summary, and nothing else on stdout or stderr."""
    f = tmp_path / "report.md"
    f.write_text(FINDING_TEXT, encoding="utf-8")
    clean = tmp_path / "clean.md"
    clean.write_text("nothing secret\n", encoding="utf-8")
    res = run("--scan", "--json", "--extra", EXTRA_TERM, str(f), str(clean))
    assert res.returncode == 3, res.stderr
    assert res.stderr == ""
    doc = json.loads(res.stdout)
    assert set(doc) == {"mode", "files", "summary"}
    assert doc["mode"] == "scan"
    assert doc["files"] == [{"path": str(f), "replacements": 3, "kinds": dict(email=1, extra=1, token=1)}]
    assert doc["summary"] == {"changed": 1, "replacements": 3, "skipped": 0, "errors": 0}


def test_d_json_works_in_every_mode(tmp_path: Path) -> None:
    """--json names the mode (write, dry-run, scan) and write mode still writes."""
    modes = {"write": [], "dry-run": ["--dry-run"], "scan": ["--scan"]}
    for mode, flags in modes.items():
        f = tmp_path / f"{mode}.md"
        f.write_text(FINDING_TEXT, encoding="utf-8")
        before = f.read_bytes()
        res = run(*flags, "--json", str(f))
        doc = json.loads(res.stdout)
        assert doc["mode"] == mode
        assert doc["summary"]["changed"] == 1
        assert (f.read_bytes() != before) == (mode == "write")
        assert res.returncode == (3 if mode == "scan" else 0)


def test_e_scan_and_dry_run_are_exclusive(tmp_path: Path) -> None:
    """Asking for --scan and --dry-run together is bad usage: exit 2."""
    f = tmp_path / "report.md"
    f.write_text(FINDING_TEXT, encoding="utf-8")
    res = run("--scan", "--dry-run", str(f))
    assert res.returncode == 2
    assert res.stdout == ""


def test_f_file_error_beats_findings(tmp_path: Path) -> None:
    """When one file cannot be read and another has a finding, the exit code is 1, not 3."""
    locked = tmp_path / "locked.md"
    locked.write_text("anything\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        try:
            locked.read_bytes()
        except PermissionError:
            pass
        else:
            pytest.skip("this account can read a chmod 000 file (root)")
        found = tmp_path / "found.md"
        found.write_text(FINDING_TEXT, encoding="utf-8")
        before = found.read_bytes()
        res = run("--scan", str(locked), str(found))
        assert res.returncode == 1
        assert f"{locked}: error:" in res.stderr
        assert f"{found}: " in res.stdout
        assert found.read_bytes() == before
    finally:
        locked.chmod(0o600)


def test_f2_unreadable_directory_is_a_file_error(tmp_path: Path) -> None:
    """An unreadable directory is counted as a file error and named on stderr, so a scan never exits 0 or 3 having skipped it."""
    root = tmp_path / "reports"
    locked = root / "locked"
    locked.mkdir(parents=True)
    (locked / "hidden.md").write_text(FINDING_TEXT, encoding="utf-8")
    (root / "found.md").write_text(FINDING_TEXT, encoding="utf-8")
    locked.chmod(0o000)
    try:
        try:
            os.listdir(locked)
        except PermissionError:
            pass
        else:
            pytest.skip("this account can read a chmod 000 directory (root)")
        res = run("--scan", str(root))
        assert res.returncode == 1
        assert f"{locked}: error:" in res.stderr
        assert f"{root / 'found.md'}: " in res.stdout
        assert "1 errors" in res.stdout
    finally:
        locked.chmod(0o700)


@pytest.mark.parametrize("extra_flags", [[], ["--json"]])
def test_g_shield_unavailable_beats_findings(tmp_path: Path, extra_flags: list[str]) -> None:
    """Without bun on PATH a scan that would have findings exits 4, prints no document on stdout and leaves the file alone."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    git = shutil.which("git")
    assert git is not None
    (bindir / "git").symlink_to(git)
    f = tmp_path / "report.md"
    f.write_text(FINDING_TEXT, encoding="utf-8")
    before = f.read_bytes()
    res = run("--scan", *extra_flags, str(f), env={"PATH": str(bindir)})
    assert res.returncode == 4
    assert "bun" in res.stderr
    assert res.stdout == ""
    assert f.read_bytes() == before


@pytest.mark.parametrize(
    "flags",
    [["--scan"], ["--scan", "--json"], ["--dry-run"], ["--dry-run", "--json"], [], ["--json"]],
    ids=["scan", "scan-json", "dry-run", "dry-run-json", "write", "write-json"],
)
def test_h_no_value_is_ever_printed(tmp_path: Path, flags: list[str]) -> None:
    """No matched value (shield-only family, Python-only email, --extra term) reaches stdout or stderr in any mode, text or JSON."""
    f = tmp_path / "report.md"
    f.write_text(FINDING_TEXT, encoding="utf-8")
    res = run(*flags, "--extra", EXTRA_TERM, str(f))
    assert res.returncode == (3 if "--scan" in flags else 0)
    # Control: every layer fired, so the absence checks below can fail.
    if "--json" in flags:
        assert json.loads(res.stdout)["files"][0]["kinds"] == dict(email=1, extra=1, token=1)
    else:
        assert "(email, extra, token)" in res.stdout
    for value in (*VALUES, PYTHON_ONLY.split("@")[0]):
        assert value not in res.stdout
        assert value not in res.stderr


def test_i_sanitized_home_shapes_scan_clean(tmp_path: Path) -> None:
    """After a write run over a Claude slug, a Windows home, Git Bash and WSL homes, /home, /Users and the caller home literal, --scan exits 0 with 0 replacements (the janitor pre-commit relies on it)."""
    name = "zelda" + "quill"  # a user name no real account here carries
    home = os.path.expanduser("~")
    f = tmp_path / "report.md"
    f.write_text(
        f"slug /x/.claude/projects/-Users-{name}-proj/memory\n"
        f"win C:\\Users\\{name}\\x and json C:\\\\Users\\\\{name}\\\\y\n"
        f"bash /c/Users/{name}/a and wsl /mnt/c/Users/{name}/b\n"
        f"unix /home/{name}/c and /Users/{name}/d\n"
        f"literal {home}/e\n",
        encoding="utf-8",
    )
    first = run(str(f))
    assert first.returncode == 0, first.stderr
    out = f.read_text(encoding="utf-8")
    assert name not in out
    assert home not in out
    scan = run("--scan", "--json", str(f))
    assert scan.returncode == 0, scan.stdout + scan.stderr
    assert json.loads(scan.stdout)["summary"] == {"changed": 0, "replacements": 0, "skipped": 0, "errors": 0}
