"""File handling of sanitize_reports.py (links, .git, a file that changes under the run), the bridge deadline, OSC codes and host labels: real bun, real files."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"
_spec = importlib.util.spec_from_file_location("sanitize_reports_file_safety", SCRIPT)
assert _spec is not None and _spec.loader is not None
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)

ESC = "\x1b"
BEL = "\x07"
# A fake value, assembled at runtime so no scanner flags this test file itself.
EMAIL = "carol.vance" + "@" + "acme-mail" + ".io"
FINDING = f"mail {EMAIL} end\n"
CLEANED = "mail [REDACTED EMAIL] end\n"
IDENTITY = ("--user", "synthuser", "--host", "synthhost")


def run(*args: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    e.update(env or {})
    return subprocess.run(
        [sys.executable, str(SCRIPT), *IDENTITY, *args], capture_output=True, text=True, cwd=cwd, env=e, check=False, timeout=SUBPROCESS_TIMEOUT_S
    )


def tool(name: str) -> str:
    """The absolute path of a program; a missing one fails the test loudly."""
    found = shutil.which(name)
    if found is None:
        raise RuntimeError(f"{name} is not on PATH")
    return found


@pytest.mark.parametrize("change", ["printf 'late line\\n' >> \"$REPORT\"", "mv \"$OTHER\" \"$REPORT\""], ids=["appended", "replaced"])
def test_1_a_file_changed_during_the_run_is_left_alone(tmp_path: Path, change: str) -> None:
    """Text written to a report after it was read is not overwritten: the run names the file, says why and exits 1."""
    report = tmp_path / "report.md"
    report.write_text(FINDING, encoding="utf-8")
    other = tmp_path / "other"
    other.write_text(FINDING.replace("end", "new"), encoding="utf-8")
    # The real bun behind a script that changes the report first: bun starts only after the first report was read.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "bun"
    wrapper.write_text(f"#!/bin/sh\n{change}\nexec \"$REAL_BUN\" \"$@\"\n", encoding="utf-8")
    wrapper.chmod(0o755)
    env = {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "REAL_BUN": tool("bun"), "REPORT": str(report), "OTHER": str(other)}
    res = run(str(report), env=env)
    assert report.read_text(encoding="utf-8") == (FINDING + "late line\n" if "late" in change else FINDING.replace("end", "new"))
    assert res.returncode == 1, res.stdout + res.stderr
    assert f"{report}: error: the file changed while it was read" in res.stderr
    assert "summary: changed 0 files, 0 replacements, 0 skipped, 1 errors" in res.stdout
    assert not list(tmp_path.glob(".sanitize-*"))


@pytest.mark.parametrize("flags", [[], ["--dry-run"], ["--scan"]], ids=["write", "dry-run", "scan"])
def test_1_a_clean_file_changed_during_the_run_is_not_reported_as_clean(tmp_path: Path, flags: list[str]) -> None:
    """A report with nothing to hide that gets private text after it was read ends the run with an error in every mode, not with exit 0."""
    report = tmp_path / "report.md"
    report.write_text("nothing here\n", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "bun"
    wrapper.write_text("#!/bin/sh\nprintf 'late line\\n' >> \"$REPORT\"\nexec \"$REAL_BUN\" \"$@\"\n", encoding="utf-8")
    wrapper.chmod(0o755)
    res = run(*flags, str(report), env={"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "REAL_BUN": tool("bun"), "REPORT": str(report)})
    assert report.read_text(encoding="utf-8") == "nothing here\nlate line\n"
    assert res.returncode == 1, res.stdout + res.stderr
    assert f"{report}: error: the file changed while it was read" in res.stderr


def test_4_a_term_inside_a_terminal_code_of_a_skipped_name_is_not_printed(tmp_path: Path) -> None:
    """A terminal code is removed whole, so a term inside it leaves no match; the original name must still not reach the JSON document."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / f"a{ESC}]0;kestrelterm{BEL}b.bin").write_bytes(b"\0\1")
    res = run("--json", "--extra", "kestrelterm", str(tree))
    assert res.returncode == 0, res.stderr
    assert "kestrelterm" not in res.stdout + res.stderr
    assert json.loads(res.stdout)["skipped"] == [{"path": f"{tree}/ab.bin", "reason": "binary"}]


@pytest.mark.parametrize("given", ["the parent", "itself", "the current folder"])
@pytest.mark.parametrize("kind", ["file", "folder"])
def test_2_git_entries_are_never_touched(tmp_path: Path, kind: str, given: str) -> None:
    """An entry named .git (the folder, or the file of a worktree) keeps its bytes, also as PATH; it is named and the run exits 0."""
    entry = tmp_path / "repo" / ".git"
    entry.parent.mkdir()
    inside = entry
    if kind == "folder":
        entry.mkdir()
        inside = entry / "config"
    elif given == "the current folder":
        pytest.skip("a file cannot be the current folder")
    inside.write_text(FINDING, encoding="utf-8")
    if given == "the current folder":
        res = run(".", cwd=entry)
    else:
        res = run(str(entry if given == "itself" else entry.parent))
    assert inside.read_text(encoding="utf-8") == FINDING
    assert res.returncode == 0, res.stderr
    assert res.stderr == f"{'.' if given == 'the current folder' else entry}: skipped: .git\n"
    assert "summary: changed 0 files, 0 replacements, 1 skipped, 0 errors" in res.stdout


@pytest.mark.parametrize("flags", [[], ["--scan"]], ids=["write", "scan"])
@pytest.mark.parametrize("kind", ["file", "folder", "default"])
def test_3_a_path_that_is_a_symbolic_link_is_an_error(tmp_path: Path, kind: str, flags: list[str]) -> None:
    """A linked PATH, or a linked default reports folder, is not followed: it is an error (exit 1), never a clean result."""
    real = tmp_path / "real"
    real.mkdir()
    linked_report = real / "r.md"
    linked_report.write_text(FINDING, encoding="utf-8")
    link = tmp_path / "reports"
    link.symlink_to(linked_report if kind == "file" else real)
    if kind == "default":
        subprocess.run([tool("git"), "init", "-q", str(tmp_path)], check=True, timeout=SUBPROCESS_TIMEOUT_S)
    paths = [] if kind == "default" else [str(link)]
    res = run(*flags, *paths, cwd=tmp_path)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "reports: error: symbolic link, not followed" in res.stderr
    assert "0 skipped, 1 errors" in res.stdout
    # With extra terms a PATH is named by its number, as in the error for a PATH that does not exist.
    private = run(*flags, "--extra", "kestrelterm", *paths, cwd=tmp_path)
    assert private.returncode == 1
    shown = "PATH number 1" if paths else "the reports folder of this git repository"
    assert private.stderr == f"{shown}: error: symbolic link, not followed\n"
    assert linked_report.read_text(encoding="utf-8") == FINDING


def test_4_every_skipped_file_is_named(tmp_path: Path) -> None:
    """Each skipped entry has one stderr line and one --json record with its reason; names are neutralized and hold no extra term."""
    tree = tmp_path / "tree"
    (tree / ".git").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "o.md").write_text(FINDING, encoding="utf-8")
    (tree / "link.md").symlink_to(outside / "o.md")
    (tree / "linked").symlink_to(outside)
    (tree / f"bin{ESC}[31m{BEL}").write_bytes(b"\0\1")
    (tree / "kestrelterm.txt").write_bytes(b"\xff\xfe")
    (tree / "clean.md").write_text("nothing here\n", encoding="utf-8")
    res = run("--json", "--extra", "kestrelterm", str(tree))
    assert res.returncode == 0, res.stderr
    assert sorted(res.stderr.splitlines()) == sorted(
        [
            f"{tree}/.git: skipped: .git",
            f"{tree}/link.md: skipped: symbolic link",
            f"{tree}/linked: skipped: symbolic link",
            f"{tree}/bin\\x07: skipped: binary",
            f"{tree}/[REDACTED].txt: skipped: not UTF-8",
        ]
    )
    doc = json.loads(res.stdout)
    assert doc["summary"] == {"changed": 0, "replacements": 0, "skipped": 5, "errors": 0}
    assert {(Path(s["path"]).name, s["reason"]) for s in doc["skipped"]} == {
        (".git", ".git"),
        ("link.md", "symbolic link"),
        ("linked", "symbolic link"),
        ("bin\\x07", "binary"),
        ("[REDACTED].txt", "not UTF-8"),
    }


def test_5_a_second_hard_link_is_reported(tmp_path: Path) -> None:
    """The given name is redacted, and the run exits 1 because the other name keeps the old text; --scan reads the file as any other."""
    report = tmp_path / "report.md"
    report.write_text(FINDING, encoding="utf-8")
    other = tmp_path / "other.md"
    os.link(report, other)
    scan = run("--scan", str(report))
    assert scan.returncode == 3, scan.stderr
    assert scan.stderr == ""
    res = run(str(report))
    assert report.read_text(encoding="utf-8") == CLEANED
    assert other.read_text(encoding="utf-8") == FINDING
    assert res.returncode == 1, res.stdout + res.stderr
    assert f"{report}: error: the file had another hard link" in res.stderr
    assert "summary: changed 1 files, 1 replacements, 0 skipped, 1 errors" in res.stdout


def test_6_the_deadline_covers_sending_the_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bridge that never reads its input is stopped by the deadline; one that ends by itself is not called late, and no timer is left."""
    bridge = tmp_path / "bridge.ts"
    monkeypatch.setattr(sr, "BRIDGE", bridge)
    # Far more than a pipe holds, so the write itself blocks.
    text = "x" * 1_000_000
    bridge.write_text("await Bun.sleep(20_000);\n", encoding="utf-8")
    monkeypatch.setattr(sr, "BRIDGE_TIMEOUT_BASE_S", 1)
    shield = sr.Shield(tool("bun"))
    start = time.perf_counter()
    try:
        with pytest.raises(sr.ShieldError, match="did not answer within 2 s"):
            shield.redact(text)
        assert time.perf_counter() - start < 15
    finally:
        shield.close()
    bridge.write_text("process.exit(3);\n", encoding="utf-8")
    monkeypatch.setattr(sr, "BRIDGE_TIMEOUT_BASE_S", 600)
    shield = sr.Shield(tool("bun"))
    try:
        with pytest.raises(sr.ShieldError, match=r"cannot write to the shield process \(BrokenPipeError, exit status 3\)"):
            shield.redact(text)
    finally:
        shield.close()
    for timer in [t for t in threading.enumerate() if isinstance(t, threading.Timer)]:
        timer.join(timeout=5)
        assert not timer.is_alive()


def test_7_a_bun_that_cannot_start_exits_4(tmp_path: Path) -> None:
    """A bun on PATH that the system cannot run is a failed shield core (exit 4), not a file error."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    broken = bindir / "bun"
    broken.write_bytes(b"\x01\x02 not a program\n")
    broken.chmod(0o755)
    report = tmp_path / "report.md"
    report.write_text(FINDING, encoding="utf-8")
    res = run("--scan", str(report), env={"PATH": str(bindir)})
    assert res.returncode == 4, res.stdout + res.stderr
    assert res.stdout == ""
    assert res.stderr == "sanitize-reports: shield core failed: cannot start bun (OSError)\n"


def test_8_an_unterminated_osc_keeps_the_lines_after_it() -> None:
    """An OSC with no end on its line removes nothing: the escape is shown and every line stays; a complete one is still removed whole."""
    text = f"one {ESC}]0;title\ntwo\r\nthree{BEL} {ESC}]0;title{BEL}four {ESC}]8;;"
    assert sr.neutralize_controls(text) == ("one \\x1b]0;title\ntwo\r\nthree\\x07 four \\x1b]8;;", 4)
    # CPU time: elapsed time on a busy machine says nothing about the pattern.
    start = time.process_time()
    for hostile in (f"{ESC}]" * 200_000, f"{ESC}]" + "a" * 400_000, f"{ESC}]a\n" * 100_000):
        sr.neutralize_controls(hostile)
    assert time.process_time() - start < 5.0


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("harbor.corp.example", ["harbor.corp.example", "harbor"]),
        ("harbor.local", ["harbor"]),
        ("quill.corp.example", ["quill.corp.example", "quill"]),
        ("test.corp.example", ["test.corp.example"]),
        ("12345.corp.example", ["12345.corp.example"]),
        ("192-168-1-5.corp.example", ["192-168-1-5.corp.example"]),
        ("192.168.1.5", ["192.168.1.5"]),
        ("Desktop.corp.example", ["Desktop.corp.example"]),
        ("Quill v2.1 box", ["Quill v2.1 box"]),
    ],
)
def test_9_the_first_label_of_a_qualified_host_is_hidden(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, expected: list[str]) -> None:
    """A detected host box.domain also gives the term box, unless that label is short, a number, part of an address or a common word."""
    monkeypatch.delenv("SANITIZE_REPORTS_EXTRA", raising=False)
    monkeypatch.setattr(socket, "gethostname", lambda: name)
    # An empty PATH hides scutil, so the real names of this machine are never read.
    monkeypatch.setenv("PATH", str(tmp_path))
    assert sr.identity_terms([], ["synthuser"], [])[1] == expected
    assert sr.identity_terms([], ["synthuser"], ["harbor.corp.example"])[1] == ["harbor.corp.example"]
