"""Safety tests of gitignore_audit.py: real git repos, real files and real processes in tmp_path, no mocks of our own code."""

from __future__ import annotations

import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_gitignore_audit import (
    SCRIPT,
    SHIELD_ONLY,
    SUBPROCESS_TIMEOUT_S,
    git,
    make_repo,
    run,
)

STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
WAIT_S = 60


@pytest.fixture(autouse=True)
def bare_git_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # WHY: the developer's own git settings and global excludes would decide what is ignored in these repos.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def is_ignored(repo: Path, rel: str) -> bool:
    exe = shutil.which("git")
    assert exe is not None
    done = subprocess.run([exe, "-C", str(repo), "check-ignore", "-q", "--no-index", "--", rel], check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert done.returncode in (0, 1)
    return done.returncode == 0


# 1. a .gitignore that is a symbolic link


@pytest.mark.parametrize("dangling", [False, True])
def test_a_linked_gitignore_is_refused(tmp_path: Path, dangling: bool) -> None:
    """Listing and --apply exit 1 and nothing is written through the link, also when its target does not exist."""
    repo = make_repo(tmp_path, {"a.log": "x\n"})
    outside = tmp_path / "outside.txt"
    if not dangling:
        outside.write_text("keep\n", encoding="utf-8")
    (repo / ".gitignore").symlink_to(outside)
    for args in ((), ("--apply", "all")):
        done = run(repo, "--no-secret-scan", *args)
        assert done.returncode == 1, done.stdout + done.stderr
        assert "symbolic link" in done.stderr
    assert (repo / ".gitignore").is_symlink()
    if dangling:
        assert not outside.exists()
    else:
        assert outside.read_text(encoding="utf-8") == "keep\n"


# 2. a tracked file that .gitignore already covers


def test_tracked_file_already_ignored_is_reported(tmp_path: Path) -> None:
    """It gets a row with the untrack command, counts for the exit code, and --apply adds nothing for it."""
    repo = make_repo(tmp_path, {".gitignore": ".env\n*.log\n", ".env": "A=1\n", "a.log": "x\n", "untracked.log": "x\n"})
    git(repo, "add", "-f", ".env", "a.log")
    top = shlex.quote(os.path.realpath(repo))
    listing = run(repo, "--no-secret-scan")
    assert listing.returncode == 3, listing.stdout + listing.stderr
    assert listing.stdout.count("already ignored but tracked") == 2
    lines = [line.strip() for line in listing.stdout.splitlines()]
    assert f"git -C {top} rm --cached -- .env" in lines
    assert f"git -C {top} rm --cached -- a.log" in lines
    assert "untracked.log" not in listing.stdout
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    assert f"git -C {top} rm --cached -- .env" in done.stdout.splitlines()
    assert (repo / ".gitignore").read_text(encoding="utf-8") == ".env\n*.log\n"


def test_a_tracked_file_ignored_by_another_pattern_is_reported(tmp_path: Path) -> None:
    """`/.env` covers the file as well as `.env` does: one row with the untrack command, and no second line in .gitignore."""
    repo = make_repo(tmp_path, {".gitignore": "/.env\nnode_modules/\n", ".env": "A=1\n", "node_modules/a.log": "x\n"})
    git(repo, "add", "-f", ".env", "node_modules/a.log")
    listing = run(repo, "--no-secret-scan")
    assert listing.returncode == 3, listing.stdout + listing.stderr
    assert listing.stdout.count("already ignored but tracked") == 2
    # WHY: the log file belongs to two classes, and two rows for one file would confuse the numbering.
    assert listing.stdout.count("rm --cached -- node_modules/a.log") == 1
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    assert (repo / ".gitignore").read_text(encoding="utf-8") == "/.env\nnode_modules/\n"


def test_a_tracked_file_ignored_by_a_subfolder_gitignore_is_reported(tmp_path: Path) -> None:
    """A .gitignore in a subfolder covers the file too: a row with the untrack command, and no line in the root file."""
    repo = make_repo(tmp_path, {"sub/.gitignore": "*.pem\n", "sub/a.pem": "1\n"})
    git(repo, "add", "-f", "sub/.gitignore", "sub/a.pem")
    listing = run(repo, "--no-secret-scan")
    assert listing.returncode == 3, listing.stdout + listing.stderr
    assert listing.stdout.count("already ignored but tracked") == 1
    assert "rm --cached -- sub/a.pem" in listing.stdout
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    assert not (repo / ".gitignore").exists()


def test_a_tracked_file_ignored_only_for_this_user_still_gets_a_line(tmp_path: Path) -> None:
    """.git/info/exclude is not shared, so another clone does not ignore the file: the row offers the pattern."""
    repo = make_repo(tmp_path, {".env": "A=1\n"})
    git(repo, "add", "-f", ".env")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "exclude").write_text(".env\n", encoding="utf-8")
    listing = run(repo, "--no-secret-scan")
    assert "already ignored but tracked" not in listing.stdout
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    assert (repo / ".gitignore").read_text(encoding="utf-8") == ".env\n"


def test_the_list_id_tells_an_ignored_row_from_a_row_that_adds_a_line(tmp_path: Path) -> None:
    """When the covering line goes away after the listing, the same row would add a line: --expect refuses, nothing is written."""
    repo = make_repo(tmp_path, {".gitignore": ".env\n", ".env": "A=1\n"})
    git(repo, "add", "-f", ".env")
    listing = run(repo, "--no-secret-scan")
    assert "already ignored but tracked" in listing.stdout
    shown_id = listing.stdout.split("list id: ")[1].split()[0]
    (repo / ".gitignore").write_text("", encoding="utf-8")
    done = run(repo, "--no-secret-scan", "--apply", "all", "--expect", shown_id)
    assert done.returncode == 2, done.stdout + done.stderr
    assert (repo / ".gitignore").read_text(encoding="utf-8") == ""


# 3. the keep lines follow .env.*


def test_keep_lines_are_appended_after_env_star(tmp_path: Path) -> None:
    """An earlier !.env.example does not stop a new one after .env.*, so the template stays tracked."""
    repo = make_repo(tmp_path, {".gitignore": "!.env.example\n", ".env.local": "A=1\n", ".env.example": "A=\n"})
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    lines = (repo / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert lines == ["!.env.example", ".env.*", "!.env.example", "!.env.sample", "!.env.template"]
    assert is_ignored(repo, ".env.local")
    assert not is_ignored(repo, ".env.example")


# 4. the printed untrack command


def test_untrack_command_names_the_top_level(tmp_path: Path) -> None:
    """The command runs from any folder, also with a space in the repo path."""
    spaced = tmp_path / "with space"
    spaced.mkdir()
    repo = make_repo(spaced, {"my key.pem": "1\n"})
    git(repo, "add", "my key.pem")
    done = run(repo, "--no-secret-scan", "--apply", "all")
    command = f"git -C {shlex.quote(os.path.realpath(repo))} rm --cached -- 'my key.pem'"
    assert command in done.stdout.splitlines()
    subprocess.run(shlex.split(command), cwd=tmp_path, check=True, capture_output=True, timeout=SUBPROCESS_TIMEOUT_S)
    assert git(repo, "ls-files") == ""
    assert (repo / "my key.pem").exists()


def test_a_control_character_in_the_top_level_gives_no_command(tmp_path: Path) -> None:
    """With an ESC in the repo folder name no runnable line is printed, and the character is not printed raw in it."""
    odd = tmp_path / "bad\x1b-name"
    odd.mkdir()
    repo = make_repo(odd, {"server.pem": "1\n"})
    git(repo, "add", "server.pem")
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    after = done.stdout.split("tracked files matching")[1]
    assert "\x1b" not in after
    assert "# not runnable as shown" in after
    assert not [line for line in after.splitlines() if line.startswith("git ")]


# 5. a stopped or timed-out run


def start_env(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    """A PATH whose bun is a script that starts a child and waits, and a temp folder of its own."""
    fake = tmp_path / "fakebin"
    fake.mkdir()
    record = tmp_path / "bun.ids"
    bun = fake / "bun"
    # WHY sleep 60: a failing run leaves nothing behind for long.
    bun.write_text(f'#!/bin/sh\nsleep 60 &\necho "$$ $!" > {shlex.quote(str(record))}\nwait\n', encoding="utf-8")
    bun.chmod(0o755)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env = dict(os.environ, PATH=f"{fake}{os.pathsep}{os.environ['PATH']}", TMPDIR=str(scratch))
    return env, record, scratch


def recorded_ids(record: Path) -> list[int]:
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        if record.exists() and record.read_text(encoding="utf-8").endswith("\n"):
            return [int(part) for part in record.read_text(encoding="utf-8").split()]
        time.sleep(0.05)
    raise AssertionError("the scan child never started")


def alive(number: int) -> bool:
    try:
        os.kill(number, 0)
    except ProcessLookupError:
        return False
    return True


def all_gone(numbers: list[int]) -> bool:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not any(alive(n) for n in numbers):
            return True
        time.sleep(0.05)
    return False


def end_recorded(record: Path) -> None:
    # Only the ids the fake bun of this test wrote down.
    if record.exists():
        for number in [int(part) for part in record.read_text(encoding="utf-8").split()]:
            if alive(number):
                os.kill(number, signal.SIGKILL)


def default_signals() -> None:
    # WHY: a test run started in the background may inherit an ignored SIGINT or SIGHUP, which the tool rightly respects.
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_DFL)


@pytest.mark.parametrize("number", STOP_SIGNALS)
def test_a_stopped_run_cleans_up_and_ends_the_scanner(tmp_path: Path, number: int) -> None:
    """The temp copies go, the scan child and its child end, and the exit code is 128 plus the signal."""
    repo = make_repo(tmp_path, {"notes.txt": f"token {SHIELD_ONLY}\n"})
    env, record, scratch = start_env(tmp_path)
    proc = subprocess.Popen(
        [sys.executable, str(SCRIPT), "--repo", str(repo)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=default_signals
    )
    try:
        numbers = recorded_ids(record)
        assert list(scratch.glob("gitignore-audit-*/tree/notes.txt"))
        proc.send_signal(number)
        assert proc.wait(timeout=WAIT_S) == 128 + number
        assert all_gone(numbers)
        assert list(scratch.glob("gitignore-audit-*")) == []
    finally:
        proc.kill()
        proc.wait(timeout=WAIT_S)
        end_recorded(record)


def test_a_timed_out_scan_ends_the_whole_group(tmp_path: Path) -> None:
    """A scan over its time limit exits 1, leaves no temp copy and no process of the scanner."""
    repo = make_repo(tmp_path, {"notes.txt": "hello\n"})
    env, record, scratch = start_env(tmp_path)
    # WHY a launcher: the real limit is 900 s; only that constant is lowered, the code under test is untouched.
    # WHY 20 and not less: on a loaded machine the scanner must have started before the limit ends it.
    launcher = tmp_path / "launcher.py"
    launcher.write_text(
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('audit_run', {str(SCRIPT)!r})\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "sys.modules['audit_run'] = module\n"
        "spec.loader.exec_module(module)\n"
        "module.SCAN_TIMEOUT_S = 20\n"
        "sys.exit(module.main(sys.argv[1:]))\n",
        encoding="utf-8",
    )
    try:
        done = subprocess.run(
            [sys.executable, str(launcher), "--repo", str(repo)], env=env, capture_output=True, text=True, check=False, timeout=WAIT_S
        )
        assert done.returncode == 1, done.stderr
        assert "TimeoutExpired" in done.stderr
        assert all_gone(recorded_ids(record))
        assert list(scratch.glob("gitignore-audit-*")) == []
    finally:
        end_recorded(record)


# 6. letter case


def test_names_in_another_case_are_listed_and_really_ignored(tmp_path: Path) -> None:
    """The appended lines ignore the files also where file names are case-sensitive; a template stays unignored."""
    names = ["server.PEM", "ID_RSA", ".Env", ".ENV.local"]
    repo = make_repo(tmp_path, {**{name: "1\n" for name in names}, ".Env.Example": "A=\n"})
    # WHY: macOS sets core.ignorecase true, which would hide a line that only works there.
    git(repo, "config", "core.ignorecase", "false")
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    for name in names:
        assert is_ignored(repo, name), name
    assert not is_ignored(repo, ".Env.Example")
    assert run(repo, "--no-secret-scan").returncode == 0


def test_a_plain_line_already_present_does_not_hide_another_case(tmp_path: Path) -> None:
    """With `.env` in .gitignore a case-sensitive repo still lists `.Env`, tracked or not, and the new line ignores it."""
    repo = make_repo(tmp_path, {".gitignore": ".env\n*.pem\n", ".Env": "A=1\n", "server.PEM": "1\n"})
    git(repo, "config", "core.ignorecase", "false")
    git(repo, "add", "server.PEM")
    listing = run(repo, "--no-secret-scan")
    assert listing.returncode == 3, listing.stderr
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert done.returncode == 0, done.stderr
    assert is_ignored(repo, ".Env")
    assert is_ignored(repo, "server.PEM")
    again = run(repo, "--no-secret-scan")
    assert again.stdout.count("already ignored but tracked") == 1
