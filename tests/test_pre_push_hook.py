"""Real pushes between local repositories through git-hooks/pre-push: every pushed commit is scanned, or the push is blocked."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

SUBPROCESS_TIMEOUT_S = 300
HOOK = Path(__file__).resolve().parent.parent / "git-hooks" / "pre-push"

# WHY a stand-in: the real trufflehog tells no list of the commits it read. This one writes down the commits its arguments name.
STAND_IN = """#!/bin/sh
since="" ; branch=""
while [ $# -gt 0 ]; do
  case "$1" in
    --since-commit) since="$2"; shift ;;
    --branch) branch="$2"; shift ;;
  esac
  shift
done
git rev-list ${since:+"$since.."}"$branch" >> "$SCANNED"
exit "${SCAN_RESULT:-0}"
"""


def git(repo: Path, *args: str, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("git")
    if exe is None:
        raise RuntimeError("git is not on PATH")
    return subprocess.run([exe, "-C", str(repo), *args], capture_output=True, text=True, env=env, check=check, timeout=SUBPROCESS_TIMEOUT_S)


def commit(repo: Path, name: str) -> str:
    (repo / name).write_text(name, encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", name)
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def new_repo(folder: Path) -> Path:
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    git(folder, "config", "user.name", "T")
    git(folder, "config", "user.email", "t@example.com")
    git(folder, "config", "core.hooksPath", str(folder / "no-hooks"))
    return folder


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A clone with one commit on main, which the remote has too. The hook is not on yet."""
    # WHY: the developer's own git settings and hooks must not take part. GIT_DIR is set when a hook runs this suite.
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    remote = tmp_path / "remote.git"
    remote.mkdir()
    git(remote, "init", "-q", "--bare", "-b", "main")
    work = new_repo(tmp_path / "work")
    git(work, "remote", "add", "origin", str(remote))
    commit(work, "base")
    git(work, "push", "-q", "origin", "main")
    git(work, "remote", "set-head", "origin", "main")
    return work


def push(repo: Path, *refs: str, scan_result: int = 0) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Push through the hook. Returns the result and the commits that the scan covered."""
    tools = repo.parent / "tools"
    tools.mkdir()
    for source, name in ((STAND_IN, "trufflehog"), (HOOK.read_text(encoding="utf-8"), "pre-push")):
        (tools / name).write_text(source, encoding="utf-8")
        (tools / name).chmod(0o755)
    git(repo, "config", "core.hooksPath", str(tools))
    record = repo.parent / "scanned"
    env = dict(os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}", SCANNED=str(record), SCAN_RESULT=str(scan_result))
    done = git(repo, "push", "origin", *refs, check=False, env=env)
    return done, record.read_text(encoding="utf-8").split() if record.exists() else []


def test_a_new_branch_is_scanned_from_the_remote_default_branch(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "feat")
    sent = commit(repo, "one")
    done, scanned = push(repo, "feat")
    assert done.returncode == 0, done.stderr
    assert scanned == [sent]


def test_a_second_push_scans_only_the_new_commit(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "feat")
    commit(repo, "one")
    git(repo, "push", "-q", "origin", "feat")
    sent = commit(repo, "two")
    done, scanned = push(repo, "feat")
    assert done.returncode == 0, done.stderr
    assert scanned == [sent]


def test_a_finding_blocks_the_push(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "feat")
    commit(repo, "one")
    done, _ = push(repo, "feat", scan_result=183)
    assert done.returncode != 0
    assert git(repo, "ls-remote", "origin", "feat").stdout == ""


def under_another_name(repo: Path) -> str:
    git(repo, "branch", "feat")
    git(repo, "checkout", "-q", "-b", "other")
    return "other:feat"


def beside_a_tag_of_the_same_name(repo: Path) -> str:
    git(repo, "tag", "feat")
    git(repo, "checkout", "-q", "-b", "feat")
    return "refs/heads/feat:refs/heads/feat"


def from_a_detached_head(repo: Path) -> str:
    git(repo, "branch", "feat")
    git(repo, "checkout", "-q", "--detach")
    return "HEAD:refs/heads/feat"


@pytest.mark.parametrize("prepare", [under_another_name, beside_a_tag_of_the_same_name, from_a_detached_head])
def test_a_push_whose_name_stands_for_other_commits_is_blocked(repo: Path, prepare: Callable[[Path], str]) -> None:
    """The scan reads the local ref with the pushed name. When that is not the pushed commit, nothing may go out."""
    ref = prepare(repo)
    commit(repo, "one")
    done, _ = push(repo, ref)
    assert done.returncode != 0
    assert "BLOCKED: cannot secret-scan this push" in done.stderr
    assert git(repo, "ls-remote", "origin", "refs/heads/feat").stdout == ""


def test_unpushed_commits_of_the_local_default_branch_are_scanned(repo: Path) -> None:
    git(repo, "update-ref", "-d", "refs/remotes/origin/main")
    unpushed = commit(repo, "one")
    git(repo, "checkout", "-q", "-b", "feat")
    done, scanned = push(repo, "feat")
    assert done.returncode == 0, done.stderr
    assert unpushed in scanned


def test_a_remote_tip_that_this_clone_lacks_gives_a_scan_from_main(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "feat")
    commit(repo, "one")
    git(repo, "push", "-q", "origin", "feat")
    other = new_repo(repo.parent / "other")
    git(other, "fetch", "-q", str(repo.parent / "remote.git"), "feat")
    git(other, "checkout", "-q", "-B", "feat", "FETCH_HEAD")
    commit(other, "elsewhere")
    git(other, "push", "-q", str(repo.parent / "remote.git"), "feat")
    sent = commit(repo, "two")
    done, scanned = push(repo, "+feat")
    assert done.returncode == 0, done.stderr
    # Both commits of this branch, and not the one of main, which the remote has.
    assert len(scanned) == 2 and scanned[0] == sent
