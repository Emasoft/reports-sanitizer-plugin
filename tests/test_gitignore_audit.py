"""Tests of gitignore_audit.py: real git repos in tmp_path and real subprocess runs, no mocks."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a hung child would hang the whole suite.
SUBPROCESS_TIMEOUT_S = 300

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "src" / "gitignore_audit.py"
SKILL = ROOT / "skills" / "gitignore-audit" / "SKILL.md"

# Fake value, assembled at runtime so no scanner flags this test file itself.
SHIELD_ONLY = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"

_spec = importlib.util.spec_from_file_location("gitignore_audit", SCRIPT)
assert _spec is not None and _spec.loader is not None
audit = importlib.util.module_from_spec(_spec)
# WHY registered before exec: @dataclass looks the module up in sys.modules while the class is built.
sys.modules["gitignore_audit"] = audit
_spec.loader.exec_module(audit)


def git(repo: Path, *args: str) -> str:
    # WHY shutil.which: bandit B607 flags a bare program name; the tests need git and fail fast without it.
    exe = shutil.which("git")
    assert exe is not None, "git is not on PATH"
    done = subprocess.run([exe, "-C", str(repo), *args], capture_output=True, text=True, check=True, timeout=SUBPROCESS_TIMEOUT_S)
    return done.stdout


def make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    for rel, text in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return repo


def run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), "--repo", str(repo), *args], capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def listed(repo: Path, *args: str) -> dict[str, dict]:
    done = run(repo, "--json", "--no-secret-scan", *args)
    return {c["pattern"]: c for c in json.loads(done.stdout)["candidates"]}


def test_list_finds_env_node_modules_and_logs(tmp_path: Path) -> None:
    """An untracked .env, a node_modules folder and a .log file each get a numbered row."""
    repo = make_repo(tmp_path, {".env": "A=1\n", "node_modules/x/index.js": "1\n", "logs/app.log": "x\n", "main.py": "1\n"})
    done = run(repo, "--no-secret-scan")
    rows = listed(repo)
    assert {".env", "node_modules/", "*.log"} <= set(rows)
    assert "main.py" not in done.stdout
    assert " 1. " in done.stdout


def test_env_templates_are_not_listed(tmp_path: Path) -> None:
    """.env.example, .env.sample and .env.template match no row."""
    repo = make_repo(tmp_path, {".env.example": "A=\n", ".env.sample": "A=\n", ".env.template": "A=\n"})
    assert listed(repo) == {}


def test_already_ignored_pattern_is_not_listed(tmp_path: Path) -> None:
    """A pattern already an exact line of .gitignore, and files git already ignores, are not listed."""
    repo = make_repo(tmp_path, {".gitignore": ".env\nnode_modules/\n", ".env": "A=1\n", "node_modules/x.js": "1\n", "a.log": "x\n"})
    rows = listed(repo)
    assert ".env" not in rows
    assert "node_modules/" not in rows
    assert "*.log" in rows


def test_selection_parser() -> None:
    """The parser accepts all, numbers, ranges and ! exclusions, and rejects everything else."""
    parse = audit.parse_selection
    assert parse("all", 5) == [1, 2, 3, 4, 5]
    assert parse("1,3,5-6", 6) == [1, 3, 5, 6]
    assert parse(" 2 , 4 - 5 ", 6) == [2, 4, 5]
    assert parse("!2,4", 5) == [1, 3, 5]
    assert parse("!2-4,5", 6) == [1, 6]
    for bad in ("", "!", "0", "7", "1,7", "!7", "3-2", "1,!2", "!2,!3", "all but 2", "two", "1,,2", "1-", "all,1"):
        with pytest.raises(audit.UsageError):
            parse(bad, 6)


def test_apply_appends_only_chosen_lines_and_is_idempotent(tmp_path: Path) -> None:
    """--apply appends the chosen patterns after a missing final newline, and a second run adds nothing."""
    repo = make_repo(tmp_path, {".gitignore": "keep", ".env": "A=1\n", "a.log": "x\n", "node_modules/x.js": "1\n"})
    rows = listed(repo)
    number = rows["*.log"]["number"]
    first = run(repo, "--no-secret-scan", "--apply", str(number))
    assert first.returncode == 0, first.stderr
    assert (repo / ".gitignore").read_text(encoding="utf-8") == "keep\n*.log\n"
    second = run(repo, "--no-secret-scan", "--apply", "all")
    assert second.returncode == 0
    text = (repo / ".gitignore").read_text(encoding="utf-8")
    assert text.splitlines().count("*.log") == 1
    assert ".env" in text.splitlines()
    third = run(repo, "--no-secret-scan", "--apply", "all")
    assert third.returncode == 0
    assert third.stdout.startswith("nothing appended")
    assert (repo / ".gitignore").read_text(encoding="utf-8") == text


def test_apply_exclusion_and_bad_selection(tmp_path: Path) -> None:
    """--apply !N leaves row N out; a bad selection exits 2 and writes nothing."""
    repo = make_repo(tmp_path, {".env": "A=1\n", "a.log": "x\n"})
    rows = listed(repo)
    skip = rows["*.log"]["number"]
    bad = run(repo, "--no-secret-scan", "--apply", "99")
    assert bad.returncode == 2
    assert not (repo / ".gitignore").exists()
    done = run(repo, "--no-secret-scan", "--apply", f"!{skip}")
    assert done.returncode == 0, done.stderr
    lines = (repo / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in lines
    assert "*.log" not in lines


def test_tracked_match_prints_git_rm_and_leaves_the_index_alone(tmp_path: Path) -> None:
    """A tracked file matching a chosen pattern gets a git rm --cached line; the script never runs it."""
    repo = make_repo(tmp_path, {"secret.pem": "k\n", "main.py": "1\n"})
    git(repo, "add", "secret.pem", "main.py")
    before = git(repo, "ls-files")
    listing = run(repo, "--no-secret-scan")
    assert "TRACKED" in listing.stdout
    assert "already tracked: adding the pattern will not untrack 1 file(s)" in listing.stdout
    done = run(repo, "--no-secret-scan", "--apply", "all")
    assert f"git -C {shlex.quote(os.path.realpath(repo))} rm --cached -- secret.pem" in done.stdout.splitlines()
    assert git(repo, "ls-files") == before
    assert (repo / "secret.pem").exists()


def test_exit_codes_zero_and_three(tmp_path: Path) -> None:
    """Exit 3 when candidates exist, 0 when there is nothing to add (also after applying)."""
    repo = make_repo(tmp_path, {"a.log": "x\n"})
    assert run(repo, "--no-secret-scan").returncode == 3
    assert run(repo, "--no-secret-scan", "--apply", "all").returncode == 0
    clean = run(repo, "--no-secret-scan")
    assert clean.returncode == 0
    assert "nothing to add" in clean.stdout


def test_no_secret_scan_lists_class_rows_only(tmp_path: Path) -> None:
    """With --no-secret-scan an untracked file holding a secret is not a candidate."""
    repo = make_repo(tmp_path, {"notes.txt": f"token {SHIELD_ONLY}\n"})
    assert listed(repo) == {}


def test_secret_scan_lists_untracked_file_with_secret(tmp_path: Path) -> None:
    """With the scanner, an untracked file holding a secret becomes an exact-path row that shows the kind and never the value."""
    if shutil.which("bun") is None:
        pytest.skip("bun is not installed")
    repo = make_repo(tmp_path, {"notes.txt": f"token {SHIELD_ONLY}\n", "plain.txt": "hello\n"})
    done = run(repo, "--json")
    assert done.returncode == 3, done.stderr
    rows = {c["pattern"]: c for c in json.loads(done.stdout)["candidates"]}
    assert set(rows) == {"/notes.txt"}
    assert rows["/notes.txt"]["class"] == "secret-finding"
    assert SHIELD_ONLY not in done.stdout


def test_skill_doc_frontmatter_names_gitignore_audit() -> None:
    """skills/gitignore-audit/SKILL.md has a closed frontmatter block with name gitignore-audit and a description."""
    lines = SKILL.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "---"
    end = lines.index("---", 1)
    fields = dict(line.split(":", 1) for line in lines[1:end])
    assert fields["name"].strip() == "gitignore-audit"
    assert fields["description"].strip()


def test_apply_with_wrong_expect_exits_2_and_writes_nothing(tmp_path: Path) -> None:
    """--apply --expect with a list id that is not the fresh list's exits 2 and leaves .gitignore unchanged."""
    repo = make_repo(tmp_path, {".gitignore": "keep\n", "a.log": "x\n"})
    done = run(repo, "--no-secret-scan", "--apply", "all", "--expect", "000000000000")
    assert done.returncode == 2
    assert "the list changed since it was shown" in done.stderr
    assert (repo / ".gitignore").read_text(encoding="utf-8") == "keep\n"


def test_apply_with_right_expect_succeeds(tmp_path: Path) -> None:
    """The list_id of --json, passed as --expect, lets --apply write."""
    repo = make_repo(tmp_path, {"a.log": "x\n"})
    list_id = json.loads(run(repo, "--json", "--no-secret-scan").stdout)["list_id"]
    done = run(repo, "--no-secret-scan", "--apply", "all", "--expect", list_id)
    assert done.returncode == 0, done.stderr
    assert (repo / ".gitignore").read_text(encoding="utf-8") == "*.log\n"


def test_shown_escapes_control_and_bidi_characters() -> None:
    """shown() makes ESC and bidi characters visible and leaves plain text alone."""
    assert audit.shown("\x1b[31m") == "\\x1b[31m"
    assert audit.shown("a" + chr(0x202E) + "b") == "a<U+202E>b"
    assert audit.shown("plain-name.txt") == "plain-name.txt"


def test_expect_without_apply_exits_2(tmp_path: Path) -> None:
    """--expect alone is refused: a silently ignored id would look like a checked list."""
    repo = make_repo(tmp_path, {"a.log": "x\n"})
    done = run(repo, "--no-secret-scan", "--expect", "000000000000")
    assert done.returncode == 2
    assert "--expect needs --apply" in done.stderr


@pytest.mark.parametrize("extra", [[], ["--apply", "all", "--no-secret-scan"]])
def test_an_empty_repo_is_bad_usage(tmp_path: Path, extra: list[str]) -> None:
    """--repo "" (an unset shell variable) exits 2 and is never read as the repo of the current folder, also with --apply."""
    repo = make_repo(tmp_path, {"a.log": "x\n"})
    res = subprocess.run([sys.executable, str(SCRIPT), "--repo", "", *extra], cwd=repo, capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 2
    assert "--repo is empty" in res.stderr
    assert not (repo / ".gitignore").exists()
