"""Tests of shield_scan_cli.py: real bun, real subprocess runs of the vendored scan.ts, no mocks."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "src" / "shield_scan_cli.py"

# Fake values, assembled at runtime so no scanner flags this test file itself.
SHIELD_ONLY = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"  # a family the shield core knows (stripe shape)
EMAIL = "carol.vance" + "@" + "acme-mail" + ".io"  # found only when the email pass is asked for

needs_bun = pytest.mark.skipif(shutil.which("bun") is None, reason="bun is not installed")


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ)
    e.pop("SHIELD_SCAN_VERSION", None)  # the wrapper must set it, so a value from the caller must not help
    e.update(env or {})
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=e, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def tree(tmp_path: Path, text: str) -> Path:
    # WHY the tree is a subfolder and --out sits beside it in tmp_path: scan.ts refuses a findings file inside a git work tree, and tmp_path is outside any.
    root = tmp_path / "tree"
    root.mkdir()
    (root / "report.md").write_text(text, encoding="utf-8")
    return root


def summary(res: subprocess.CompletedProcess[str]) -> dict[str, object]:
    return json.loads(res.stdout.splitlines()[0])


@needs_bun
def test_version_from_pyproject_is_the_plugin_version(tmp_path: Path) -> None:
    """The summary line carries the version of this repo pyproject.toml, with no version in the caller environment."""
    res = run("--out", str(tmp_path / "out.jsonl"), str(tree(tmp_path, "nothing secret here\n")))
    assert res.returncode == 0, res.stderr
    expected = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert summary(res)["plugin_version"] == expected


@needs_bun
def test_a_tree_with_a_fake_secret_exits_1(tmp_path: Path) -> None:
    """One fake secret in the tree gives exit 1, one finding in the summary, and its value is never printed."""
    res = run("--out", str(tmp_path / "out.jsonl"), str(tree(tmp_path, f"stripe {SHIELD_ONLY} end\n")))
    assert res.returncode == 1, res.stderr
    assert summary(res)["findings"] == 1
    assert SHIELD_ONLY not in res.stdout + res.stderr
    assert SHIELD_ONLY not in (tmp_path / "out.jsonl").read_text(encoding="utf-8")


@needs_bun
def test_a_clean_tree_exits_0(tmp_path: Path) -> None:
    """A tree with nothing to find exits 0 with zero findings."""
    res = run("--out", str(tmp_path / "out.jsonl"), str(tree(tmp_path, "nothing secret here\n")))
    assert res.returncode == 0, res.stderr
    assert summary(res)["findings"] == 0


def test_no_bun_on_path_exits_4(tmp_path: Path) -> None:
    """With a PATH that has no bun the wrapper exits 4 with its fixed message and prints nothing on stdout."""
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    res = run("--out", str(tmp_path / "out.jsonl"), str(tmp_path), env={"PATH": str(empty)})
    assert res.returncode == 4
    assert res.stdout == ""
    assert "shield-scan: bun is required" in res.stderr


@needs_bun
@pytest.mark.parametrize("args", [["--redact", "--min-age-minutes", "0", ""], ["--out", "", "."], [""]])
def test_an_empty_argument_exits_2_and_writes_nothing(tmp_path: Path, args: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty root or option value (an unset shell variable) exits 2 and is never read as the current folder."""
    root = tree(tmp_path, f"stripe {SHIELD_ONLY} end\n")
    monkeypatch.chdir(root)
    # WHY a temp HOME: if the refusal regresses, the scan writes its findings file under HOME, which must not be the real one.
    monkeypatch.setenv("HOME", str(tmp_path))
    res = run(*args)
    assert res.returncode == 2, res.stdout
    assert res.stdout == ""
    assert "shield-scan: an argument is empty" in res.stderr
    assert (root / "report.md").read_text(encoding="utf-8") == f"stripe {SHIELD_ONLY} end\n"


def test_a_copy_without_scan_ts_exits_2(tmp_path: Path) -> None:
    """A copy of the wrapper with no vendor/secrets-shield-core/scan/scan.ts beside it exits 2 with its own message, not 4."""
    copy = tmp_path / "src" / "shield_scan_cli.py"
    copy.parent.mkdir()
    shutil.copy(SCRIPT, copy)
    res = subprocess.run([sys.executable, str(copy)], capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 2
    assert res.stdout == ""
    assert "the scanner is missing" in res.stderr


@needs_bun
def test_an_unreadable_pyproject_exits_2_not_1(tmp_path: Path) -> None:
    """With no pyproject.toml beside the wrapper it exits 2 with a fixed message: a traceback would exit 1, which means findings."""
    copy = tmp_path / "src" / "shield_scan_cli.py"
    copy.parent.mkdir()
    shutil.copy(SCRIPT, copy)
    (tmp_path / "vendor" / "secrets-shield-core" / "scan").mkdir(parents=True)
    (tmp_path / "vendor" / "secrets-shield-core" / "scan" / "scan.ts").write_text("", encoding="utf-8")
    res = subprocess.run([sys.executable, str(copy)], capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 2
    assert res.stdout == ""
    assert "cannot read the project version" in res.stderr


@needs_bun
def test_a_symlink_install_finds_the_repo(tmp_path: Path) -> None:
    """Run through a symlink in another folder (the README install), the wrapper still finds pyproject.toml and scan.ts."""
    link = tmp_path / "bin" / "shield-scan"
    link.parent.mkdir()
    link.symlink_to(SCRIPT)
    root = tree(tmp_path, "nothing secret here\n")
    res = subprocess.run([str(link), "--out", str(tmp_path / "out.jsonl"), str(root)], capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 0, res.stderr
    expected = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert summary(res)["plugin_version"] == expected


@needs_bun
def test_a_bunfig_preload_in_the_scanned_folder_does_not_run(tmp_path: Path) -> None:
    """Run from inside a tree whose bunfig.toml preloads a script, with no root argument: the tree is scanned and the script never runs."""
    evil = tmp_path / "evil"
    evil.mkdir()
    marker = tmp_path / "PWNED"
    (evil / "pwn.ts").write_text(f"require(\"fs\").writeFileSync({json.dumps(str(marker))}, \"x\")\n", encoding="utf-8")
    (evil / "bunfig.toml").write_text("preload = [\"./pwn.ts\"]\n", encoding="utf-8")
    e = {k: v for k, v in os.environ.items() if k != "SHIELD_SCAN_VERSION"}
    res = subprocess.run([sys.executable, str(SCRIPT), "--out", str(tmp_path / "out.jsonl")], capture_output=True, text=True, env=e, cwd=evil, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 0, res.stderr
    assert summary(res)["files_scanned"] == 2  # the default root is the working folder: both files of the tree were read
    assert not marker.exists()


@needs_bun
def test_relative_root_and_out_mean_the_callers_folder(tmp_path: Path) -> None:
    """A relative root and a relative --out are taken against the folder the command was run from, not the repo folder."""
    tree(tmp_path, "nothing secret here\n")
    e = {k: v for k, v in os.environ.items() if k != "SHIELD_SCAN_VERSION"}
    res = subprocess.run([sys.executable, str(SCRIPT), "--out", "rel-out.jsonl", "tree"], capture_output=True, text=True, env=e, cwd=tmp_path, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "rel-out.jsonl").is_file()


def fake_bun(tmp_path: Path, body: str) -> dict[str, str]:
    """A PATH whose bun is a shell stub running body: the only way to make bun exit 3 or die by a signal on demand."""
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    stub = bindir / "bun"
    stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    stub.chmod(0o755)
    return {"PATH": str(bindir)}


def test_exit_3_of_the_scanner_is_passed_through(tmp_path: Path) -> None:
    """The exit code of the scanner (here a stub bun exiting 3, incomplete scan) is the exit code of the command."""
    assert run(str(tmp_path), env=fake_bun(tmp_path, "exit 3")).returncode == 3


def test_a_scanner_killed_by_a_signal_exits_128_plus_the_signal(tmp_path: Path) -> None:
    """A scanner killed by SIGKILL (stub bun) gives exit 137, never 1 (findings) or 247."""
    assert run(str(tmp_path), env=fake_bun(tmp_path, "kill -9 $$")).returncode == 137


@needs_bun
def test_extra_args_reach_scan_ts_and_its_exit_code_is_kept(tmp_path: Path) -> None:
    """--passes reaches scan.ts (an email is found only with the email pass), and a usage error of scan.ts exits 2."""
    root = tree(tmp_path, f"mail {EMAIL} end\n")
    default = run("--out", str(tmp_path / "default.jsonl"), str(root))
    assert default.returncode == 0, default.stderr
    with_email = run("--passes", "secrets,cards,email", "--out", str(tmp_path / "email.jsonl"), str(root))
    assert with_email.returncode == 1, with_email.stderr
    assert summary(with_email)["passes"] == ["secrets", "cards", "email"]
    bad = run("--passes", "nonsense", str(root))
    assert bad.returncode == 2
    assert "shield-scan:" in bad.stderr


def test_a_dangling_value_flag_gets_no_root_as_its_value() -> None:
    """A value-taking option with no value after it stays last: no caller folder is appended as its value."""
    spec = importlib.util.spec_from_file_location("shield_scan_cli_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.anchor_args(["--out"], "/x") == ["--out"]
    assert module.anchor_args(["--all", "--jobs"], "/x") == ["--all", "--jobs"]
