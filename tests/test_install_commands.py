"""The SessionStart hook links the commands of the plugin into ~/.local/bin and leaves everything that is not its own alone."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
COMMANDS = {"sanitize-reports": "sanitize_reports.py", "shield-scan": "shield_scan_cli.py"}


def make_plugin(cache: Path, version: str) -> Path:
    """A plugin folder as the plugin cache holds it: one folder for each version."""
    plugin = cache / version
    (plugin / "src").mkdir(parents=True)
    (plugin / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts" / "install_commands.sh", plugin / "scripts")
    for name in COMMANDS.values():
        (plugin / "src" / name).write_text("#!/bin/sh\n", encoding="utf-8")
    return plugin.resolve()


def start(plugin: Path, home: Path, path: str = "") -> subprocess.CompletedProcess[str]:
    """Run the command of hooks.json as Claude Code does."""
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]["SessionStart"]
    command = hooks[0]["hooks"][0]["command"]
    env = {"HOME": str(home), "CLAUDE_PLUGIN_ROOT": str(plugin), "PATH": f"{os.environ['PATH']}:{path}"}
    return subprocess.run(["/bin/sh", "-c", command], env=env, capture_output=True, text=True, timeout=60, check=False)


@pytest.fixture(name="home")
def fixture_home(tmp_path: Path) -> Path:
    # A space in the path: every variable of the script has to be quoted.
    home = tmp_path / "a home"
    home.mkdir()
    return home


def links(home: Path) -> dict[str, str]:
    return {entry.name: os.readlink(entry) for entry in (home / ".local" / "bin").iterdir() if entry.is_symlink()}


def test_the_hook_runs_for_a_new_and_for_a_resumed_session() -> None:
    """Somebody who always continues a session gets the commands and their updates too."""
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]["SessionStart"]
    assert [entry["matcher"] for entry in hooks] == ["startup|resume"]


def test_a_first_start_links_both_commands_and_a_second_one_says_nothing(tmp_path: Path, home: Path) -> None:
    plugin = make_plugin(tmp_path / "the cache", "1.0.0")
    done = start(plugin, home, str(home / ".local" / "bin"))
    assert done.returncode == 0 and done.stderr == ""
    assert done.stdout == "reports-sanitizer: linked into ~/.local/bin: sanitize-reports shield-scan\n"
    assert links(home) == {name: str(plugin / "src" / file) for name, file in COMMANDS.items()}
    again = start(plugin, home)
    assert (again.returncode, again.stdout, again.stderr) == (0, "", "")


def test_a_folder_that_is_not_on_path_is_named(tmp_path: Path, home: Path) -> None:
    done = start(make_plugin(tmp_path / "cache", "1.0.0"), home)
    assert "~/.local/bin is not on PATH" in done.stdout


def test_the_links_follow_an_update_also_from_the_old_layout_and_from_a_deleted_folder(
    tmp_path: Path, home: Path
) -> None:
    cache, folder = tmp_path / "cache", home / ".local" / "bin"
    new = make_plugin(cache, "2.0.0")
    folder.mkdir(parents=True)
    # Version 0.3.3 held the scripts in its root folder.
    old = cache.resolve() / "0.3.3" / "sanitize_reports.py"
    old.parent.mkdir()
    old.write_text("#!/bin/sh\n", encoding="utf-8")
    (folder / "sanitize-reports").symlink_to(old)
    (folder / "shield-scan").symlink_to(tmp_path / "gone" / "shield_scan_cli.py")
    start(new, home)
    assert links(home) == {name: str(new / "src" / file) for name, file in COMMANDS.items()}


def test_a_file_and_a_working_link_of_somebody_else_stay(tmp_path: Path, home: Path) -> None:
    folder = home / ".local" / "bin"
    folder.mkdir(parents=True)
    clone = tmp_path / "my clone" / "src" / "shield_scan_cli.py"
    clone.parent.mkdir(parents=True)
    clone.write_text("#!/bin/sh\n", encoding="utf-8")
    (folder / "sanitize-reports").write_text("mine", encoding="utf-8")
    (folder / "shield-scan").symlink_to(clone)
    done = start(make_plugin(tmp_path / "cache", "1.0.0"), home)
    assert done.stdout == "" and (folder / "sanitize-reports").read_text(encoding="utf-8") == "mine"
    assert links(home) == {"shield-scan": str(clone)}


def test_a_folder_that_cannot_be_made_does_not_fail_the_session(tmp_path: Path, home: Path) -> None:
    (home / ".local").write_text("a file, no folder", encoding="utf-8")
    done = start(make_plugin(tmp_path / "cache", "1.0.0"), home)
    assert done.returncode == 0
    assert done.stderr.count("could not link") == 2


def test_the_linked_files_can_be_run() -> None:
    """A link is only a command when its target has the executable bit and a first line that starts it."""
    for name in COMMANDS.values():
        script = ROOT / "src" / name
        assert os.access(script, os.X_OK), name
        assert script.read_text(encoding="utf-8").startswith("#!/usr/bin/env -S uv run --script\n"), name
