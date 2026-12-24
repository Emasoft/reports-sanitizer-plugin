"""vendor/secrets-shield-core/ must stay byte-identical to the secrets-shield-core commit pinned in its UPSTREAM.json."""

import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

ROOT = Path(__file__).resolve().parent.parent
PIN_DIR = ROOT / "vendor" / "secrets-shield-core"
SYNC = ROOT / "scripts" / "sync_core.py"
# WHY only UPSTREAM.json: the folder is a pure vendor copy of the upstream runtime files plus its pin; this project's own files live elsewhere.
OWN_FILES = {"UPSTREAM.json"}


def pinned() -> dict[str, str]:
    return json.loads((PIN_DIR / "UPSTREAM.json").read_text(encoding="utf-8"))["files"]


def run_check(core_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SYNC), "--check", str(core_root)], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)


def fake_core(tmp_path: Path) -> Path:
    for rel in pinned():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(PIN_DIR / rel, target)
    return tmp_path


def test_every_pinned_file_exists_with_its_pinned_sha256() -> None:
    """Each file listed in UPSTREAM.json exists and hashes to the pinned sha256."""
    for rel, expected in pinned().items():
        file = PIN_DIR / rel
        assert file.is_file(), f"{rel} missing"
        assert hashlib.sha256(file.read_bytes()).hexdigest() == expected, f"{rel} changed"


def test_vendored_folder_holds_no_unlisted_file() -> None:
    """The vendored folder contains only pinned files, its own files and node_modules content."""
    allowed = set(pinned()) | OWN_FILES
    # .DS_Store is macOS Finder metadata, written by the OS whenever the folder is shown; it is not part of the vendored
    # copy, so it is not counted. Any other unlisted file still fails.
    found = {
        f.relative_to(PIN_DIR).as_posix()
        for f in PIN_DIR.rglob("*")
        if f.is_file() and f.name != ".DS_Store" and "node_modules" not in f.relative_to(PIN_DIR).parts
    }
    assert found == allowed, f"unlisted: {sorted(found - allowed)}, absent: {sorted(allowed - found)}"


def test_only_runtime_files_and_licence_texts_are_vendored() -> None:
    """The pin lists the core's runtime sources and licence texts and nothing else (TRDD-RBN29LYO)."""
    # WHY: a re-pin without the --only list would ship the upstream tests, docs and design cards again; the fake credentials in
    # those tests fail the repository secret scan, and nothing at run time reads them.
    runtime = re.compile(r"(core/([a-z_]+|rules/[a-z-]+)|scan/[a-z]+)\.ts|LICENSE|NOTICE|licenses/[a-zA-Z-]+\.txt")
    extra = sorted(rel for rel in pinned() if not runtime.fullmatch(rel))
    assert not extra, f"not runtime files: {extra}"
    # The licence texts must travel with the code they cover.
    assert {"LICENSE", "NOTICE"} <= set(pinned())


def test_check_passes_on_an_identical_upstream_tree_and_fails_after_one_byte_changes(tmp_path: Path) -> None:
    """sync_core.py --check exits 0 on an identical tree, then 1 naming the file after one byte of it changes."""
    root = fake_core(tmp_path)
    clean = run_check(root)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    for victim_rel in ("core/patterns.ts", "scan/vault.ts"):
        victim = root / victim_rel
        original = victim.read_bytes()
        victim.write_bytes(original + b" ")
        dirty = run_check(root)
        assert dirty.returncode == 1
        assert dirty.stdout.splitlines() == [f"{victim_rel} changed"]
        victim.write_bytes(original)


def test_check_reports_a_missing_upstream_file(tmp_path: Path) -> None:
    """sync_core.py --check exits 1 and prints "<path> missing" for each file absent upstream."""
    root = fake_core(tmp_path)
    (root / "core" / "rules" / "ai.ts").unlink()
    (root / "scan" / "scan.ts").unlink()
    result = run_check(root)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["core/rules/ai.ts missing", "scan/scan.ts missing"]


def test_check_reports_a_changed_or_missing_vendored_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """With an identical upstream tree, check() still returns 1 and names each changed or missing vendored file."""
    spec = importlib.util.spec_from_file_location("sync_core", SYNC)
    assert spec is not None and spec.loader is not None
    sync = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sync)
    root = fake_core(tmp_path / "upstream")
    # WHY a temp copy as PIN_DIR: the test must never edit the real vendor/ folder.
    vendored = fake_core(tmp_path / "vendored")
    shutil.copy2(PIN_DIR / "UPSTREAM.json", vendored / "UPSTREAM.json")
    monkeypatch.setattr(sync, "PIN_DIR", vendored)
    assert sync.check(root) == 0
    assert capsys.readouterr().out == ""
    changed = vendored / "core" / "patterns.ts"
    changed.write_bytes(changed.read_bytes() + b" ")
    (vendored / "scan" / "vault.ts").unlink()
    assert sync.check(root) == 1
    assert sorted(capsys.readouterr().out.splitlines()) == ["vendored core/patterns.ts changed", "vendored scan/vault.ts missing"]


def test_check_with_an_empty_argument_is_a_usage_error(tmp_path: Path) -> None:
    """--check "" (an unset shell variable) exits 2 and is never read as the current folder."""
    # WHY cwd is an identical tree: reading "" as the current folder would exit 0 here.
    result = subprocess.run([sys.executable, str(SYNC), "--check", ""], cwd=fake_core(tmp_path), check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "--check is empty" in result.stderr


def test_sync_core_ships_no_writer() -> None:
    """scripts/sync_core.py rejects --pull and calls no file-writing or file-removing API (CPV RC-164)."""
    result = subprocess.run([sys.executable, str(SYNC), "--check", str(ROOT), "--pull", "x"], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)
    assert result.returncode == 2
    assert "unrecognized arguments: --pull" in result.stderr
    source = SYNC.read_text(encoding="utf-8")
    for forbidden in ("write_bytes", "write_text", "unlink", "rmdir", "rmtree", "os.remove", "shutil", "open(", ".touch(", ".rename(", ".replace("):
        assert forbidden not in source, f"sync_core.py contains {forbidden}"
