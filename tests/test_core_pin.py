"""hooks/secret-shield/ and scripts/shield_scan/ must stay byte-identical to the janitor commits pinned in their UPSTREAM.json files."""

import hashlib
import json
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
CORE = ROOT / "hooks" / "secret-shield"
SCAN = ROOT / "scripts" / "shield_scan"
SYNC = ROOT / "scripts" / "sync_core.py"
CORE_OWN_FILES = {"tests/test-kit.ts", "tsconfig.json", "package.json", "UPSTREAM.json", "tests/string-spans.test.ts"}
# WHY per-folder own files: the core carries five files of this project; the scanner folder is a pure vendor copy plus its pin.
FOLDERS = {CORE: CORE_OWN_FILES, SCAN: {"UPSTREAM.json"}}
FOLDER_IDS = [folder.relative_to(ROOT).as_posix() for folder in FOLDERS]


def pinned(folder: Path = CORE) -> dict[str, str]:
    return json.loads((folder / "UPSTREAM.json").read_text(encoding="utf-8"))["files"]


def run_check(janitor_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SYNC), "--check", str(janitor_root)], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)


def fake_janitor(tmp_path: Path) -> Path:
    for folder in FOLDERS:
        for rel in pinned(folder):
            target = tmp_path / folder.relative_to(ROOT) / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(folder / rel, target)
    return tmp_path


def fake_project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    (project / "scripts").mkdir(parents=True)
    shutil.copy2(SYNC, project / "scripts" / "sync_core.py")
    for folder in FOLDERS:
        target = project / folder.relative_to(ROOT)
        target.mkdir(parents=True)
        shutil.copy2(folder / "UPSTREAM.json", target / "UPSTREAM.json")
    return project


@pytest.mark.parametrize("folder", FOLDERS, ids=FOLDER_IDS)
def test_every_pinned_file_exists_with_its_pinned_sha256(folder: Path) -> None:
    """Each file listed in a vendored folder's UPSTREAM.json exists and hashes to the pinned sha256."""
    for rel, expected in pinned(folder).items():
        file = folder / rel
        assert file.is_file(), f"{rel} missing"
        assert hashlib.sha256(file.read_bytes()).hexdigest() == expected, f"{rel} changed"


@pytest.mark.parametrize("folder", FOLDERS, ids=FOLDER_IDS)
def test_vendored_folder_holds_no_unlisted_file(folder: Path) -> None:
    """A vendored folder contains only pinned files, its own files and node_modules content."""
    allowed = set(pinned(folder)) | FOLDERS[folder]
    # .DS_Store is macOS Finder metadata, written by the OS whenever the folder is shown (one appeared in hooks/secret-shield/ minutes after
    # the merge); it is not part of the vendored copy, so it is not counted. Any other unlisted file still fails.
    found = {
        f.relative_to(folder).as_posix()
        for f in folder.rglob("*")
        if f.is_file() and f.name != ".DS_Store" and "node_modules" not in f.relative_to(folder).parts
    }
    assert found == allowed, f"unlisted: {sorted(found - allowed)}, absent: {sorted(allowed - found)}"


def test_check_passes_on_an_identical_upstream_tree_and_fails_after_one_byte_changes(tmp_path: Path) -> None:
    """sync_core.py --check exits 0 on an identical tree, then 1 naming the file after one byte of it changes."""
    root = fake_janitor(tmp_path)
    clean = run_check(root)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    for victim_rel in ("hooks/secret-shield/patterns.ts", "scripts/shield_scan/vault.ts"):
        victim = root / victim_rel
        original = victim.read_bytes()
        victim.write_bytes(original + b" ")
        dirty = run_check(root)
        assert dirty.returncode == 1
        assert dirty.stdout.splitlines() == [f"{victim_rel} changed"]
        victim.write_bytes(original)


def test_check_reports_a_missing_upstream_file(tmp_path: Path) -> None:
    """sync_core.py --check exits 1 and prints "<path> missing" for a file absent upstream, in either pinned folder."""
    root = fake_janitor(tmp_path)
    (root / "hooks" / "secret-shield" / "rules" / "ai.ts").unlink()
    (root / "scripts" / "shield_scan" / "scan.ts").unlink()
    result = run_check(root)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["hooks/secret-shield/rules/ai.ts missing", "scripts/shield_scan/scan.ts missing"]


def git(repo: Path, *args: str) -> str:
    # WHY shutil.which: bandit B607 (CI Mega-Linter) flags a bare program name; a missing tool fails the test loudly.
    exe = shutil.which("git")
    if exe is None:
        pytest.fail("git is not on PATH")
    return subprocess.run([exe, "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], check=True, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True).stdout.strip()


def test_pull_copies_the_pinned_files_from_a_commit_and_re_pins(tmp_path: Path) -> None:
    """sync_core.py --pull writes the commit content into both vendored folders and rewrites both UPSTREAM.json with that sha and the new hashes."""
    janitor = fake_janitor(tmp_path / "janitor")
    changed_core = b"export const changed = 1\n"
    changed_scan = b"export const scanChanged = 2\n"
    (janitor / "hooks" / "secret-shield" / "patterns.ts").write_bytes(changed_core)
    (janitor / "scripts" / "shield_scan" / "vault.ts").write_bytes(changed_scan)
    git(janitor, "init", "-q")
    git(janitor, "add", "-A")
    git(janitor, "commit", "-q", "-m", "fake janitor")
    sha = git(janitor, "rev-parse", "HEAD")
    project = fake_project(tmp_path)
    result = subprocess.run([sys.executable, str(project / "scripts" / "sync_core.py"), "--pull", str(janitor), "--commit", "HEAD"], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (project / "hooks" / "secret-shield" / "patterns.ts").read_bytes() == changed_core
    assert (project / "scripts" / "shield_scan" / "vault.ts").read_bytes() == changed_scan
    core_pin = json.loads((project / "hooks" / "secret-shield" / "UPSTREAM.json").read_text(encoding="utf-8"))
    scan_pin = json.loads((project / "scripts" / "shield_scan" / "UPSTREAM.json").read_text(encoding="utf-8"))
    assert core_pin["commit"] == sha
    assert scan_pin["commit"] == sha
    assert core_pin["files"]["patterns.ts"] == hashlib.sha256(changed_core).hexdigest()
    assert scan_pin["files"]["vault.ts"] == hashlib.sha256(changed_scan).hexdigest()
    assert core_pin["files"]["rules/ai.ts"] == pinned(CORE)["rules/ai.ts"]
    assert scan_pin["files"]["scan.ts"] == pinned(SCAN)["scan.ts"]
    assert set(core_pin["files"]) == set(pinned(CORE))
    assert set(scan_pin["files"]) == set(pinned(SCAN))


def test_pull_of_an_unknown_commit_fails_and_leaves_every_pin_folder_untouched(tmp_path: Path) -> None:
    """sync_core.py --pull with a commit that does not exist exits non-zero and writes nothing."""
    janitor = fake_janitor(tmp_path / "janitor")
    git(janitor, "init", "-q")
    git(janitor, "add", "-A")
    git(janitor, "commit", "-q", "-m", "fake janitor")
    project = fake_project(tmp_path)
    before = {folder: (project / folder.relative_to(ROOT) / "UPSTREAM.json").read_bytes() for folder in FOLDERS}
    result = subprocess.run([sys.executable, str(project / "scripts" / "sync_core.py"), "--pull", str(janitor), "--commit", "0" * 40], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)
    assert result.returncode != 0
    for folder, content in before.items():
        target = project / folder.relative_to(ROOT)
        assert (target / "UPSTREAM.json").read_bytes() == content
        assert sorted(f.name for f in target.iterdir()) == ["UPSTREAM.json"]
