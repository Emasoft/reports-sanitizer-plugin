"""vendor/secrets-shield-core/ must stay byte-identical to the secrets-shield-core commit pinned in its UPSTREAM.json."""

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
PIN_DIR = ROOT / "vendor" / "secrets-shield-core"
SYNC = ROOT / "scripts" / "sync_core.py"
# WHY only UPSTREAM.json: the folder is a pure vendor copy of the upstream tag plus its pin; this project's own files live elsewhere.
OWN_FILES = {"UPSTREAM.json"}


def pinned() -> dict[str, str]:
    return json.loads((PIN_DIR / "UPSTREAM.json").read_text(encoding="utf-8"))["files"]


def run_check(core_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SYNC), "--check", str(core_root)], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)


def run_pull(project: Path, core_root: Path, ref: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(project / "scripts" / "sync_core.py"), "--pull", str(core_root), "--ref", ref], check=False, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True)


def fake_core(tmp_path: Path) -> Path:
    for rel in pinned():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(PIN_DIR / rel, target)
    return tmp_path


def fake_project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    (project / "scripts").mkdir(parents=True)
    shutil.copy2(SYNC, project / "scripts" / "sync_core.py")
    target = project / PIN_DIR.relative_to(ROOT)
    target.mkdir(parents=True)
    shutil.copy2(PIN_DIR / "UPSTREAM.json", target / "UPSTREAM.json")
    for rel in pinned():
        (target / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(PIN_DIR / rel, target / rel)
    return project


def project_files(project: Path) -> dict[str, bytes]:
    folder = project / PIN_DIR.relative_to(ROOT)
    return {f.relative_to(folder).as_posix(): f.read_bytes() for f in folder.rglob("*") if f.is_file()}


def git(repo: Path, *args: str) -> str:
    # WHY shutil.which: bandit B607 (CI Mega-Linter) flags a bare program name; a missing tool fails the test loudly.
    exe = shutil.which("git")
    if exe is None:
        pytest.fail("git is not on PATH")
    return subprocess.run([exe, "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], check=True, timeout=SUBPROCESS_TIMEOUT_S, capture_output=True, text=True).stdout.strip()


def commit_fake_core(core: Path) -> str:
    git(core, "init", "-q")
    git(core, "add", "-A")
    git(core, "commit", "-q", "-m", "fake core")
    return git(core, "rev-parse", "HEAD")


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


def test_pull_copies_changed_new_and_deleted_files_from_a_commit_and_re_pins(tmp_path: Path) -> None:
    """sync_core.py --pull applies changed, new and deleted upstream files to the folder and rewrites UPSTREAM.json with the sha and the new hashes."""
    core = fake_core(tmp_path / "core")
    changed_core = b"export const changed = 1\n"
    changed_scan = b"export const scanChanged = 2\n"
    new_file = b"export const added = 3\n"
    (core / "core" / "patterns.ts").write_bytes(changed_core)
    (core / "scan" / "vault.ts").write_bytes(changed_scan)
    (core / "core" / "new.ts").write_bytes(new_file)
    (core / "scan" / "restore.ts").unlink()
    sha = commit_fake_core(core)
    project = fake_project(tmp_path)
    result = run_pull(project, core, "HEAD")
    assert result.returncode == 0, result.stdout + result.stderr
    folder = project / PIN_DIR.relative_to(ROOT)
    assert (folder / "core" / "patterns.ts").read_bytes() == changed_core
    assert (folder / "scan" / "vault.ts").read_bytes() == changed_scan
    assert (folder / "core" / "new.ts").read_bytes() == new_file
    assert not (folder / "scan" / "restore.ts").exists()
    pin = json.loads((folder / "UPSTREAM.json").read_text(encoding="utf-8"))
    assert list(pin) == ["source", "commit", "files"]
    assert pin["source"] == "Emasoft/secrets-shield-core"
    assert pin["commit"] == sha
    assert pin["files"]["core/patterns.ts"] == hashlib.sha256(changed_core).hexdigest()
    assert pin["files"]["scan/vault.ts"] == hashlib.sha256(changed_scan).hexdigest()
    assert pin["files"]["core/new.ts"] == hashlib.sha256(new_file).hexdigest()
    assert pin["files"]["core/rules/ai.ts"] == pinned()["core/rules/ai.ts"]
    assert "scan/restore.ts" not in pin["files"]
    assert list(pin["files"]) == sorted(pin["files"])


def test_pull_of_a_tag_records_the_tag_and_of_a_raw_sha_records_none(tmp_path: Path) -> None:
    """sync_core.py --pull records tag and sha when the ref is a tag, and only the sha when the ref is a raw commit."""
    core = fake_core(tmp_path / "core")
    sha = commit_fake_core(core)
    git(core, "tag", "v9.9.9")
    project = fake_project(tmp_path)
    tagged = run_pull(project, core, "v9.9.9")
    assert tagged.returncode == 0, tagged.stdout + tagged.stderr
    pin_file = project / PIN_DIR.relative_to(ROOT) / "UPSTREAM.json"
    pin = json.loads(pin_file.read_text(encoding="utf-8"))
    assert list(pin)[:3] == ["source", "tag", "commit"]
    assert pin["tag"] == "v9.9.9"
    assert pin["commit"] == sha
    bare = run_pull(project, core, sha)
    assert bare.returncode == 0, bare.stdout + bare.stderr
    pin = json.loads(pin_file.read_text(encoding="utf-8"))
    assert "tag" not in pin
    assert pin["commit"] == sha


def test_pull_of_an_unknown_ref_fails_and_leaves_the_project_untouched(tmp_path: Path) -> None:
    """sync_core.py --pull with a ref that does not exist exits non-zero and writes nothing."""
    core = fake_core(tmp_path / "core")
    commit_fake_core(core)
    project = fake_project(tmp_path)
    before = project_files(project)
    result = run_pull(project, core, "0" * 40)
    assert result.returncode != 0
    assert project_files(project) == before
