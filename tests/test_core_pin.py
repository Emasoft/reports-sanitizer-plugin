"""hooks/secret-shield/ must stay byte-identical to the janitor secret-shield commit pinned in hooks/secret-shield/UPSTREAM.json."""

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "hooks" / "secret-shield"
SYNC = ROOT / "scripts" / "sync_core.py"
OWN_FILES = {"tests/test-kit.ts", "tsconfig.json", "package.json", "UPSTREAM.json", "tests/string-spans.test.ts"}


def pinned() -> dict[str, str]:
    return json.loads((CORE / "UPSTREAM.json").read_text(encoding="utf-8"))["files"]


def run_check(janitor_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SYNC), "--check", str(janitor_root)], check=False, capture_output=True, text=True)


def fake_janitor(tmp_path: Path) -> Path:
    for rel in pinned():
        target = tmp_path / "hooks" / "secret-shield" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(CORE / rel, target)
    return tmp_path


def test_every_pinned_file_exists_with_its_pinned_sha256() -> None:
    """Each file listed in hooks/secret-shield/UPSTREAM.json exists and hashes to the pinned sha256."""
    for rel, expected in pinned().items():
        file = CORE / rel
        assert file.is_file(), f"{rel} missing"
        assert hashlib.sha256(file.read_bytes()).hexdigest() == expected, f"{rel} changed"


def test_core_holds_no_unlisted_file() -> None:
    """hooks/secret-shield/ contains only pinned files, the five own files and node_modules content."""
    allowed = set(pinned()) | OWN_FILES
    # .DS_Store is macOS Finder metadata, written by the OS whenever the folder is shown (one appeared in hooks/secret-shield/ minutes after
    # the merge); it is not part of the vendored copy, so it is not counted. Any other unlisted file still fails.
    found = {
        f.relative_to(CORE).as_posix()
        for f in CORE.rglob("*")
        if f.is_file() and f.name != ".DS_Store" and "node_modules" not in f.relative_to(CORE).parts
    }
    assert found == allowed, f"unlisted: {sorted(found - allowed)}, absent: {sorted(allowed - found)}"


def test_check_passes_on_an_identical_upstream_tree_and_fails_after_one_byte_changes(tmp_path: Path) -> None:
    """sync_core.py --check exits 0 on an identical tree, then 1 naming the file after one byte of it changes."""
    root = fake_janitor(tmp_path)
    clean = run_check(root)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    victim = root / "hooks" / "secret-shield" / "patterns.ts"
    victim.write_bytes(victim.read_bytes() + b" ")
    dirty = run_check(root)
    assert dirty.returncode == 1
    assert dirty.stdout.splitlines() == ["patterns.ts changed"]


def test_check_reports_a_missing_upstream_file(tmp_path: Path) -> None:
    """sync_core.py --check exits 1 and prints "<path> missing" for a file absent upstream."""
    root = fake_janitor(tmp_path)
    (root / "hooks" / "secret-shield" / "rules" / "ai.ts").unlink()
    result = run_check(root)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["rules/ai.ts missing"]



def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], check=True, capture_output=True, text=True).stdout.strip()


def test_pull_copies_the_pinned_files_from_a_commit_and_re_pins(tmp_path: Path) -> None:
    """sync_core.py --pull writes the commit content into hooks/secret-shield/ and rewrites UPSTREAM.json with that sha and the new hashes."""
    janitor = fake_janitor(tmp_path / "janitor")
    changed = b"export const changed = 1\n"
    (janitor / "hooks" / "secret-shield" / "patterns.ts").write_bytes(changed)
    git(janitor, "init", "-q")
    git(janitor, "add", "-A")
    git(janitor, "commit", "-q", "-m", "fake janitor")
    sha = git(janitor, "rev-parse", "HEAD")
    project = tmp_path / "project"
    (project / "scripts").mkdir(parents=True)
    (project / "hooks" / "secret-shield").mkdir(parents=True)
    shutil.copy2(SYNC, project / "scripts" / "sync_core.py")
    shutil.copy2(CORE / "UPSTREAM.json", project / "hooks" / "secret-shield" / "UPSTREAM.json")
    result = subprocess.run([sys.executable, str(project / "scripts" / "sync_core.py"), "--pull", str(janitor), "--commit", "HEAD"], check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (project / "hooks" / "secret-shield" / "patterns.ts").read_bytes() == changed
    pin = json.loads((project / "hooks" / "secret-shield" / "UPSTREAM.json").read_text(encoding="utf-8"))
    assert pin["commit"] == sha
    assert pin["files"]["patterns.ts"] == hashlib.sha256(changed).hexdigest()
    assert pin["files"]["rules/ai.ts"] == pinned()["rules/ai.ts"]
    assert set(pin["files"]) == set(pinned())


def test_pull_of_an_unknown_commit_fails_and_leaves_core_untouched(tmp_path: Path) -> None:
    """sync_core.py --pull with a commit that does not exist exits non-zero and writes nothing."""
    janitor = fake_janitor(tmp_path / "janitor")
    git(janitor, "init", "-q")
    git(janitor, "add", "-A")
    git(janitor, "commit", "-q", "-m", "fake janitor")
    project = tmp_path / "project"
    (project / "scripts").mkdir(parents=True)
    (project / "hooks" / "secret-shield").mkdir(parents=True)
    shutil.copy2(SYNC, project / "scripts" / "sync_core.py")
    shutil.copy2(CORE / "UPSTREAM.json", project / "hooks" / "secret-shield" / "UPSTREAM.json")
    before = (project / "hooks" / "secret-shield" / "UPSTREAM.json").read_bytes()
    result = subprocess.run([sys.executable, str(project / "scripts" / "sync_core.py"), "--pull", str(janitor), "--commit", "0" * 40], check=False, capture_output=True, text=True)
    assert result.returncode != 0
    assert (project / "hooks" / "secret-shield" / "UPSTREAM.json").read_bytes() == before
    assert sorted(f.name for f in (project / "hooks" / "secret-shield").iterdir()) == ["UPSTREAM.json"]
