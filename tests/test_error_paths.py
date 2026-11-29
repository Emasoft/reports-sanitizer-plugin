"""Error paths of sanitize_reports.py added after the 2026-11-29 review: a missing shield bridge and a failing getuser."""

from __future__ import annotations

import getpass
import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("sanitize_reports_errors", ROOT / "sanitize_reports.py")
assert _spec is not None and _spec.loader is not None
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)


@pytest.mark.skipif(shutil.which("bun") is None, reason="the bridge check runs only after the bun check passes")
def test_missing_bridge_has_its_own_message(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """With bun present and the bridge file gone, the run exits 4 naming the bridge, not "bun is required"."""
    target = tmp_path / "r.md"
    target.write_text("plain text\n", encoding="utf-8")
    monkeypatch.setattr(sr, "BRIDGE", tmp_path / "no-such-bridge.ts")
    # --user/--host keep the real account and host names out of the test process (README: fixture runs).
    assert sr.main(["--scan", "--user", "fixtureuser", "--host", "fixturehost", str(target)]) == 4
    err = capsys.readouterr().err
    assert "the shield bridge is missing" in err
    assert "bun is required" not in err


def test_getuser_failure_keeps_the_home_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """getuser raising (no USER, LOGNAME or passwd entry) no longer crashes; the home folder name is still a USER term."""

    def boom() -> str:
        raise KeyError("getpwuid(): uid not found")

    monkeypatch.setattr(getpass, "getuser", boom)
    monkeypatch.setenv("HOME", "/home/fixtureuser")
    users, _hosts, _extra = sr.identity_terms([], [], ["fixturehost"])
    assert "fixtureuser" in users
