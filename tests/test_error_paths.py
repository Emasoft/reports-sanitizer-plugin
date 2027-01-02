"""Error paths of sanitize_reports.py added after the 2026-11-29 review: a missing shield bridge and a failing getuser."""

from __future__ import annotations

import getpass
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("sanitize_reports_errors", ROOT / "src" / "sanitize_reports.py")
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


# A stand-in for the bridge: it returns every text unchanged, and ends or hangs at the first text that holds the word.
STUB_BRIDGE = """
for await (const line of console) {
  const text = JSON.parse(line).t
  if (text.includes("STOP HERE")) { %s }
  console.log(JSON.stringify({ t: text, h: {} }))
}
"""


@pytest.mark.skipif(shutil.which("bun") is None, reason="the stand-in bridge runs in bun")
@pytest.mark.parametrize(
    ("stop", "message", "deadline"),
    # WHY a long deadline for the first: bun may start slowly on a loaded machine, and that must not look like a hang. The second waits its deadline out.
    [("process.exit(3)", "ended without an answer (exit status 3)", 120), ("await Bun.sleep(60_000)", "did not answer within", 10)],
    ids=["ends", "hangs"],
)
def test_a_bridge_failure_part_way_lists_what_was_rewritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stop: str, message: str, deadline: int
) -> None:
    """The shield fails at the second file: exit 4, no document on stdout, the first file is in the aborted list and the second keeps its text."""
    bridge = tmp_path / "bridge.ts"
    bridge.write_text(STUB_BRIDGE % stop, encoding="utf-8")
    monkeypatch.setattr(sr, "BRIDGE", bridge)
    monkeypatch.setattr(sr, "BRIDGE_TIMEOUT_BASE_S", deadline)
    first = tmp_path / "a.md"
    first.write_text("password=" + "a1b2" * 4 + "\n", encoding="utf-8")
    second = tmp_path / "b.md"
    second.write_text("STOP HERE password=" + "a1b2" * 4 + "\n", encoding="utf-8")
    assert sr.main(["--json", "--user", "fixtureuser", "--host", "fixturehost", str(first), str(second)]) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err
    listed = json.loads(next(line for line in captured.err.splitlines() if line.startswith("{")))
    assert listed["aborted"] is True
    assert [entry["path"] for entry in listed["files"]] == [str(first)]
    assert first.read_text(encoding="utf-8") == "password=[REDACTED]\n"
    assert second.read_text(encoding="utf-8").startswith("STOP HERE password=a1b2")
