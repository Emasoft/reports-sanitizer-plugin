"""skills/sanitize-reports/SKILL.md must keep valid frontmatter and name only files that exist."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "sanitize-reports" / "SKILL.md"
# WHY only these top folders: they are the repo-relative roots the skill points at; other text in backticks is commands or flags.
PATH_ROOTS = ("src/", "scripts/", "vendor/", "skills/", "tests/")


def test_frontmatter_has_name_and_description() -> None:
    """The SKILL.md frontmatter block is closed and carries a non-empty name and description."""
    lines = SKILL.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "---"
    end = lines.index("---", 1)
    fields = {}
    for line in lines[1:end]:
        key, sep, value = line.partition(":")
        assert sep, f"frontmatter line is not key: value: {line!r}"
        fields[key.strip()] = value.strip()
    assert fields.get("name") == "sanitize-reports"
    assert fields.get("description")


def test_named_repo_paths_exist() -> None:
    """Every src/, scripts/, vendor/, skills/ or tests/ path the skill names in backticks exists in the repo."""
    text = SKILL.read_text(encoding="utf-8")
    named = {m.removeprefix("${CLAUDE_PLUGIN_ROOT}/") for m in re.findall(r"`([^`\s]+)`", text)}
    paths = sorted(p for p in named if p.startswith(PATH_ROOTS))
    assert paths, "SKILL.md names no repo path, so the check would pass vacuously"
    missing = [p for p in paths if not (ROOT / p).exists()]
    assert not missing, f"SKILL.md names paths that do not exist: {missing}"
