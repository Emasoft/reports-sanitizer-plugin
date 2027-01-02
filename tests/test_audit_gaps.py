"""Tests of the three audit misses closed in inc5b (Docker Hub tokens, Maven XML passwords, npmrc authToken): real subprocess runs, no mocks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"

# Every fake secret is joined at run time so no whole credential-shaped literal sits in this file.
DCKR_PAT = "dckr_" + "pat_" + "Ab3" * 9
DCKR_OAT = "dckr_" + "oat_" + "Zk9_" * 6
MAVEN_MIXED = "Pq7" + "xR2" * 4
MAVEN_LETTERS = "Qw" * 6
MAVEN_PASSPHRASE = "Lm4" + "tV8" * 3
MAVEN_ENCRYPTED = "{" + "Xy" * 8 + "}"
MAVEN_ENV = "${" + "env.NEXUS_PASS" + "}"
NPM_PREFIX = "//registry.example.org/:_auth" + "Token="
NPM_LETTERS = "Kd" * 16
NPM_ENV = "${" + "NPM_TOKEN" + "}"


# WHY fixed names: with the detected ones, an account or host called like a word of a fixture fails the tests on that machine only.
FIXED_NAMES = ("--user", "synthuser", "--host", "synthhost")


def run(*args: str) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    return subprocess.run([sys.executable, str(SCRIPT), *FIXED_NAMES, *args], capture_output=True, text=True, env=e, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def sanitize(tmp_path: Path, text: str, *flags: str) -> str:
    f = tmp_path / "report.md"
    f.write_text(text, encoding="utf-8")
    res = run(*flags, str(f))
    assert res.returncode == 0, res.stderr
    return f.read_text(encoding="utf-8")


def test_a_docker_hub_tokens_are_hidden(tmp_path: Path) -> None:
    """dckr_pat_ and dckr_oat_ values are replaced and counted as kind token in --dry-run --json."""
    f = tmp_path / "report.md"
    f.write_text(f"personal {DCKR_PAT} and org {DCKR_OAT} end\n", encoding="utf-8")
    res = run("--dry-run", "--json", str(f))
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["files"][0]["kinds"] == dict(token=2)
    out = sanitize(tmp_path, f"personal {DCKR_PAT} and org {DCKR_OAT} end\n")
    assert out == "personal [REDACTED TOKEN] and org [REDACTED TOKEN] end\n"


def test_b_maven_xml_passwords_are_hidden(tmp_path: Path) -> None:
    """A Maven <password> with a mixed or letters-only value, and a <passphrase>, keep their tags and lose the value."""
    text = (
        f"<password>{MAVEN_MIXED}</password>\n"
        f"<password>{MAVEN_LETTERS}</password>\n"
        f"<passphrase>{MAVEN_PASSPHRASE}</passphrase>\n"
    )
    out = sanitize(tmp_path, text)
    assert out == "<password>[REDACTED]</password>\n<password>[REDACTED]</password>\n<passphrase>[REDACTED]</passphrase>\n"


def test_c_maven_references_and_encrypted_values_stay(tmp_path: Path) -> None:
    """A ${env.X} reference and a Maven-encrypted {...} password are not literal secrets and stay byte-identical."""
    text = f"<password>{MAVEN_ENV}</password>\n<password>{MAVEN_ENCRYPTED}</password>\n"
    assert sanitize(tmp_path, text) == text


def test_d_npmrc_auth_token_hidden_but_env_reference_stays(tmp_path: Path) -> None:
    """An .npmrc :_authToken literal without a digit is hidden; the ${NPM_TOKEN} reference stays."""
    out = sanitize(tmp_path, f"{NPM_PREFIX}{NPM_LETTERS}\n{NPM_PREFIX}{NPM_ENV}\n")
    assert out == f"{NPM_PREFIX}[REDACTED]\n{NPM_PREFIX}{NPM_ENV}\n"
    assert NPM_LETTERS not in out


def test_e_second_run_changes_nothing(tmp_path: Path) -> None:
    """The output of a run is a fixed point: a second run replaces nothing and leaves the file byte-identical."""
    text = (
        f"{DCKR_PAT}\n<password>{MAVEN_LETTERS}</password>\n<passphrase>{MAVEN_MIXED}</passphrase>\n{NPM_PREFIX}{NPM_LETTERS}\n"
    )
    first = sanitize(tmp_path, text)
    assert first != text
    f = tmp_path / "report.md"
    res = run("--dry-run", "--json", str(f))
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["summary"]["replacements"] == 0
    assert sanitize(tmp_path, first) == first
