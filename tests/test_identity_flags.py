"""Tests of --user and --host: the overrides replace the detected identity, so a run on a fixture never loads the machine's real names."""

from __future__ import annotations

import getpass
import importlib.util
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"


def load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("sanitize_reports_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_overrides_return_exactly_the_given_names_and_run_no_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    """With both overrides given, identity_terms returns only those names, and getuser, gethostname and subprocess.run are never called."""

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("identity detection ran although both overrides were given")

    mod = load_module()
    monkeypatch.delenv("SANITIZE_REPORTS_EXTRA", raising=False)
    monkeypatch.setattr(getpass, "getuser", forbidden)
    monkeypatch.setattr(socket, "gethostname", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    users, hosts, extra = mod.identity_terms([], ["synthuser", "other-synth-user"], ["synthhost", "ab"])
    assert users == ["other-synth-user", "synthuser"]
    assert hosts == ["synthhost"]
    assert extra == []


def test_stdin_run_labels_the_synthetic_user_and_host() -> None:
    """One real --stdin run with --user synthuser --host synthhost turns 'synthuser at synthhost' into 'USER at HOST'."""
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env.pop("SANITIZE_REPORTS_EXTRA", None)
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--stdin", "--user", "synthuser", "--host", "synthhost"],
        input=b"synthuser at synthhost",
        capture_output=True,
        env=env,
        check=False,
        timeout=SUBPROCESS_TIMEOUT_S,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout == b"USER at HOST"


@pytest.mark.parametrize(
    ("flag", "value", "reason"),
    [
        ("--user", "zz", "a name must have at least 3 characters"),
        ("--user", "root", "that name is reserved and is never redacted"),
        ("--host", "zz", "a name must have at least 3 characters"),
        ("--host", "Localhost", "that name is reserved and is never redacted"),
        ("--user", "  zz  ", "a name must have at least 3 characters"),
        ("--extra", "zz", "a name must have at least 3 characters"),
        ("--extra", "User", "that name is reserved and is never redacted"),
        ("--extra", "", "a name must have at least 3 characters"),
        ("--extra", "  ", "a name must have at least 3 characters"),
    ],
)
def test_a_name_the_tool_would_drop_is_bad_usage_and_is_never_echoed(flag: str, value: str, reason: str) -> None:
    """A --user, --host or --extra value under 3 characters or reserved exits 2 with an empty stdout and the exact error line, which omits the value."""
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env.pop("SANITIZE_REPORTS_EXTRA", None)
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--stdin", flag, value],
        input=b"some text",
        capture_output=True,
        env=env,
        check=False,
        timeout=SUBPROCESS_TIMEOUT_S,
    )
    assert res.returncode == 2, res.stderr
    assert res.stdout == b""
    assert res.stderr.decode().splitlines()[-1] == f"sanitize-reports: error: {flag}: {reason}"


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("ab", "a name must have at least 3 characters"),
        ("otherterm,root", "that name is reserved and is never redacted"),
    ],
)
def test_a_bad_extra_env_entry_is_bad_usage_and_is_never_echoed(value: str, reason: str) -> None:
    """A non-empty SANITIZE_REPORTS_EXTRA entry under 3 characters or reserved exits 2 with an empty stdout and an error line naming the variable, not the value."""
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env["SANITIZE_REPORTS_EXTRA"] = value
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--stdin"],
        input=b"some text",
        capture_output=True,
        env=env,
        check=False,
        timeout=SUBPROCESS_TIMEOUT_S,
    )
    assert res.returncode == 2, res.stderr
    assert res.stdout == b""
    assert res.stderr.decode().splitlines()[-1] == f"sanitize-reports: error: SANITIZE_REPORTS_EXTRA: {reason}"


def test_blank_and_empty_extra_env_entries_are_skipped() -> None:
    """SANITIZE_REPORTS_EXTRA "otherterm, ,," (a blank and an empty entry) exits 0 and still redacts the one real term."""
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env["SANITIZE_REPORTS_EXTRA"] = "otherterm, ,,"
    res = subprocess.run([sys.executable, str(SCRIPT), "--stdin"], input=b"an otherterm here", capture_output=True, env=env, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 0, res.stderr
    assert res.stdout == b"an [REDACTED] here"


def test_padded_valid_names_run_with_the_stripped_values() -> None:
    """A --user and a --host padded with spaces still exit 0 and redact the stripped names as USER and HOST."""
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env.pop("SANITIZE_REPORTS_EXTRA", None)
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--stdin", "--user", "  synthuser  ", "--host", " synthhost "],
        input=b"synthuser at synthhost",
        capture_output=True,
        env=env,
        check=False,
        timeout=SUBPROCESS_TIMEOUT_S,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout == b"USER at HOST"

def run_stdin(*args: str) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env.pop("SANITIZE_REPORTS_EXTRA", None)
    return subprocess.run([sys.executable, str(SCRIPT), "--user", "synthuser", "--host", "synthhost", *args], input=b"a kestrelterm here", capture_output=True, env=env, check=False, timeout=SUBPROCESS_TIMEOUT_S)


@pytest.mark.parametrize("option", ["--e", "--ex", "--ext", "--extr", "--extra"])
def test_abbreviations_of_extra_still_work(option: str) -> None:
    """--extra-file must not make the abbreviations of --extra ambiguous: they were accepted before it existed."""
    for args in ((option, "kestrelterm"), (f"{option}=kestrelterm",)):
        res = run_stdin("--stdin", *args)
        assert res.returncode == 0, res.stderr
        assert res.stdout == b"a [REDACTED] here"
    usage = run_stdin("--help").stdout.decode()
    assert option == "--extra" or f"{option} " not in usage


@pytest.mark.parametrize(
    ("args", "shown"),
    [
        (("--s=kestrelterm",), "ambiguous option: --s could match --scan, --stdin"),
        (("--s=kestrelterm could match plover",), "ambiguous option: --s could match --scan, --stdin"),
        (("--stdin", "--nope=kestrelterm"), "unrecognized arguments: --nope"),
        (("--stdin", "--nope=kestrelterm=--plover"), "unrecognized arguments: --nope"),
        (("first.md", "--json", "kestrelterm"), "unrecognized arguments: 1 not shown"),
        (("--stdin", "-kestrelterm", "--nope"), "unrecognized arguments: --nope, 1 not shown"),
        (("--stdin", "--extrakestrelterm"), "unrecognized arguments: 1 not shown"),
        (("--stdin=kestrelterm",), "argument --stdin: takes no value"),
        (("--group", "kestrelterm"), "argument --group: invalid choice (choose from"),
        (("--dry-run", "--scan"), "argument --scan: not allowed with argument --dry-run"),
        (("--extra",), "argument --extra: expected one argument"),
    ],
)
def test_argument_errors_never_echo_a_value(args: tuple[str, ...], shown: str) -> None:
    """A mistyped option can carry a private term: the error names the option and never the value."""
    res = run_stdin(*args)
    assert res.returncode == 2
    assert res.stdout == b""
    err = res.stderr.decode()
    assert "kestrelterm" not in err and "plover" not in err
    assert err.splitlines()[-1].startswith(f"sanitize-reports: error: {shown}")
