"""Real-file tests for sanitize_reports.py: no mocks, subprocess runs of the actual script."""

from __future__ import annotations

import getpass
import importlib.util
import itertools
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"
# Loaded in-process only for the exhaustive terms-file fixpoint check, which would need about 1,500 subprocess runs otherwise.
_spec = importlib.util.spec_from_file_location("sanitize_reports", SCRIPT)
assert _spec is not None and _spec.loader is not None
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)
HOME = os.path.expanduser("~")
USER = getpass.getuser()
SYNTH_USER = "synthuser"  # passed with --user, so these tests never load the machine's real account name
HOST = "synthhost"  # passed with --host, so these tests never load the machine's real host name
REDACTION_MARKER = "[REDACTED]"
# Fake secrets, assembled at runtime so no scanner flags this test file itself.
FAKE_SECRETS = [
    "sk-ant-" + "api03-AbCdEf1234567890XyZ",
    "sk-or-v1-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4",
    "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl",
    "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "glpat-" + "abcdefghij1234567890",
    "xoxb-" + "1234567890-abcdefghij",
    "AKIA" + "IOSFODNN7EXAMPLE",
    "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
    "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345",
    "npm_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
    "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
]


# WHY assembled at runtime: secret scanners (tirith private_key_exposed) flag a literal PEM key block in a test file;
# the returned text is byte-identical to the literal block the tests used before, so the sanitizer input is unchanged.
def _pem(kind: str, body: str) -> str:
    dashes = "-" * 5
    return f"{dashes}BEGIN {kind} KEY{dashes}\n{body}\n{dashes}END {kind} KEY{dashes}"


def clean_env(env: dict[str, str] | None = None) -> dict[str, str]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    e.update(env or {})
    return e


def run(
    *args: str, cwd: Path | None = None, env: dict[str, str] | None = None, stdin: int | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], stdin=stdin, capture_output=True, text=True, cwd=cwd,
        env=clean_env(env), check=False, timeout=SUBPROCESS_TIMEOUT_S,
    )


def sanitize(tmp_path: Path, content: str, *args: str, env: dict[str, str] | None = None) -> str:
    f = tmp_path / "report.md"
    f.write_text(content, encoding="utf-8")
    # WHY: with the detected names, an account or host called like a word of a fixture fails the test on that machine only.
    identity = [part for flag, name in (("--user", SYNTH_USER), ("--host", HOST)) if flag not in args for part in (flag, name)]
    res = run(*identity, *args, str(f), env=env)
    assert res.returncode == 0, res.stderr
    return f.read_text(encoding="utf-8")


def test_a_pem_private_key(tmp_path: Path) -> None:
    """Rule a: PEM private key blocks become a placeholder."""
    body = _pem("RSA PRIVATE", "MIIEowIBAAKCAQEA1234\nabcd")
    out = sanitize(tmp_path, f"before\n{body}\nafter\n")
    assert out == "before\n[REDACTED PRIVATE KEY]\nafter\n"


# WHY ids: pytest writes every test id into .pytest_cache; with the fake secrets as ids, trivy (CI-parity preflight, run after the tests) reports them as leaked tokens.
@pytest.mark.parametrize("secret", FAKE_SECRETS, ids=[f"fake-{i}" for i in range(len(FAKE_SECRETS))])
def test_b_tokens(tmp_path: Path, secret: str) -> None:
    """Rule b: every known token shape becomes [REDACTED TOKEN]."""
    out = sanitize(tmp_path, f"value {secret} end\n")
    assert out == "value [REDACTED TOKEN] end\n"


def test_b_bearer_and_ssh(tmp_path: Path) -> None:
    """Rule b: Bearer values and SSH public keys are redacted, prose is not."""
    ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghij0123456789"
    out = sanitize(tmp_path, f"Authorization: Bearer abc123def456ghi\nBearer authentication is used\n{ssh}\n")
    assert "Bearer [REDACTED]" in out
    assert "Bearer authentication is used" in out
    assert "[REDACTED SSH KEY]" in out
    assert "AAAAC3" not in out


def test_b_bearer_does_not_cross_a_line_break(tmp_path: Path) -> None:
    """Rule b: a line ending in Bearer leaves the next line alone; a same-line Bearer value is still hidden."""
    value = "abcdefg" + "1"
    out = sanitize(tmp_path, f"curl -H Bearer\n/opt/x1/y\nBearer {value}\n")
    assert out == "curl -H Bearer\n/opt/x1/y\nBearer [REDACTED]\n"


def test_c_credential_assignments(tmp_path: Path) -> None:
    """Rule c: credential values redacted in k=v, k: v and JSON forms; counters untouched."""
    src = (
        "password=hunter2hunter2\n"
        "api_key: abc12345def\n"
        "\"client_secret\": \"longsecretvalue\"\n"
        "GITHUB_TOKEN=zz99yy88xx77\n"
        "tokens: 37,911\n"
        "token: short1\n"
        "password: yourpasswordhere\n"
    )
    out = sanitize(tmp_path, src)
    assert "password=[REDACTED]" in out
    assert "api_key: [REDACTED]" in out
    assert "\"client_secret\": \"[REDACTED]\"" in out
    assert "GITHUB_TOKEN=[REDACTED]" in out
    assert "tokens: 37,911" in out
    # The shield core hides short assignment values the Python cred rule leaves visible (union: hides more, never less; TRDD-ZADXHV6W).
    assert "token: [REDACTED]" in out
    assert "password: yourpasswordhere" in out  # unquoted, letters only: not a credential shape
    assert "hunter2" not in out


def jsonl_text(raw: str) -> str:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        raise AssertionError("sanitizer did not emit valid JSONL") from None
    text = payload["t"]
    assert isinstance(text, str)
    return text


def test_c_jsonl_code_call_is_hidden(tmp_path: Path) -> None:
    """Rule c: a code call after token = inside a JSONL string is redacted and the line still parses (TRDD-W8HNAI93)."""
    text = "const token = randomBytes(32).toString(\"hex\");"
    out = sanitize(tmp_path, json.dumps({"t": text}) + "\n")
    assert "randomBytes" not in out
    assert jsonl_text(out) == "const token = [REDACTED]\"hex\");"


def test_c_jsonl_escaped_quoted_value_is_hidden(tmp_path: Path) -> None:
    """Rule c: a JSON-escaped quoted value is hidden, its escapes are kept and the line parses (TRDD-W8HNAI93)."""
    out = sanitize(tmp_path, json.dumps({"t": "password = \"hunter2hunter2\" and more"}) + "\n")
    assert "hunter2" not in out
    assert jsonl_text(out) == "password = \"[REDACTED]\" and more"


def test_c_jsonl_escaped_key_and_value_is_hidden(tmp_path: Path) -> None:
    """Rule c: an escaped-quote key with an escaped-quote value is hidden and the line parses (TRDD-W8HNAI93)."""
    out = sanitize(tmp_path, json.dumps({"t": "{\"password\": \"hunter2hunter2\"}"}) + "\n")
    assert "hunter2" not in out
    # Serialize the expected object to check the exact inner JSON text, including spacing.
    assert jsonl_text(out) == json.dumps({"password": REDACTION_MARKER})


def test_c_jsonl_value_ending_in_escaped_backslash(tmp_path: Path) -> None:
    """Rule c: a value ending in a backslash before the closing JSON quote is hidden and the line parses (TRDD-W8HNAI93)."""
    out = sanitize(tmp_path, json.dumps({"t": "token=abc123def4567\\"}) + "\n")
    assert "abc123def4567" not in out
    assert jsonl_text(out) == "token=[REDACTED]\\"


def test_c_jsonl_escaped_value_is_a_fixed_point(tmp_path: Path) -> None:
    """Rule c: a second run over the escaped-value case gives byte-identical output (TRDD-W8HNAI93)."""
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps({"t": "password = \"hunter2hunter2\" and more"}) + "\n", encoding="utf-8")
    assert run(str(f)).returncode == 0
    first = f.read_bytes()
    assert run(str(f)).returncode == 0
    assert f.read_bytes() == first


def test_c_unquoted_values_still_hidden_as_before(tmp_path: Path) -> None:
    """Rule c: a value with a paren inside, a backslash path and a plain key are still hidden (TRDD-W8HNAI93)."""
    out = sanitize(tmp_path, "secret=p@ss(w0rd)1234\npassword=C:\\Users\\x\\pw123456\napi_key=abc123def456ghi\n")
    assert out == "secret=[REDACTED]\npassword=[REDACTED]\napi_key=[REDACTED]\n"


@pytest.mark.parametrize("name", ["password", "session_key", "API_TOKEN", "cookie"])
def test_no_part_of_an_unquoted_value_stays_behind_the_marker(tmp_path: Path, name: str) -> None:
    """The core ends a value at some signs; the rest of the password must not stay readable, in the middle and at the end of a line."""
    values = ["Zq7" + "Lm4Xw" + sign + "uz9" + "SSk2M" for sign in "&|<>#()[]{}!$%*+/?@^~`" + chr(92)]
    want = f"use {name}=[REDACTED] now\n{name}=[REDACTED]\n" * len(values)
    out = sanitize(tmp_path, "".join(f"use {name}={value} now\n{name}={value}\n" for value in values))
    assert out == want
    assert sanitize(tmp_path, out) == want


def test_what_closes_around_a_value_stays(tmp_path: Path) -> None:
    value = "Zq7" + "Lm4Xw9Kt2"
    text = f"call (password={value}) and [password={value}], then {{password={value}}}\n"
    assert sanitize(tmp_path, text) == text.replace(value, "[REDACTED]")


def test_a_label_and_json_behind_a_value_stay_whole(tmp_path: Path) -> None:
    value = "Zq7" + "Lm4Xw9Kt2"
    line = json.dumps({"t": f"password={value}&x[REDACTED TOKEN] \"password={value}&uz9\" end", "n": 1})
    out = sanitize(tmp_path, line + "\n")
    assert json.loads(out) == {"t": "password=[REDACTED][REDACTED TOKEN] \"password=[REDACTED]\" end", "n": 1}


def test_c_call_after_key_is_hidden(tmp_path: Path) -> None:
    """Rule c: a function call after token = is redacted like any value (TRDD-W8HNAI93)."""
    out = sanitize(tmp_path, "token = getToken2(x)\n")
    assert out == "token = [REDACTED]\n"


def test_c_password_with_paren_is_hidden(tmp_path: Path) -> None:
    """Rule c: password=Summer2024(!) is redacted, not shown as a code call (TRDD-W8HNAI93)."""
    out = sanitize(tmp_path, "password=Summer2024(!)\n")
    assert out == "password=[REDACTED]\n"


def test_d_url_login(tmp_path: Path) -> None:
    """Rule d: user:pass in a URL is redacted, host kept."""
    out = sanitize(tmp_path, "clone https://bob:" + "s3cr3tpw" + "@github.com/x/y.git now\n")
    assert out == "clone https://[REDACTED]@github.com/x/y.git now\n"

def test_jsonl_url_login_redaction_is_stable(tmp_path: Path) -> None:
    scheme = "a" * 34
    password = "b" * 34
    ordinary = "demo-user:demo-pass at demo.invalid"
    no_login_url = "https://demo.invalid/public/path"
    query_url = f"{scheme}://service.invalid:8443?owner=ops@example.com/status"
    parked_url = f"{scheme}://sample:[REDACTED TOKEN]@demo.invalid/private/path"
    text = (
        f"before {scheme}://{SYNTH_USER}:{password}@demo.invalid/private/path; "
        f"{parked_url}; {ordinary}; {no_login_url}; {query_url}; [REDACTED TOKEN]\ncontinued"
    )
    report = tmp_path / "input.jsonl"
    report.write_text(json.dumps({"t": text}) + "\n", encoding="utf-8")

    result = run("--user", SYNTH_USER, "--host", HOST, str(report))
    assert result.returncode == 0, result.stderr
    sanitized_bytes = report.read_bytes()
    decoded = jsonl_text(sanitized_bytes.decode("utf-8"))
    # Core parks the password; its username used to remain visible.
    assert decoded == (
        f"before {scheme}://[REDACTED]@demo.invalid/private/path; "
        f"{scheme}://[REDACTED TOKEN]@demo.invalid/private/path; "
        f"{ordinary}; {no_login_url}; {query_url}; [REDACTED TOKEN]\ncontinued"
    )

    result = run("--user", SYNTH_USER, "--host", HOST, str(report))
    assert result.returncode == 0, result.stderr
    assert report.read_bytes() == sanitized_bytes


def test_e_emails(tmp_path: Path) -> None:
    """Rule e: emails redacted except noreply and example addresses."""
    src = "a@gmail.com 713559+Emasoft@users.noreply.github.com noreply@anthropic.com me@example.com x@example.org actions/checkout@v4\n"
    out = sanitize(tmp_path, src)
    assert out == "[REDACTED EMAIL] 713559+Emasoft@users.noreply.github.com noreply@anthropic.com me@example.com x@example.org actions/checkout@v4\n"


@pytest.mark.parametrize("line", ['+@app.post("/login")', '-@app.post("/login")', " +@router.get", "++@pytest.mark.skip", "- @app.get", "{+@app.post+}", '"-@app.post"', "`+@app.post`", "@app.get", "| +@app.post |"])
def test_e_decorators_of_a_diff_are_no_addresses(tmp_path: Path, line: str) -> None:
    """Issue #23: the signs of a diff before an at sign are no local part, so a patch stays as it was."""
    src = f'@@ -1,2 +1,2 @@\n{line}\n+def login(): ...\n'
    assert sanitize(tmp_path, src) == src


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("+ann@corp.io", "[REDACTED EMAIL]"),
        ("-1@corp.io", "[REDACTED EMAIL]"),
        ("ann+@corp.io", "[REDACTED EMAIL]"),
        ("_@corp.io", "[REDACTED EMAIL]"),
        ("+_@corp.io", "[REDACTED EMAIL]"),
        # Not at the start of a word: hidden as before.
        ("\u00e9-@corp.io", "\u00e9[REDACTED EMAIL]"),
        ("//-@corp.io", "//[REDACTED EMAIL]"),
        ("ann@corp.io-@corp.io", "[REDACTED EMAIL][REDACTED EMAIL]"),
        # The address behind the decorator is seen now.
        ("+@app.post ann@corp.io", "+@app.post [REDACTED EMAIL]"),
    ],
)
def test_e_addresses_beside_signs_stay_hidden(tmp_path: Path, src: str, expected: str) -> None:
    """Only an at sign with nothing but + and - before it, at the start of a word, is left alone."""
    assert sanitize(tmp_path, src + "\n") == expected + "\n"


def test_f_project_root_and_plugin_paths_stay(tmp_path: Path) -> None:
    """Rule f: a project-root path, its Claude slug and a plugin-cache path stay as written."""
    root = "/opt/proj"
    src = f"file {root}/src/a.py\n/opt/plugins/cache/x/1.0.0/hooks.json\n/opt/data/plug/state.json\n/x/.claude/projects/-opt-proj/memory\n"
    env = {"CLAUDE_PROJECT_DIR": root, "CLAUDE_PLUGIN_ROOT": "/opt/plugins/cache/x/1.0.0", "CLAUDE_PLUGIN_DATA": "/opt/data/plug"}
    assert sanitize(tmp_path, src, env=env) == src
    assert run("--project-root", root, str(tmp_path / "report.md"), env=env).returncode == 2


def test_f_home_other_users_and_system_paths(tmp_path: Path) -> None:
    """Rule f: only the home prefix and other users home prefixes become ~; /Volumes, temp and uid dirs stay as written."""
    src = (
        f"{HOME}/dev/thing\n"
        "/Users/someoneelse/work and /home/bob/x and /Users/Shared/keep\n"
        "-Users-someoneelse-proj\n"
        "/private/var/folders/ab/cdefgh123/T/pytest-0 and /var/folders/ab/cdefgh123/T/x\n"
        "/private/tmp/claude-501/scratch\n"
        "/Volumes/MyDisk/Code/x\n"
        "/private/tmp/work/y\n"
    )
    out = sanitize(tmp_path, src)
    assert "~/dev/thing" in out
    assert "~/work and ~/x and /Users/Shared/keep" in out
    assert "-Users-USER-proj" in out
    assert "/private/var/folders/ab/cdefgh123/T/pytest-0 and /var/folders/ab/cdefgh123/T/x" in out
    assert "/private/tmp/claude-501/scratch" in out
    assert "/Volumes/MyDisk/Code/x" in out
    assert "/private/tmp/work/y" in out


def test_f_home_prefix_only_in_mixed_paths(tmp_path: Path) -> None:
    """Rule f: in one text a home path becomes ~/ while /Volumes, /private/tmp, project-root and plugin-cache paths pass through unchanged."""
    keep = "/Volumes/Data/Code/app/src/a.py /private/tmp/work/b.txt /opt/proj/c.py /opt/plugins/cache/p/1.0.0/d.json"
    out = sanitize(tmp_path, f"{HOME}/x {keep}\n", env={"CLAUDE_PROJECT_DIR": "/opt/proj", "CLAUDE_PLUGIN_ROOT": "/opt/plugins/cache/p/1.0.0"})
    assert out == f"~/x {keep}\n"


def test_g_identity_and_extra(tmp_path: Path) -> None:
    """Rule g: username, hostname and extra terms are replaced as whole words."""
    src = f"user {SYNTH_USER} host {HOST} codename Zanzibar99 and {SYNTH_USER}x stays\n"
    out = sanitize(tmp_path, src, "--user", SYNTH_USER, "--host", HOST, "--extra", "zanzibar99", env={"SANITIZE_REPORTS_EXTRA": "otherterm"})
    assert f" {SYNTH_USER} " not in out
    assert out.startswith("user USER host HOST codename [REDACTED] and ")
    assert f"{SYNTH_USER}x stays" in out
    out2 = sanitize(tmp_path, "an otherterm here\n", env={"SANITIZE_REPORTS_EXTRA": "otherterm,,"})
    assert out2 == "an [REDACTED] here\n"


@pytest.mark.parametrize(
    ("case", "expected_error"),
    [
        ("missing", "--extra-file: cannot read the terms file"),
        ("directory", "--extra-file: cannot read the terms file"),
        ("nonregular", "--extra-file: expected a regular file"),
        ("invalid_utf8", "--extra-file: expected UTF-8 text"),
        ("short", "--extra-file line 1:"),
        ("reserved", "--extra-file line 1:"),
        ("control", "--extra-file line 1: control characters are not allowed"),
    ],
)
def test_extra_file_errors_do_not_modify_report(
    tmp_path: Path, case: str, expected_error: str
) -> None:
    report = tmp_path / "report.txt"
    original = b"report contains inert-term and remains untouched\r\n"
    report.write_bytes(original)
    terms = tmp_path / "terms.txt"
    if case == "missing":
        terms = tmp_path / "missing-terms.txt"
    elif case == "directory":
        terms.mkdir()
    elif case == "nonregular":
        terms = Path(os.devnull)
    elif case == "invalid_utf8":
        terms.write_bytes(b"valid-term\n\xff")
    elif case == "reserved":
        terms.write_text("runner\n", encoding="utf-8")
    elif case == "control":
        terms.write_text("invisible-term\x00suffix\n", encoding="utf-8")
    else:
        terms.write_text("~!\n", encoding="utf-8")
    result = run("--extra-file", str(terms), "--extra", "inert-term", "--user", SYNTH_USER, "--host", HOST, str(report))
    assert result.returncode == 2
    assert result.stdout == ""
    assert expected_error in result.stderr
    for sensitive in ("inert-term", "valid-term", "~!", "runner", "invisible-term", "suffix", "\x00", str(terms), str(report)):
        assert sensitive not in result.stderr
    assert report.read_bytes() == original


def test_extra_file_combines_terms_and_preserves_input(tmp_path: Path) -> None:
    terms = tmp_path / "terms.txt"
    original_terms = b"\xef\xbb\xbf" + " café,term \r\n punctuation!term \r\n near-miss-term \r\n\r\n".encode("utf-8")
    terms.write_bytes(original_terms)
    src = "café,term punctuation!term otherterm environment-term near-miss-terms\n"
    report = tmp_path / "report.txt"
    report.write_text(src, encoding="utf-8")

    result = run(
        "--extra-file", str(terms), "--extra", "otherterm",
        "--user", SYNTH_USER, "--host", HOST, str(report),
        env={"SANITIZE_REPORTS_EXTRA": "environment-term"},
    )
    assert result.returncode == 0, result.stderr
    assert report.read_bytes() == b"[REDACTED] [REDACTED] [REDACTED] [REDACTED] near-miss-terms\n"
    assert terms.read_bytes() == original_terms


@pytest.mark.parametrize("selection", ["direct", "directory", "hard link"])
def test_extra_file_rejects_overlapping_report_input(tmp_path: Path, selection: str) -> None:
    report = tmp_path / "first.md"
    report_bytes = b"private-test-term\n"
    report.write_bytes(report_bytes)
    selected_dir = tmp_path / "selected"
    selected_dir.mkdir()
    terms = (selected_dir if selection == "directory" else tmp_path) / "terms.txt"
    terms_bytes = b"private-test-term\n"
    terms.write_bytes(terms_bytes)
    selected = terms
    if selection == "directory":
        selected = selected_dir
    elif selection == "hard link":
        selected = selected_dir / "alias.md"
        os.link(terms, selected)

    result = run("--extra-file", str(terms), *IDENTITY, str(report), str(selected), cwd=tmp_path)

    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.splitlines()[-1].endswith(": error: --extra-file: terms file overlaps report inputs")
    assert "private-test-term" not in result.stderr
    assert str(terms) not in result.stderr
    assert str(report) not in result.stderr
    assert str(selected) not in result.stderr
    assert terms.read_bytes() == terms_bytes
    assert report.read_bytes() == report_bytes


def test_extra_file_rejects_terms_file_as_stdin(tmp_path: Path) -> None:
    terms = tmp_path / "terms.txt"
    original = b"private-test-term\n"
    terms.write_bytes(original)

    with terms.open("rb") as source:
        result = run("--stdin", "--extra-file", str(terms), *IDENTITY, stdin=source.fileno())

    assert result.returncode == 2
    assert result.stdout == ""
    assert "--extra-file: terms file overlaps report inputs" in result.stderr
    assert "private-test-term" not in result.stderr
    assert str(terms) not in result.stderr
    assert terms.read_bytes() == original


@pytest.mark.parametrize(
    ("source", "user", "term", "expected", "extra_args"),
    [
        # WHY: the old value cannot be stable: on pass two "alpha-" sits next to a bracket and the identity rule matches, so a stable output must hide the identity.
        (b"alpha-bravo\n", "alpha-", "bravo", b"USER[REDACTED]\n", ()),
        (b"alpha-[REDACTED]\n", SYNTH_USER, "alpha-", b"[REDACTED][REDACTED]\n", ()),
        (b"[REDACTED]bravo\n", SYNTH_USER, "bravo", b"[REDACTED][REDACTED]\n", ()),
        (b"alpha-[JANITOR-REDACTED:manual]\n", "alpha-", "bravo", b"USER[JANITOR-REDACTED:manual]\n", ()),
        (b"alpha-bravo\n", "alpha-bravo", "bravo", b"[REDACTED]\n", ()),
        (f"{HOST}\n".encode(), SYNTH_USER, "HOST", b"[REDACTED]\n", ()),
        (
            b"alpha-alpha-alpha-bravo\n", SYNTH_USER, ("alpha-", "bravo"),
            b"[REDACTED][REDACTED][REDACTED][REDACTED]\n", (),
        ),
        (
            b"alpha-" + "-".join(("12345678", "90ab", "cdef", "1234", "567890abcdef")).encode() + b"\n",
            "alpha-", "bravo", b"USER[REDACTED UUID]\n", ("--group", "uuid"),
        ),
        # Edge-aware boundaries (terms file only): a boundary is checked only on a term edge that is a word character.
        (b"foo_bar foo_ x\n", SYNTH_USER, "foo_", b"foo_bar [REDACTED] x\n", ()),
        (b"alpha-beta\n", SYNTH_USER, "alpha-", b"[REDACTED]beta\n", ()),
        (b"bravos xbravo\n", SYNTH_USER, "bravo", b"bravos xbravo\n", ()),
    ],
    ids=[
        "partial-identity", "punctuation-at-marker", "word-at-marker", "identity-at-janitor-marker",
        "longer-identity", "generated-host", "chain", "uuid-adjacency",
        "underscore-end", "punctuation-end-before-word", "word-term-inside-words",
    ],
)
def test_extra_file_redaction_is_stable(
    tmp_path: Path, source: bytes, user: str, term: str | tuple[str, ...], expected: bytes, extra_args: tuple[str, ...]
) -> None:
    terms = tmp_path / "terms.txt"
    lines = (term,) if isinstance(term, str) else term
    terms.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    report = tmp_path / "report.txt"
    report.write_bytes(source)
    args = ("--extra-file", str(terms), "--user", user, "--host", HOST, *extra_args, str(report))

    for _ in range(2):
        result = run(*args)
        assert result.returncode == 0, result.stderr
        assert report.read_bytes() == expected


def test_extra_file_counts_each_uuid_once(tmp_path: Path) -> None:
    """Pins the kinds counts with --group uuid and a terms file: one uuid, one identity and one extra hit (the round loop protects [REDACTED UUID] after round 0)."""
    uuid = "-".join(("12345678", "90ab", "cdef", "1234", "567890abcdef"))
    terms = tmp_path / "terms.txt"
    terms.write_text("bravo\n", encoding="utf-8")
    report = tmp_path / "report.txt"
    report.write_text(f"alpha-bravo {uuid}\n", encoding="utf-8")
    result = run("--json", "--dry-run", "--extra-file", str(terms), "--user", "alpha-", "--host", HOST, "--group", "uuid", str(report))
    assert result.returncode == 0, result.stderr
    files = json.loads(result.stdout)["files"]
    assert len(files) == 1
    assert files[0]["kinds"] == {"extra": 1, "identity": 1, "uuid": 1}


def test_extra_file_rounds_ceiling_is_an_input_error(tmp_path: Path) -> None:
    """WHY: USER and HOST labels are words, so these identities rewrite one segment per round with no bound; the input must fail, unwritten."""
    user, host = "host-admin", "user-box"
    assert sr.term_problem(user) is None and sr.term_problem(host) is None
    terms = tmp_path / "terms.txt"
    terms.write_text("bravo\n", encoding="utf-8")
    report = tmp_path / "report.txt"
    # Each round settles one hyphen piece: k repeats need 2k+1 rounds (measured), so k = MAX_TERM_ROUNDS is far past the ceiling.
    original = ("host-admin" + "-box-admin" * sr.MAX_TERM_ROUNDS + "\n").encode()
    report.write_bytes(original)
    result = run("--extra-file", str(terms), "--user", user, "--host", host, str(report))
    assert result.returncode == 1
    assert report.read_bytes() == original
    assert user not in result.stderr and host not in result.stderr
    assert "did not settle" in result.stderr
    with report.open("rb") as source:
        piped = run("--stdin", "--extra-file", str(terms), "--user", user, "--host", host, stdin=source.fileno())
    assert piped.returncode == 1
    assert piped.stdout == ""
    assert user not in piped.stderr and host not in piped.stderr


def test_extra_file_rounds_exhaustive_fixpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every string of up to 4 tokens: the terms-file post rules are a fixpoint after one run, well inside the round ceiling."""
    monkeypatch.delenv("SANITIZE_REPORTS_EXTRA", raising=False)
    # As main builds them for a non-empty terms file; explicit identities, so the real account and host names are never loaded.
    rules = sr.build_rules(sr.identity_terms(["bravo"], ["alpha-"], [HOST]), (), file_terms=True).post
    marker_span = re.compile("|".join([sr.SHIELD_MARKER_SOURCE, sr.PROTECT.pattern]))
    tokens = ["alpha-", "bravo", "x", "-", "[REDACTED]", " "]
    max_rounds = 0
    for length in range(5):
        for parts in itertools.product(tokens, repeat=length):
            text = "".join(parts)
            once, _ = sr.apply_rules_outside_markers(text, rules, None, file_terms=True)
            twice, _ = sr.apply_rules_outside_markers(once, rules, None, file_terms=True)
            assert twice == once, text
            max_rounds = max(max_rounds, sr.apply_term_rounds(text, rules, marker_span, False)[2])
    print(f"exhaustive max rounds: {max_rounds}")
    assert max_rounds < sr.MAX_TERM_ROUNDS

IDENTITY = ("--user", SYNTH_USER, "--host", HOST)


def test_repeated_extra_file_loads_every_file(tmp_path: Path) -> None:
    """Each --extra-file is loaded, not only the last one."""
    first, second = tmp_path / "first.txt", tmp_path / "second.txt"
    first.write_text("alphaterm\n", encoding="utf-8")
    second.write_text("bravoterm\n", encoding="utf-8")
    report = tmp_path / "report.txt"
    report.write_text("alphaterm bravoterm\n", encoding="utf-8")
    result = run("--extra-file", str(first), "--extra-file", str(second), *IDENTITY, str(report))
    assert result.returncode == 0, result.stderr
    assert report.read_text(encoding="utf-8") == "[REDACTED] [REDACTED]\n"


@pytest.mark.parametrize("bad_first", [True, False], ids=["bad-first", "bad-last"])
@pytest.mark.parametrize(
    ("case", "expected_error"),
    [
        ("missing", "cannot read the terms file"),
        ("nonregular", "expected a regular file"),
        ("invalid_utf8", "expected UTF-8 text"),
        ("short", "line 1: a name must have at least 3 characters"),
        ("control", "line 1: control characters are not allowed"),
        ("empty", "the terms file holds no term"),
        ("overlap", "terms file overlaps report inputs"),
    ],
)
def test_repeated_extra_file_checks_every_file(tmp_path: Path, bad_first: bool, case: str, expected_error: str) -> None:
    """Every file gets every check, wherever it stands on the command line; no report is processed and no path or term is printed."""
    good, bad, report = tmp_path / "good.txt", tmp_path / "bad.txt", tmp_path / "report.txt"
    good.write_text("inertterm\n", encoding="utf-8")
    report.write_text("inertterm\n", encoding="utf-8")
    content = {"invalid_utf8": b"validterm\n\xff", "short": b"~!\n", "control": b"hiddenterm\x07\n", "empty": b""}
    if case in content:
        bad.write_bytes(content[case])
    elif case == "nonregular":
        bad = Path(os.devnull)
    elif case == "overlap":
        bad = report
    order = (bad, good) if bad_first else (good, bad)
    result = run("--extra-file", str(order[0]), "--extra-file", str(order[1]), *IDENTITY, str(report))
    assert result.returncode == 2
    assert result.stdout == ""
    assert expected_error in result.stderr
    for sensitive in ("inertterm", "validterm", "~!", "hiddenterm", str(tmp_path), str(bad)):
        assert sensitive not in result.stderr
    assert report.read_text(encoding="utf-8") == "inertterm\n"


@pytest.mark.parametrize("content", [b"", b"\n \r\n\t\n", b"\xef\xbb\xbf\n"], ids=["empty", "blank-lines", "bom-only"])
def test_extra_file_without_a_term_is_bad_usage(tmp_path: Path, content: bytes) -> None:
    """A terms file with no term would redact nothing and exit 0, so it is bad usage; the message does not name the file."""
    terms = tmp_path / "terms.txt"
    terms.write_bytes(content)
    report = tmp_path / "report.txt"
    report.write_text(f"{SYNTH_USER}\n", encoding="utf-8")
    result = run("--extra-file", str(terms), *IDENTITY, str(report))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.splitlines()[-1] == "sanitize-reports: error: --extra-file: the terms file holds no term"
    assert str(terms) not in result.stderr
    assert report.read_text(encoding="utf-8") == f"{SYNTH_USER}\n"


ADDRESS = "jane.roe" + "@" + "acme-mail" + ".io"  # a made-up address the email rule hides
RK = "Acme Rocket <rk" + "@" + "acme-corp.test>"
UUID_TERM = "plan 123e4567-e89b-42d3-a456-426614174000 kestrel"


def term_args(tmp_path: Path, source_kind: str, *terms: str) -> tuple[tuple[str, ...], dict[str, str] | None]:
    """The arguments and environment that give these extra terms from one source."""
    if source_kind == "argument":
        return tuple(f"--extra={t}" for t in terms), None
    if source_kind == "environment":
        return (), {"SANITIZE_REPORTS_EXTRA": ",".join(terms)}
    terms_file = tmp_path / "terms.txt"
    terms_file.write_text("\n".join(terms) + "\n", encoding="utf-8")
    return ("--extra-file", str(terms_file)), None


@pytest.mark.parametrize("source_kind", ["argument", "environment", "file"])
@pytest.mark.parametrize(
    ("term", "text", "expected"),
    [
        ("/home/qqother/client-acme", "see /home/qqother/client-acme now", "see [REDACTED] now"),
        ("/home/qqother/client-acme", "see /home/QQ/x and ~/Client-Acme/b", "see ~/x and [REDACTED]/b"),
        (RK, f"by {RK} now", "by [REDACTED] now"),
        (f"{ADDRESS} project-kestrel", f"see {ADDRESS} project-kestrel now", "see [REDACTED] now"),
        ("C:\\Users\\janeroe\\kestrel plan", "see C:\\Users\\janeroe\\kestrel plan now", "see [REDACTED] now"),
        # The shield parks its own marks in the text; the label in the rendered term must meet the parked mark.
        (FAKE_SECRETS[0] + " kestrel", f"see {FAKE_SECRETS[0]} kestrel now", "see [REDACTED] now"),
        ("kestrel " + FAKE_SECRETS[3], f"see kestrel {FAKE_SECRETS[3]} now", "see [REDACTED] now"),
        # A secret-shield marker and a label are never entered: "host-key" of the marker is not a rendered term.
        (f"{HOST}-key", f"[REDACTED-BY-SECRET-SHIELD. Type: host-key. ID: {UUID_TERM[5:41]}] {HOST}-key", f"[REDACTED-BY-SECRET-SHIELD. Type: host-key. ID: {UUID_TERM[5:41]}] [REDACTED]"),
        # The rest is too short to be private: the term adds nothing to the home and email rules.
        ("/home/qqother/ab", "see /home/qqother/ab now", "see ~/ab now"),
        ("/Users/Jose", "/Users/Jose\u0301qsmith/x", "~/x"),
    ],
)
def test_leftover_of_a_rewritten_term_is_hidden(tmp_path: Path, source_kind: str, term: str, text: str, expected: str) -> None:
    """A term that an earlier rule rewrote is hidden in its rewritten form, whatever way it is given; a second run changes nothing."""
    args, env = term_args(tmp_path, source_kind, term)
    out = sanitize(tmp_path, text + "\n", *args, *IDENTITY, env=env)
    assert out == expected + "\n"
    assert sanitize(tmp_path, out, *args, *IDENTITY, env=env) == out


@pytest.mark.parametrize("source_kind", ["argument", "environment", "file"])
def test_several_rewritten_terms_are_hidden_together_and_counted_as_extra(tmp_path: Path, source_kind: str) -> None:
    """Each hidden leftover is one extra replacement, next to the kinds of the rules that ran before it."""
    args, env = term_args(tmp_path, source_kind, "/home/qqother/client-acme", RK, "/home/qqother/client-acme/plan b")
    report = tmp_path / "report.txt"
    report.write_text(f"/home/qqother/client-acme/plan b, /home/qqother/client-acme, {RK}\n", encoding="utf-8")
    result = run("--json", *args, *IDENTITY, str(report), env=env)
    assert result.returncode == 0, result.stderr
    assert report.read_text(encoding="utf-8") == "[REDACTED], [REDACTED], [REDACTED]\n"
    assert json.loads(result.stdout)["files"][0]["kinds"] == {"email": 1, "extra": 3, "path": 2}


@pytest.mark.parametrize("source_kind", ["argument", "environment", "file"])
@pytest.mark.parametrize(
    ("group", "term", "text", "expected"),
    [
        # Alone the term is no ssh command, so it is also rendered as a part of one.
        ("ssh-login", "bob" + "@kestrel-box", "ssh -p 22 bob" + "@kestrel-box now", "ssh -p 22 [REDACTED] now"),
        ("ssh-login", "bob" + "@kestrel-box", "ask bob" + "@kestrel-box now", "ask [REDACTED] now"),
        ("uuid", UUID_TERM, f"x {UUID_TERM} y", "x [REDACTED] y"),
    ],
)
def test_leftover_of_a_term_rewritten_by_a_group_is_hidden(tmp_path: Path, source_kind: str, group: str, term: str, text: str, expected: str) -> None:
    """The opt-in groups rewrite terms too."""
    args, env = term_args(tmp_path, source_kind, term)
    out = sanitize(tmp_path, text + "\n", *args, "--group", group, *IDENTITY, env=env)
    assert out == expected + "\n"
    assert sanitize(tmp_path, out, *args, "--group", group, *IDENTITY, env=env) == out


@pytest.mark.parametrize("source_kind", ["argument", "environment", "file"])
@pytest.mark.parametrize(
    ("identity", "terms", "text", "expected"),
    [
        (("john", HOST), ("John Smith",), "author: John Smith", "author: [REDACTED]"),
        ((SYNTH_USER, "kestrel"), ("alpha-kestrel",), "on alpha-kestrel or kestrel", "on [REDACTED] or HOST"),
        # Only text an earlier rule wrote is a leftover: the word user is not the label USER.
        (("john", HOST), ("John Smith",), "user smith", "user smith"),
    ],
)
def test_leftover_of_a_term_with_an_identity_is_hidden(
    tmp_path: Path, source_kind: str, identity: tuple[str, str], terms: tuple[str, ...], text: str, expected: str
) -> None:
    """The user or host rule rewrites its part of a longer term; the rest does not stay visible."""
    args, env = term_args(tmp_path, source_kind, *terms)
    out = sanitize(tmp_path, text + "\n", *args, "--user", identity[0], "--host", identity[1], env=env)
    assert out == expected + "\n"
    assert sanitize(tmp_path, out, *args, "--user", identity[0], "--host", identity[1], env=env) == out


@pytest.mark.parametrize("source_kind", ["argument", "environment", "file"])
def test_a_label_word_inside_a_term_still_matches_in_any_case(tmp_path: Path, source_kind: str) -> None:
    """HOST in HOSTING is a part of the term and not the label HOST, so the term is found in every letter case."""
    address = "ops" + "@" + "acme-corp.test"
    args, env = term_args(tmp_path, source_kind, f"ACME HOSTING <{address}>")
    out = sanitize(tmp_path, f"ACME HOSTING <{address}> and Acme Hosting <{address}>\n", *args, *IDENTITY, env=env)
    assert out == "[REDACTED] and [REDACTED]\n"


@pytest.mark.parametrize("source_kind", ["argument", "environment", "file"])
@pytest.mark.parametrize("term", ["\"/home/qqother/clients", "/home/qqother/clients\\"])
def test_a_term_with_a_quote_or_backslash_at_its_end_keeps_json_valid(tmp_path: Path, source_kind: str, term: str) -> None:
    """The rewritten form is matched without the quote or backslash at its ends: those can be JSON syntax in the text."""
    args, env = term_args(tmp_path, source_kind, term)
    for value in ("say \"/home/qqother/clients\" ok", "/home/qqother/clients\\"):
        out = sanitize(tmp_path, json.dumps({"p": value}) + "\n", *args, *IDENTITY, env=env)
        assert "clients" not in json.loads(out)["p"]


NONCE = "0a1b2c3d4e5f"


@pytest.mark.parametrize(
    ("forms", "text", "expected"),
    [
        # A shield marker is read as one piece: restore needs it, so no leftover may start inside it.
        (["HOST-key"], f"[REDACTED-BY-SECRET-SHIELD. Type: HOST-key. ID: {UUID_TERM[5:41]}] HOST-key", f"[REDACTED-BY-SECRET-SHIELD. Type: HOST-key. ID: {UUID_TERM[5:41]}] [REDACTED]"),
        # A term that ends in an opening bracket must not take the bracket of a label.
        (["~/plan ["], "~/plan [REDACTED] and ~/plan [x]", "~/plan [REDACTED] and [REDACTED]x]"),
        # The label written for one term can complete the next one.
        (["USER Smith", "[REDACTED] kestrel"], "by USER Smith kestrel", "by [REDACTED]"),
    ],
    ids=["marker", "bracket", "rounds"],
)
def test_leftover_pattern_details(forms: list[str], text: str, expected: str) -> None:
    """The last step on already rendered terms: each case needs one part of the pattern or of the repeat."""
    pattern = sr.leftover_regex(forms, NONCE, edge_aware=True)
    assert pattern is not None
    assert sr.hide_leftovers(text, pattern)[0] == expected


@pytest.mark.parametrize("source_kind", ["argument", "file"])
def test_an_unreadable_path_name_is_no_traceback(tmp_path: Path, source_kind: str) -> None:
    """A PATH too long for the file system raises OSError; the message gives its number and never its text."""
    args, env = term_args(tmp_path, source_kind, "kestrel")
    res = run(*args, *IDENTITY, "plover" * 100, env=env, cwd=tmp_path)
    assert res.returncode == 2
    assert res.stderr.splitlines()[-1].endswith("file or directory: PATH number 1")
    assert "plover" not in res.stderr


@pytest.mark.parametrize(
    ("identity", "source_kind", "terms", "text", "expected"),
    [
        (("qalice", HOST), "file", ("/proj",), "-Users-qalice/proj", "-Users-USER[REDACTED]"),
        ((SYNTH_USER, HOST), "file", ("-Code/secretproj",), "~/.claude/projects/-Users-qalice-Code/secretproj/a", "~/.claude/projects/-Users-USER[REDACTED]/a"),
        ((SYNTH_USER, HOST), "argument", (".cache/",), "/x/.cache/-home-qalice", "/x/[REDACTED]-home-USER"),
        ((SYNTH_USER, HOST), "file", ("\\proj",), "C:\\Users\\Qalice Qsmith\\proj\\a.txt", "%USERPROFILE%[REDACTED]\\a.txt"),
        ((SYNTH_USER, HOST), "file", ("/proj",), "C:/Users/Qalice Qsmith/proj/a.txt", "%USERPROFILE%[REDACTED]/a.txt"),
        ((SYNTH_USER, HOST), "argument", ("\\proj",), "C:\\Users\\Qalice Q.\\proj\\a.txt", "%USERPROFILE%[REDACTED]\\a.txt"),
        (("john", HOST), "argument", ("John Smith", "Smith Jones"), "by John Smith Jones today", "by USER [REDACTED] today"),
        (("john", HOST), "environment", ("John Smith", "Smith Jones"), "by John Smith Jones today", "by USER [REDACTED] today"),
        ((SYNTH_USER, "john"), "argument", ("John Smith", "Smith Jones"), "by John Smith Jones today", "by HOST [REDACTED] today"),
        ((SYNTH_USER, "john"), "environment", ("John Smith", "Smith Jones"), "by John Smith Jones today", "by HOST [REDACTED] today"),
    ],
)
def test_a_term_never_stops_an_earlier_rule(
    tmp_path: Path, identity: tuple[str, str], source_kind: str, terms: tuple[str, ...], text: str, expected: str
) -> None:
    """The home and identity rules see the text before any extra term does: a term that cuts a home path or a name must not leave the rest of it visible."""
    args, env = term_args(tmp_path, source_kind, *terms)
    out = sanitize(tmp_path, text + "\n", *args, "--user", identity[0], "--host", identity[1], env=env)
    assert out == expected + "\n"
    assert sanitize(tmp_path, out, *args, "--user", identity[0], "--host", identity[1], env=env) == out


@pytest.mark.parametrize("file_terms", [False, True], ids=["argument", "file"])
def test_terms_are_rendered_once_and_plain_terms_cost_no_shield_call(monkeypatch: pytest.MonkeyPatch, file_terms: bool) -> None:
    """A run with no term, or with plain words, sends nothing more to the shield; other terms are rendered before the first text, not for each one."""
    bun = shutil.which("bun")
    assert bun is not None
    nonce = "abcdefabcdef"
    calls: list[object] = []
    request = sr.Shield._request

    def counted(self: object, payload: dict[str, object]) -> object:
        calls.append(payload["op"])
        return request(self, payload)

    # The real shield answers every request; only the count is added.
    monkeypatch.setattr(sr.Shield, "_request", counted)
    for terms, has_leftovers in (([], False), (["kestrel", "John Plover"], False), (["kestrel-7"], False), (["/home/qqother/client-acme"], True)):
        shield = sr.Shield(bun)
        calls.clear()
        try:
            rules = sr.build_rules(([SYNTH_USER], [HOST], terms), (), file_terms=file_terms and bool(terms))
            rules = sr.add_leftovers(rules, terms, shield, nonce, file_terms=file_terms and bool(terms))
            assert (rules.leftovers is not None) == has_leftovers
            rendering = len(calls)
            assert bool(rendering) == any(re.search(r"[^A-Za-z ]", t) for t in terms)
            for _ in range(2):
                sr.sanitize_text("see ~/client-acme", rules, shield, nonce, file_terms=file_terms and bool(terms))
            assert len(calls) == rendering + 6
        finally:
            shield.close()


def test_path_like_term_inside_a_secret_does_not_split_the_secret(tmp_path: Path) -> None:
    """The secret rules run first: a term found inside a credential value must not leave the rest of that value visible."""
    value = "kes/trel" + "Zq81" + "xW"
    out = sanitize(tmp_path, f"password=\"{value}\"\n", "--extra", "kes/trel", *IDENTITY)
    assert "Zq81" not in out
    out = sanitize(tmp_path, f"password=\"a-kes/trel-{value}\"\n", "--extra", "kes/trel", *IDENTITY)
    assert out == "password=\"[REDACTED]\"\n"


@pytest.mark.parametrize("source_kind", ["none", "argument", "environment", "file"])
def test_a_missing_path_is_named_by_its_position_when_terms_are_given(tmp_path: Path, source_kind: str) -> None:
    """A mistyped command can put a private term in the place of a PATH, so with extra terms the message gives its number, not its text."""
    good = tmp_path / "good.md"
    good.write_text("kestrel\n", encoding="utf-8")
    args, env = ((), None) if source_kind == "none" else term_args(tmp_path, source_kind, "kestrel")
    res = run(*args, *IDENTITY, str(good), "ploverterm", env=env, cwd=tmp_path)
    assert res.returncode == 2
    shown = "ploverterm" if source_kind == "none" else "PATH number 2"
    assert res.stderr.splitlines()[-1] == f"sanitize-reports: error: no such file or directory: {shown}"
    assert good.read_text(encoding="utf-8") == "kestrel\n"


def test_a_missing_default_folder_is_not_named_when_terms_are_given(tmp_path: Path) -> None:
    """With no PATH there is no position to give: the message names the default folder in general words."""
    git = shutil.which("git")
    assert git is not None
    subprocess.run([git, "init", "-q", str(tmp_path)], check=True, timeout=SUBPROCESS_TIMEOUT_S)
    res = run("--extra", "kestrel", *IDENTITY, cwd=tmp_path)
    assert res.returncode == 2
    assert res.stderr.splitlines()[-1] == "sanitize-reports: error: no such file or directory: the reports folder of this git repository"


def test_extra_argument_keeps_its_word_boundaries(tmp_path: Path) -> None:
    """Without a terms file a term ending in punctuation still needs a non-word character after it, beside a rewritten term too."""
    out = sanitize(tmp_path, "John Smith alpha-beta\n", "--extra", "John Smith", "--extra", "alpha-", "--user", "john", "--host", HOST)
    assert out == "[REDACTED] alpha-beta\n"


@pytest.mark.parametrize("space", ["", " "], ids=["compact", "spaced"])
@pytest.mark.parametrize("ending", ["", "\\", "\""], ids=["plain", "backslash-end", "quote-end"])
@pytest.mark.parametrize("piece", ["\u00e4", "\\", "\"", "\n", "\t", "&", "/", "\\\u00e4", "\\\\\"", "\U0001f600"])
def test_c_nested_json_value_with_escapes_is_hidden(tmp_path: Path, piece: str, ending: str, space: str) -> None:
    """Rule c: a value whose JSON text holds escapes is hidden whole inside a JSON string; the line parses and a second run changes nothing."""
    value = "Kes" + piece + "trel" + "Zq81" + ending
    inner = json.dumps({"password": value, "note": "stays here"}, separators=(",", ":" + space)).replace("&", "\\u0026")
    out = sanitize(tmp_path, json.dumps({"t": inner, "n": 1}) + "\n", *IDENTITY)
    assert "trel" not in out and "Zq81" not in out
    assert json.loads(out)["n"] == 1
    assert json.loads(jsonl_text(out)) == {"password": REDACTION_MARKER, "note": "stays here"}
    assert sanitize(tmp_path, out, *IDENTITY) == out


def test_c_escaped_value_with_an_outer_unicode_escape_is_hidden(tmp_path: Path) -> None:
    """Rule c: the value of one JSON level may hold an escape of the outer string itself."""
    out = sanitize(tmp_path, json.dumps({"t": "password = \"Kes\u00e4trel" + "Zq81\" and more"}) + "\n", *IDENTITY)
    assert jsonl_text(out) == "password = \"[REDACTED]\" and more"


@pytest.mark.parametrize("whitespace", ["\n", "\r", "\t"])
def test_c_outer_whitespace_escape_still_ends_the_value(tmp_path: Path, whitespace: str) -> None:
    """Rule c: a line break or tab of the outer string is whitespace, so a value never runs into the next line."""
    text = json.dumps({"t": f"password = \"kestrel{whitespace}and-more-words\" end"}) + "\n"
    assert sanitize(tmp_path, text, *IDENTITY) == text


def test_c_escaped_rule_runs_only_on_what_the_first_rule_left(tmp_path: Path) -> None:
    """Rule c: an escaped value that would run into the next credential must not take the quote the other one needs."""
    password = "Zq9" + "hunterx7"
    text = "token=\\\"abcdefgh\\\\n,password=\\\"" + password + "\\\""
    out = sanitize(tmp_path, text + "\n", *IDENTITY)
    assert password not in out
    assert sanitize(tmp_path, out, *IDENTITY) == out
    line = '{"t": "' + text + '"}\n'
    json.loads(line)
    out = sanitize(tmp_path, line, *IDENTITY)
    assert password not in out
    json.loads(out)

def test_c_escaped_value_never_ends_on_the_quote_of_the_next_credential(tmp_path: Path) -> None:
    """Rule c: a quote with a word character after it opens another value; taking it as the end would drop the key of that value and show it."""
    # A value with no closing quote is no literal: the line stays as it is, and a second run has nothing to add.
    unfinished = "token=\\\"abcdefgh\\\\n,password=\\\"" + "Zq9" + "hunterx7" + "\n"
    assert sanitize(tmp_path, unfinished, *IDENTITY) == unfinished
    out = sanitize(tmp_path, "token=\\\"abcdefgh\\\\n,password=\\\"" + "Zq9\\\\nhunterx7" + "\\\"\n", *IDENTITY)
    assert "hunterx7" not in out
    assert sanitize(tmp_path, out, *IDENTITY) == out


def test_c_deeper_json_nesting_stays_visible(tmp_path: Path) -> None:
    """Rule c: README limit, pinned so that a change of it is noticed: escapes are read one JSON string deep, not two."""
    value = "Kes\u00e4" + "trel" + "Zq81"
    text = json.dumps(json.dumps({"t": json.dumps({"password": value})})) + "\n"
    assert sanitize(tmp_path, text, *IDENTITY) == text

def test_c_placeholder_before_an_escape_does_not_uncover_a_later_credential(tmp_path: Path) -> None:
    """Rule c: a value that starts like a placeholder is left alone, so it must not swallow a credential that has its own match."""
    # Built apart: the pair in one literal reads as a real assignment to the secret scan of the commit gate.
    value = "${VAR}\n" + ".token=" + "kestrel" + "Zq81"
    text = json.dumps({"t": json.dumps({"password": value})}) + "\n"
    out = sanitize(tmp_path, text, *IDENTITY)
    assert "Zq81" not in out
    assert "${VAR}" in out


def test_extra_file_counts_a_location_rewritten_in_two_rounds_once(tmp_path: Path) -> None:
    """USER written in round 1 becomes part of a host match in round 2: that is one location, so one identity; HOST in the source text is not counted."""
    terms = tmp_path / "terms.txt"
    terms.write_text("bravo\n", encoding="utf-8")
    report = tmp_path / "report.txt"
    report.write_text("HOST host-admin-box HOST bravo\n", encoding="utf-8")
    result = run("--json", "--extra-file", str(terms), "--user", "host-admin", "--host", "user-box", str(report))
    assert result.returncode == 0, result.stderr
    assert report.read_text(encoding="utf-8") == "HOST HOST HOST [REDACTED]\n"
    record = json.loads(result.stdout)["files"][0]
    assert record["kinds"] == {"extra": 1, "identity": 1}
    assert record["replacements"] == 2


def test_extra_file_location_that_ends_as_an_extra_term_is_counted_as_extra(tmp_path: Path) -> None:
    """A label absorbed by a later extra match is the same location: it counts once, under the kind of the final label."""
    terms = tmp_path / "terms.txt"
    terms.write_text("user-plan\n", encoding="utf-8")
    report = tmp_path / "report.txt"
    report.write_text("see kestrel-plan\n", encoding="utf-8")
    result = run("--json", "--extra-file", str(terms), "--user", "kestrel", "--host", HOST, str(report))
    assert result.returncode == 0, result.stderr
    assert report.read_text(encoding="utf-8") == "see [REDACTED]\n"
    assert json.loads(result.stdout)["files"][0]["kinds"] == {"extra": 1}


def test_idempotent(tmp_path: Path) -> None:
    """A second run changes nothing."""
    f = tmp_path / "r.md"
    f.write_text(f"{HOME}/x {FAKE_SECRETS[0]} a@gmail.com password=hunter2hunter2 \"token\": \"abcdefgh12\" {USER}\n")
    with f.open("a", encoding="utf-8") as handle:
        handle.write(f"by {SYNTH_USER}\n")
    first = run(*IDENTITY, str(f))
    assert "1 files" in first.stdout
    snapshot = f.read_bytes()
    second = run(*IDENTITY, str(f))
    assert "changed 0 files" in second.stdout
    assert f.read_bytes() == snapshot


def test_binary_and_non_utf8_skipped(tmp_path: Path) -> None:
    """Files with NUL bytes or invalid UTF-8 are left byte-identical and counted as skipped."""
    b = tmp_path / "a.bin"
    b.write_bytes(b"\0\1" + f"{HOME}/x".encode())
    n = tmp_path / "b.txt"
    n.write_bytes(f"{HOME}/x ".encode() + b"\xff\xfe")
    before = (b.read_bytes(), n.read_bytes())
    res = run(str(tmp_path))
    assert "2 skipped" in res.stdout
    assert (b.read_bytes(), n.read_bytes()) == before


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    """--dry-run reports changes but leaves bytes identical."""
    f = tmp_path / "r.md"
    f.write_text(f"{HOME}/x {FAKE_SECRETS[0]}\n")
    before = f.read_bytes()
    res = run("--dry-run", str(f))
    assert "would change 1 files" in res.stdout
    assert f.read_bytes() == before


def test_mode_preserved(tmp_path: Path) -> None:
    """File mode survives the atomic replace."""
    f = tmp_path / "r.md"
    f.write_text(f"{HOME}/x\n")
    f.chmod(0o640)
    run(str(f))
    assert stat.S_IMODE(f.stat().st_mode) == 0o640
    assert "~/x" in f.read_text()


def test_stdout_never_leaks(tmp_path: Path) -> None:
    """Neither stdout nor stderr contains any matched value."""
    f = tmp_path / "r.md"
    f.write_text("\n".join(FAKE_SECRETS) + f"\n{HOME}/x a@gmail.com {SYNTH_USER}\n")
    res = run(*IDENTITY, str(f))
    out = res.stdout + res.stderr
    for s in [*FAKE_SECRETS, "a@gmail.com", HOME]:
        assert s not in out
    assert SYNTH_USER not in out.replace(str(tmp_path), "")


def test_false_positives_untouched(tmp_path: Path) -> None:
    """Counters, versions, shared users dir and prose are not modified."""
    src = "tokens: 37,911\nversion 1.2.3 and v14.0.0\n/Users/Shared/x\nthe risk-assessment-of-things-in-general-use\nhttps://example.com/home/page\n"
    f = tmp_path / "r.md"
    f.write_text(src)
    res = run("--user", SYNTH_USER, "--host", HOST, str(f))
    assert f.read_text() == src
    assert "changed 0 files" in res.stdout


def test_symlink_not_followed(tmp_path: Path) -> None:
    """A symlink inside a directory is skipped, its target untouched."""
    target = tmp_path / "outside.md"
    target.write_text(f"{HOME}/x\n")
    d = tmp_path / "d"
    d.mkdir()
    (d / "link.md").symlink_to(target)
    run(str(d))
    assert target.read_text() == f"{HOME}/x\n"


def test_bad_usage_exit_2(tmp_path: Path) -> None:
    """A missing path is a usage error."""
    assert run(str(tmp_path / "nope")).returncode == 2


@pytest.mark.parametrize("flags", [[], ["--scan"], ["--dry-run"]])
def test_an_empty_path_is_bad_usage_and_writes_nothing(tmp_path: Path, flags: list[str]) -> None:
    """An empty PATH (an unset shell variable) exits 2 and leaves the current folder as it is, also beside a good PATH."""
    f = tmp_path / "r.md"
    f.write_text(f"{HOME}/x\n")
    good = tmp_path / "good.md"
    good.write_text(f"{HOME}/y\n")
    for paths in ([""], [str(good), ""]):
        res = run(*flags, *paths, cwd=tmp_path)
        assert res.returncode == 2, res.stdout
        assert "PATH is empty" in res.stderr
    assert f.read_text() == f"{HOME}/x\n"
    assert good.read_text() == f"{HOME}/y\n"


def test_default_path_is_git_reports(tmp_path: Path) -> None:
    """With no PATH the script sanitizes <git toplevel>/reports."""
    # WHY shutil.which: bandit B607 (CI Mega-Linter) flags a bare program name; a missing tool fails the test loudly.
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not on PATH")
    subprocess.run([git, "init", "-q", str(tmp_path)], check=True, timeout=SUBPROCESS_TIMEOUT_S)
    (tmp_path / "reports").mkdir()
    f = tmp_path / "reports" / "r.md"
    f.write_text(f"/opt/proj/a {HOME}/b\n")
    res = run(*IDENTITY, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert f.read_text() == "/opt/proj/a ~/b\n"


def test_gitleaks_clean_after_sanitizing(tmp_path: Path) -> None:
    """gitleaks finds nothing in a sanitized fixture folder."""
    d = tmp_path / "fx"
    d.mkdir()
    (d / "a.md").write_text("\n".join(f"key = {s}" for s in FAKE_SECRETS) + "\npassword=hunter2hunter2\n")
    (d / "b.pem").write_text(_pem("PRIVATE", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7") + "\n")
    assert run(str(d)).returncode == 0
    # WHY shutil.which: bandit B607 (CI Mega-Linter) flags a bare program name; a missing tool fails the test loudly.
    gitleaks = shutil.which("gitleaks")
    if gitleaks is None:
        raise RuntimeError("gitleaks is not on PATH")
    res = subprocess.run([gitleaks, "detect", "--no-git", "--source", str(d)], capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.parametrize(
    ("redirection", "prefix", "stream"), [("<&-", "stdin", "input"), (">&-", "stdout", "output")],
    ids=["stdin", "stdout"],
)
def test_closed_standard_stream_is_a_clean_error(redirection: str, prefix: str, stream: str) -> None:
    # The shell closes the descriptor in the child; the empty pipe keeps stdin inert when testing stdout.
    sh = shutil.which("sh")
    if sh is None:
        raise RuntimeError("sh is not on PATH")
    res = subprocess.run(
        [sh, "-c", f"exec \"$0\" \"$1\" --stdin {redirection}", sys.executable, str(SCRIPT)],
        input="", capture_output=True, text=True, env=clean_env(), check=False, timeout=SUBPROCESS_TIMEOUT_S,
    )
    assert res.returncode == 1
    assert res.stdout == ""
    assert res.stderr == f"<{prefix}>: error: standard {stream} is closed\n"
