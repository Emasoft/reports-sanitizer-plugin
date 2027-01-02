"""Tests of the secret shield bridge: real bun, real subprocess runs of sanitize_reports.py, no mocks."""

from __future__ import annotations

import json
import os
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
SCRIPT = ROOT / "src" / "sanitize_reports.py"
BRIDGE = ROOT / "src" / "shield_bridge.ts"

# Fake secrets, assembled at runtime so no scanner flags this test file itself. Shapes come from vendor/secrets-shield-core/core/rules/*.ts.
FAMILIES = {
    "stripe": "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
    "slack-webhook": "https://hooks." + "slack.com/services/" + "T0123ABCD" + "/B0456EFGH/" + "Xy12Zw34Vu56Ts78Rq90Pn12",
    "sendgrid": "SG" + "." + "AbCdEfGhIjKlMnOpQrStUv" + "." + ("aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789" * 2)[:43],
    "pypi": "pypi-" + "AgE" + ("AbCdEfGh0123456789" * 4)[:60],
    "google-oauth": "ya29" + "." + "a0Af1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
    "digitalocean": "dop_" + "v1_" + "0123456789abcdef" * 4,
    "gitlab-runner": "glrt-" + "AbCdEfGhIjK" + "lMnOpQrSt12",
}
GITHUB = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


# WHY fixed names: with the detected ones, an account or host called like a word of a fixture fails the tests on that machine only.
FIXED_NAMES = ("--user", "synthuser", "--host", "synthhost")


def run_script(script: Path, *args: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    e.update(env or {})
    return subprocess.run([sys.executable, str(script), *FIXED_NAMES, *args], capture_output=True, text=True, cwd=cwd, env=e, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def run(*args: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return run_script(SCRIPT, *args, cwd=cwd, env=env)


def bridge(stdin: str) -> subprocess.CompletedProcess[str]:
    bun = shutil.which("bun")
    assert bun is not None
    return subprocess.run([bun, "run", str(BRIDGE)], input=stdin, capture_output=True, text=True, cwd=ROOT, check=False, timeout=SUBPROCESS_TIMEOUT_S)


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_a_shield_families(tmp_path: Path, family: str) -> None:
    """A family only the shield core knows is hidden and replaced by a [REDACTED marker."""
    secret = FAMILIES[family]
    f = tmp_path / "report.md"
    f.write_text(f"value {secret} end\n", encoding="utf-8")
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    out = f.read_text(encoding="utf-8")
    assert secret not in out
    assert "[REDACTED " in out


@pytest.mark.parametrize(
    "content",
    [
        "token = [REDACTED TOKEN]\n",
        'password = "[REDACTED]"\n',
        '{"password": "[REDACTED]"}\n',
        "API_KEY=[REDACTED]\n",
        "Bearer [REDACTED]\n",
        "line [JANITOR-REDACTED:github-token] end\n",
    ],
)
def test_b_already_redacted_is_a_fixed_point(tmp_path: Path, content: str) -> None:
    """Text that already holds redaction markers is left byte-identical and counts zero replacements."""
    f = tmp_path / "report.md"
    f.write_text(content, encoding="utf-8")
    before = f.read_bytes()
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_bytes() == before
    assert "changed 0 files, 0 replacements" in res.stdout


def test_c_double_run(tmp_path: Path) -> None:
    """A second run over an already sanitized file changes nothing."""
    f = tmp_path / "report.md"
    f.write_text(f"a {FAMILIES['stripe']}\nb {GITHUB}\npassword=hunter2hunter2\n", encoding="utf-8")
    first = run(str(f))
    assert "changed 1 files" in first.stdout
    snapshot = f.read_bytes()
    second = run(str(f))
    assert "changed 0 files, 0 replacements" in second.stdout
    assert f.read_bytes() == snapshot


def test_d_symlink_invocation(tmp_path: Path) -> None:
    """The bridge is found through a symlink to the script, as the installed command is one."""
    link = tmp_path / "sanitize-reports"
    link.symlink_to(SCRIPT)
    f = tmp_path / "report.md"
    f.write_text(f"value {FAMILIES['pypi']} end\n", encoding="utf-8")
    res = run_script(link, str(f))
    assert res.returncode == 0, res.stderr
    assert FAMILIES["pypi"] not in f.read_text(encoding="utf-8")


def test_e_bun_missing_exits_4(tmp_path: Path) -> None:
    """Without bun on PATH the script exits 4 naming bun and leaves the file unchanged."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    git = shutil.which("git")
    assert git is not None
    (bindir / "git").symlink_to(git)
    f = tmp_path / "report.md"
    f.write_text(f"value {FAMILIES['stripe']} end\n", encoding="utf-8")
    before = f.read_bytes()
    res = run(str(f), env={"PATH": str(bindir)})
    assert res.returncode == 4
    assert "bun" in res.stderr
    assert f.read_bytes() == before


def test_f_existing_janitor_marker_is_kept(tmp_path: Path) -> None:
    """A [JANITOR-REDACTED:x] marker already in the text survives byte-identical while the secret next to it is hidden."""
    f = tmp_path / "report.md"
    f.write_text(f"keep [JANITOR-REDACTED:x] then {GITHUB} end\n", encoding="utf-8")
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == "keep [JANITOR-REDACTED:x] then [REDACTED TOKEN] end\n"


def test_g_url_with_generic_password(tmp_path: Path) -> None:
    """Both user and password of a URL login are gone and the host stays, whatever shape the password has."""
    user, password = "svc" + "deploy", "Pa55" + "word" + "zz"
    f = tmp_path / "report.md"
    f.write_text(f"connect postgres://{user}:{password}@db.internal/app now\n", encoding="utf-8")
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    out = f.read_text(encoding="utf-8")
    assert user not in out
    assert password not in out
    assert "postgres://[REDACTED]@db.internal/app" in out


def test_h_bunfig_in_cwd_is_not_loaded(tmp_path: Path) -> None:
    """A bunfig.toml preload in the caller's directory never runs: the bridge starts in its own folder."""
    (tmp_path / "bunfig.toml").write_text('preload = ["./evil.ts"]\n', encoding="utf-8")
    (tmp_path / "evil.ts").write_text('await Bun.write(import.meta.dir + "/pwned", "x")\n', encoding="utf-8")
    pwned = tmp_path / "pwned"
    # Control: the same bridge started from this directory does run the preload, so the setup can trigger.
    bun = shutil.which("bun")
    assert bun is not None
    subprocess.run([bun, "run", str(BRIDGE)], input="", capture_output=True, text=True, cwd=tmp_path, check=False, timeout=SUBPROCESS_TIMEOUT_S)
    assert pwned.exists()
    pwned.unlink()
    f = tmp_path / "report.md"
    f.write_text(f"value {FAMILIES['stripe']} end\n", encoding="utf-8")
    res = run(str(f), cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    assert not pwned.exists()


def test_i_large_file_framing(tmp_path: Path) -> None:
    """A file of about 1.2 MB sent as one request still has its last-line token hidden."""
    f = tmp_path / "report.md"
    f.write_text(("lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor\n" * 16000) + f"last {GITHUB}\n", encoding="utf-8")
    assert f.stat().st_size > 1_200_000
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    assert GITHUB not in f.read_text(encoding="utf-8")


def test_j_bridge_rejects_invalid_json() -> None:
    """The bridge answers a non-JSON line with a fixed error that does not quote the input, and exits 2."""
    res = bridge("not json " + "secretvalue123\n")
    assert res.returncode == 2
    assert json.loads(res.stdout) == {"error": "request line is not valid JSON"}
    assert "secretvalue123" not in res.stdout + res.stderr


def test_k_bridge_rejects_missing_text_field() -> None:
    """The bridge answers a request without a string field t with an error and exits 2."""
    res = bridge('{"x": 1}\n')
    assert res.returncode == 2
    assert json.loads(res.stdout) == {"error": "request has no string field t"}


def test_l_bridge_answers_last_line_without_newline() -> None:
    """A final request that ends at end of input without a newline is still answered."""
    res = bridge(json.dumps({"t": "a b"}))
    assert res.returncode == 0
    assert json.loads(res.stdout) == {"t": "a b", "h": {}}


def test_m_bridge_home_op_rewrites_home_paths() -> None:
    """A request with op home rewrites Users, home and Windows paths and the home literals the caller names, and answers t and h with the home-path count."""
    text = "a /Users/bob/x b /srv/acct/me/y c C:\\Users\\bob\\z d /opt/keep"
    res = bridge(json.dumps({"op": "home", "t": text, "homes": ["/srv/acct/me"]}) + "\n")
    assert res.returncode == 0
    assert json.loads(res.stdout) == {"t": "a ~/x b ~/y c %USERPROFILE%\\z d /opt/keep", "h": {"home-path": 3}}


def test_n_bridge_request_without_op_is_unchanged() -> None:
    """A request with no op is still redact(): a home path in the text and a homes field in the request change nothing."""
    res = bridge(json.dumps({"t": "see /Users/bob/x", "homes": ["/Users/bob"]}) + "\n")
    assert res.returncode == 0
    assert json.loads(res.stdout) == {"t": "see /Users/bob/x", "h": {}}


@pytest.mark.parametrize(
    "request_fields",
    [
        {"homes": "/Users/secretvalue123"},
        {"homes": ["/Users/secretvalue123", 5]},
        {"homes": [None]},
        {"homes": {"a": "secretvalue123"}},
        {"homes": None},
        {},
    ],
    ids=["string", "mixed-list", "null-entry", "object", "null", "missing"],
)
def test_o_bridge_rejects_malformed_homes(request_fields: dict[str, object]) -> None:
    """A home op whose homes is not an array of strings gets a fixed error and exit 2, and the message holds none of the input."""
    res = bridge(json.dumps({"op": "home", "t": "x secretvalue123", **request_fields}) + "\n")
    assert res.returncode == 2
    assert json.loads(res.stdout) == {"error": "homes is not an array of strings"}
    assert "secretvalue123" not in res.stdout + res.stderr


def test_p_bridge_rejects_unknown_op() -> None:
    """A request with an op other than home gets a fixed error and exit 2, and the message does not echo the op or the text."""
    res = bridge(json.dumps({"op": "secretvalue123", "t": "secretvalue456"}) + "\n")
    assert res.returncode == 2
    assert json.loads(res.stdout) == {"error": "unknown op"}
    assert "secretvalue" not in res.stdout + res.stderr


def test_r_bridge_email_op_hides_plain_and_git_clone_addresses() -> None:
    """A request with op email hides a plain address and an scp-form git clone address, keeps an address at example.com, and counts two email hits."""
    plain = "jo" + "@" + "corp" + ".net"
    clone_host = "git" + "@" + "git" + "host" + ".io"
    docs = "ann" + "@" + "example" + ".com"
    text = f"mail {plain} clone {clone_host}:acme/tool.git doc {docs} end"
    res = bridge(json.dumps({"op": "email", "t": text}) + "\n")
    assert res.returncode == 0
    assert json.loads(res.stdout) == {
        "t": f"mail [JANITOR-REDACTED:email] clone [JANITOR-REDACTED:email]:acme/tool.git doc {docs} end",
        "h": {"email": 2},
    }


def test_s_bridge_git_clone_address_without_op_is_unchanged() -> None:
    """The same git clone address sent with no op (the secrets pass) comes back unchanged, so the hiding comes from op email only."""
    clone = "git" + "@" + "git" + "host" + ".io" + ":acme/tool.git"
    res = bridge(json.dumps({"t": f"clone {clone} end"}) + "\n")
    assert res.returncode == 0
    assert json.loads(res.stdout) == {"t": f"clone {clone} end", "h": {}}


def test_q_shield_marker_survives_next_to_a_home_path(tmp_path: Path) -> None:
    """A shield marker on the same line as a home path (before, after, or glued behind it) comes out as its own label while the path still becomes ~."""
    f = tmp_path / "report.md"
    f.write_text(f"{GITHUB} /Users/someone/a\n/Users/someone/a {GITHUB}\n/home/other/{GITHUB}\n/Users/x/[REDACTED TOKEN]\n", encoding="utf-8")
    res = run(str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == "[REDACTED TOKEN] ~/a\n~/a [REDACTED TOKEN]\n~/[REDACTED TOKEN]\n~/[REDACTED TOKEN]\n"
