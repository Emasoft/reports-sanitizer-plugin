"""Tests of the opt-in --group redaction group (ssh-login), of the always-on card rule and Windows home rewrite, and of the retired pii group: real bun, real subprocess runs, no mocks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

# WHY a timeout on every child process: pytest has no timeout configured here, so a child that hangs would hang the
# whole suite (and the pre-push gate) forever. 300 s is far above any single call's normal run time. Each test module
# keeps its own copy because the tests are standalone modules with no shared helper module.
SUBPROCESS_TIMEOUT_S = 300

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"
ALL_GROUPS = ["--group", "ssh-login", "--group", "uuid"]


def luhn_valid(digits: str) -> bool:
    """The test's own Luhn check (independent of the tool's)."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def make_number(prefix: str, length: int) -> str:
    """A Luhn-valid digit string with this prefix and length, built at run time (never a real card)."""
    body = (prefix + "2468135790" * 3)[: length - 1]
    for check in "0123456789":
        if luhn_valid(body + check):
            return body + check
    raise AssertionError("no check digit found")


def break_luhn(number: str) -> str:
    """The same number with the last digit changed so the Luhn check fails."""
    last = (int(number[-1]) + 1) % 10
    out = number[:-1] + str(last)
    assert not luhn_valid(out)
    return out


def groups_of(number: str, sizes: tuple[int, ...], sep: str) -> str:
    parts, pos = [], 0
    for s in sizes:
        parts.append(number[pos : pos + s])
        pos += s
    assert pos == len(number)
    return sep.join(parts)


USER = "zelda" + "." + "quill"  # a user name no real account here carries
HOST = "dev" + "box"
VISA16 = make_number("4", 16)
VISA13 = make_number("4", 13)
MC_2SERIES = make_number("2500", 16)
AMEX15 = make_number("37", 15)
DISCOVER19 = make_number("6011", 19)
JCB16 = make_number("3530", 16)
DINERS14 = make_number("36", 14)
CARDS = [
    VISA16,
    groups_of(VISA16, (4, 4, 4, 4), " "),
    groups_of(AMEX15, (4, 6, 5), "-"),
    VISA13,
    MC_2SERIES,
    DISCOVER19,
    JCB16,
    DINERS14,
]
CARD_TEXT = "".join(f"card {c} end\n" for c in CARDS)
WIN_TEXT = (
    f"open C:\\Users\\{USER}\\Documents\\x.txt now\n"
    f"open d:/users/{USER}/work/y.txt now\n"
    f'json "C:\\\\Users\\\\{USER}\\\\z.txt" end\n'
)
WIN_WANT = "open %USERPROFILE%\\Documents\\x.txt now\nopen %USERPROFILE%/work/y.txt now\njson \"%USERPROFILE%\\\\z.txt\" end\n"
SSH_TEXT = (
    f"ssh {USER}@{HOST}\n"
    f"ssh -i key.pem -p 22 {USER}@{HOST} uptime\n"
    f"scp -P 22 file.txt {USER}@{HOST}:/tmp/\n"
    f"rsync -av a/ {USER}@{HOST}:b/\n"
    f"mosh {USER}@{HOST}\n"
    f"sftp {USER}@{HOST}\n"
    f"clone ssh://{USER}@{HOST}:2222/repo\n"
)
SSH_WANT = SSH_TEXT.replace(f"{USER}@", "[REDACTED]@")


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


def test_a_every_card_form_is_hidden(tmp_path: Path) -> None:
    """With no --group the card rule hides plain, space-grouped and dash-grouped card numbers of every known issuer and length."""
    out = sanitize(tmp_path, CARD_TEXT)
    assert out == "card [REDACTED CARD] end\n" * len(CARDS)
    for c in CARDS:
        assert c not in out


def test_b_windows_home_is_always_hidden_as_userprofile(tmp_path: Path) -> None:
    """With no --group a Windows home path (backslash, forward slash, JSON-escaped, any drive, any case) has its prefix replaced by %USERPROFILE%."""
    assert sanitize(tmp_path, WIN_TEXT) == WIN_WANT


def test_c_ssh_login_hides_the_user_part(tmp_path: Path) -> None:
    """The ssh-login group hides the user of user@host after ssh, scp, sftp, rsync, mosh (options between) and in ssh:// URLs."""
    assert sanitize(tmp_path, SSH_TEXT, "--group", "ssh-login") == SSH_WANT


def test_d_every_group_is_off_by_default(tmp_path: Path) -> None:
    """Without --group a scan finds the card and Windows home hits (both always on) but no ssh-user hit in text full of card, Windows home and ssh login forms; --group ssh-login adds it."""
    f = tmp_path / "report.md"
    f.write_text(CARD_TEXT + f"open C:\\Users\\{USER}\\x.txt\n" + SSH_TEXT, encoding="utf-8")
    before = f.read_bytes()
    res = run("--scan", "--json", str(f))
    assert res.returncode == 3, res.stdout + res.stderr
    assert json.loads(res.stdout)["files"][0]["kinds"] == {"card": len(CARDS), "path": 1}
    assert f.read_bytes() == before
    # Control: the same file does produce the ssh-user finding once the group is on.
    res = run("--scan", "--json", *ALL_GROUPS, str(f))
    assert res.returncode == 3, res.stdout + res.stderr
    assert set(json.loads(res.stdout)["files"][0]["kinds"]) == {"card", "path", "ssh-user"}


def test_e_look_alikes_stay_visible(tmp_path: Path) -> None:
    """Luhn-failing runs, a Luhn-passing 13-digit timestamp without issuer prefix, dates, versions, longer digit runs, ssh git@ and backslash system profiles stay."""
    timestamp13 = make_number("17", 13)  # Luhn-valid on purpose: only the issuer prefix check keeps it visible
    assert luhn_valid(timestamp13)
    lines = [
        f"bad luhn {break_luhn(VISA16)}",
        f"bad luhn spaced {groups_of(break_luhn(VISA16), (4, 4, 4, 4), ' ')}",
        f"epoch ms {timestamp13}",
        f"wrong length for the issuer {make_number('4', 14)}",
        "iso 2026-11-16 02:47:46 and 2026-11-16T01:24:54+0100",
        "compact 20261116_014451 and 20261116 014451",
        "version 10.20.30 build 1.2.3-rc4",
        f"longer run {VISA16}1234567",
        f"word run abc{VISA16}",
        f"underscore {VISA16}_x",
        # A grouped number followed by two more groups is a longer grouped number, which the shared core rule leaves alone (one more group of 4, an expiry, would not stop it).
        f"grouped but longer {groups_of(VISA16, (4, 4, 4, 4), ' ')} 1234 5678",
        f"ssh git@{HOST} and scp x.txt git@{HOST}:y.txt",
        "system profile C:\\Users\\Public\\Documents and C:\\Users\\Default\\x and C:\\Users\\All Users\\y",
    ]
    f = tmp_path / "report.md"
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = f.read_bytes()
    res = run("--scan", *ALL_GROUPS, str(f))
    assert res.returncode == 0, res.stdout + res.stderr
    assert f.read_bytes() == before


def test_f_a_second_run_is_a_fixed_point(tmp_path: Path) -> None:
    """After a write run with all groups, a second write run changes nothing and a scan finds nothing."""
    f = tmp_path / "report.md"
    f.write_text(CARD_TEXT + WIN_TEXT + SSH_TEXT + f"mail ssh {USER}@{HOST}.example.net\n", encoding="utf-8")
    assert run(*ALL_GROUPS, str(f)).returncode == 0
    first = f.read_bytes()
    assert run(*ALL_GROUPS, str(f)).returncode == 0
    assert f.read_bytes() == first
    assert run("--scan", *ALL_GROUPS, str(f)).returncode == 0


def test_g_later_rules_do_not_rewrite_the_new_markers(tmp_path: Path) -> None:
    """The email and credential rules leave [REDACTED]@host.tld and [REDACTED CARD] alone, so each hit counts once under its own kind."""
    f = tmp_path / "report.md"
    f.write_text(f"ssh {USER}@{HOST}.example.net\ncard {VISA16}\n", encoding="utf-8")
    res = run("--json", *ALL_GROUPS, str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == "ssh [REDACTED]@devbox.example.net\ncard [REDACTED CARD]\n"
    assert json.loads(res.stdout)["files"][0]["kinds"] == {"card": 1, "ssh-user": 1}


@pytest.mark.parametrize("mode", [[], ["--dry-run"], ["--scan"]], ids=["write", "dry-run", "scan"])
def test_h_json_kinds_include_the_new_kinds(tmp_path: Path, mode: list[str]) -> None:
    """--group works with every mode and with --json, whose kinds name card, path and ssh-user; only write mode changes the file."""
    f = tmp_path / "report.md"
    f.write_text(f"card {VISA16}\nopen C:\\Users\\{USER}\\x\nssh {USER}@{HOST}\n", encoding="utf-8")
    before = f.read_bytes()
    res = run(*mode, "--json", *ALL_GROUPS, str(f))
    assert res.returncode == (3 if mode == ["--scan"] else 0), res.stderr
    doc = json.loads(res.stdout)
    assert doc["files"][0]["kinds"] == {"card": 1, "path": 1, "ssh-user": 1}
    assert doc["summary"]["replacements"] == 3
    assert (f.read_bytes() != before) == (mode == [])
    for value in (VISA16, USER):
        assert value not in res.stdout


def test_i_unknown_group_is_bad_usage(tmp_path: Path) -> None:
    """A group name that does not exist is bad usage: exit 2 and nothing on stdout."""
    f = tmp_path / "report.md"
    f.write_text("x\n", encoding="utf-8")
    res = run("--group", "nope", str(f))
    assert res.returncode == 2
    assert res.stdout == ""


def test_l_windows_home_group_no_longer_exists(tmp_path: Path) -> None:
    """The retired windows-home group is bad usage now (argparse choices): exit 2 and nothing on stdout, because Windows homes are always rewritten."""
    f = tmp_path / "report.md"
    f.write_text("x\n", encoding="utf-8")
    res = run("--group", "windows-home", str(f))
    assert res.returncode == 2
    assert res.stdout == ""


def test_j_ssh_login_leaves_git_email_to_the_default_rule_and_a_system_profile_stays(tmp_path: Path) -> None:
    """git@github.com is changed only by the always-on email rule (the ssh-login group adds no ssh-user hit), and c:/Users/Default/x stays whole: Default is a system profile, not a person."""
    f = tmp_path / "report.md"
    f.write_text("clone git@github.com:acme/repo.git\nc:/Users/Default/x\n", encoding="utf-8")
    res = run("--scan", "--json", "--group", "ssh-login", str(f))
    assert res.returncode == 3, res.stderr
    assert json.loads(res.stdout)["files"][0]["kinds"] == {"email": 1}


def test_k_windows_home_takes_inner_spaces_only_before_a_separator(tmp_path: Path) -> None:
    """A Windows user name with a single inner space is hidden whole when a separator follows; a system profile stays; with no separator only the first word goes."""
    full = "John" + " " + "Smith"
    profile = "Default" + " " + "User"
    text = f"C:\\Users\\{full}\\x\nC:\\Users\\{profile}\\x\nC:\\Users\\bob is here\n"
    want = "%USERPROFILE%\\x\nC:\\Users\\" + profile + "\\x\n%USERPROFILE% is here\n"
    assert sanitize(tmp_path, text) == want


IDENTITY = ["--user", USER, "--host", HOST]


def test_m_a_second_run_over_sanitized_text_has_no_card_hit(tmp_path: Path) -> None:
    """After a write run every card form is hidden (one card hit each); a second run over that text reports no card hit and changes nothing."""
    f = tmp_path / "report.md"
    f.write_text(CARD_TEXT, encoding="utf-8")
    first = run("--json", *IDENTITY, str(f))
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout)["files"][0]["kinds"] == {"card": len(CARDS)}
    sanitized = f.read_bytes()
    second = run("--scan", "--json", *IDENTITY, str(f))
    assert second.returncode == 0, second.stdout + second.stderr
    assert json.loads(second.stdout)["files"] == []
    assert f.read_bytes() == sanitized


def test_n_a_19_digit_number_needs_a_card_word_before_it(tmp_path: Path) -> None:
    """A Luhn-valid 19-digit run with an issuer prefix stays visible with no card word on its line, and is hidden once "card " stands before it."""
    assert luhn_valid(DISCOVER19) and len(DISCOVER19) == 19
    bare = f"ref {DISCOVER19} end\n"
    f = tmp_path / "report.md"
    f.write_text(bare, encoding="utf-8")
    res = run("--scan", *IDENTITY, str(f))
    assert res.returncode == 0, res.stdout + res.stderr
    assert f.read_text(encoding="utf-8") == bare
    assert sanitize(tmp_path, f"card {DISCOVER19} end\n", *IDENTITY) == "card [REDACTED CARD] end\n"


def test_o_with_no_group_every_card_is_hidden(tmp_path: Path) -> None:
    """With no --group, and with only the ssh-login group, every card form in the file (a card word before each) is hidden: the card rule needs no flag."""
    for flags in ([], ["--group", "ssh-login"]):
        assert sanitize(tmp_path, CARD_TEXT, *IDENTITY, *flags) == "card [REDACTED CARD] end\n" * len(CARDS)


def test_p_existing_markers_never_give_a_card_hit(tmp_path: Path) -> None:
    """Markers already in a report (their sentinels carry a random hex nonce and a counter of up to three digits) are left alone by the card rule: no card hit, file unchanged."""
    markers = ["[REDACTED CARD]", "[REDACTED]", "[JANITOR-REDACTED:stripe-key]"]
    text = "".join(f"card {markers[i % 3]} {i}\n" for i in range(120))
    f = tmp_path / "report.md"
    f.write_text(text, encoding="utf-8")
    for _ in range(5):  # the nonce is new on every run
        res = run("--scan", *IDENTITY, str(f))
        assert res.returncode == 0, res.stdout + res.stderr
    assert f.read_text(encoding="utf-8") == text


def test_q_a_grouped_card_followed_by_an_expiry_group_is_hidden_alone(tmp_path: Path) -> None:
    """By design of the shared core rule one more group of 4 after a grouped card (an expiry written without a slash) does not stop the card being hidden; the extra group stays."""
    spaced = groups_of(VISA16, (4, 4, 4, 4), " ")
    assert sanitize(tmp_path, f"card {spaced} 1234 end\n", *IDENTITY) == "card [REDACTED CARD] 1234 end\n"


def test_r_group_pii_is_retired(tmp_path: Path) -> None:
    """The retired pii group is bad usage now (argparse choices): exit 2, nothing on stdout and the file untouched, because card numbers are always hidden."""
    f = tmp_path / "report.md"
    f.write_text(CARD_TEXT, encoding="utf-8")
    before = f.read_bytes()
    res = run("--group", "pii", str(f))
    assert res.returncode == 2
    assert res.stdout == ""
    assert f.read_bytes() == before


# WHY the UUIDs are joined at run time: the test source then holds no literal id, which trufflehog read as an npm token (issue #1).
UUID_LOWER = "-".join(("3f2a9c1e", "7b4d", "4e8a", "9c3b", "5d6e7f8a9b0c"))
UUID_UPPER = "-".join(("00AB12CD", "EF34", "1A2B", "8C3D", "4E5F6A7B8C9D"))
UUID_TEXT = f"elided id={UUID_LOWER}:0\nsession {UUID_UPPER} ended\ntranscript agent-{UUID_LOWER}.jsonl\n"
UUID_WANT = "elided id=[REDACTED UUID]:0\nsession [REDACTED UUID] ended\ntranscript agent-[REDACTED UUID].jsonl\n"


def test_s_uuid_group_hides_uuids(tmp_path: Path) -> None:
    """The uuid group hides 8-4-4-4-12 hex ids of either case after = or - and before : or ., each counted once under kind uuid."""
    f = tmp_path / "report.md"
    f.write_text(UUID_TEXT, encoding="utf-8")
    res = run("--json", *IDENTITY, "--group", "uuid", str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == UUID_WANT
    assert json.loads(res.stdout)["files"][0]["kinds"] == {"uuid": 3}
    assert UUID_LOWER not in res.stdout and UUID_UPPER not in res.stdout


def test_t_uuid_group_is_off_by_default_and_a_second_run_is_a_fixed_point(tmp_path: Path) -> None:
    """Without --group uuid a scan finds nothing in text full of UUIDs; after a write run with the group a second run changes nothing and a scan finds nothing."""
    f = tmp_path / "report.md"
    f.write_text(UUID_TEXT, encoding="utf-8")
    res = run("--scan", *IDENTITY, str(f))
    assert res.returncode == 0, res.stdout + res.stderr
    assert f.read_text(encoding="utf-8") == UUID_TEXT
    assert run(*IDENTITY, "--group", "uuid", str(f)).returncode == 0
    first = f.read_bytes()
    assert first.decode("utf-8") == UUID_WANT
    assert run(*IDENTITY, "--group", "uuid", str(f)).returncode == 0
    assert f.read_bytes() == first
    assert run("--scan", *IDENTITY, "--group", "uuid", str(f)).returncode == 0


def test_u_uuid_group_leaves_look_alikes_and_the_shield_marker(tmp_path: Path) -> None:
    """A UUID touched by a letter or digit, wrong group lengths, a non-hex digit, and the secret-shield marker (its ID is a UUID that restore parses) stay byte for byte."""
    marker = f"[REDACTED-BY-SECRET-SHIELD. Type: stripe-key. ID: {UUID_LOWER}]"
    lines = [
        f"longer run a{UUID_LOWER} and {UUID_LOWER}0",
        "short group " + "-".join(("3f2a9c1", "7b4d", "4e8a", "9c3b", "5d6e7f8a9b0c")),
        "not hex " + "-".join(("3f2a9c1g", "7b4d", "4e8a", "9c3b", "5d6e7f8a9b0c")),
        f"marker {marker} end",
    ]
    text = "\n".join(lines) + "\n"
    f = tmp_path / "report.md"
    f.write_text(text, encoding="utf-8")
    res = run(*IDENTITY, "--group", "uuid", str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == text


GITHUB_TOKEN = "ghp_" + "Ab1" * 12  # the shape of a token, plainly not a real one


def test_v_uuid_group_leaves_parked_shield_markers_and_extra_terms(tmp_path: Path) -> None:
    """With --group uuid a shield token next to a UUID still gets its own label (the parked marker is not read as a UUID), and an --extra term inside the UUID does not split it."""
    f = tmp_path / "report.md"
    f.write_text(f"token {GITHUB_TOKEN} id {UUID_LOWER} end\n", encoding="utf-8")
    res = run("--json", *IDENTITY, "--extra", UUID_LOWER[:8], "--group", "uuid", str(f))
    assert res.returncode == 0, res.stderr
    assert f.read_text(encoding="utf-8") == "token [REDACTED TOKEN] id [REDACTED UUID] end\n"
    kinds = json.loads(res.stdout)["files"][0]["kinds"]
    assert sorted(kinds.items()) == [("token", 1), ("uuid", 1)]


def test_w_uuid_group_in_stdin_mode_and_a_longer_dashed_chain(tmp_path: Path) -> None:
    """--stdin applies the uuid group too; a UUID followed by a dash and more hex loses its first 36 characters and the tail stays, by design (a dash does not join a longer run)."""
    e = dict(os.environ)
    e.pop("CLAUDE_PROJECT_DIR", None)
    e.pop("SANITIZE_REPORTS_EXTRA", None)
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--stdin", *IDENTITY, "--group", "uuid"],
        input=f"id {UUID_UPPER} and {UUID_LOWER}-ab12\n",
        capture_output=True,
        text=True,
        env=e,
        check=False,
        timeout=SUBPROCESS_TIMEOUT_S,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout == "id [REDACTED UUID] and [REDACTED UUID]-ab12\n"
