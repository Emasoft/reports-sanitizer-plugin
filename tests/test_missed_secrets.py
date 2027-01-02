"""The forms of issue 13: what was still visible is hidden, and ordinary text next to it stays byte for byte. All values are made up."""

from __future__ import annotations

import importlib.util
import json
import random
import secrets
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "src" / "sanitize_reports.py"
_spec = importlib.util.spec_from_file_location("sanitize_reports", SCRIPT)
assert _spec is not None and _spec.loader is not None
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)

SUBPROCESS_TIMEOUT_S = 300
BS = chr(92)
NL = BS + "n"
TICK = "`"
# Assembled at run time, so no scanner flags this file. FAKE qualifies: 8 or more characters with a letter and a digit.
FAKE = "Zq7" + "Lm4Xw9Kt2"
HIDDEN = "[REDACTED]"
USERS = ["synthuser", "anna.rossi", "nadia"]
HOSTS = ["synthhost"]


class Cleaner:
    """One bun process for the whole module."""

    def __init__(self) -> None:
        bun = shutil.which("bun")
        assert bun is not None
        self.shield = sr.Shield(bun)

    def __call__(self, text: str, *, users: list[str] = USERS, extra: list[str] | None = None, file_terms: bool = False) -> str:
        """The redacted text; a second run on it must change nothing."""
        rules = sr.build_rules(sr.identity_terms(extra or [], users, HOSTS), (), file_terms=file_terms)
        first = sr.sanitize_text(text, rules, self.shield, secrets.token_hex(6), file_terms=file_terms)[0]
        second = sr.sanitize_text(first, rules, self.shield, secrets.token_hex(6), file_terms=file_terms)[0]
        assert second == first, "a second run changed the text"
        return first


@pytest.fixture(scope="module")
def clean() -> Iterator[Cleaner]:
    cleaner = Cleaner()
    yield cleaner
    cleaner.shield.close()


def shape(node: object) -> object:
    """Keys, types and list lengths of a parsed JSON value."""
    if isinstance(node, dict):
        return {key: shape(value) for key, value in node.items()}
    if isinstance(node, list):
        return [shape(value) for value in node]
    return type(node).__name__


@pytest.mark.parametrize(
    "text",
    [
        f'{{"t":"line{NL}password={FAKE}","n":[1,2]}}',
        f'{{"t":"a{BS}tpassword={FAKE}"}}',
        f'{{"t":"a{BS}rpassword={FAKE}"}}',
        f'{{"t":"a{BS}u000apassword={FAKE}"}}',
        f'{{"t":"a{NL}synthuser {FAKE}"}}',
        f'{{"t":"a{NL}@synthuser here"}}',
        f'{{"a":"x{NL}DB_PASS={FAKE}"}}\n{{"b":"y{BS}tsynthhost{NL}done"}}\n',
        json.dumps({"log": f"first\nPASSWORD1={FAKE}\n\tsynthuser logged in", "list": ["\nsynthhost", 2]}, indent=2),
    ],
)
def test_d1_a_word_after_a_json_escape_is_seen(clean: Cleaner, text: str) -> None:
    out = clean(text)
    # A case with = holds FAKE as the value of a credential; the others hold it as ordinary text.
    assert FAKE not in out or "=" not in text
    assert "synthuser" not in out and "synthhost" not in out
    assert not any(chr(code) in out for code in range(0xE000, 0xE010))
    for before, after in zip(text.strip().split("\n"), out.strip().split("\n"), strict=True):
        if before.startswith('{"'):
            assert shape(json.loads(after)) == shape(json.loads(before))
    if text.startswith("{\n"):
        assert shape(json.loads(out)) == shape(json.loads(text))


def test_d1_the_next_line_of_a_json_string_stays(clean: Cleaner) -> None:
    text = f'{{"t":"a{NL}password={FAKE}{NL}next line{NL}pwd={FAKE}{NL}"}}'
    assert clean(text) == f'{{"t":"a{NL}password={HIDDEN}{NL}next line{NL}pwd={HIDDEN}{NL}"}}'


def test_d1_windows_paths_and_double_backslashes(clean: Cleaner) -> None:
    single = f'"C:{BS}Users{BS}nadia{BS}x"'
    assert clean(single) == f'"%USERPROFILE%{BS}x"'
    # A quoted relative path with single backslashes reads as a JSON string with a line break; the name is hidden all the same.
    assert clean(f'open "tools{BS}nadia" now') == f'open "tools{BS}USER" now'
    doubled = f'{{"t":"a{BS}{BS}nb"}}'
    assert sr.add_separators(doubled) == (doubled, "")
    assert clean(doubled) == doubled


def test_d1_the_separator_is_one_the_text_does_not_hold(clean: Cleaner) -> None:
    text = f'{chr(0xE000)} {{"t":"a{NL}synthuser"}}'
    assert clean(text) == f'{chr(0xE000)} {{"t":"a{NL}USER"}}'



# Issue 12, point 3: a record that parses before the run parses after it.
CARD_NUMBER = "4" + "1" * 15


@pytest.mark.parametrize("sign", ["\n", "\t", "\r", "<", "\u00e9", "\u2019", " "], ids=["break", "tab", "return", "less", "letter", "quote", "space"])
@pytest.mark.parametrize("secret", ["dana.rossi@corp-mail.io", CARD_NUMBER])
@pytest.mark.parametrize("deep", [False, True])
def test_a_json_line_stays_json(clean: Cleaner, sign: str, secret: str, deep: bool) -> None:
    line = json.dumps({"t": f"see{sign}{secret} end", "n": 3}).replace("<", "\\u003c")
    line = json.dumps({"row": line}) if deep else line
    out = clean(line + "\n")
    assert shape(json.loads(out)) == shape(json.loads(line))
    assert deep or sign == "\u00e9" or secret not in out


def test_an_address_with_an_escaped_letter_is_hidden_with_the_letter(clean: Cleaner) -> None:
    for name in ("ren\u00e9", "\u00e9", "zo\u00e9.rossi", "\u00e9\u00e9dana"):
        out = clean(json.dumps({"t": f"to {name}@corp-mail.io now"}) + "\n")
        assert "corp-mail" not in out
        assert "[REDACTED EMAIL] now" in json.loads(out)["t"]


def test_a_backslash_before_an_address_outside_json_stays(clean: Cleaner) -> None:
    assert clean("C:\\udana@corp-mail.io x\n") == "C:\\[REDACTED EMAIL] x\n"


def test_a_bare_card_number_in_json_becomes_a_string(clean: Cleaner) -> None:
    number = int(CARD_NUMBER)
    label = "[REDACTED CARD]"
    data = {"id": 7, "card": number, "more": [number, 5], "text": f"a, {number}, b", "last": number}
    want = {"id": 7, "card": label, "more": [label, 5], "text": f"a, {label}, b", "last": label}
    assert clean(json.dumps(data) + "\n") == json.dumps(want) + "\n"
    assert clean(json.dumps(data, indent=2) + "\n") == json.dumps(want, indent=2) + "\n"
    mixed = "A line of prose.\n{}\n{}\n"
    assert clean(mixed.format(json.dumps(data), json.dumps({"card": number}, indent=2))) == mixed.format(json.dumps(want), json.dumps({"card": label}, indent=2))


def test_a_bare_card_number_in_prose_gets_no_quotes(clean: Cleaner) -> None:
    assert clean(f"cards: {CARD_NUMBER}, [{CARD_NUMBER}] and {CARD_NUMBER}\n") == "cards: [REDACTED CARD], [[REDACTED CARD]] and [REDACTED CARD]\n"



def test_a_value_behind_an_html_ampersand_is_hidden_in_the_first_run(clean: Cleaner) -> None:
    """clean() runs twice: before, only the second run joined what stands behind the semicolon."""
    for rest in ("%3D<br>)", "%26`8FXQEWy5@", "**"):
        assert clean(f"cookie={FAKE}&next=&amp;{rest} end\n") == "cookie=[REDACTED] end\n"
    assert clean(f"GET /a?token={FAKE}&amp;page=2 x\n") == "GET /a?token=[REDACTED];page=2 x\n"


@pytest.mark.parametrize("word", ["token", "bearer"])
def test_a_word_cut_by_what_looks_like_an_escape_is_seen(clean: Cleaner, word: str) -> None:
    """In "C:" + backslash + "token" the t is no tab. The text is also valid JSON, so only the pass without separators sees the word."""
    sign = " " if word == "bearer" else "="
    out = clean(f"{QUOTE}see C:{BS}{word}{sign}{FAKE}{QUOTE}\n".replace(BS + QUOTE, QUOTE))
    assert FAKE not in out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"Cookie: theme=dark; sid={FAKE}", f"Cookie: theme=dark; sid={HIDDEN}"),
        # The first pair is left to CRED, which hides it with its name; the new rule judges the pairs after the first semicolon.
        (f"Cookie: sid={FAKE}; theme=dark", f"Cookie: {HIDDEN}; theme=dark"),
        (f"Set-Cookie: sid={FAKE}; Path=/a1234567; Domain=h0st.example.org", f"Set-Cookie: {HIDDEN}; Path=/a1234567; Domain=h0st.example.org"),
        (f"SET-COOKIE: a=1; Max-Age=2592000; SameSite=Lax; id={FAKE}", f"SET-COOKIE: a=1; Max-Age=2592000; SameSite=Lax; id={HIDDEN}"),
        (f'curl -H "Cookie: lang=en; sid={FAKE}" http://h', f'curl -H "Cookie: lang=en; sid={HIDDEN}" http://h'),
        (f'{{"Cookie": "lang=en; sid={FAKE}", "n": 1}}', f'{{"Cookie": "lang=en; sid={HIDDEN}", "n": 1}}'),
        (f'{{"set-cookie": ["lang=en; sid={FAKE}"]}}', f'{{"set-cookie": ["lang=en; sid={HIDDEN}"]}}'),
        (f'{{"a":"{{{BS}"cookie{BS}": {BS}"lang=en; sid={FAKE}{BS}"}}"}}', f'{{"a":"{{{BS}"cookie{BS}": {BS}"lang=en; sid={HIDDEN}{BS}"}}"}}'),
        (f'{{"h":"Cookie: a=1; sid={FAKE}{BS}r{NL}Host: h"}}', f'{{"h":"Cookie: a=1; sid={HIDDEN}{BS}r{NL}Host: h"}}'),
        (f'Cookie: a=1; sid="{FAKE}"; b=2', f'Cookie: a=1; sid="{HIDDEN}"; b=2'),
    ],
)
def test_d2_cookie_pairs(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text) == expected


@pytest.mark.parametrize("text", ["Cookie: consent", "Cookie: theme=darkmode; lang=en-GB", "Set-Cookie: sets a value; see RFC 6265"])
def test_d2_ordinary_cookie_text_stays(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


def test_d2_a_first_value_that_is_no_name_and_value_pair_is_hidden_whole(clean: Cleaner) -> None:
    value = "@_KatWsxDi)}$=D=w57}RSjTyh"
    out = clean(f"{TICK}cookie: {value}{TICK}")
    assert "KatWsx" not in out and "RSjTyh" not in out
    assert clean(f"Cookie: theme=dark; sid={FAKE}") == f"Cookie: theme=dark; sid={HIDDEN}"


@pytest.mark.parametrize("value", ["Abc12345%40host.io99", "Abc12345%2Fhome%2Fbob%2Fx9", f"**{FAKE}**.rest"])
def test_no_new_rule_cuts_a_password_in_two(clean: Cleaner, value: str) -> None:
    out = clean(f"password={value}")
    assert "99" not in out and "x9" not in out and "rest" not in out


def test_a_value_that_is_its_own_name_stays(clean: Cleaner) -> None:
    for text in ("self.hide_cookie2 = hide_cookie2", "self.hide_cookie2 = 'hide_cookie2'", 'DB_PASSWORD1: "DB_PASSWORD1"', 'passwords2 = "passwords2"'):
        assert clean(text) == text
    assert clean(f"self.hide_cookie2 = '{FAKE}'") == f"self.hide_cookie2 = '{HIDDEN}'"
    assert clean("self.hide_cookie2 = 'hide_cookie27x'") == f"self.hide_cookie2 = '{HIDDEN}'"


def test_d3_url_logins(clean: Cleaner) -> None:
    assert clean(f"redis://:{FAKE}@localhost:6379/0") == f"redis://{HIDDEN}@localhost:6379/0"
    assert clean("redis://:pw@cache/0") == f"redis://{HIDDEN}@cache/0"
    assert clean(f"https://{FAKE}{FAKE}@localhost/x") == f"https://{HIDDEN}@localhost/x"
    for text in ("https://user@host/x", "https://averylongusername@host/x", "https://ab12cd34@host/x", "https://host:8080/a@b"):
        assert clean(text) == text


def test_d4_slugs_of_a_known_name(clean: Cleaner) -> None:
    assert clean("-Users-anna-rossi-Code") == "-Users-USER-Code"
    assert clean("/p/-home-Anna-Rossi-x/y") == "/p/-home-USER-x/y"
    assert clean("see anna-rossi-Code") == "see anna-rossi-Code"

@pytest.mark.parametrize(
    "text",
    [
        "PGPASSWORD={}",
        "DB_PASS={}",
        "PASSWORD1={}",
        "api_key12: {}",
        "passwords: {}",
        "secrets={}",
        "passphrase: {}",
        "pass: {}",
        "tool --password {}",
        "Authorization: token {}",
        "Authorization: Basic {}",
        '"Authorization": "Basic {}"',
        "curl -u admin:{} http://h",
        "curl -sSu 'admin:{}' http://h",
        "curl --user admin:{} http://h",
        "docker login -u bob -p {}",
        "docker login --password {} registry.example.org",
    ],
)
def test_d5_names_and_options(clean: Cleaner, text: str) -> None:
    out = clean(text.format(FAKE))
    assert FAKE not in out
    assert HIDDEN in out


@pytest.mark.parametrize(
    "text",
    [
        "tokens: 37,911",
        "input_tokens: 123456789abc",
        "bypass: yes1234567",
        "passed: abc12345x",
        "compass: north12345",
        "pass: 12 tests",
        "passwords: none",
        "version 1.2.3",
        "const password = process.env.DB_PASSWORD",
        "curl -u admin http://h -o file12345",
        "curl --user-agent agent/1.0:abc12345 http://h",
        "docker run -p 8080:80 image1234",
        "mkdir -p dir12345abc",
        "docker login -u bob --password-stdin",
        f"curl http://h{NL}tool -u admin:{FAKE}",
        "user,token_count,pass\nbob,12,yes\n",
    ],
)
def test_d5_ordinary_text_stays(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("**Password:** {}", "**Password:** [REDACTED]"),
        ("**Password**: {}", "**Password**: [REDACTED]"),
        ("password: **{}**", "password: **[REDACTED]**"),
        ("password: " + TICK + "{}" + TICK, "password: " + TICK + "[REDACTED]" + TICK),
        (TICK + "password" + TICK + ": {}", TICK + "password" + TICK + ": [REDACTED]"),
        ("password => {}", "password => [REDACTED]"),
        ("'password' => '{}',", "'password' => '[REDACTED]',"),
        ("password := {}", "password := [REDACTED]"),
        ('password := "{}"', 'password := "[REDACTED]"'),
        ("| password | {} |", "| password | [REDACTED] |"),
        ("| **API_KEY** | " + TICK + "{}" + TICK + " | used by ci |", "| **API_KEY** | " + TICK + "[REDACTED]" + TICK + " | used by ci |"),
        ("password: |\n  {}\nnext: 1", "password: |\n  [REDACTED]\nnext: 1"),
        ("  token: >-\n    {}\n", "  token: >-\n    [REDACTED]\n"),
        ("- secret: >\n    {}", "- secret: >\n    [REDACTED]"),
        ("pwd: |-\r\n  {}\r\n", "pwd: |-\r\n  [REDACTED]\r\n"),
    ],
)
def test_d6_formatting_keeps_every_mark(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text.format(FAKE)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "| password | description |",
        "| password | required | yes |",
        "password => string",
        "**Password:** required",
        TICK + "password" + TICK + ": the account password",
        "password: |\n  see the handbook\n",
        "password: |\nabc12345x is not indented\n",
        "password == expected",
        "if token::Kind {",
    ],
)
def test_d6_ordinary_text_stays(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize("value", ["$ecretPass123", "<Str0ngPassw0rd>", "{" + FAKE, "${HOME}/key4abc123", "<secret123>"])
def test_d7_a_value_that_only_starts_like_a_placeholder_is_hidden(clean: Cleaner, value: str) -> None:
    assert clean(f"password={value}") == f"password={HIDDEN}"
    assert value not in clean(f'password="{value}"')


@pytest.mark.parametrize(
    "text",
    [
        "password=$PASSWORD",
        "password=${DB_PASSWORD1}",
        "token=$(get-token-v2 --quiet)",
        "password={password1}",
        "password: {{secrets.PASSWORD1}}",
        "password: {self.password1}",
        "password: {accounts[0].secret_v2}",
        # The plain form password=$env:NAME is hidden by the shield core itself, so the forms of this tool are tested.
        "pwd => $env:DB_PASSWORD1",
        "| password | $env:DB_PASSWORD1 |",
        "| Password | `<password1>` |",
        "password: <enter v2 password>",
        "password=<yourpassword>",
        "passwords: %PASSWORD1%",
        # Under a name the core does not read, so only the placeholder rule of this tool decides.
        "passwords=$name1234567",
        'passwords="$HOME_PASSWORD_2"',
        "passwords: <mypassword12>",
        "passwords: <your-password-1>",
        "passwords=<password_123>",
    ],
)
def test_d7_placeholders_stay(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password=ab,{}", "password=[REDACTED]"),
        ("password=ab;{}", "password=[REDACTED]"),
        ("password={};extra", "password=[REDACTED]"),
        ("Password={};Server=db1", "Password=[REDACTED];Server=db1"),
        ("password={},2024-01-01,ok", "password=[REDACTED],2024-01-01,ok"),
        ("bob,password={},17,done", "bob,password=[REDACTED],17,done"),
        ("token=abc,password=ab,{}", "token=abc,password=[REDACTED]"),
        ("f(password=ab,{})", "f(password=[REDACTED])"),
    ],
)
def test_d8_a_value_goes_on_after_a_comma_or_semicolon(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text.format(FAKE)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "password=ab, then more1",
        "password=ab,name: bob12345",
        "password=no,retries=3,timeout1=5",
        "secret=x;y",
        "def f(token:str,limit2)",
        "def f(token:str,limit_of_rows2)",
        f"password: ab,{FAKE}",
        f"password => ab,{FAKE}",
        "password=ab,limit2)",
        "token=str,max_len=10",
    ],
)
def test_d8_ordinary_text_stays(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize(
    "value", ["/srv/app2/key", "~/keys/id2abc", "./secret2.txt", "C:/keys/app2.pem", "sha256(token1)", "env[PASSWORD_2]", "SECRET_NAME_V2"]
)
def test_d6_code_in_a_formatted_form_stays(clean: Cleaner, value: str) -> None:
    # password: **value** is not here: the shield core or CRED hid such a value before these forms existed.
    for form in ("**Password:** {}", "| secret | {} |", "pwd => {}", "pwd := {}", "secret: |\n  {}\n", "`password`: {}"):
        text = form.format(value)
        assert clean(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("(**Password:** {})", "(**Password:** [REDACTED])"),
        ("[pwd => {}].", "[pwd => [REDACTED]]."),
        ("f(passwords={})", "f(passwords=[REDACTED])"),
        ("run (DB_PASS={}) now", "run (DB_PASS=[REDACTED]) now"),
        ("(Cookie: a=1; sid={})", "(Cookie: a=1; sid=[REDACTED])"),
        ("pwd => {})", "pwd => [REDACTED]"),
    ],
)
def test_a_bracket_opened_before_the_name_stays(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text.format(FAKE)) == expected



@pytest.mark.parametrize(("opener", "closer"), [("`", "`"), ("**", "**"), ("(", ")"), ("(`", "`)"), ("[", "]"), ("> `", "`")])
@pytest.mark.parametrize("header", ["Cookie", "cookie", "Set-Cookie"])
def test_a_cookie_header_between_marks_keeps_them(clean: Cleaner, opener: str, closer: str, header: str) -> None:
    text = f"Send {opener}{header}: a=1; sid={FAKE}{closer} now\n"
    assert clean(text) == f"Send {opener}{header}: a=1; sid=[REDACTED]{closer} now\n"
    assert clean(json.dumps({"t": text}) + "\n") == json.dumps({"t": f"Send {opener}{header}: a=1; sid=[REDACTED]{closer} now\n"}) + "\n"


def test_marks_inside_a_cookie_header_are_judged_where_they_stand(clean: Cleaner) -> None:
    assert clean(f"(Cookie: a={FAKE}; sid={FAKE}) and (more)\n") == "(Cookie: [REDACTED]; sid=[REDACTED]) and (more)\n"
    assert clean(f"<td>Cookie: a=1; sid={FAKE}</td><td>ok</td>\n") == "<td>Cookie: a=1; sid=[REDACTED]</td><td>ok</td>\n"
    assert clean(f"<b>Cookie: a=1</b>; sid={FAKE}; x=1\n") == "<b>Cookie: a=1</b>; sid=[REDACTED]; x=1\n"
    assert clean(f"Cookie: a=1; sid={FAKE}) now\n") == "Cookie: a=1; sid=[REDACTED] now\n"


def test_a_12_character_token_as_url_user_stays(clean: Cleaner) -> None:
    assert len(FAKE) == 12
    assert clean(f"https://{FAKE}@localhost/x") == f"https://{FAKE}@localhost/x"


def test_the_slug_of_an_unknown_name_stays(clean: Cleaner) -> None:
    assert clean("see -var-anna-bianchi-Code") == "see -var-anna-bianchi-Code"
    assert clean("-Users-bella-verdi-Code") == "-Users-USER-verdi-Code"


def test_d9_names_next_to_an_underscore(clean: Cleaner) -> None:
    assert clean(f"synthuser_{FAKE}_x synthuser_backup my_synthhost_log") == f"USER_{FAKE}_x USER_backup my_HOST_log"
    assert clean("synthusers synthuser2") == "synthusers synthuser2"


@pytest.mark.parametrize("file_terms", [False, True])
def test_d9_labels_are_never_changed_by_a_term(clean: Cleaner, file_terms: bool) -> None:
    text = "[REDACTED TOKEN] [REDACTED EMAIL] [REDACTED SSH KEY] token"
    assert clean(text, users=["token"], file_terms=file_terms) == "[REDACTED TOKEN] [REDACTED EMAIL] [REDACTED SSH KEY] USER"
    assert clean("[REDACTED] redacted", extra=["redacted"], file_terms=file_terms) == "[REDACTED] [REDACTED]"
    # Without a terms file, a term that holds a whole label still matches.
    if not file_terms:
        assert clean("see [REDACTED] acme9 here", extra=["[REDACTED] acme9"]) == "see [REDACTED] here"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("file%2FUsers%2Fother.name%2Fx", "file%2FUsers%2FUSER%2Fx"),
        ("p=%2fhome%2fbob-7&q=1", "p=%2fhome%2fUSER&q=1"),
        ("%2FUsers%2FJane%20Doe%2Fa", "%2FUsers%2FUSER%2Fa"),
        ("mail=dana.reyes%40globex-mail.io&x=1", "mail=[REDACTED EMAIL]&x=1"),
        ("q=mail%3Ddana%2Btag%40globex-mail.io.", "q=mail%3D[REDACTED EMAIL]."),
    ],
)
def test_d10_percent_encoded(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "%2FUsers%2FPublic%2Fx %2FUsers%2FShared%2Fy %2Fhome%2FDefault %2Fhome%2F$USER%2Fz",
        "noreply%40anthropic.com a%40example.com 1+b%40users.noreply.github.com",
        "img/icon%402x.png and registry/%40types%2Fnode and pkg%401.2.3",
    ],
)
def test_d10_ordinary_text_stays(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize("kind", ["sk-ssh-ed25519", "sk-ecdsa-sha2-nistp256"])
def test_d11_fido_ssh_keys(clean: Cleaner, kind: str) -> None:
    key = f"{kind}@openssh.com AAAA" + "GnNrLXNzaC1lZDI1NTE5" + FAKE * 3
    assert clean(f"{key} me") == "[REDACTED SSH KEY] me"


def cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), "--user", "synthuser", "--host", "synthhost", *args], capture_output=True, text=True, check=False, timeout=SUBPROCESS_TIMEOUT_S)


def test_d12_an_extra_term_in_a_file_name_is_hidden_in_the_output(tmp_path: Path) -> None:
    report = tmp_path / "acme9-notes.md"
    report.write_text(f"password={FAKE}\n", encoding="utf-8")
    (tmp_path / "acme9-second.md").hardlink_to(report)
    for args in (("--dry-run",), ("--dry-run", "--json")):
        res = cli("--extra", "acme9", *args, str(tmp_path))
        assert res.returncode == 0, res.stderr
        assert "acme9" not in res.stdout + res.stderr
        assert "[REDACTED]-notes.md" in res.stdout
    plain = cli("--dry-run", "--json", str(tmp_path))
    assert str(report) in [record["path"] for record in json.loads(plain.stdout)["files"]]
    res = cli("--extra", "acme9", str(tmp_path))
    assert res.returncode == 1
    assert "hard link" in res.stderr
    assert "acme9" not in res.stdout + res.stderr


QUOTE = chr(34)


@pytest.mark.parametrize(
    "text",
    [
        "a_" * 16000,
        "a-" * 16000 + "pass",
        "Cookie: " + BS * 100_000,
        "Cookie: " + "a=1;" * 30_000,
        "Cookie: " * 16_000,
        "cookie" + BS * 100_000,
        "password=" + "a," * 60_000,
        "password=a," * 16_000,
        "token" + BS * 100_000,
        "password: |\n" * 16_000,
        "| password " * 16_000,
        "curl " + "-" + "a" * 100_000,
        "curl " + "-u " * 30_000,
        "docker login " + "-p " * 30_000,
        "Authorization: token " * 8_000,
        "password=<" * 16_000,
        "password:**" * 16_000,
        "password: **abcdefg1 " * 8_000,
        "password=$(" * 16_000,
        "%2FUsers%2F" * 12_000,
        "%20" * 40_000 + "a" * 40_000 + "%40" + "a." * 40_000,
        "://" + "a1" * 60_000,
        "-Users-anna-" * 12_000,
        " " * 100_000,
        QUOTE + (BS + QUOTE) * 100_000,
        (QUOTE + "a" + NL) * 30_000,
        "(Cookie: a=1" + f"; b={FAKE})" * 30_000,
        "<td>Cookie: a=1" + f"; b={FAKE}</td>" * 30_000,
        "| pwd | a1b2c3d4" + BS * 160_000 + "x",
        "| pwd | a1b2c3d4" + "*" * 160_000 + "x",
        "token=ab" + ";a" * 80_000,
        "curl " + "'a " * 50_000,
        "curl " + BS + QUOTE + "a " * 50_000,
        "curl " + (BS + QUOTE + "a") * 50_000,
        "%C3%A9" * 30_000,
        "%E3%81%82" * 18_000 + " a%40b.io",
        "%27" * 50_000 + " a%40b.io",
        "curl " + ";a" * 80_000,
        "curl " + "| " * 80_000,
        "passwords=ab;" + "a." * 80_000,
        "passwords=ab;x(" + "a," * 80_000,
        "passwords=user." + "a." * 80_000,
        "a%40b" + ".png" * 40_000,
    ],
)
def test_new_patterns_are_linear(text: str) -> None:
    rules = sr.build_rules((USERS, HOSTS, []), ())
    start = time.process_time()
    separated, _ = sr.add_separators(text)
    sr.hide_bold_values(separated)
    sr.apply_rules(separated, rules.pre)
    sr.apply_rules_outside_markers(separated, rules.post, None)
    assert time.process_time() - start < 5.0


def test_label_refusal_is_linear_with_many_labels() -> None:
    rules = sr.build_rules((["token"], [], []), ())
    text = "[REDACTED TOKEN] token " * 8_000
    start = time.process_time()
    out, _ = sr.apply_rules_outside_markers(text, rules.post, None)
    assert time.process_time() - start < 5.0
    assert out == "[REDACTED TOKEN] USER " * 8_000


# Found by an independent review of the first state of these rules.
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<code>Cookie: a=1; sid={}</code> done", "<code>Cookie: a=1; sid=[REDACTED]</code> done"),
        ("Cookie: a=1; sid={}, b=2", "Cookie: a=1; sid=[REDACTED], b=2"),
        ("***Password:*** {}", "***Password:*** [REDACTED]"),
        ("password: |2\n    {}\n", "password: |2\n    [REDACTED]\n"),
        ("password: | # comment\n  {}\n", "password: | # comment\n  [REDACTED]\n"),
        ("const password={};const user=1", "const password=[REDACTED];const user=1"),
        ("if(x){{token={};return}}", "if(x){{token=[REDACTED];return}}"),
        ("curl -H 'a; b' -u user:{} x", "curl -H 'a; b' -u user:[REDACTED] x"),
        ("| pwd | a*b{} |", "| pwd | [REDACTED] |"),
    ],
)
def test_review_values_hidden_with_the_text_around_them_kept(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text.replace("{{", "{").replace("}}", "}").replace("{}", FAKE)) == expected.replace("{{", "{").replace("}}", "}")


@pytest.mark.parametrize("sign", [";", "|", "&&"])
def test_a_quoted_password_with_a_command_sign_is_hidden_whole(clean: Cleaner, sign: str) -> None:
    """Such a sign ends the command only outside quotes, also where the quotes are escaped in a JSON string."""
    for text, expected in (
        (f'curl -u "user:ab{sign}{FAKE}" x; ls', 'curl -u "user:[REDACTED]" x; ls'),
        (f'docker login -p "ab{sign}{FAKE}" r && ls', 'docker login -p "[REDACTED]" r && ls'),
    ):
        assert clean(text) == expected
        assert clean(json.dumps({"t": text})) == json.dumps({"t": expected})


@pytest.mark.parametrize("name", ["pass", "passwords", "secrets", "passphrase", "PASSWORD1", "password", "token"])
@pytest.mark.parametrize("form", ["user.{}", "config.{}", "e.{}", "user.{}(!", "ab;x{}(", "ab;}}{}", "none,{}", "12,{}", "ab;return{}", "./{}"])
def test_a_secret_shaped_like_code_is_hidden(clean: Cleaner, name: str, form: str) -> None:
    value = form.replace("}}", "}").replace("{}", FAKE)
    assert FAKE not in clean(f"{name}={value} x\n")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("%2FUsers%2Fjos\u00e9%2Fx", "%2FUsers%2FUSER%2Fx"),
        ("%2FUsers%2Fo%27neil%2Fx", "%2FUsers%2FUSER%2Fx"),
        ("d%C3%A9na%40corp-mail.io", "[REDACTED EMAIL]"),
        (f'{{"a": -{CARD_NUMBER}}}', '{"a": "[REDACTED CARD]"}'),
        (f'{{"a": {CARD_NUMBER}.0}}', '{"a": "[REDACTED CARD]"}'),
    ],
)
def test_review_percent_forms_and_card_numbers(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Cookie: a=1; sid=${SESSION_ID_V2}",
        "Cookie: a=1; sid=<session-id-v2>",
        "icon%402x-dark.png",
        "lodash%404.17.21.tgz",
        "pkg%401.0.0-beta.tgz",
        "HEAD%40main.lock",
        "v%40latest.json",
        "token=req.query.t;res2.send(t)",
        "f(password=None,validators2)",
        "self.passwords = self._load2()",
        "secrets = load_secrets_v2()",
        "passwords = args.password2",
        "mypy pass: ./src/mod2.py",
        "token := r.Header.Get2",
        "| token | https://a.io/v2/t |",
        "| secret | `secrets.TOKEN_V2` |",
        "docker login r && mkdir -p build/v2.1/out",
        "curl x | grep -u pattern:abc12345",
        "redis://:${REDIS_PASSWORD}@h",
    ],
)
def test_review_code_names_of_files_and_placeholders_stay(clean: Cleaner, text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize("term", ["synthuser_li", "synthuser_x9", "jo_synthuser", "synthhost_db"])
def test_review_an_extra_term_around_an_account_name_leaves_nothing(term: str) -> None:
    bun = shutil.which("bun")
    assert bun is not None
    shield = sr.Shield(bun)
    try:
        rules = sr.add_leftovers(sr.build_rules((["synthuser"], ["synthhost"], [term]), ()), [term], shield, "abcdefabcdef")
        assert sr.sanitize_text(f"owner {term} here", rules, shield, "abcdefabcdef")[0] == "owner [REDACTED] here"
    finally:
        shield.close()


def test_review_a_provider_key_behind_a_backslash_is_hidden(clean: Cleaner) -> None:
    key = "rk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    assert key[8:] not in clean(f"{QUOTE}C:{BS}{key}{QUOTE}")


def test_review_a_text_that_holds_every_private_character_does_not_crash() -> None:
    text = "".join(map(chr, range(0xE000, 0xF900))) + f'{{"a": "x{NL}y"}}'
    assert sr.add_separators(text) == (text, "")


# Found by a second review: the rules that keep code readable let these through.
@pytest.mark.parametrize(
    "text",
    [
        "passwords=123,{}",
        "secrets=true,{}",
        "DB_PASS=decode_pw({})",
        "passwords: os.getenv({})",
        "passwords: config.keys[{}]",
        "**Password:** user.{}",
        "| password | e.{} |",
        "docker login -u me -p e.{}",
        "docker login -u me -p ../{}",
        "curl -u admin:~/{} http://h",
        "passwords=~/{}",
        "passwords=ab;new({})",
        "passwords=ab;var.Q({})x",
        "passwords=ab;return!{}",
        'curl -H "User-Agent: a (X11; Linux)' + BS + 't" -u admin:{} https://h.example',
        'curl -d "name=a' + BS * 2 + 'b;c" -u admin:{} http://h',
        'curl -w "%{{http_code}};%{{time_total}}' + NL + '" -u admin:{} h',
        "| curl | -u admin:{} |",
        "curl needs auth; use -u admin:{}",
        "docker login -u me -p Ab|{}",
    ],
)
def test_review_two_a_secret_beside_code_is_hidden(clean: Cleaner, text: str) -> None:
    line = text.replace("{{", "{").replace("}}", "}").replace("{}", FAKE)
    assert FAKE not in clean(line)
    assert FAKE not in clean(json.dumps({"t": line}))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("%7B%22cwd%22%3A%22%2FUsers%2Fdana%22%2C%22n%22%3A1%7D", "%7B%22cwd%22%3A%22%2FUsers%2FUSER%22%2C%22n%22%3A1%7D"),
        ("%2FUsers%2Fdana%3A%2Fusr%2Fbin", "%2FUsers%2FUSER%3A%2Fusr%2Fbin"),
        ("**%2FUsers%2Fdana**: done", "**%2FUsers%2FUSER**: done"),
        ("%2FUsers%2Fdana=1", "%2FUsers%2FUSER=1"),
        ("%2FUsers%2FShared%22%7D", "%2FUsers%2FShared%22%7D"),
        ("%2Fvar%2Fhome%2Fdana%2Fx", "%2Fvar%2Fhome%2FUSER%2Fx"),
        ("vscode-remote://ssh-remote%2Bbox%2Fhome%2Fdana%2Fp", "vscode-remote://ssh-remote%2Bbox%2Fhome%2FUSER%2Fp"),
        ('{"t": "a' + NL + '%2Fhome%2Fdana' + NL + 'z"}', '{"t": "a' + NL + '%2Fhome%2FUSER' + NL + 'z"}'),
        ("avatar/dana%40corp-mail.io.png", "avatar/[REDACTED EMAIL]"),
        ("dana%40corp-mail.io.tar.gz", "[REDACTED EMAIL]"),
        ("dana%40corp.map", "[REDACTED EMAIL]"),
    ],
)
def test_review_two_encoded_homes_and_addresses(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text) == expected


def test_review_two_a_short_rest_of_a_term_hides_no_name_of_a_program() -> None:
    bun = shutil.which("bun")
    assert bun is not None
    shield = sr.Shield(bun)
    try:
        rules = sr.add_leftovers(sr.build_rules((["synthuser"], ["synthhost"], ["synthuser_1"]), ()), ["synthuser_1"], shield, "abcdefabcdef")
        assert sr.sanitize_text("USER_10 $USER_1", rules, shield, "abcdefabcdef")[0] == "USER_10 $USER_1"
    finally:
        shield.close()


# One or more texts that each rule with a place list matches. {} is the made-up value.
PLACED = {
    "BEARER": ["Bearer {}", "BEARER\t{}"],
    "SSH": ["ssh-dss AAAA{}", "sk-ssh-ed25519@openssh.com AAAA{}", "ecdsa-sha2-nistp256 AAAA{}"],
    "CRED": ["password={}", "MY_DB-Token : {}", "'api-key': '{}'", '"x_private_key": "{}"', BS + '"cookie' + BS + '": ' + BS + '"{}' + BS + '"', "a-b_c-session_key=abc{}"],
    "CRED_ESCAPED": ["password=" + BS + '"{}' + BS * 2 + "u00e4" + BS + '"', BS + '"my_token' + BS + '": ' + BS + '"{}' + BS * 2 + "nab" + BS + '"'],
    "JOINED": ["pass=ab,{}", "my_secret: {};{}"],
    "ASSIGNED": ["passphrase=>{}", "**Passwords:** {}", "pwd2 := `{}`"],
    "COOKIE_HEADER": ["Cookie: a=1; b={}", "Set-Cookie: s={}; Path=/", '"set-cookie": "a={}"'],
    "TABLE_ROW": ["| password | {} |", "| `DB_PASS` | `{}` |", "|a|token|{}|"],
    "YAML_BLOCK": ["  password: |" + chr(10) + "    {}", "- my_token: >-" + chr(10) + "   {}"],
    "AUTHORIZATION": ["Authorization: token {}", "authorization=Basic {}"],
    "CURL_LINE": ["curl -u a:{} h", "x | curl -d 'a b' h"],
    "DOCKER_LINE": ["docker login -p {} r", "docker  login"],
    "PERCENT_HOME": ["%2FUsers%2Fdana", "%2fhome%2fdana%20x"],
    "PERCENT_MAIL": ["dana%40corp.io", "mail%3Ddana.b%2Bc%40corp.io", "%C3%A4b%40corp.io"],
    "BOLD_VALUE": ["password: **{}**", "my_token=**{}**."],
}


def test_the_place_lists_miss_no_match() -> None:
    """The rules are tried only where one of their words stands. Against the plain sub() of each rule on 4,000 made-up texts."""
    rules = {name: (getattr(sr, name), sr.PLACES.get(getattr(sr, name), lambda searched: searched.names)) for name in PLACED}
    assert {rx for rx, _ in rules.values()} == {*sr.PLACES, sr.BOLD_VALUE}
    # Pieces that put a match in the middle of a name, a quote, an escape, an encoded text or beside a letter that ignore-case matching folds.
    glue = ["", "", " ", chr(10), chr(10) + "  ", "_", "-", "x", "9", '"', "'", BS, BS + '"', BS * 2 + '"', "|", "| ", "**", "%", "%2F", "%40", ":", "=", ",", ";", "&", "set-", "sk-", "DB_", "\u00e9", "\u017f", "\u0130", "\ue000"]
    shapes = [[shape.replace("{}", FAKE) for shape in texts] for texts in PLACED.values()]
    rng = random.Random(22)  # nosec B311 - test data, never a secret
    hits = dict.fromkeys(rules, 0)
    for _ in range(4000):
        ends = [rng.choice((chr(10), "", rng.choice(glue) + rng.choice(glue))) for _ in range(rng.randint(2, 5))]
        text = "".join(end + rng.choice(rng.choice(shapes)) for end in ends) + rng.choice(glue)
        searched = sr.Searched(text)
        for name, (rx, places) in rules.items():
            plain = rx.sub(lambda m: f"<{m.span()}{m.groups()}>", text)
            assert sr.sub_at(rx, lambda m: f"<{m.span()}{m.groups()}>", searched, places) == plain, (name, text)
            hits[name] += plain != text
    # Without this line a rule that never matches here would pass unseen.
    assert min(hits.values()) >= 100, hits


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A sign inside a quoted argument starts no command, and ;id= is no command either.
        ('curl -H "Cookie: a=1; id=abc" -u admin:{} h', 'curl -H "Cookie: a=1; id=abc" -u admin:[REDACTED] h'),
        ("curl -d 'cmd=ls | grep foo' -u admin:{} h", "curl -d 'cmd=ls | grep foo' -u admin:[REDACTED] h"),
        ('curl -d "a=1&&id=5" -u admin:{} h', 'curl -d "a=1&&id=5" -u admin:[REDACTED] h'),
        ("curl -d a=1&&id=5 -u admin:{} h", "curl -d a=1&&id=5 -u admin:[REDACTED] h"),
        ('curl -A "m; ssh" --user me:{}', 'curl -A "m; ssh" --user me:[REDACTED]'),
        ('curl -u "admin:{};date" h; date', 'curl -u "admin:[REDACTED]" h; date'),
        ('docker login -u me -p "{}|sort" r.io | sort', 'docker login -u me -p "[REDACTED]" r.io | sort'),
        # The next command keeps its own text, also behind a quote that never closes, and the command after it is read again.
        ("curl it's x | grep -u a:abc12345", "curl it's x | grep -u a:abc12345"),
        ("docker login r && mkdir -p build/v12345678; docker login -p {}", "docker login r && mkdir -p build/v12345678; docker login -p [REDACTED]"),
        ("`curl -u me:{}; date`", "`curl -u me:[REDACTED]; date`"),
    ],
)
def test_review_three_a_command_ends_only_outside_quotes(clean: Cleaner, text: str, expected: str) -> None:
    line = text.replace("{}", FAKE)
    assert clean(line) == expected
    assert json.loads(clean(json.dumps({"t": line}))) == {"t": expected}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('password={};console.log("x")', 'password=[REDACTED];console.log("x")'),
        ("password={};print('done')", "password=[REDACTED];print('done')"),
        ("token={};later(()=>next(),x)", "token=[REDACTED];later(()=>next(),x)"),
        # The quotes stand around the password here, and a value with digits in the brackets is no code.
        ('x="password=Abc12;Xyz(","b"', 'x="password=[REDACTED]","b"'),
        ("password=Zq7L;new({})", "password=[REDACTED]"),
        ("icon%40dark.min.js", "icon%40dark.min.js"),
        ("logo%40large.9f8e7d.png", "logo%40large.9f8e7d.png"),
        ("app%40latest.js.map", "app%40latest.js.map"),
        ("dana%40host.corp.min.js", "[REDACTED EMAIL]"),
        ("dana%40corp.min", "[REDACTED EMAIL]"),
        ("%2FUsers%2Fdana%2Erossi%2Fx", "%2FUsers%2FUSER%2Fx"),
        ("%2Fhome%2Fdana%40corp%2Fx", "%2Fhome%2FUSER%2Fx"),
        ("%2Fhome%2F%24USER%2Fx", "%2Fhome%2F%24USER%2Fx"),
    ],
)
def test_review_three_code_file_names_and_encoded_names(clean: Cleaner, text: str, expected: str) -> None:
    assert clean(text.replace("{}", FAKE)) == expected


def test_review_three_an_extra_term_with_the_account_name_is_hidden_whole(clean: Cleaner) -> None:
    text = "synthuser_x.log synthuser_xy my_synthuser synthuser"
    for file_terms in (False, True):
        assert clean(text, extra=["synthuser_x", "my_synthuser"], file_terms=file_terms) == "[REDACTED].log USER_xy [REDACTED] USER"


@pytest.mark.parametrize("text", ["curl 'a | sort b " * 9_000, "curl " + "".join(BS * n + '"a ' for n in range(500, 0, -1)), "x%40b" + ".js" * 50_000])
def test_review_three_long_lines_are_read_once(text: str) -> None:
    rules = sr.build_rules((["synthuser"], ["synthhost"], []), ()).pre
    start = time.process_time()
    sr.apply_rules(text, rules)
    assert time.process_time() - start < 5.0


@pytest.mark.parametrize("line", ["+@app.post('/login')", "-@app.post('/login')", "+-@app.get", "@app.get", "- item", "--- a/x.py"])
def test_decorators_of_a_diff_stay_in_a_json_string(clean: Cleaner, line: str) -> None:
    """Issue #23 in a transcript: the letter of the escape before the line is no part of an address."""
    text = json.dumps({"patch": f"@@ -1 +1 @@\n{line}\n\t{line}\nann@corp.io"})
    assert json.loads(clean(text)) == {"patch": f"@@ -1 +1 @@\n{line}\n\t{line}\n[REDACTED EMAIL]"}
