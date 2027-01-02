"""Text next to a mentioned private-key header or next to a credential must survive; every real key or credential stays hidden."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from base64 import b64encode
from collections.abc import Callable, Iterator
from hashlib import sha512
from pathlib import Path
from urllib.parse import quote

import pytest

SUBPROCESS_TIMEOUT_S = 300
SCRIPT = Path(__file__).resolve().parent.parent / "src" / "sanitize_reports.py"
_spec = importlib.util.spec_from_file_location("sanitize_reports", SCRIPT)
assert _spec is not None and _spec.loader is not None
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)

# WHY built at run time: a literal key header or credential in this file would trip the secret scanners that gate a commit.
DASHES = "-" * 5
LABEL = "[REDACTED PRIVATE KEY]"
NL = chr(92) + "n"
VALUE = "Ab3" * 4
KINDS = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"]

Clean = Callable[[str], str]


def begin(kind: str = "PRIVATE KEY") -> str:
    return f"{DASHES}BEGIN {kind}{DASHES}"


def end(kind: str = "PRIVATE KEY") -> str:
    return f"{DASHES}END {kind}{DASHES}"


def body(lines: int = 3, seed: int = 7) -> list[str]:
    """Base64 lines of 64 characters and a short last one, as a PEM writer prints them; hash values, so they look random and never change."""
    text = "".join(b64encode(sha512(f"{seed} {i}".encode()).digest()).decode().rstrip("=") for i in range(lines + 1))
    return [text[64 * i : 64 * (i + 1)] for i in range(lines)] + [text[-18:] + "=="]


@pytest.fixture(scope="module")
def clean() -> Iterator[Clean]:
    """The whole pipeline in this process, with one shield process for all tests; every call also checks that a second run changes nothing."""
    bun = shutil.which("bun")
    assert bun is not None
    shield = sr.Shield(bun)
    rules = sr.build_rules((["synthuserzz"], ["synthhostzz"], []), ())

    def run(text: str) -> str:
        once, _ = sr.sanitize_text(text, rules, shield, "abcdefabcdef")
        again, _ = sr.sanitize_text(once, rules, shield, "abcdefabcdef")
        assert again == once
        return once

    yield run
    shield.close()


@pytest.mark.parametrize(
    "mention",
    [
        "The file starts with {h} and has no end.",
        "The file starts with `{h}`.",
        "{h}",
        "| {h} | the first line |",
        "PRIVATE = re.compile(r\"{h}.*?\")",
        "private_key: \"{h}\"",
        "private_key={h}",
    ],
)
@pytest.mark.parametrize("kind", KINDS)
def test_text_after_a_mentioned_header_survives(clean: Clean, mention: str, kind: str) -> None:
    text = mention.format(h=begin(kind)) + "\n" + "".join(f"Line {i} of the report, kept as written.\n" for i in range(100))
    assert clean(text) == text


def test_text_between_a_mentioned_header_and_footer_survives(clean: Clean) -> None:
    text = f"It starts with `{begin()}`.\n" + "".join(f"Line {i} of the report, kept as written.\n" for i in range(50)) + f"It ends with `{end()}`.\n"
    assert clean(text) == text
    one_line = f"Everything from {begin()} to {end()} is hidden; {begin()} and {end()} are fixed.\n"
    assert clean(one_line) == one_line


def test_jsonl_records_between_mentions_survive(clean: Clean) -> None:
    messages = [begin(), *["hello", "start", "a longer message", "done"] * 5, end()]
    text = "".join(json.dumps({"id": i, "sha": f"{i:040x}", "msg": m}) + "\n" for i, m in enumerate(messages))
    assert clean(text) == text


def test_a_footer_alone_is_ordinary_text(clean: Clean) -> None:
    text = f"before\n{end()}\nafter\n"
    assert clean(text) == text


@pytest.mark.parametrize("gap", ["\n", "\n\n"], ids=["next-line", "one-empty-line"])
def test_truncated_key_is_hidden_and_prose_after_it_kept(clean: Clean, gap: str) -> None:
    lines = body()[:2]
    text = f"before\n{begin()}\n" + gap.join(lines) + "\nThe key above was cut, the rest is prose.\nMore prose.\n"
    assert clean(text) == f"before\n{LABEL}\nThe key above was cut, the rest is prose.\nMore prose.\n"


def test_two_empty_lines_end_a_truncated_key(clean: Clean) -> None:
    text = f"{begin()}\n{body()[0]}\n\n\nSummary\nThe end.\n"
    assert clean(text) == f"{LABEL}\n\n\nSummary\nThe end.\n"


def test_sixteen_characters_make_a_truncated_key(clean: Clean) -> None:
    run = body()[0][:16]
    assert clean(f"{begin()}\n{run}\nThe end.\n") == f"{LABEL}\nThe end.\n"
    short = f"{begin()}\n{run[:15]}\nThe end.\n"
    assert clean(short) == short


def test_a_key_on_the_line_of_its_info_is_hidden(clean: Clean) -> None:
    for run in ("aBCdEfGH" * 3, "Ab3d" * 5):
        assert clean(f"{begin()} Comment: made by hand  {run}\nThe end.\n") == f"{LABEL}\nThe end.\n"
    text = f"{begin()} Comment: see someVeryLongName\nThe end.\n"
    assert clean(text) == text


def test_a_long_line_without_a_digit_after_a_foreign_line_is_key_text(clean: Clean) -> None:
    text = f"{begin()}\nRetry (1).\n{'aBCdEfGH' * 6}\nThe end.\n"
    assert clean(text) == f"{begin()}\nRetry (1).\n{LABEL}\nThe end.\n"
    name = f"{begin()}\nRetry (1).\n{'someVeryLongName' * 3}\nThe end.\n"
    assert clean(name) == name


def test_one_line_without_a_digit_in_a_json_string_is_a_truncated_key(clean: Clean) -> None:
    text = json.dumps({"key": f"{begin()}\n{'aBcDe' * 4}", "id": 5})
    assert clean(text) == json.dumps({"key": LABEL, "id": 5})


def test_truncated_key_in_a_json_string_leaves_the_record_closed(clean: Clean) -> None:
    text = json.dumps({"key": "\n".join([begin(), *body()])}) + "\n" + json.dumps({"id": 2}) + "\n"
    assert clean(text) == json.dumps({"key": LABEL}) + "\n" + json.dumps({"id": 2}) + "\n"


def wrappers() -> dict[str, Callable[[list[str]], str]]:
    def each(form: str) -> Callable[[list[str]], str]:
        return lambda lines: "\n".join(form.format(n=i, l=line) for i, line in enumerate(lines, 9))

    return {
        "plain": each("{l}"),
        "indented": each(" " * 24 + "{l}"),
        "quoted": each("> {l}"),
        "numbered": each("{n:>4}: {l}"),
        "numbered-tab": each("{n:>6}\t{l}"),
        "piped": each("{n} | {l}"),
        "diff": each("+{l}"),
        "strings": each("    \"{l}\","),
        "joined-strings": each("  \"{l}" + NL + "\" +"),
        "php-strings": each("  . \"{l}\" . \"x\""),
        "breaks": each("{l}<br>"),
        "comment": each("// {l}"),
        "log": each("2026-12-25 10:00:{n:02} INFO worker: {l}"),
        "grep": each("deploy/some-key.pem:{n}:{l}"),
        "json-lines": lambda lines: "\n".join(json.dumps({"line": i, "text": line, "ts": 98 + i}) for i, line in enumerate(lines)),
        "one-line": " ".join,
        "glued": "".join,
        "json": lambda lines: json.dumps({"private_key": "\n".join(lines) + "\n", "id": 5}),
        "json-crlf": lambda lines: json.dumps({"k": "\r\n".join(lines)}),
        "json-slashes": lambda lines: json.dumps({"k": "\n".join(lines)}).replace("/", chr(92) + "/").replace("+", chr(92) + "u002B"),
        "json-in-json": lambda lines: json.dumps({"row": json.dumps({"k": "\n".join(lines)})}),
        "json-list": json.dumps,
        "heredoc": lambda lines: "cat > key.pem <<'EOF'\n" + "\n".join(lines) + "\nEOF",
        "double-spaced": "\n\n".join,
        "crlf": "\r\n".join,
    }


@pytest.mark.parametrize("name", list(wrappers()))
@pytest.mark.parametrize("kind", KINDS)
def test_whole_key_is_hidden_in_every_form(clean: Clean, name: str, kind: str) -> None:
    """Numbered, quoted, JSON and other listings: the block becomes one label and the text around it stays as it is today."""
    head = ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0A1B", ""] if kind.startswith("RSA") else ["Version: GnuPG v2", ""] if kind.startswith("PGP") else []
    text = "before\n" + wrappers()[name]([begin(kind), *head, *body(), end(kind)]) + "\nafter\n"
    start = text.index(begin(kind))
    stop = text.index(end(kind)) + len(end(kind))
    assert clean(text) == text[:start] + LABEL + text[stop:]


@pytest.mark.parametrize("name", list(wrappers()))
def test_truncated_key_is_hidden_in_every_form(clean: Clean, name: str) -> None:
    lines = body(5)
    out = clean(wrappers()[name]([begin(), *lines]) + "\nThe rest is prose, and it stays.\n")
    for line in lines:
        assert line[:12] not in out.replace(chr(92) + "/", "/").replace(chr(92) + "u002B", "+")
    assert out.endswith("\nThe rest is prose, and it stays.\n")


def test_key_lines_after_a_foreign_line_stay_hidden(clean: Clean) -> None:
    """A log line printed into the middle of a key does not show the rest of the key."""
    lines = body(4)
    text = "\n".join([begin(), lines[0], "INFO: retry (1).", *lines[1:], end(), "after"])
    assert clean(text) == f"{LABEL}\nINFO: retry (1).\n{LABEL}\n{end()}\nafter"
    late = "\n".join([begin(), "Retry (1).", *lines])
    assert clean(late) == f"{begin()}\nRetry (1).\n{LABEL}"
    record = json.dumps({"key": "\n".join([begin(), lines[0], "Retry (1).", *lines[1:]]), "id": 5})
    assert clean(record) == json.dumps({"key": f"{LABEL}\nRetry (1).\n{LABEL}", "id": 5})


def test_key_lines_within_100_lines_of_a_hidden_key_are_hidden(clean: Clean) -> None:
    """A cut key can go on after foreign lines; the foreign lines stay. Further away the same run is ordinary text."""
    first, second = body()[0], body(1, seed=8)[0][:16]
    near = "".join(f"Log line {i} of the report.\n" for i in range(99))
    assert clean(f"{begin()}\n{first}\n{near}{second}\nThe end.\n") == f"{LABEL}\n{near}{LABEL}\nThe end.\n"
    far = f"{near}One more line.\n{second}\nThe end.\n"
    assert clean(f"{begin()}\n{first}\n{far}") == f"{LABEL}\n{far}"


@pytest.mark.parametrize("last", ["Q", "Ab", "word", "Ab3d5f7", "abcdefgh", "Ab3=", "+==", "+=", "++"])
def test_a_single_run_right_after_a_key_line_is_its_end(clean: Clean, last: str) -> None:
    assert clean(f"> {begin()}\n> {body()[0]}\n> {last}\n> The end.\n") == f"> {LABEL}\n> The end.\n"
    after_foreign = f"{begin()}\n{body()[0]}\nRetry (1).\n{body()[1]}\n{last}\nThe end.\n"
    assert clean(after_foreign) == f"{LABEL}\nRetry (1).\n{LABEL}\nThe end.\n"


@pytest.mark.parametrize("last", ["word", "Ab=", "abc=", "+==", "+="])
def test_the_last_run_of_a_string_or_a_tag_is_hidden(clean: Clean, last: str) -> None:
    key = "\n".join([begin(), body()[0], last])
    inner = json.dumps({"k": key, "id": 5})
    assert clean(inner) == json.dumps({"k": LABEL, "id": 5})
    assert clean(json.dumps({"row": inner})) == json.dumps({"row": json.dumps({"k": LABEL, "id": 5})})
    assert clean(f"<pre>{key}</pre> and more\n") == f"<pre>{LABEL}</pre> and more\n"


def test_words_right_after_a_truncated_key_survive(clean: Clean) -> None:
    for prose in ("don't panic, it was cut.", "It's cut.", "retrying...", "pwd=\"\" is empty here."):
        assert clean(f"{begin()}\n{body()[0]}\n{prose}\n") == f"{LABEL}\n{prose}\n"


def test_padded_end_of_a_key_after_a_foreign_line_is_hidden(clean: Clean) -> None:
    assert clean(f"{begin()}\n{body()[0]}\nRetry (1).\nAbc=\nThe end.\n") == f"{LABEL}\nRetry (1).\n{LABEL}\nThe end.\n"
    inner = json.dumps({"k": f"{begin()}\n{body()[0]}\nRetry (1).\nAbc=", "id": 5})
    want = json.dumps({"k": f"{LABEL}\nRetry (1).\n{LABEL}", "id": 5})
    assert clean(inner) == want
    assert clean(json.dumps({"row": inner})) == json.dumps({"row": want})
    text = f"{begin()}\n{body()[0]}\nRetry (1).\npwd=\"\" is empty here.\n"
    assert clean(text) == f"{LABEL}\nRetry (1).\npwd=\"\" is empty here.\n"


def test_a_certificate_after_a_mentioned_header_survives(clean: Clean) -> None:
    text = f"Not a `{begin()}` line.\n{DASHES}BEGIN CERTIFICATE{DASHES}\n" + "\n".join(body()) + f"\n{DASHES}END CERTIFICATE{DASHES}\n"
    assert clean(text) == text


def test_an_assignment_right_after_a_truncated_key_is_judged_on_its_own(clean: Clean) -> None:
    assert clean(f"{begin()}\n{body()[0]}\npassword=\"{VALUE}\"\n") == f"{LABEL}\npassword=\"[REDACTED]\"\n"


def test_elided_key_line_is_hidden_up_to_the_dots(clean: Clean) -> None:
    assert clean(f"{begin()}\n{'Ab3d' * 6}...\nThe end.\n") == f"{LABEL}...\nThe end.\n"


def test_url_encoded_copy_of_a_hidden_key_is_hidden(clean: Clean) -> None:
    block = "\n".join([begin(), *body(), end()])
    assert clean(f"{block}\ncurl -d key={quote(block, safe='')} x\n") == f"{LABEL}\ncurl -d key={LABEL} x\n"


def test_second_run_of_the_command_changes_nothing(tmp_path: Path) -> None:
    f = tmp_path / "report.md"
    f.write_text(f"Mention `{begin()}` here.\n{begin()}\n{body()[0]}\nprose stays.\nGET /a?token={VALUE}&page=2\n", encoding="utf-8")
    want = f"Mention `{begin()}` here.\n{LABEL}\nprose stays.\nGET /a?token=[REDACTED]&page=2\n"
    for _ in range(2):
        res = subprocess.run([sys.executable, str(SCRIPT), "--user", "synthuser", "--host", "synthhost", str(f)], capture_output=True, text=True, env=dict(os.environ), check=False, timeout=SUBPROCESS_TIMEOUT_S)
        assert res.returncode == 0, res.stderr
        assert f.read_text(encoding="utf-8") == want


def test_url_parameters_after_a_credential_survive(clean: Clean) -> None:
    text = f"GET https://h.example/a?access_token={VALUE}&token_type=bearer&page=2&sort=asc#top\n"
    assert clean(text) == "GET https://h.example/a?access_token=[REDACTED]&token_type=bearer&page=2&sort=asc#top\n"
    assert clean(f"GET /a?page=2&api_key={VALUE}&sort=asc\n") == "GET /a?page=2&api_key=[REDACTED]&sort=asc\n"


def test_credentials_among_the_kept_parameters_stay_hidden(clean: Clean) -> None:
    """Before, the first value swallowed them; a short one or one inside another address has no match of its own."""
    word = "hunter"
    nested = quote(f"http://h/?pwd={word}", safe="")
    out = clean(f"GET /a?token={VALUE}&password={word}&page=2&next={nested}&n=1{NL}password={word}\n")
    assert out == "GET /a?token=[REDACTED]&password=[REDACTED]&page=2&next=[REDACTED]&n=[REDACTED]\n"


@pytest.mark.parametrize(
    "name", ["PGPASSWORD", "SSHPASS", "REDISCLI_AUTH", "auth", "jwt", "sessionid", "sid", "otp", "GH_PAT", "user.pass", "passcode", "csrf", "code", "x"]
)
def test_a_second_credential_in_a_url_is_hidden_whatever_its_name(clean: Clean, name: str) -> None:
    """No other rule looks behind a &, so a value that reads as a credential goes, and one with a login name goes also when it is short."""
    second = "hunter2" * 2
    assert clean(f"GET /a?token={VALUE}&{name}={second}&page=2\n") == f"GET /a?token=[REDACTED]&{name}=[REDACTED]&page=2\n"
    if name not in ("code", "x"):
        assert clean(f"GET /a?token={VALUE}&{name}=4711&page=2\n") == f"GET /a?token=[REDACTED]&{name}=[REDACTED]&page=2\n"



@pytest.mark.parametrize("name", ["password", "pwd", "token", "api_key", "auth", "jwt", "sid", "login", "email", "client_secret", "PGPASSWORD"])
@pytest.mark.parametrize("form", ["{}", "user[{}]", "{}[]", "a[b][{}]", "new_{}", "{}_new", "{}-confirm", "db.{}"])
def test_a_login_name_is_seen_in_every_form(clean: Clean, name: str, form: str) -> None:
    """The value is a word: only the name tells that it is a credential."""
    param = form.format(name)
    out = clean(f"GET /a?token={VALUE}&{param}=correct-horse&page=2\n")
    assert "correct-horse" not in out and out.endswith("&page=2\n")
    assert clean(f"[password={VALUE}](https://h.example/a?{param}=correct-horse) x\n") == "[password=[REDACTED]]([REDACTED]) x\n"


def test_a_name_in_camel_case_is_seen(clean: Clean) -> None:
    for name in ("newPassword", "authNew", "userToken", "sessionId", "session_id", "user_id", "user_name", "userName", "user[name]", "login_hint", "password_hint", "secret_name", "key_file", "accesstoken", "clientsecret", "loginname", "authtoken", "userpin", "mypass", "apikey", "keyvalue", "pw", "usr", "uid", "otpvalue", "name", "code", "state", "keyword", "password_length", "filter[user]", "from", "to", "client", "source"):
        assert clean(f"GET /a?token={VALUE}&{name}=correct-horse&page=2\n") == f"GET /a?token=[REDACTED]&{name}=[REDACTED]&page=2\n"
    for name in ("token_type", "tokenType", "page", "sortOrder", "filter[lang]", "utm_source"):
        assert clean(f"GET /a?token={VALUE}&{name}=bearer&page=2\n") == f"GET /a?token=[REDACTED]&{name}=bearer&page=2\n"


def test_an_encoded_address_or_home_folder_behind_a_credential_is_hidden(clean: Clean) -> None:
    """The rules that hide these later read plain text only."""
    for person in ("dana@corp-mail.io", "/Users/dana/notes", "/home/dana"):
        encoded = quote(person, safe="")
        assert clean(f"GET /a?token={VALUE}&next={encoded}&page=2\n") == "GET /a?token=[REDACTED]&next=[REDACTED]&page=2\n"
        assert clean(f"[password={VALUE}](https://h.example/a?next={encoded}) x\n") == "[password=[REDACTED]]([REDACTED]) x\n"


def test_harmless_parameters_after_a_credential_stay(clean: Clean) -> None:
    rest = "page=2&sort=asc&heading=north&spin=left&status=200&lang=en-US&q=hello+world&date=2026-12-27"
    assert clean(f"GET /a?token={VALUE}&{rest} HTTP/1.1\n") == f"GET /a?token=[REDACTED]&{rest} HTTP/1.1\n"



def test_a_piece_of_a_password_with_an_equals_sign_is_hidden(clean: Clean) -> None:
    """Random letters are no words, so &swV=ab-j can be a part of the password."""
    for piece in ("swV=ab-j", "iAhaL=x", "wkrFQ=page"):
        assert clean(f"GET /a?token={VALUE}&page=2&{piece}&sort=asc x\n") == "GET /a?token=[REDACTED]&page=2&[REDACTED]&sort=asc x\n"
        assert clean(f"GET /a?token={VALUE}&{piece} x\n") == "GET /a?token=[REDACTED] x\n"
    for kept in ("pageSize=x", "sortOrder=x", "Sort-Date=x", "PAGE=x", "redirect_uri=x", "filter[page_size]=x", "sort.by=x"):
        assert clean(f"GET /a?token={VALUE}&{kept}&sort=asc x\n") == f"GET /a?token=[REDACTED]&{kept}&sort=asc x\n"


def test_a_credential_in_the_place_of_a_parameter_name_is_hidden(clean: Clean) -> None:
    second = "hunter2" * 2
    assert second not in clean(f"GET /a?token={VALUE}&{second}user=1&page=2 x\n")
    assert clean(f"GET /a?token={VALUE}&utm_source=x&page=2 x\n") == "GET /a?token=[REDACTED]&utm_source=x&page=2 x\n"


def test_a_second_credential_with_signs_leaves_no_piece(clean: Clean) -> None:
    """Every sign that parts a URL can stand in a password, and each piece between them looks harmless alone."""
    for second in ("Ab3d/Ef5g/Hi7j", "Ab3d&Ef5g=Hi7j", "abc%4B-abc", "Ab3d#Ef5g?Hi7j"):
        for text in (f"[password={VALUE}](https://h.example/a#{second}) x\n", f"[password={VALUE}](/a?q={second}) x\n", f"GET /a?token={VALUE}&q={second} x\n"):
            out = clean(text)
            assert not any(piece in out for piece in ("Ab3d", "Ef5g", "%4B-")), out


def test_encoded_words_stay_behind_a_credential(clean: Clean) -> None:
    assert clean(f"GET /a?token={VALUE}&q=hello%20world%21&page=2 x\n") == "GET /a?token=[REDACTED]&q=hello%20world%21&page=2 x\n"


@pytest.mark.parametrize(
    "kept",
    [
        "](https://h.example/a?PGPASSWORD={v})",
        "](https://h.example/a?page=2&jwt={v})",
        "](https://h.example/a?page=2%26jwt%3D{v})",
        "](https://h.example/{v}/x)",
        "](https://h.example/a#jwt={v})",
        "](./{v})",
    ],
)
def test_no_second_credential_stays_in_a_kept_link(clean: Clean, kept: str) -> None:
    second = "hunter2" * 2
    out = clean(f"[password={VALUE}{kept.format(v=second)} more\n")
    assert second not in out
    assert out.startswith("[password=[REDACTED]](") and out.endswith(") more\n")


def test_a_login_in_a_link_behind_a_credential_is_hidden(clean: Clean) -> None:
    second = "hunter2" * 2
    login = ":".join(["u", second])
    assert second not in clean(f"[password={VALUE}](https://{login}@h.example/a) more\n")



@pytest.mark.parametrize("name", ["pwd", "jwt", "login", "PGPASSWORD"])
@pytest.mark.parametrize("rounds", [1, 2, 3])
def test_an_encoded_login_without_a_digit_is_hidden(clean: Clean, name: str, rounds: int) -> None:
    nested = f"http://h/?{name}=hunter"
    for _ in range(rounds):
        nested = quote(nested, safe="")
    for address in (f"https://h.example/a?next={nested}", f"/a/{nested}", f"#{nested}"):
        assert clean(f"[password={VALUE}]({address}) more\n") == "[password=[REDACTED]]([REDACTED]) more\n"
    assert clean(f"GET /a?token={VALUE}&next={nested}&page=2 x\n") == "GET /a?token=[REDACTED]&next=[REDACTED]&page=2 x\n"
    assert clean(f"<td>password={VALUE}</td><td>{nested}</td> x\n") == "<td>password=[REDACTED]</td> x\n"



# Not here: a semicolon, since it ends every unquoted value in this tool.
@pytest.mark.parametrize("sign", ["#", "&", "?", "/"])
def test_a_second_credential_that_starts_with_a_sign_is_hidden_in_a_link(clean: Clean, sign: str) -> None:
    text = f"[password={VALUE}](https://h.example/a?PASSWORD={sign}zByNensuGF&page=2) more\n"
    assert clean(text) == "[password=[REDACTED]]([REDACTED]) more\n"


def test_an_ordinary_link_behind_a_credential_stays(clean: Clean) -> None:
    for address in ("https://web01.example.com:8443/docs/help.html?page=2&sort=asc#top", "./docs/setup.md", "#install", "/wiki/Main_Page"):
        assert clean(f"[password={VALUE}]({address}) more\n") == f"[password=[REDACTED]]({address}) more\n"



def test_a_second_credential_in_parts_of_letters_and_digits_leaves_no_digits(clean: Clean) -> None:
    """A password can be cut at any sign, so digits stay only as a short number or a date under a name."""
    for second in ("summer/2024", "2024/summer", "summer#471193", "471193"):
        for address in (f"https://h.example/{second}", f"./docs/{second}", f"https://h.example/a?code={second}"):
            assert clean(f"[password={VALUE}]({address}) more\n") == "[password=[REDACTED]]([REDACTED]) more\n"
        assert clean(f"GET /a?token={VALUE}&code={second}&page=2 x\n") == "GET /a?token=[REDACTED]&code=[REDACTED]&page=2 x\n"
        assert clean(f"<td>password={VALUE}</td><td>{second}</td> x\n") == "<td>password=[REDACTED]</td> x\n"


def test_a_short_number_or_a_date_behind_a_credential_stays(clean: Clean) -> None:
    """Three digits: four can be a PIN."""
    for kept in ("page=2", "limit=100", "zoom=1.5", "date=2026-12-27", "page=2#top"):
        assert clean(f"(GET /a?token={VALUE}&{kept}) x\n") == f"(GET /a?token=[REDACTED]&{kept}) x\n"
    for hidden in ("year=2024", "port=8080", "page=2#4711", "page=2.4711", "date=2026-12-275", "page=2!summer"):
        name = hidden.partition("=")[0]
        assert clean(f"GET /a?token={VALUE}&{hidden} x\n") == f"GET /a?token=[REDACTED]&{name}=[REDACTED] x\n"


def test_digits_around_a_label_in_a_parameter_are_hidden(clean: Clean) -> None:
    assert clean(f"GET /a?token={VALUE}&code=[REDACTED]471193&page=2 x\n") == "GET /a?token=[REDACTED]&code=[REDACTED]&page=2 x\n"


def test_no_second_credential_stays_behind_a_closing_tag(clean: Clean) -> None:
    second = "hunter2" * 2
    assert clean(f"<td>password={VALUE}</td><td>{second}</td> x\n") == "<td>password=[REDACTED]</td> x\n"
    assert clean(f"<td>password={VALUE}</td><td>ok</td> x\n") == "<td>password=[REDACTED]</td><td>ok</td> x\n"


def test_an_encoded_copy_of_a_cut_key_is_hidden_far_from_it(clean: Clean) -> None:
    far = "A line of prose.\n" * 150
    for key in ("\n".join([begin(), *body()]), f"{begin()}\n{body()[0][:16]}"):
        assert clean(f"{key}\n\n\n{far}curl -d key={quote(key, safe=str())} x\n") == f"{LABEL}\n\n\n{far}curl -d key={LABEL} x\n"



def test_the_longest_encoded_copy_is_hidden(clean: Clean) -> None:
    """A cut key can be the start of a whole one, and other keys share its first characters."""
    lines = body(4)
    short, whole, other = ("\n".join([begin(), *part]) for part in (lines[:1], [*lines, end()], body(2, seed=9)))
    copies = "".join(f"curl -d key={quote(key, safe=str())} x\n" for key in (whole, short, other))
    # WHY the prose: right behind a cut key the copies would count as its next lines.
    far = "A line of prose.\n" * 150
    assert clean(f"{short}\n\n\n{whole}\n\n\n{other}\n\n\n{far}{copies}") == f"{LABEL}\n\n\n" * 3 + far + f"curl -d key={LABEL} x\n" * 3


def test_many_encoded_copies_of_different_keys_are_linear() -> None:
    def step(size: int) -> None:
        # Short keys and many of them: 4,000 at the larger size, where trying each copy on each block shows.
        keys = [f"{begin(KINDS[3])}\n{b64encode(sha512(str(seed).encode()).digest()).decode()[:20]}\n{end(KINDS[3])}\n" for seed in range(size // 20)]
        sr.guard_keys("".join(keys) + "".join(f"key={quote(key, safe=str())}\n" for key in keys), "abcdefabcdef")

    assert_linear(step)


@pytest.mark.parametrize("param", ["dbPassword=hunter", "password:hunter", "pwd=[REDACTED]hunter", "next=" + quote(quote("http://h/?pwd=hunter", safe=""), safe="")])
def test_kept_parameters_do_not_show_a_named_value(clean: Clean, param: str) -> None:
    out = clean(f"GET /a?token={VALUE}&{param}&page=2\n")
    assert "hunter" not in out
    assert out.startswith("GET /a?token=[REDACTED]&") and out.endswith("&page=2\n")


def test_only_a_clear_parameter_is_kept(clean: Clean) -> None:
    """A piece behind a & that is not name=value can be a part of the password."""
    assert clean(f"GET /a?password={VALUE}&uz9SSk2M&page=2&9x=1&sort=asc\n") == "GET /a?password=[REDACTED]&page=2&[REDACTED]&sort=asc\n"


def test_a_command_in_ticks_with_a_flag_keeps_its_end(clean: Clean) -> None:
    assert clean(f"Run `mysql --password {VALUE}` now\n") == "Run `mysql --password [REDACTED]` now\n"


@pytest.mark.parametrize("key", ["password", "cookie"])
@pytest.mark.parametrize("address", ["https://example.com/help", "http://h/a?page=2", "#top", "/docs/a.md", "./a.md"])
def test_link_around_a_credential_survives(clean: Clean, key: str, address: str) -> None:
    for before, after in (("", ""), ("see the ", "."), ("**", "**")):
        end = "**" if before == "**" else after
        assert clean(f"Go {before}[{key}={VALUE}]({address}){end} now\n") == f"Go {before}[{key}=[REDACTED]]({address}){end} now\n"
    assert clean(f"[the {key}={VALUE}]({address})\n") == f"[the {key}=[REDACTED]]({address})\n"


@pytest.mark.parametrize("key", ["password", "cookie"])
def test_what_is_no_link_is_hidden_with_the_value(clean: Clean, key: str) -> None:
    for text in (f"Go {key}={VALUE}](https://h/uz9SSk2M) now\n", f"Go [{key}={VALUE}](uz9SSk2M) now\n", f"Go [\n{key}={VALUE}](#uz9SSk2M) now\n", f"Go [{key}={VALUE}](#uz9SSk2M now\n"):
        assert "uz9" not in clean(text)


@pytest.mark.parametrize("key", ["password", "cookie"])
def test_credential_in_the_address_of_a_link_is_hidden(clean: Clean, key: str) -> None:
    text = f"[{key}={VALUE}](https://h/a?token={VALUE}&pwd=hunter&page=2)\n"
    # The whole address goes: judged piece by piece, a password with signs in it kept some of its pieces.
    assert clean(text) == f"[{key}=[REDACTED]]([REDACTED])\n"


def test_piece_of_a_password_in_the_address_of_a_link_is_hidden(clean: Clean) -> None:
    text = f"[cookie={VALUE}](https://h/a?pwd=$NW9&uz9SSk2M&page=2)\n"
    assert clean(text) == "[cookie=[REDACTED]]([REDACTED])\n"


@pytest.mark.parametrize("key", ["password", "cookie"])
def test_closing_tag_of_an_open_element_survives(clean: Clean, key: str) -> None:
    assert clean(f"<td>{key}={VALUE}</td>\n") == f"<td>{key}=[REDACTED]</td>\n"
    assert clean(f"<tr><td class=\"x\">the ({key}={VALUE})</td><td>ok</td></tr>\n") == f"<tr><td class=\"x\">the ({key}=[REDACTED])</td><td>ok</td></tr>\n"


@pytest.mark.parametrize("key", ["password", "cookie"])
def test_tag_that_was_not_opened_is_hidden_with_the_value(clean: Clean, key: str) -> None:
    for text in (f"Go {key}={VALUE}</td> now\n", f"<td>\n{key}={VALUE}</td> now\n", f"<b>{key}={VALUE}</td> now\n"):
        assert "td" not in clean(text).replace("<td>\n", "")
    assert "uz9" not in clean(f"<td>{key}={VALUE}</td>uz9SSk2M now\n")
    assert VALUE not in clean(f"<td>{key}={VALUE}</td><td>{key}={VALUE}</td>\n")


@pytest.mark.parametrize("key", ["password", "--password", "export password"])
def test_rest_behind_the_marker_of_the_core_keeps_the_closer(clean: Clean, key: str) -> None:
    assert clean(f"Run ({key}={VALUE}|x(y)) now\n") == f"Run ({key}=[REDACTED]) now\n"


def test_label_of_a_kept_parameter_stays(clean: Clean) -> None:
    text = f"GET /a?cookie={VALUE}&token=[REDACTED TOKEN]&page=2\n"
    assert clean(text) == "GET /a?cookie=[REDACTED]&token=[REDACTED TOKEN]&page=2\n"


def test_url_value_too_short_on_its_own_is_hidden_with_the_rest(clean: Clean) -> None:
    assert clean(f"GET /a?token=Ab3&page={VALUE}\n") == "GET /a?token=[REDACTED]\n"


# WHY two keys: the core judges a password itself and ends its value at most brackets; it does not read the name cookie, so there only the rule of this tool decides.
@pytest.mark.parametrize(("opener", "closer"), [("(", ")"), ("[", "]"), ("{", "}"), ("`", "`"), ("**", "**"), ("(`", "`)")])
@pytest.mark.parametrize("key", ["password", "cookie", "export cookie", "--password", "--cookie"])
def test_closer_with_its_opener_before_the_key_survives(clean: Clean, opener: str, closer: str, key: str) -> None:
    assert clean(f"Run {opener}{key}={VALUE}{closer} now\n") == f"Run {opener}{key}=[REDACTED]{closer} now\n"


def test_value_in_bold_after_a_shell_word_is_hidden(clean: Clean) -> None:
    """The core takes the two stars for a part of this value: a limit, named in the README."""
    assert clean(f"Run **export password={VALUE}** now\n") == "Run **export password=[REDACTED] now\n"


def test_closer_without_its_opener_before_the_key_is_part_of_the_value(clean: Clean) -> None:
    assert clean(f"Run (the cookie={VALUE}) now\n") == "Run (the cookie=[REDACTED] now\n"
    assert clean(f"Run (\ncookie={VALUE}) now\n") == "Run (\ncookie=[REDACTED] now\n"
    assert clean(f"Run (cookie={VALUE}(!) now\n") == "Run (cookie=[REDACTED] now\n"
    assert clean(f"Run (the password={VALUE}) now\n") == "Run (the password=[REDACTED] now\n"


def test_closer_is_hidden_when_the_rest_is_too_short(clean: Clean) -> None:
    assert clean("Run (cookie=Ab3d5f7) now\n") == "Run (cookie=[REDACTED] now\n"


def test_password_with_ampersand_pipe_and_backtick_is_hidden_whole(clean: Clean) -> None:
    assert clean(f"Use cookie=Ab3d5f7h&cd|ef`gh&token={VALUE} now\n") == "Use cookie=[REDACTED] now\n"
    assert clean(f"Use password=Ab3d5f7h&cd|ef`gh&token={VALUE} now\n") == "Use password=[REDACTED] now\n"
    assert clean(f"password={VALUE}&page=2 and x password={VALUE}&page=2\n") == "password=[REDACTED] and x password=[REDACTED]\n"
    assert clean(f"Use password=Ab3&cd|ef`gh&token={VALUE} now\n") == "Use password=[REDACTED] now\n"


def assert_linear(step: Callable[[int], object]) -> None:
    """Eight times the text may cost about eight times the CPU; quadratic work costs 64 times. CPU time, because elapsed time says little on a busy machine."""

    def spent(size: int) -> float:
        start = time.process_time()
        step(size)
        return time.process_time() - start

    small, large = (min(spent(size) for _ in range(2)) for size in (10_000, 80_000))
    # WHY the floor of 10 ms: below it the clock and the garbage collector decide, and quadratic work on 80,000 characters takes far more than 24 times that.
    assert large < 24 * max(small, 0.01)


@pytest.mark.parametrize(
    "unit",
    [
        begin() + "\n",
        begin(),
        begin() + "\n" + "Ab3d" * 16 + "\n",
        begin() + " and " + end() + "\n",
        "Ab3d" * 16 + "\n",
        "Ab3d",
        "Ab3d ",
        "/ab",
        chr(92),
        chr(92) + "r",
        chr(92) + "/",
        " ",
        "1:",
        "\n",
        "word\n",
        "[REDACTED",
        "INFO: retry (1).\n",
        f"{DASHES}BEGIN ",
        f"{DASHES}BEGIN%20",
        "%",
    ],
)
def test_key_step_is_linear(unit: str) -> None:
    """A header, a hostile run and a footer."""
    # WHY larger with many headers: a search from each of them to the end of the text is quadratic but fast, and does not show in a short text.
    scale = 6 if unit == begin() + "\n" else 1
    assert_linear(lambda size: sr.guard_keys(begin() + "\n" + unit * (scale * size // len(unit)) + "\n" + end(), "abcdefabcdef"))


@pytest.mark.parametrize("unit", [f"?token={VALUE}&", "&", "a=1&", "%", "(", "a_", "%2525", "Aa", "](#)", "](#a", "</td>", "<td>token=ab</td>", f"<td>token={VALUE}</td>"])
def test_credential_step_is_linear(unit: str) -> None:
    rules = [r for r in sr.build_rules(([], [], []), ()).pre if r[0] == "cred"]
    assert_linear(lambda size: sr.apply_rules(f"x (?token={VALUE}&" + unit * (size // len(unit)) + ")", rules))


@pytest.mark.parametrize("label", [LABEL, "[JANITOR-REDACTED:private-key]", "[REDACTED TOKEN]"])
@pytest.mark.parametrize("closed", [True, False])
@pytest.mark.parametrize("shape", ["label first", "label between", "two labels", "label, empty line", "cut line first", "cut last line", "only a short line left"])
def test_a_key_that_was_masked_in_part_is_hidden(clean: Clean, label: str, closed: bool, shape: str) -> None:
    """A label inside a key block stands for some of its lines. It ended the block once, and the lines behind it stayed readable."""
    a, b, c, last = body()
    lines = {
        "label first": [label, a, b, last],
        "label between": [a, label, b, c],
        "two labels": [label, label, a, last],
        "label, empty line": [label, "", a, last],
        "cut line first": [a[:30] + label + a[50:], b, last],
        "cut last line": [a, b[:14] + label + b[30:44]],
        "only a short line left": [label, last],
    }[shape]
    block = [begin(), *lines, *([end()] if closed else [])]
    for text in ("\n".join(["before", *block, "", "The server started.", ""]), json.dumps({"t": "\n".join([*block, "", "The server started."])})):
        out = clean(text)
        assert not [line for line in (a, b, c, last) for i in range(len(line) - 11) if line[i : i + 12] in out]
        assert "The server started." in out


def test_text_behind_a_label_and_behind_a_mentioned_header_stays(clean: Clean) -> None:
    for text in (f"{LABEL}\nThe server started.\nuser42 logged in\n", f"see {begin()} in the docs\nsome text\n{LABEL}\nmore text 123\n", f"{begin()}\n{LABEL}\nordinary words here\n"):
        assert clean(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Report:\n[\n  {},\n  5\n]\n", "Report:\n[\n  {},\n  5\n]\n"),
        ('```json\n"cards": [\n  {}\n],\n```\n', '```json\n"cards": [\n  {}\n],\n```\n'),
    ],
)
def test_a_card_in_a_printed_array_becomes_a_string(clean: Clean, text: str, expected: str) -> None:
    assert clean(text.replace("{}", "4" + "1" * 15)) == expected.replace("{}", '"[REDACTED CARD]"')
    # No array: one of the lines is no element.
    assert clean("list [\n" + "4" + "1" * 15 + ",\nno json\n]\n") == "list [\n[REDACTED CARD],\nno json\n]\n"
