#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""sanitize-reports: redact paths, tokens, credentials, emails and identity terms in text files, in place.

A backstop for report folders, not a gate. Matched values are never printed.
Exit codes: 0 ok, 1 file error, 2 bad usage, 3 findings (--scan only), 4 shield core unavailable or failed.
When several conditions hold at once the highest-priority one wins: 2 (bad usage), then 4, then 1, then 3, then 0.
--scan never writes; a finding is a change the redactor would make. --json prints one JSON document on stdout in place of the per-file
text lines (counts and kinds only, never a value or a position); it is not printed when the exit code is 2 or 4.
--stdin is a filter: it reads all of stdin into memory (no size cap) and, in write mode, writes the redacted text to stdout with the report on stderr.
"""

from __future__ import annotations

import argparse
import errno
import getpass
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from functools import cached_property
from pathlib import Path
from typing import NamedTuple, NoReturn
from urllib.parse import quote, unquote

# WHY a timeout on the git call: a git that hangs (an index lock, a stalled network filesystem) must stop the run with an
# error, never wait forever. main turns the TimeoutExpired into its usual one-line error.
GIT_TIMEOUT_S = 30
# WHY a deadline on the shield bridge answer (same rule): base plus a share per payload byte; hardening, no stall has been observed.
BRIDGE_TIMEOUT_BASE_S = 120
BRIDGE_BYTES_PER_S = 1_000_000

NUL_PROBE = 8192
Repl = str | Callable[[re.Match[str]], str]

PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)
# WHY a separate END pattern: apply_rules cuts the text at the last END marker before running PEM (see there), so BEGIN lines with no END cost nothing.
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
TOKENS = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-ant-[A-Za-z0-9_-]{10,}"
    r"|sk-or-v1-[A-Za-z0-9]{20,}"
    r"|sk-(?:proj-)?(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|hf_[A-Za-z0-9]{30,}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"
    r")"
)
# A Bearer value must contain a digit, otherwise prose such as "Bearer authentication" would match.
# WHY [ \t]+ and not \s+ between Bearer and the value (TRDD-L1I0FP5T, same fix as janitor 9c9a2b30): \s crossed line breaks, so a path or a name at the start of the next line was masked and the two lines were joined. Accepted miss: a real token wrapped onto the next line after "Bearer" stays visible.
BEARER = re.compile(r"\b(Bearer)[ \t]+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
SSH = re.compile(r"(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA[A-Za-z0-9+/=]+")
# WHY the key quote group allows an escaped quote and the val group has a JSON-escaped literal first (TRDD-W8HNAI93, Emasoft/reports-sanitizer-plugin#2): inside a JSONL string a quoted value is written \"...\", and the plain-quote alternatives never matched it, so it stayed visible. The key group never captures a lone backslash.
CRED = re.compile(
    # WHY {0,32} and not *: the unbounded repeat backtracked quadratically on one long line of _ or - joined runs (16 KB took 14 s). 32 segments keep every
    # realistic key name; a quoted key with more than 32 segments before the keyword is no longer hidden (accepted).
    r"(?P<pre>(?<![A-Za-z0-9])(?P<q>\\\"|[\"\x27]?)(?:[A-Za-z0-9]+[_-]){0,32}"
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret"
    r"|auth[_-]?token|cookie|session[_-]?key)(?P=q)\s*[:=]\s*)"
    r"(?P<val>\\\"[^\"\\\s]{8,}\\\"|\"[^\"\s]{8,}\"|\x27[^\x27\s]{8,}\x27|[^\s\"\x27,;]{8,})",
    re.IGNORECASE,
)
# WHY a second rule for an escaped literal with escapes in the value: JSON text inside a JSON string doubles every backslash, so a non-ASCII letter, a
# quote or a line break in the value (\\u00e4, \\\", \\n) ended the literal of CRED and the value stayed visible. Each step of the value reads one
# character or one whole escape (a lone backslash with u, / or b; or a doubled backslash with what it escapes), and no two steps can start alike, so there
# is one reading and matching stays linear. A lone \n, \r or \t is whitespace of the outer string and ends the value. A value that starts like a
# placeholder is refused here, because cred_repl would leave it alone and a credential inside it would lose its own match.
# WHY not one more alternative of CRED: such a value can run on to the opening quote of the next credential, which then lost its own match and stayed
# visible. As a rule of its own, right after CRED, it only sees what CRED left.
CRED_ESCAPED = re.compile(
    CRED.pattern.partition("(?P<val>")[0]
    # WHY the closing quote must not touch a word character or the bracket of a label: such a quote opens the value of the next credential, which would
    # stay visible or, once hidden, lose its key.
    + r"(?P<val>\\\"(?!(?-i:\[REDACTED)|[$<{])(?:[^\"\\\s]|\\[u/b]|\\\\(?:[^\"\\\s]|\\[\"\\u/b])){8,}\\\"(?![\w\[]))",
    re.IGNORECASE,
)
PROTECT = re.compile(r"\[JANITOR-REDACTED:[A-Za-z0-9_-]+\]|\[REDACTED(?: [A-Z0-9][A-Z0-9 ]*)?\]")
# A decorator in a diff (+@app.post, -@app.post): the core reads the signs before the at sign as the local part of an address (issue #23).
# WHY only where the signs start a word: behind a slash, a colon, a label or a letter they can be the end of a login or of a name with another alphabet.
# A separator of add_separators starts a word too (\n+@app.post in a JSON string).
NO_ADDRESS = re.compile(r"(?<![^\s\"\x27`(\[{|>\ue000-\uf8ff])[+-]++@")
NOT_FOR_EMAIL = re.compile(f"{PROTECT.pattern}|{NO_ADDRESS.pattern}")
# WHY search the fixed separator first: an unbounded scheme prefix can backtrack quadratically on long dotted chains, a cap can miss long schemes,
# and a lookbehind was tested and stopped hiding the credential. Scan backward instead: scheme runs are disjoint between separators, and login
# candidates cannot scan across a second separator because slash ends them. This preserves the ASCII scheme and Unicode word-boundary grammar.
URL_LOGIN = re.compile(rf"://[^/\s:@\"\x27]*:(?P<password>{PROTECT.pattern}|[^/\s@\"\x27]+)@")
URL_PORT_QUERY = re.compile(r"[0-9]{1,5}\?[^#=]*=")
URL_SCHEME_CHAR = re.compile(r"[A-Za-z0-9+.-]")
URL_SCHEME_START = re.compile(r"\b[A-Za-z]")
# Maven <password>, .npmrc _authToken and Docker Hub dckr_ tokens are hidden by the shield core since janitor 9dcaa0a3 (labels mapped in LEGACY_KINDS).
# What may stand right before a key: an opening bracket, a code tick or bold, then nothing or a shell word such as export.
CRED_OPENER = re.compile(r"(?P<open>(?:\*\*|[(\[{`])+)(?:(?:export|set|setx|env|declare|local|readonly|const|let|var)[ \t]+|--?)?$")
CLOSERS = {"(": ")", "[": "]", "{": "}", "`": "`", "**": "**"}
URL_PARAM = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*(?:\[[A-Za-z0-9_]*\])?=")
# A part of a parameter name as people write them: page, pageSize, userID, Amz, PAGE. WHY judged at all: a password can hold &swV=ab, and random letters
# rarely have this form.
NAME_PART = re.compile(r"[a-z]*(?:[A-Z][a-z]+)*(?:ID|URL)?|[A-Z]+")
# The end of [text](address), with at most three signs after it. WHY three: a longer look at each link would be quadratic on a run of links.
LINK_END = re.compile(r"\]\((?P<address>(?:https?://|#|\.?/)[^()\s]*)\)[^\w\s]{0,3}$")
OPEN_TAG = re.compile(r"<([A-Za-z][A-Za-z0-9]*)(?:\s[^<>]*)?>")
CLOSE_TAG = re.compile(r"</(?P<name>[A-Za-z][A-Za-z0-9]*)>")
# An encoded sign (%20, %2F), also encoded more than once.
ENCODED_SIGN = re.compile(r"%(?:25)*(?:2[0-9A-Fa-f]|3[A-Fa-f]|40|5[B-Fb-f]|7[B-Eb-e])")
# A number as a page or a limit has it, or a date; a fragment of words and up to three signs can follow. WHY three digits: four can be a PIN.
SHORT_NUMBER = re.compile(r"(?:[0-9]{1,3}(?:\.[0-9]{1,3})?|[0-9]{4}-[0-9]{2}-[0-9]{2})(?:#[A-Za-z_-]*)?[^\w%]{0,3}")
NAME_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
# The names the core reads as a secret, and signatures: a parameter with such a name stays hidden after a hidden one, whatever its value looks like.
PARAM_NAME = re.compile(r"(?<![a-z0-9])(?:secrets?|token|cookie|password|passwd|passphrase|pwd|pass|(?:api|private|access|auth|secret|signing|encryption|session|master)[_.-]?key|credentials?|sig|signature)(?:[_.-][a-z0-9]+){0,8}\s*[:=]")
# The same exemption as in the core: token_type or token_expires_in is about a secret and is none.
PARAM_ABOUT = re.compile(r"[_.-](?:url|uri|endpoint|path|file|dir|name|type|expiry|expires|expires_at|expires_in|ttl|length|header|id|count|limit|size|prefix|env|var|mode|enabled|required|policy|hint|prompt|label|placeholder|field|format)\s*[:=]$")
# The words of a parameter name that may keep its value behind a hidden credential. WHY a list of harmless words and not of login names: such a list
# is never complete (pw, usr, accesstoken), and each name it misses shows a value that has no digit. A name with any other word loses its value. Not here: from, to,
# source and client, which often name a person or an account.
HARMLESS_WORDS = set(
    "action align asc by category charset color compass currency date desc dir direction display encoding end expires fields filter format "
    "grant heading height lang language layout length level limit locale medium method mode offset order page per position q query redirect "
    "region response scope search section size sort sorting spin start status style tab target theme timezone top token_type type tz uri "
    "url utm_source version view width zoom".split()
)
# An address of a person or a home folder. The rules that hide these later do not read them encoded.
PERSONAL = re.compile(r"@|[/\\](?:Users|home)[/\\]")
NOISY_NAMES = {"root", "user", "runner", "localhost"}
# A detected host name with a domain. WHY no space: the macOS computer name is free text, and a dot in it starts no domain.
QUALIFIED_HOST = re.compile(r"[\w-]+(?:\.[\w-]+)+")
# A label of digits only, or an address written with dashes (192-168-1-5).
ADDRESS_PART = re.compile(r"[\d-]+")
# WHY these are not hidden as a first label: they are ordinary words of a report, and the full name is hidden anyway.
GENERIC_HOSTS = {
    "admin", "build", "builder", "computer", "debian", "desktop", "docker", "gateway", "laptop", "linux", "localhost", "mac-mini",
    "macbook", "macbook-air", "macbook-pro", "machine", "macmini", "master", "proxy", "router", "runner", "server", "ubuntu", "windows",
    "worker", "workstation",
}

BRIDGE = Path(__file__).resolve().parent / "shield_bridge.ts"
SHIELD_MARK = re.compile(r"\[JANITOR-REDACTED:([A-Za-z0-9_-]+)\]")
# Post rules run after marker restoration. Keep the legacy marker grammar unless the terms file
# supplies terms; that path also protects PROTECT labels and parked Core marks.
# The shield part MUST stay equal to SHIELD_MARKER in vendor/secrets-shield-core/core/marker.ts:9 (UUID_V4 at marker.ts:6); tests/test_shield_marker.py compares the two.
SHIELD_MARKER_SOURCE = r"\[REDACTED-BY-SECRET-SHIELD\. Type: [A-Za-z0-9_-]+\. ID: [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\]"
MARKER_SPAN = re.compile(SHIELD_MARKER_SOURCE + r"|\[JANITOR-REDACTED:[A-Za-z0-9_-]+\]")
# Shield kind -> (label shown in the output, counter name). Every kind the core can emit is listed (TRDD-L1I0FP5T step B2).
# WHY the explicit lists: an unmapped kind silently falls to TOKEN_LEGACY below. ssh-public-key is new since janitor 90aabbf0 (the old SSH rule gave the ssh label and counter). TOKEN_KINDS get the token label and counter:
# measured on the old tree (scripts_dev/aws_probe.py), aws-secret-key assignments already came out as [REDACTED TOKEN] / token, so no kind outside the cred group changes label or counter; for kinds the old Python rules never covered the token label is the fallback.
TOKEN_LEGACY = ("[REDACTED TOKEN]", "token")
# WHY two kinds are written in two pieces: trufflehog (the publish gate) reads a 20 to 22 character word near the word gitlab as a token. Same strings.
TOKEN_KINDS = (
    "anthropic-key", "aws-access-key", "aws-session-token", "digitalocean-oauth-token", "digitalocean-pat", "digitalocean-refresh-token",
    "docker-pat", "github-token", "gitlab-agent-token", "gitlab-cicd-job-" "token", "gitlab-deploy-token", "gitlab-feature-flag-client-token",
    "gitlab-feed-token", "gitlab-incoming-mail-token", "gitlab-oauth-app-secret", "gitlab-pat", "gitlab-runner-registration-token",
    "gitlab-runner-token", "gitlab-scim-token", "gitlab-trigger-token", "gitlab-workspace-" "token", "google-api-key", "google-oauth-access-token",
    "google-oauth-client-secret", "google-oauth-refresh-token", "huggingface-token", "jwt", "npm-token", "openai-key", "pypi-token",
    "sendgrid-key", "slack-app-token", "slack-config-token", "slack-token", "slack-webhook", "stripe-key",
    "aws-secret-key",
)
LEGACY_KINDS = {
    "private-key": ("[REDACTED PRIVATE KEY]", "key"),
    "bearer-token": ("[REDACTED]", "bearer"),
    "url-password": ("[REDACTED]", "url"),
    "assignment": ("[REDACTED]", "cred"),
    "connection-string-key": ("[REDACTED]", "cred"),
    "gitlab-session-cookie": ("[REDACTED]", "cred"),
    "xml-password": ("[REDACTED]", "cred"),
    "npmrc-auth-token": ("[REDACTED]", "cred"),
    "ssh-public-key": ("[REDACTED SSH KEY]", "ssh"),
    "payment-card": ("[REDACTED CARD]", "card"),
    "email": ("[REDACTED EMAIL]", "email"),
    **dict.fromkeys(TOKEN_KINDS, TOKEN_LEGACY),
}


def qualifies(value: str) -> bool:
    """An unquoted value reads as a credential: 8 or more characters with a letter and a digit. A parked marker always does."""
    return len(value) >= 8 and bool(re.search(r"[A-Za-z]", value) and re.search(r"\d", value))


def hide_param(param: str) -> str:
    """One URL parameter after a hidden credential: kept, or its value hidden when it names a credential itself, also inside an encoded address."""
    # WHY the breaks written as text are read as spaces: the text of the next line can stand in the same run, and its key would be glued to the n.
    names = re.sub(r"\\+[nrt]", " ", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", unquote(unquote(param)))).lower()
    if not any(not PARAM_ABOUT.search(m.group(0)) for m in PARAM_NAME.finditer(names)):
        return param
    name, equals, value = param.partition("=")
    if not equals:
        return "[REDACTED]"
    # A value that is one whole label stays, also the start of a label with a blank in it, where the value ends; other text after a label is a part of the value.
    return param if not value or re.fullmatch(r"\[REDACTED(?:[^\[\]]*\])?", value) else f"{name}=[REDACTED]"


def holds_digit(text: str) -> bool:
    # WHY only encoded signs are left out: hello%20world holds no digit, but %4B in a password is no encoded letter, since nobody encodes those.
    return bool(re.search(r"\d", ENCODED_SIGN.sub(" ", text)))



def is_param(param: str) -> bool:
    """A name and an equals sign, where the name is made of words. Anything else behind a & can be a part of the password before it."""
    named = URL_PARAM.match(param)
    return named is not None and all(NAME_PART.fullmatch(part) for part in re.split(r"[_.\[\]-]", named[0][:-1]))


def harmless(text: str) -> bool:
    """A value behind a hidden credential that can stay: without a digit, or one short number or date alone."""
    # WHY no digit at all, and not only no mix of letters and digits: a password can hold any of the signs that part a URL (summer/2024), and then
    # each piece of it is all letters or all digits. A piece without a digit cannot be told from words; the README names that limit.
    if PERSONAL.search(decoded(text)):
        return False
    return not holds_digit(text) or bool(SHORT_NUMBER.fullmatch(text))


def is_harmless_name(name: str) -> bool:
    """A parameter name of harmless words only: page, page_size, redirectUri, filter[lang], and token_type."""
    plain = re.sub(r"[\W_]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)).strip("_").lower()
    return plain in HARMLESS_WORDS or all(word in HARMLESS_WORDS for word in plain.split("_"))


def decoded(text: str) -> str:
    # WHY five rounds: each one reads the whole text, and nobody encodes an address that often.
    for _ in range(5):
        text = unquote(text)
    return text


def holds_other_name(text: str) -> bool:
    """A name that is not harmless with an equals sign, also inside an address that is encoded more than once."""
    parts = (part.partition("=") for part in re.split(r"[/?&#;]", decoded(text)))
    return any(equals and not is_harmless_name(name) for name, equals, _ in parts)


def hide_params(params: list[str]) -> list[str]:
    """The parameters of a URL behind a hidden credential, judged one by one."""
    # WHY so strict, where a harmless id goes too: before, all of this was hidden, and no other rule looks behind a &.
    out = []
    for param in params:
        name, _, value = param.partition("=")
        # A label inside the value says nothing about the text around it.
        shown = re.sub(r"\[REDACTED(?:[^\[\]]*\])?", "", value)
        if not is_param(param):
            # WHY whole: also the name can be a part of the password.
            out.append("[REDACTED]")
        elif shown and (not harmless(shown) or not is_harmless_name(name) or holds_other_name(value)):
            out.append(f"{name}=[REDACTED]")
        else:
            out.append(hide_param(param))
    return out


def harmless_address(address: str) -> bool:
    """A link address that holds no credential: each of its parts is harmless, and none stands under the name of a login."""
    host = re.match(r"https?://[^/?#@]*(?=[/?#]|$)", address)
    # WHY the host is not judged: web01.example.com has digits and is no credential. A login before it (user:password@) is no host here, so the address goes.
    rest = address[host.end() :] if host else address
    # WHY the names are looked for in the whole rest: in an address inside a parameter they are encoded, and a
    # value can start with a sign that parts the address.
    if (not host and "://" in address) or holds_other_name(rest) or hide_param(rest) != rest:
        return False
    for part in re.split(r"[/?&#;]", rest):
        name, equals, value = part.partition("=")
        # A number needs a name (page=2): a part of digits alone (/2024) can be the end of a password.
        if holds_digit(name) or not harmless(value) or (equals and not is_param(part)):
            return False
    return True


def split_markup(line: str, value: str) -> tuple[str, str]:
    """Cut the end of a Markdown link or of an HTML element off an unquoted value. line: what stands before the key on its line."""
    link = LINK_END.search(value)
    if link and line.count("[") > line.count("]") and qualifies(value[: link.start()]):
        address = link["address"] if harmless_address(link["address"]) else "[REDACTED]"
        return value[: link.start()], f"]({address})" + value[link.end("address") + 1 :]
    opened = {tag.lower() for tag in OPEN_TAG.findall(line)}
    tag = next((tag for tag in CLOSE_TAG.finditer(value) if tag["name"].lower() in opened), None)
    if tag and qualifies(value[: tag.start()]):
        after = value[tag.end() :]
        # WHY only markup and plain words: other text behind the tag is not clearly outside the value, and it is not read again.
        words = re.sub(r"</?[A-Za-z][A-Za-z0-9]*>", "", after)
        clear = after.startswith("<") and not holds_digit(words) and "=" not in decoded(words) and "[REDACTED" not in words
        return value[: tag.start()], tag[0] + (after if clear else "")
    return value, ""


def name_start(text: str, at: int) -> int:
    """Where the name begins that goes on, or ends, at this place. WHY 200: a longer name is none."""
    low = max(0, at - 200)
    return low + len(text[low:at].rstrip(NAME_CHARACTERS))


def kept_after(text: str, start: int, query: bool, value: str) -> str:
    """The end of an unquoted value that is not a part of it: the next URL parameters, or closing brackets. "" when the value is hidden whole.
    start: where the key begins; query: an equals sign follows it; value: as written, or with a parked marker for the start that the core hid."""
    line = text[max(0, start - 500) : start]
    line = line[line.rfind("\n") + 1 :]
    value, markup = split_markup(line, value)
    if query and start and text[start - 1] in "?&":
        first, *params = value.split("&")
        # WHY only when the first value reads as a credential on its own: otherwise a part of a password would show.
        if not qualifies(first):
            return markup
        # Before the first name=value a piece is hidden with the value.
        clear = next((i for i, param in enumerate(params) if is_param(param)), len(params))
        return "".join("&" + param for param in hide_params(params[clear:])) + markup
    # WHY 64: the brackets and the shell word stand right before the key, so a longer look only costs time.
    opener = CRED_OPENER.search(line[-64:])
    marks = re.findall(r"\*\*|.", opener["open"]) if opener else []
    # The sign that ends a sentence behind the bracket is no part of the value either.
    body = value[:-1] if value.endswith((".", ":", "!", "?")) else value
    for first_mark in range(len(marks)):
        closing = "".join(CLOSERS[mark] for mark in reversed(marks[first_mark:]))
        # WHY the count: a bracket that was opened inside the value is a part of it.
        if body.endswith(closing) and all(body.count(CLOSERS[mark]) > body.count(mark) for mark in marks[first_mark:] if mark in "([{"):
            return (closing + value[len(body) :] if qualifies(body.removesuffix(closing)) else "") + markup
    return markup


def cred_repl(m: re.Match[str]) -> str:
    val = m.group("val")
    pre = m.group("pre")
    if val.startswith("\\\""):
        # WHY a JSON-escaped literal keeps its \" pair (TRDD-W8HNAI93, Emasoft/reports-sanitizer-plugin#2): the value sits inside a JSON string, so dropping the escape would end the string early. inner = val[2:-2] makes a second run a fixed point (it starts with [REDACTED).
        inner = val[2:-2]
        if kept_value(inner, m.string, m.start("val") + 2):
            return m.group(0)
        return f"{pre}\\\"[REDACTED]\\\""
    quoted = val[0] in "\"\x27"
    # WHY the trailing backslashes are split off an unquoted value (TRDD-W8HNAI93, Emasoft/reports-sanitizer-plugin#2): the value class stops at a quote, so in JSON text it ate the backslash of \" and broke the line. They are judged apart and given back after [REDACTED]; odd or even count stays byte-exact.
    tail = ""
    inner = val[1:-1] if quoted else val
    if not quoted:
        inner = val.rstrip("\\")
        tail = val[len(inner) :]
        if not inner:
            return m.group(0)
    if kept_value(inner, m.string, m.start("val") + quoted):
        return m.group(0)
    if not quoted and not (re.search(r"[A-Za-z]", inner) and re.search(r"\d", inner)):
        return m.group(0)
    # WHY there is no code-call skip (TRDD-W8HNAI93): skipping an identifier followed by ( showed passwords such as Summer2024(!) in clear; a code call after a credential key is redacted, and the trailing-backslash restore above keeps JSON valid.
    q = val[0] if quoted else ""
    query = m.group("pre").endswith("=") and not m.group("q")
    kept = "" if quoted else kept_after(m.string, m.start(), query, inner)
    return f"{pre}{q}[REDACTED]{q}{kept}{tail}"


# The forms of issue 13. WHY new rules beside CRED and not inside it: what CRED hid stays as it was, and each new form hides only a value that
# qualifies (8 or more characters with a letter and a digit), also when it is quoted.
ANY_LABEL = re.compile(PROTECT.pattern + r"|\[REDACTED-[0-9a-f]{12}-\d+\]|\[JANITOR-REDACTED:[^\]\s]*\]")
# A value that starts with $, { or < (and %NAME% for the new forms) is a placeholder only in these forms.
DOLLAR_FORM = re.compile(r"\$(?:(?i:env):[A-Za-z_]\w*+|(?P<name>[A-Za-z_]\w*+)|\{[^{}\r\n]*+\}|\{\{[^{}\r\n]*+\}\}|\([^()\r\n]*+\))")
BRACE_FORM = re.compile(r"\{\{[^{}\r\n]*+\}\}|\{[A-Za-z_]\w*+(?:\.[A-Za-z_]\w*+|\[\w*+\])*+\}")
ANGLE_FORM = re.compile(r"<[^<>\r\n]*+>")
PERCENT_FORM = re.compile(r"%[A-Za-z_]\w*+%")
PLACEHOLDER_FORMS = {"$": DOLLAR_FORM, "{": BRACE_FORM, "<": ANGLE_FORM, "%": PERCENT_FORM}


DIGIT = re.compile(r"\d")


def qualifies_bare(value: str) -> bool:
    """qualifies() on the value without the labels in it: a label is not hidden again."""
    # The cheap test first: taking labels out never adds a digit.
    if len(value) < 8 or not DIGIT.search(value):
        return False
    bare = ANY_LABEL.sub("", value)
    return len(bare) >= 8 and bool(re.search(r"[A-Za-z]", bare)) and bool(DIGIT.search(bare))


def is_placeholder(value: str, text: str, at: int) -> bool:
    """Whether value, which starts at text[at], is one of the placeholder forms. The form may go on past the value (<your key> is cut at its space)."""
    form = PLACEHOLDER_FORMS.get(value[:1])
    found = form.match(text, at) if form else None
    if found is None or any(c.isalnum() for c in text[found.end() : at + len(value)]):
        return False
    if value[0] == "<":
        body = found.group(0)[1:-1]
        # <password1> is a placeholder too: lower-case letters and at most two digits.
        return any(c in " -_" for c in body) or not any(c.isdigit() for c in body) or re.fullmatch(r"[a-z]++\d{0,2}", body) is not None
    name = found.groupdict().get("name")
    # $ecretPass1 is a password, $name1 and $HOME are variables.
    return name is None or not (re.search(r"[a-z]", name) and re.search(r"[A-Z]", name) and re.search(r"\d", name))


def kept_value(value: str, text: str, at: int) -> bool:
    """For the CRED rules: a label, a placeholder, or a value that starts like one and does not qualify, stays."""
    if value.startswith("[REDACTED"):
        return True
    return value[0] in "$<{" and (is_placeholder(value, text, at) or not qualifies_bare(value))


# A name right after an escape of a JSON string and its separator (add_separators), and an escaped line break or tab that ends a value.
AFTER_ESCAPE = re.compile(r"\\(?:[ntrbf]|u[0-9a-fA-F]{4})[\ue000-\uf8ff]\Z")
ESCAPED_BREAK = re.compile(r"\\(?:[nrt]|u000[9aAdD])(?=[\ue000-\uf8ff]|\Z)")


def kept_behind(m: re.Match[str], value: str, query: bool = False) -> str:
    """kept_after for a match that can start inside a name (the PASS of DB_PASS)."""
    start = name_start(m.string, m.start())
    # A Markdown mark that closes right after the name (**Password:** x) opens nothing around the value.
    for mark in ("**", "`"):
        if m.string.endswith(mark, 0, start) and mark in m.groupdict().get("pre", m.groupdict().get("opener", "")):
            start -= len(mark)
    return kept_after(m.string, start, query, value)


def cred_keeping_marks(m: re.Match[str]) -> str:
    """cred_repl, but the Markdown marks around an unquoted value (**value**, `value`) stay around the label."""
    # WHY the value ends at an escaped line break only here: CRED could not see a name glued to the escape letter before the separators, so
    # nothing it hid is shown, and the next line of the JSON string stays. A name with a prefix (nDB_PASSWORD) was seen and is left as it was.
    # The first test is cheap: a separator is a private-use character.
    if m.start() and "\ue000" <= m.string[m.start() - 1] <= "\uf8ff" and AFTER_ESCAPE.search(m.string, max(0, m.start() - 7), m.start()) and not CRED.match(m.string[m.start() - 2] + m.group(0)):
        cut = ESCAPED_BREAK.search(m.string, m.start("val"), m.end())
        if cut:
            return CRED.sub(cred_keeping_marks, m.string[m.start() : cut.start()]) + m.string[cut.start() : m.end()]
    out = cred_repl(m)
    val = m.group("val")
    mark = "**" if val.startswith("**") and val.endswith("**") else "`" if val.startswith("`") and val.endswith("`") else ""
    if mark and out == m.group("pre") + "[REDACTED]":
        return f"{m.group('pre')}{mark}[REDACTED]{mark}"
    return out


# The names of CRED plus pass, passphrase, the plurals passwords and secrets, and up to 3 digits after any name. Not tokens (a count).
# pass is only a whole word part: the name starts at a word part and nothing but a mark or the separator follows it (bypass, passed).
WORD = (
    r"(?:passwords?|passwd|passphrase|pass|pwd|secrets?|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|auth[_-]?token|cookie|session[_-]?key)\d{0,3}(?![A-Za-z0-9])"
)
NAME = r"(?<![A-Za-z0-9])(?:[A-Za-z0-9]++[_-]){0,32}?" + WORD
# The same names for a pattern that runs over a whole text: the word starts a word part, so what stands before it (DB_ of DB_PASS) needs no
# match of its own. WHY the lookahead on the first letters first: it leaves out most places at once, and trying the parts before a name at each place cost as much as CRED.
KEY = r"(?=[pstacPSTAC])(?<![A-Za-z0-9])" + WORD
# What may stand between a name and its value: a closing mark around the name, the sign, a closing mark after the sign.
# WHY a quote has at most one backslash: JSON text inside a JSON string is read one level deep, as CRED_ESCAPED reads it.
SIGN = r"(?:\\?[\"\x27`]|\*{1,3}|_{1,3})?[ \t]*+(?:=>|:=|[:=])(?:[ \t]*+(?:\*{1,3}|_{1,3}|`|\\?[\"\x27])(?=[ \t]))?[ \t]*+"
# One character of a value. It stops before an escaped line break, tab or quote of JSON text.
VALUE_CHAR = r"(?:[^\s\"\x27`,;\\]|\\\\|\\(?![nrt\"\x27\\]))"
# The same inside a quoted or a joined value, where a comma and a semicolon belong to the value.
QUOTED_CHAR = r"(?:[^\s\"\x27`\\]|\\\\|\\(?![nrt\"\x27\\]))"
# The same as runs, for a long value: one step for each run costs far less than one for each character. The length is checked by a look ahead.
VALUE_RUN = r"(?:[^\s\"\x27`,;\\]++|\\\\|\\(?![nrt\"\x27\\]))"
QUOTED_RUN = r"(?:[^\s\"\x27`\\]++|\\\\|\\(?![nrt\"\x27\\]))"
ASSIGNED = re.compile(
    rf"(?P<pre>{KEY}{SIGN}(?:(?P<quote>\\?[\"\x27`])|(?P<bold>\*\*))?)(?![=>:]|~(?!/))"
    rf"(?P<val>(?(quote)(?={QUOTED_CHAR}{{8}}){QUOTED_RUN}++|(?={VALUE_CHAR}{{8}}){VALUE_RUN}++))",
    re.IGNORECASE,
)
# A Markdown table row: one cell is only the name, the next cell is the value.
TABLE_ROW = re.compile(
    rf"(?P<pre>\|[ \t]*+(?:\*{{1,2}}|_{{1,2}}|`)?{NAME}(?:\*{{1,2}}|_{{1,2}}|`)?[ \t]*+:?(?:\*{{1,2}})?[ \t]*+\|[ \t]*+(?:\*\*|`|\\*+[\"\x27])?)"
    # WHY no lazy value: it tried the end of the cell again from each backslash of a long run.
    r"(?P<val>(?=[^\s|\"\x27`]{8})(?:[^\s|\"\x27`\\*]++|\*(?!\*[ \t]*+(?:\||\r?$))|\\++(?![\"\x27]))++)(?=(?:\*\*|`|\\*+[\"\x27])?[ \t]*+(?:\||\r?$))",
    re.IGNORECASE | re.MULTILINE,
)
# A YAML block scalar: the value alone on the next, deeper indented line.
YAML_BLOCK = re.compile(
    rf"^(?P<pre>(?P<indent>[ \t]*+)(?:-[ \t]++)?[\"\x27]?{NAME}[\"\x27]?[ \t]*+:[ \t]*+[|>][-+1-9]{{0,2}}[ \t]*+(?:#[^\r\n]*+)?\r?\n(?P=indent)[ \t]++)"
    r"(?P<val>\S{8,}+)(?=[ \t]*+\r?$)",
    re.IGNORECASE | re.MULTILINE,
)
AUTHORIZATION = re.compile(
    r"(?P<pre>(?<![A-Za-z0-9])authorization(?:\\*+[\"\x27])?[ \t]*+[:=][ \t]*+(?:\\*+[\"\x27])?(?:token|basic)[ \t]++)" rf"(?P<val>{VALUE_CHAR}{{8,}}+)",
    re.IGNORECASE,
)
COMMANDS = (
    "chown", "cp", "date", "diff", "docker", "grep", "id", "install", "mkdir", "nc", "patch", "podman",
    "ps", "scp", "sort", "ssh", "tar", "touch", "unzip",
)
# The rest of a command line. It ends at a line end and at an escaped line break.
# WHY only before a known command: any other sign can stand in a password, in a quoted argument or in prose.
# WHY a blank, a closing quote or the end behind the name: ;id=5 and ;sort=asc are parts of an address or of a form.
NEXT_COMMAND = (
    r"(?:&&|\|{1,2}|;)(?=[ \t]*+(?:sudo[ \t]++)?"
    rf"(?:{'|'.join(COMMANDS)})(?:[ \t]|\Z|\\*+[\"\x27`]))"
)
LINE_REST = r"(?:[^\r\n\\]++|\\(?![nr])|\\[nr](?=\\*+\"))*+"
CURL_LINE = re.compile(rf"(?<![\w-])curl(?![\w-]){LINE_REST}")
CURL_USER = re.compile(
    r"(?P<pre>(?<!\S)(?:-[A-Za-tv-z]*+u[ \t]*+|--user(?:[ \t]++|=))(?:\\*+[\"\x27])?[^\s:\"\x27`\\]*+:)" rf"(?P<val>{QUOTED_CHAR}++)"
)
DOCKER_LINE = re.compile(rf"(?<![\w-])docker[ \t]++login(?![\w-]){LINE_REST}")
DOCKER_PASSWORD = re.compile(r"(?P<pre>(?<!\S)(?:-p|--password)(?:[ \t]++|=)(?:\\*+[\"\x27])?)" rf"(?P<val>{QUOTED_CHAR}++)")


CURL_PIECE = re.compile(rf"(?P<command>(?<![\w-])curl(?![\w-]))|(?P<quote>\\*+[\"\x27])|{NEXT_COMMAND}")
DOCKER_PIECE = re.compile(rf"(?P<command>(?<![\w-])docker[ \t]++login(?![\w-]))|(?P<quote>\\*+[\"\x27])|{NEXT_COMMAND}")


# A path or a call (a name and an opening bracket), and a constant name: code, not a value.
PATH_OR_CALL = re.compile(r"/|~/|\./|https?://[\w-]++\.|arn:|[A-Za-z]:[\\/]|[A-Za-z_$][\w$.>:-]*+[(\[]")
CONSTANT_NAME = re.compile(r"[A-Z0-9]*+_[A-Z0-9_]*+")
# A name, = or : and the value with no mark, quote or arrow between them.
PLAIN_SIGN = re.compile(KEY + r"[ \t]*+[:=][ \t]*+", re.IGNORECASE)


# A member of a usual object (self.x, os.environ.get(KEY1), req.query.t), a call of a name in small letters with an underscore, or the path of a file.
MEMBER = re.compile(
    r"&?(?:self|this|args|opts|options|os|sys|process|config|cfg|conf|settings|env|req|request|res|response|ctx|context|secrets|user|r|e)\.[\w.]++(?:[(\[][\w.,]*+[)\]])?[),;:]*+"
    r"|[a-z][a-z0-9]*+(?:_[a-z0-9]++)++\([\w.,]*+\)[),;:]*+|\.{1,2}/[\w./-]+\.[a-z]{1,4}\d?[),;:]*+"
)
# WHY one digit at most, at the end of each word, in the brackets too: a password holds more of them, or has them between its letters.
CODE_PIECE = re.compile(r"[A-Za-z]*+\d?")


def is_member(value: str) -> bool:
    return MEMBER.fullmatch(value) is not None and all(CODE_PIECE.fullmatch(piece) for piece in re.split(r"[^A-Za-z0-9]+", value))


def is_code(value: str) -> bool:
    return PATH_OR_CALL.match(value) is not None or CONSTANT_NAME.fullmatch(value.rstrip(")]}.,:;")) is not None


def names_itself(m: re.Match[str], value: str) -> bool:
    """A value that is the name before it, or whole word parts of that name (self.hide_cookie2 = hide_cookie2), names a thing."""
    head = re.split(r"[^A-Za-z0-9_-]", m.string[max(0, m.start() - 200) : m.start()])[-1]
    name = head + re.split(r"[^A-Za-z0-9_-]", m.group("pre"), maxsplit=1)[0]
    # WHY first: a long value can be no part of a short name, and building a pattern from it costs as much as the step itself.
    if len(value) > len(name):
        return False
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])", name) is not None


def form_repl(m: re.Match[str]) -> str:
    """Hide the group val of a new form when it qualifies and is no placeholder; every mark around it stays."""
    val = m.group("val")
    # WHY no pattern with \Z here: it is tried from each backslash of a long run.
    value = val.rstrip("\\")
    while value.endswith("**"):
        value = value[:-2].rstrip("\\")
    # What stands behind a label was judged when the label was put in (kept_after): the next parameters of a URL, a bracket.
    if value.startswith("[REDACTED") or not qualifies_bare(value) or is_placeholder(value, m.string, m.start("val")):
        return m.group(0)
    if m.re is ASSIGNED and names_itself(m, value):
        return m.group(0)
    # Code stays in the Markdown, table, arrow, quoted-name and YAML forms.
    formatted = m.re in (TABLE_ROW, YAML_BLOCK, BOLD_VALUE) or (m.re is ASSIGNED and not PLAIN_SIGN.fullmatch(m.group("pre")))
    if (formatted and is_code(value)) or (m.re in (ASSIGNED, TABLE_ROW, YAML_BLOCK, BOLD_VALUE) and is_member(value)):
        return m.group(0)
    # Inside quotes a bracket and a & belong to the value.
    kept = "" if m.groupdict().get("quote") else kept_behind(m, value, m.group("pre").endswith("="))
    return m.group("pre") + "[REDACTED]" + kept + val[len(value) :]


def hide_in_command(line: str, piece: re.Pattern[str], option: re.Pattern[str]) -> str:
    """Hide the value of this option from each start of the command to the next command outside a quoted argument."""
    pieces = list(piece.finditer(line))
    # WHY the last place of each quote: one that never closes (it's) opens nothing. A quote with a backslash is another quote.
    last = {p["quote"]: p.start() for p in pieces}
    out: list[str] = []
    done = 0
    start, quote = -1, ""
    for p in pieces:
        if p["command"]:
            start = p.start() if start < 0 else start
        elif start < 0:
            continue
        elif p["quote"]:
            if not quote and last[p["quote"]] > p.start():
                quote = p["quote"]
            elif quote == p["quote"]:
                quote = ""
        elif not quote:
            out += [line[done:start], option.sub(form_repl, line[start : p.start()])]
            done, start = p.start(), -1
    if start >= 0:
        out += [line[done:start], option.sub(form_repl, line[start:])]
        done = len(line)
    return "".join(out) + line[done:]


def curl_repl(m: re.Match[str]) -> str:
    return hide_in_command(m.group(0), CURL_PIECE, CURL_USER)


def docker_repl(m: re.Match[str]) -> str:
    return hide_in_command(m.group(0), DOCKER_PIECE, DOCKER_PASSWORD)


# An unquoted value that goes on after a comma or a semicolon: no space follows, and what follows is not name= or name:.
NEXT_NAME = r"[A-Za-z_][\w.-]*+[=:]"
# Code goes on behind the sign: a keyword, a call or a closing brace.
# WHY no digits inside a called name, and nothing but a sign behind the brace: a password can hold any of these signs.
# WHY the sign behind the closing quote of an argument: in "password=Ab1;Xyz(","b" the quotes belong to the text around the password.
CODE_NEXT = (
    r"(?:const|let|var|return|function|import|export|break|continue|throw)(?=[\s;}]|\Z)"
    r"|[A-Za-z_$]++\d?(?:\.[A-Za-z_$]++\d?)*+\((?:(?:[A-Za-z_$]++\d?(?:[.,][A-Za-z_$]++\d?)*+)?\)|\(\)=>|\\*+[\"\x27`][^\"\x27`\r\n\\]*+\\*+[\"\x27`][,)+])"
    r"|\}(?=[\s;,)}]|\Z)"
)
JOINED_CHAR = rf"(?:[^\s\"\x27,;&?\\]|[&?](?!{NEXT_NAME})|\\\\|\\(?![nrt\"\x27\\]))"
# WHY the chain may be empty (*+): every match then takes the whole value, so a long run of names with no comma is read once.
JOINED = re.compile(rf"(?P<pre>{KEY}{SIGN})(?![=>:]|~(?!/))(?P<val>{JOINED_CHAR}++(?:[,;]++(?!{NEXT_NAME}|{CODE_NEXT}){JOINED_CHAR}++)*+)", re.IGNORECASE)
# A value of code before a comma: f(password=None,validators2).
CODE_ARGUMENT = re.compile(r"[a-z_]++\d?[)\]}]*+")
PLAIN_VALUE = re.compile(r"None|null")


def joined_repl(m: re.Match[str]) -> str:
    val = m.group("val")
    pieces = re.split(r"([,;]++)", val)
    end = first = len(pieces[0])
    if is_placeholder(pieces[0], m.string, m.start("val")):
        return m.group(0)
    length, letter, digit = 0, False, False

    def add(piece: str) -> None:
        nonlocal length, letter, digit
        # A label stands for a value that qualified.
        bare = ANY_LABEL.sub("a1a1a1a1", piece)
        length += len(bare)
        letter = letter or bool(re.search(r"[A-Za-z]", bare))
        digit = digit or bool(re.search(r"\d", bare))

    add(pieces[0])
    pre = m.group("pre")
    equals = "=" in pre and "=>" not in pre and ":=" not in pre
    for sign, piece in zip(pieces[1::2], pieces[2::2]):
        # WHY a comma only after =, after a part that does not qualify and before a part that does on its own: code such as
        # (token:str,limit2) and the next field of a CSV row stay.
        if "," in sign:
            word = re.sub(r"[\W_]", "", ANY_LABEL.sub("a1a1a1a1", piece))
            if not equals or (length >= 8 and letter and digit) or not qualifies_bare(word) or (PLAIN_VALUE.fullmatch(pieces[0]) and CODE_ARGUMENT.fullmatch(piece)):
                break
        add(sign + piece)
        end += len(sign) + len(piece)
    if end == first or not (length >= 8 and letter and digit):
        return m.group(0)
    return pre + "[REDACTED]" + kept_behind(m, val[:end], equals) + val[end:]


# A Cookie or Set-Cookie header, or a JSON key of that name. The body ends at the line end, at an escaped line break and at the closing quote; a
# quoted value right after = belongs to it.
# WHY a run of backslashes is taken whole before what follows it is looked at: a lookahead over the run from each of its backslashes is quadratic.
COOKIE_ESCAPE = r"\\++(?![\"\x27`nr]|u000[aAdD])"
COOKIE_HEADER = re.compile(
    r"(?P<opener>(?<![A-Za-z0-9_-])(?:set-)?cookie(?:\\*+[\"\x27])?[ \t]*+:[ \t]*+(?:\[[ \t]*+)?(?:\\*+[\"\x27`])?)"
    # The quoted value comes first: = alone would be taken by the first branch, and the repeat does not go back.
    rf"(?P<body>(?:=\\*+[\"\x27][^\"\x27\\;\r\n]*+\\*+[\"\x27]|[^\r\n\"\x27`\\]|{COOKIE_ESCAPE})*+)",
    re.IGNORECASE,
)
COOKIE_PAIR = re.compile(
    r"(?P<pre>(?:\A|[;,])[ \t]*+(?P<name>[^=;,\s\"\x27\\]++)=(?:\\*+[\"\x27])?)" rf"(?P<val>(?:[^;\s\"\x27`\\]|{COOKIE_ESCAPE})++)"
)
COOKIE_ATTRIBUTES = {"path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "partitioned", "priority", "version", "comment"}


def cookie_repl(m: re.Match[str]) -> str:
    body = m.group("body")

    def hide(pair: re.Match[str]) -> str:
        val = pair.group("val")
        if pair.group("name").lower() in COOKIE_ATTRIBUTES or not qualifies_bare(val) or is_placeholder(val, body, pair.start("val")):
            return pair.group(0)
        if val.endswith(","):
            return pair.group("pre") + "[REDACTED],"
        # WHY judged at each pair: the header goes on to the end of the line, so a bracket around it stands before more text.
        # WHY 1000: looking at all of the header for each of many cookies would be quadratic.
        kept = "" if val[-1].isalnum() else kept_behind(m, body[max(0, pair.end() - 1000) : pair.end()])
        return pair.group("pre") + "[REDACTED]" + (kept if val.endswith(kept) else "")

    return m.group("opener") + COOKIE_PAIR.sub(hide, body)


# A user part without a colon that is long and qualifies is a token. [ is left out: a label is not judged again.
URL_TOKEN = re.compile(r"://(?P<password>[^/\s:@\"\x27?#\[\]]{16,}+)@")


def url_token_repl(m: re.Match[str]) -> str:
    password = m.group("password")
    return url_login_repl(m) if qualifies_bare(password) and not is_placeholder(password, m.string, m.start("password")) else m.group(0)


# The home folder of an account in a percent-encoded path.
PERCENT_HOME = re.compile(
    r"(?P<pre>%2[Ff](?P<root>Users|home)%2[Ff])(?P<name>(?!\$)(?:[\w.~@$+-]|%(?:20|2[BDEbde]|40|5[Ff]|7[Ee])|%27(?=[A-Za-z])|%[89A-Fa-f][0-9A-Fa-f])++)"
)


def percent_home_repl(m: re.Match[str]) -> str:
    name = m.group("name")
    shared = {"Public", "Default", "Default%20User", "All%20Users", "USER"} | ({"Shared"} if m.group("root") == "Users" else set())
    return m.group(0) if name in shared else m.group("pre") + "USER"


# An address with %40 for @. A local part may start right after another percent escape (mail%3Dname%40host). No image name (icon%402x.png).
PERCENT_MAIL = re.compile(
    r"(?:(?<![A-Za-z0-9._+%-])|(?<=%[0-9A-Fa-f]{2})(?<!%2[BbEe7])(?<!%[89A-Fa-f][0-9A-Fa-f]))(?P<local>(?:[A-Za-z0-9._+-]|%2[BbEe7]|%[89A-Fa-f][0-9A-Fa-f])++)%40(?!\d++(?:\.\d++)?x[.-]|\d++\.\d)"
    r"(?P<domain>(?:[A-Za-z0-9-]++\.)+[A-Za-z]{2,}+)(?![A-Za-z0-9-])"
)


FILE_ENDINGS = {
    "css", "gif", "gz", "html", "ico", "jar", "jpeg", "jpg", "js", "json", "lock", "mjs", "pdf", "png", "svg", "tar", "tgz", "toml", "ts", "txt",
    "webp", "whl", "yaml", "yml",
}
# What stands before such an ending in the name of a built file, and no top-level domain: icon%40dark.min.js, app%40latest.js.map.
BUILD_WORDS = {"bundle", "cjs", "development", "esm", "map", "min", "production", "umd"}
BUILD_HASH = re.compile(r"(?=[a-f]*\d)[0-9a-f]{6,}")


def percent_mail_repl(m: re.Match[str]) -> str:
    local, domain = m.group("local").lower(), m.group("domain").lower()
    parts = domain.split(".")
    is_file = False
    while len(parts) > 1 and (parts[-1] in FILE_ENDINGS or parts[-1] in BUILD_WORDS or (is_file and BUILD_HASH.fullmatch(parts[-1]))):
        is_file = parts.pop() in FILE_ENDINGS or is_file
    # icon%40dark.png and v%40latest.json are names of files, but name%40host.example.png holds an address.
    if is_file and len(parts) == 1:
        return m.group(0)
    if domain in ("users.noreply.github.com", "example.com", "example.org") or (local, domain) == ("noreply", "anthropic.com"):
        return m.group(0)
    return "[REDACTED EMAIL]"


def slug_rules(users: list[str]) -> list[Rule]:
    """A user name with a dot, a space or another sign stands in a Claude project folder name with - in its place."""
    slugs = sorted({re.sub(r"[\W_]", "-", u) for u in users if re.search(r"[\W_]", u)}, key=len, reverse=True)
    if not slugs:
        return []
    rx = re.compile(r"(?:(?<=-Users-)|(?<=-home-))(?:" + "|".join(map(re.escape, slugs)) + r")(?![^\W_])", re.IGNORECASE)
    return [("identity", rx, "USER")]


def rules_after_cred(users: list[str]) -> list[Rule]:
    # WHY after CRED: what CRED hides (the first pair of a cookie header, a password that holds %40) stays hidden whole; these rules see the rest.
    return [
        ("cred", COOKIE_HEADER, cookie_repl),
        *RULES_AFTER_CRED,
        *slug_rules(users),
        ("path", PERCENT_HOME, percent_home_repl),
        ("email", PERCENT_MAIL, percent_mail_repl),
    ]


# WHY a gate: each of these rules reads the whole text, so a text that cannot hold a match is not read. A rule runs when the lower-case text
# holds at least one string of every group.
NAME_HINTS = ("pass", "pwd", "secret", "token", "key", "cookie")
NEEDED: dict[re.Pattern[str], tuple[tuple[str, ...], ...]] = {
    COOKIE_HEADER: (("cookie",),),
    JOINED: (NAME_HINTS, (":", "="), (",", ";")),
    ASSIGNED: (NAME_HINTS, (":", "=")),
    TABLE_ROW: (NAME_HINTS, ("|",)),
    YAML_BLOCK: (NAME_HINTS, ("\n",), ("|", ">")),
    AUTHORIZATION: (("authorization",),),
    CURL_LINE: (("curl",),),
    DOCKER_LINE: (("docker",), ("login",)),
    PERCENT_HOME: (("%2f",),),
    PERCENT_MAIL: (("%40",),),
}


def may_match(rx: re.Pattern[str], lower: str, seen: dict[str, bool]) -> bool:
    """Whether the gate of rx is open. A rule with a gate hides only a value that holds a digit, so a text without one opens none."""
    groups = NEEDED.get(rx)
    if not groups:
        return True
    # WHY seen: each string is looked for once, not once for each rule that needs it.
    if "" not in seen:
        seen[""] = DIGIT.search(lower) is not None
    for group in ([""], *groups):
        for part in group:
            if part not in seen:
                seen[part] = part in lower
        if not any(seen[part] for part in group):
            return False
    return True


# WHY places: a pattern that is tried at every character of a long text costs more than all other steps, and few texts hold many of these words. Each
# function below lists, from left to right, every place where a match of its rules can begin. One place too many costs one try; a missing one shows a value.
NAME_STARTS = ("pass", "pwd", "secret", "token", "api", "access", "private", "client", "auth", "cookie", "session")
ASCII_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
# The other letters that re.IGNORECASE takes for i, s and k. The lower case of the first one is two characters, so the places would not fit.
FOLDED_LETTERS = "\u0130\u0131\u017f\u212a"
PART_START = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]")
BEHIND_ESCAPE = re.compile(r"(?<=%[0-9A-Fa-f]{2})")


class Searched:
    """A text with the words that the rules look for in it, each found once."""

    def __init__(self, text: str) -> None:
        self.text = text

    @cached_property
    def lower(self) -> str:
        return self.text.lower()

    @cached_property
    def names(self) -> list[int]:
        """Where a word of CRED or WORD can begin."""
        return self.find(*NAME_STARTS)

    def find(self, *words: str) -> list[int]:
        places: list[int] = []
        for word in words:
            at = self.lower.find(word)
            while at >= 0:
                places.append(at)
                at = self.lower.find(word, at + 1)
        return sorted(places)


Places = Callable[[Searched], Iterable[int]]


def at_words(*words: str) -> Places:
    """The rules that begin with one of these words."""
    return lambda searched: searched.find(*words)


def at_quoted_names(searched: Searched) -> Iterator[int]:
    """CRED reads the parts of a name before the word (DB_ of DB_PASSWORD) and a quote before them too."""
    text, done = searched.text, 0
    for word in searched.names:
        if word and text[word - 1] in ASCII_ALNUM:
            continue
        start = done + len(text[done:word].rstrip(ASCII_ALNUM + "_-"))
        if start and text[start - 1] in "\"\x27":
            if start > 1 and text[start - 2] == "\\":
                yield start - 2
            yield start - 1
        yield from (part.start() for part in PART_START.finditer(text, start, word + 1))
        done = word + 1


def at_cookies(searched: Searched) -> Iterator[int]:
    for word in searched.find("cookie"):
        if word >= 4 and searched.lower.startswith("set-", word - 4):
            yield word - 4
        yield word


def at_cells(searched: Searched) -> Iterator[int]:
    """The last | before each name."""
    done = 0
    for word in searched.names:
        bar = searched.text.rfind("|", done, word)
        if bar >= 0:
            yield bar
        done = word


def at_lines(searched: Searched) -> Iterator[int]:
    """The start of each line that holds a name."""
    done = 0
    for word in searched.names:
        line = searched.text.rfind("\n", done, word) + 1
        if line or not done:
            yield line
        done = word


def at_encoded_mail(searched: Searched) -> Iterator[int]:
    """The start of the run before each %40, and every place behind another escape in it."""
    text, done = searched.text, 0
    for sign in searched.find("%40"):
        start = done + len(text[done:sign].rstrip(ASCII_ALNUM + "._+%-"))
        yield start
        yield from (escape.start() for escape in BEHIND_ESCAPE.finditer(text, start + 1, sign))
        done = sign + 3


PLACES: dict[re.Pattern[str], Places] = {
    BEARER: at_words("bearer"),
    SSH: at_words("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"),
    CRED: at_quoted_names,
    CRED_ESCAPED: at_quoted_names,
    JOINED: lambda searched: searched.names,
    ASSIGNED: lambda searched: searched.names,
    COOKIE_HEADER: at_cookies,
    TABLE_ROW: at_cells,
    YAML_BLOCK: at_lines,
    AUTHORIZATION: at_words("authorization"),
    CURL_LINE: at_words("curl"),
    DOCKER_LINE: at_words("docker"),
    PERCENT_HOME: at_words("%2f"),
    PERCENT_MAIL: at_encoded_mail,
}


def sub_at(rx: re.Pattern[str], repl: Callable[[re.Match[str]], str], searched: Searched, places: Places) -> str:
    """rx.sub(repl, text), tried only at these places. Returns the same text object when nothing matches."""
    text = searched.text
    if not text.isascii() and any(letter in text for letter in FOLDED_LETTERS):
        return rx.sub(repl, text)
    parts: list[str] = []
    done = 0
    for at in places(searched):
        m = rx.match(text, at) if at >= done else None
        if m:
            parts += [text[done:at], repl(m)]
            done = m.end()
    return "".join(parts) + text[done:] if parts else text


# **value** after a name. The shield core takes the marks as part of the value, so this runs before it; a token is left to the core and its label.
# The value holds no ** itself, so it ends at the next one and a long run of names is read once.
BOLD_VALUE = re.compile(rf"(?P<pre>{KEY}{SIGN}\*\*)(?P<val>(?:(?!\*\*){VALUE_CHAR}){{8,}}+)(?=\*\*[.,;:|)\]}}]*+(?:\s|\Z))", re.IGNORECASE)


def hide_bold_values(text: str) -> tuple[str, int]:
    """Hide a qualifying value between ** marks and keep the marks."""
    hits = 0
    if "**" not in text:
        return text, hits

    def hide(m: re.Match[str]) -> str:
        nonlocal hits
        if TOKENS.search(m.group("val")):
            return m.group(0)
        out = form_repl(m)
        hits += out != m.group(0)
        return out

    return sub_at(BOLD_VALUE, hide, Searched(text), lambda searched: searched.names), hits


# After CRED, so they see only what it left.
RULES_AFTER_CRED: list[tuple[str, re.Pattern[str], Callable[[re.Match[str]], str]]] = [
    ("cred", ASSIGNED, form_repl),
    ("cred", TABLE_ROW, form_repl),
    ("cred", YAML_BLOCK, form_repl),
    ("cred", AUTHORIZATION, form_repl),
    ("cred", CURL_LINE, curl_repl),
    ("cred", DOCKER_LINE, docker_repl),
]


# JSON text: a line break or a tab is written \n or \t, so the word after it is glued to the letter n or t and no rule sees where it starts.
# WHY a string is matched with an optional closing quote: a pattern that fails on a missing one tries again from every escaped quote inside (quadratic).
JSON_STRING = re.compile(r"\"(?:[^\"\\\x00-\x1f]++|\\.)*+(?P<close>\"?)")
# A word of the rules whose first letter is also that of an escape (\t, \n, \b), right behind a backslash.
CUT_WORD = re.compile(r"\\(?:token|npm_|bearer)", re.IGNORECASE)
DASH_DECORATOR = re.compile(r"[+-]++@")
JSON_ESCAPE = re.compile(r"\\(?:u(?P<code>[0-9a-fA-F]{4})|(?P<char>.))")


def in_json_strings(text: str, change: Callable[[str], str]) -> str:
    """The text with change() applied to every JSON string that holds an escape."""

    def literal(m: re.Match[str]) -> str:
        found = m.group(0)
        if not m.group("close") or "\\" not in found:
            return found
        try:
            json.loads(found)
        except ValueError:
            return found
        return change(found)

    return JSON_STRING.sub(literal, text)


def unused_character(text: str) -> str:
    """A private-use character that the text does not hold, or "" when it holds all; no rule reads it as a letter, digit or space."""
    used = set(text)
    return next((chr(code) for code in range(0xE000, 0xF900) if chr(code) not in used), "")


def add_separators(text: str) -> tuple[str, str]:
    """Put a private-use character after each escape of a JSON string that stands for a sign or a space and has a word right after it.
    Returns the text and that character (empty when none was put in)."""
    if "\\" not in text:
        return text, ""
    sep = unused_character(text)
    if not sep:
        return text, ""

    def escape(m: re.Match[str]) -> str:
        code = m.group("code")
        boundary = not chr(int(code, 16)).isalnum() if code else m.group("char") in "ntrbf"
        after = m.string[m.end() : m.end() + 1]
        # A Stripe key right behind a backslash (rk_live_): the core has to see its first letter.
        if m.group("char") == "r" and m.string.startswith(("k_live_", "k_test_"), m.end()):
            return m.group(0)
        # A dash only before an at sign (\n-@app.post of a diff): a list or a rule of dashes needs no separator.
        starts = after.isalnum() or after in "_@+." or (after == "-" and DASH_DECORATOR.match(m.string, m.end()) is not None)
        return m.group(0) + sep if boundary and after and starts else m.group(0)

    out = in_json_strings(text, lambda found: JSON_ESCAPE.sub(escape, found))
    return (out, sep) if len(out) != len(text) else (text, "")


def drop_separators(text: str, sep: str, rules: Rules, *, file_terms: bool) -> tuple[str, Counter[str]]:
    """Take the separators out, then run the Python rules once more on the text as written.
    WHY once more: a text can look like a JSON string and be a Windows path (tools\\name), where the separator cut a name in two. What the rules
    hid before the separators existed stays hidden."""
    if not sep:
        return text, Counter()
    out, counts = text.replace(sep, ""), Counter[str]()
    # WHY not always: this pass costs as much as the first one. A separator can only cut a word that starts with the letter of the escape, and of the
    # words that the rules before the names look for these are all. An ssh line is read across its paths, so there it always runs.
    if CUT_WORD.search(out) or any(kind == "ssh-user" for kind, _, _ in rules.pre):
        out, counts = apply_rules(out, rules.pre)
    out, term_counts = apply_rules_outside_markers(out, rules.post, None, file_terms=file_terms)
    counts.update(term_counts)
    if rules.leftovers is not None:
        out, hits = hide_leftovers(out, rules.leftovers)
        if hits:
            counts["extra"] += hits
    return out, counts



def quote_bare_cards(text: str, kinds: list[str], nonce: str) -> str:
    """Put quotes around the marker of a card number that stood as a bare number in JSON: a label there is no JSON value."""
    marker = re.compile(rf"\[REDACTED-{nonce}-(\d+)\]")
    if not any(kinds[int(m[1])] == "payment-card" for m in marker.finditer(text)):
        return text

    def is_json(part: str) -> bool:
        try:
            json.loads(marker.sub("0", part))
        except (ValueError, RecursionError):
            return False
        return True

    # A marker inside a string is passed over with the string.
    # A sign, a fraction or an exponent around the number goes with it.
    token = re.compile(JSON_STRING.pattern + rf"|-?(?P<mark>{marker.pattern})(?:\.\d+)?(?:[eE][-+]?\d+)?")

    def quote(part: str) -> str:
        return token.sub(lambda m: f'"{m["mark"]}"' if m["mark"] else m[0], part)

    if text.lstrip()[:1] in ("{", "[") and is_json(text):
        return quote(text)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        # A whole record, or one member of an object that is printed over several lines.
        if marker.search(line) and (is_json(line) or is_json("{" + line.strip().removesuffix(",") + "}")):
            lines[i] = quote(line)
    # The elements of an array that is printed over several lines: every line between [ and ] has to be one.
    first: int | None = None
    for i, line in enumerate(lines):
        bare = line.strip()
        if first is not None and bare.startswith("]"):
            lines[first:i] = [quote(element) for element in lines[first:i]]
            first = None
        elif first is not None and not is_json("[" + bare.removesuffix(",") + "]"):
            first = None
        if bare.endswith("["):
            first = i + 1
    return "\n".join(lines)



# A letter written as an escape in front of an email address, or any other escape.
MAIL_ESCAPE = re.compile(r"\\(?:(?P<letter>u[0-9a-fA-F]{4})(?=[A-Za-z0-9._%+-]*+@[A-Za-z0-9])|.)")
# WHY a cheaper test first: most texts have no such place, and MAIL_ESCAPE needs every JSON string parsed.
LETTER_BEFORE_MAIL = re.compile(r"\\u[0-9a-fA-F]{4}[A-Za-z0-9._%+-]*+@")


def hide_emails(text: str, shield: Shield) -> tuple[str, dict[str, int]]:
    """The email op of the shield. WHY not alone: it reads ren\\u00e9@host from the u on, and the backslash left behind broke the JSON line."""
    if not LETTER_BEFORE_MAIL.search(text):
        return shield.email(text)
    mark = unused_character(text)
    if not mark:
        return shield.email(text)
    out, hits = shield.email(in_json_strings(text, lambda found: MAIL_ESCAPE.sub(lambda m: mark + m["letter"] if m["letter"] else m[0], found)))
    # The letter is a part of the address, so its backslash goes with it.
    return out.replace(f"{mark}[JANITOR-REDACTED:email]", "[JANITOR-REDACTED:email]").replace(mark, "\\"), hits


def git_toplevel(directory: str) -> str | None:
    # WHY shutil.which: bandit B607 flags a bare program name; no git on PATH returns None, as FileNotFoundError did.
    git = shutil.which("git")
    if git is None:
        return None
    try:
        out = subprocess.run(
            [git, "-C", directory, "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False, timeout=GIT_TIMEOUT_S
        )
    except FileNotFoundError:
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


def term_problem(t: str) -> str | None:
    # WHY one predicate: the 3-character floor and NOISY_NAMES decide what identity_terms silently drops, and main() must reject
    # exactly the same values up front (fail fast: a term the tool would not redact must not vanish and let the run exit 0). Two
    # copies of the rule could drift apart; this is the only place it lives. The reason never contains the value: it may be a real name.
    if len(t) < 3:
        return "a name must have at least 3 characters"
    if t.lower() in NOISY_NAMES:
        return "that name is reserved and is never redacted"
    return None


def identity_terms(extra: list[str], users_override: list[str], hosts_override: list[str]) -> tuple[list[str], list[str], list[str]]:
    # WHY the overrides REPLACE the detected identity and do not add to it: a fixture or parity run must not load the machine's real
    # account and host names at all (not even to redact them: they would sit in the process and in any report it prints), and a flag
    # that only added terms could never give that guarantee. An empty list means "detect", exactly as before.
    users: set[str] = set(users_override)
    hosts: set[str] = set(hosts_override)
    if not users_override:
        user_names = [os.path.basename(os.path.expanduser("~"))]
        # WHY try: getuser raises when USER and LOGNAME are unset and the uid has no passwd entry (containers); the home basename still applies.
        try:
            user_names.append(getpass.getuser())
        except (KeyError, OSError):
            pass
        for u in user_names:
            users.add(u)
    if not hosts_override:
        names = [socket.gethostname()]
        # WHY shutil.which: bandit B607 flags a bare program name; a missing scutil skips the lookup, as FileNotFoundError did.
        scutil = shutil.which("scutil") if sys.platform == "darwin" else None
        if scutil is not None:
            for key in ("LocalHostName", "ComputerName"):
                try:
                    res = subprocess.run([scutil, "--get", key], capture_output=True, text=True, timeout=5, check=False)
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    continue
                if res.returncode == 0 and res.stdout.strip():
                    names.append(res.stdout.strip())
        for n in names:
            name = n.removesuffix(".local")
            hosts.add(name)
            # WHY the first label too: prompts and logs show the short name of a machine, which the full name does not match.
            label = name.partition(".")[0]
            if QUALIFIED_HOST.fullmatch(name) and len(label) >= 5 and label.lower() not in GENERIC_HOSTS and not ADDRESS_PART.fullmatch(label):
                hosts.add(label)
    ex = list(extra)
    ex += [t for t in os.environ.get("SANITIZE_REPORTS_EXTRA", "").split(",")]

    def ok(t: str) -> bool:
        return term_problem(t.strip()) is None

    return (
        sorted({t for t in users if ok(t)}, key=len, reverse=True),
        sorted({t for t in hosts if ok(t)}, key=len, reverse=True),
        sorted({t.strip() for t in ex if ok(t)}, key=len, reverse=True),
    )


# A letter or a digit: a word character other than _.
ALNUM = r"[^\W_]"


def term_regex(terms: list[str], *, edge_aware: bool = False, source: Callable[[str], str] = re.escape, word: str = r"\w") -> re.Pattern[str] | None:
    if not terms:
        return None
    if not edge_aware:
        return re.compile(rf"(?<!{word})(?:" + "|".join(source(t) for t in terms) + rf")(?!{word})", re.IGNORECASE)
    # WHY edge-aware boundaries on the terms-file path (TRDD-LMW9LHXZ): a boundary is checked only on a term edge that is itself a word
    # character. A term edge that is punctuation ("alpha-") already ends the word, so a bracket label written next to it can no longer
    # turn a miss into a hit on the next run; together with the rounds in apply_term_rounds the output is a fixpoint reached in a bounded
    # number of rounds. Decided per term with re.match(r"\w"), the same class the lookarounds test.
    alternatives = []
    for t in sorted(terms, key=len, reverse=True):
        before = rf"(?<!{word})" if re.match(r"\w", t[0]) else ""
        after = rf"(?!{word})" if re.match(r"\w", t[-1]) else ""
        alternatives.append(before + source(t) + after)
    return re.compile("|".join(alternatives), re.IGNORECASE)


Rule = tuple[str, re.Pattern[str], Repl]
# (start, end, name) of a match or of a replacement in one text.
Hit = tuple[int, int, str]


class Rules(NamedTuple):
    """The Python rules in the order they run: pre (before the email pass), then the shield email op and the shield home op for these home literals (run by sanitize_text, not rules), then post (the uuid group, then the identity and extra terms).
    WHY the email and home ops sit between them (TRDD-L1I0FP5T): both rewrites live in the shield core, so they cannot be regex rules in the list. Email runs after the url and cred rules (a url password is already a label) and before the home op, which runs before the identity terms (a home name is replaced by the path rule, not by the USER label; a name in the local part of an address is hidden by email first)."""

    pre: list[Rule]
    homes: list[str]
    post: list[Rule]
    # The rewritten forms of the extra terms, for the last step (hide_leftovers); added once per run by add_leftovers, None when no term has one.
    leftovers: re.Pattern[str] | None = None

GROUPS = ("ssh-login", "uuid")
# Opt-in groups (--group NAME), off by default: ssh-login and uuid. ssh-login runs as a Python rule after the shield and before the rules above; its marker
# ([REDACTED]@) is never re-matched by those rules or by the shield email op: cred_repl skips it and the core email pass does not read it as an address (tests/test_groups.py pins it).
# WHY there is no pii group (TRDD-L1I0FP5T): payment card numbers are hidden on every run by the shared core rule (vendor/secrets-shield-core/core/cards.ts), reached through the shield bridge op "cards"
# (Shield.redact always sends that op). One rule on one code path: two copies of the card rule would drift apart. The shared rule hides LESS than the former Python
# rule by design: a bare 17 to 19 digit run with no card word before it, or a grouping that is not a standard card grouping, stays visible (KNOWN-MISSES.md of Emasoft/secrets-shield-core, at the tag pinned in UPSTREAM.json, lists the misses).
# --group pii is rejected by the argparse choices (exit 2), like the retired windows-home group (tests/test_groups.py pins both).
# One ssh-family command line (up to a newline, ; | or &), then every user@host inside it; this also covers ssh:// and sftp:// URLs.
SSH_CMD = re.compile(r"(?<![\w.-])(?:ssh|scp|sftp|rsync|mosh)(?![\w.-])[^\n;|&]*")
SSH_USER = re.compile(r"(?<![\w.-])([^\s@:/\"\x27<>\[\]]+)@(?=[A-Za-z0-9\[])")

# The uuid group (TRDD-MRU56J4R, issue Emasoft/reports-sanitizer-plugin#1): an 8-4-4-4-12 hex id of any version and either case, such as a Claude
# session or message id; trufflehog read such ids as npm tokens and blocked a release. Not when a letter or digit touches it on either side.
# WHY a post rule and not a pre rule like ssh-login: the post rules run only between marker spans (apply_rules_outside_markers), and the
# secret-shield marker carries a UUID in its ID field that restore parses (TRDD-RMZBXBU1); a pre rule would rewrite it.
# WHY the label has a space, not a dash: PROTECT matches only the [REDACTED X] form, so a second run keeps the label out of the shield call.
UUID = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![0-9A-Za-z])")

def ssh_cmd_repl(m: re.Match[str]) -> str:
    # git is a service account, not an identity: git@github.com stays visible.
    return SSH_USER.sub(lambda u: u.group(0) if u.group(1).lower() == "git" else "[REDACTED]@", m.group(0))

def group_rules(groups: tuple[str, ...]) -> list[Rule]:
    rules: list[Rule] = []
    if "ssh-login" in groups:
        rules.append(("ssh-user", SSH_CMD, ssh_cmd_repl))
    return rules


def url_login_repl(m: re.Match[str]) -> str:
    # redis://:${PASSWORD}@host names a value. With a user name it was hidden before and still is.
    if m.string.startswith("://:", m.start()) and is_placeholder(m.group("password"), m.string, m.start("password")):
        return m.group(0)
    for i in range(m.start() - 1, -1, -1):
        if not URL_SCHEME_CHAR.match(m.string, i):
            break
        if URL_SCHEME_START.match(m.string, i):
            # A port followed by a query assignment is not userinfo. A fragment cannot supply the equals sign.
            if URL_PORT_QUERY.match(m.string, m.start("password"), m.end("password")):
                break
            # Only actual PROTECT spans survive. Fresh Core placeholders have a different grammar
            # and still collapse with the rest of the login, as they did before this pass.
            markers = "".join(marker.group(0) for marker in PROTECT.finditer(m.string, m.start(), m.end()))
            return "://" + (markers or "[REDACTED]") + "@"
    return m.group(0)


def build_rules(terms: tuple[list[str], list[str], list[str]], groups: tuple[str, ...], *, file_terms: bool = False) -> Rules:
    # Only the home prefix is a path risk (it carries the account name): every other path is kept as written, so no information is lost
    # (owner order 2026-11-16: "never mask file paths ... simply replace all user paths prefixes with the prefix ~/"). The home rewrite itself
    # is the shield core redactHome (Shield.home), run between the pre and post rules by sanitize_text.
    pre: list[Rule] = [
        *group_rules(groups),
        ("key", PEM, "[REDACTED PRIVATE KEY]"),
        ("token", TOKENS, "[REDACTED TOKEN]"),
        ("bearer", BEARER, lambda m: f"{m.group(1)} [REDACTED]"),
        ("ssh", SSH, "[REDACTED SSH KEY]"),
        # Before CRED: a value that goes on after , or ; is read whole, before CRED takes its first part.
        ("cred", JOINED, joined_repl),
        ("cred", CRED, cred_keeping_marks),
        ("cred", CRED_ESCAPED, cred_repl),
        # Once more: what CRED or the core hid up to a ; goes on behind it (password=<value>&amp;<rest>), and only a second run hid that rest.
        ("cred", JOINED, joined_repl),
        *rules_after_cred(terms[0]),
        ("url", URL_LOGIN, url_login_repl),
        ("url", URL_TOKEN, url_token_repl),
    ]
    # The count("/") filter keeps a Unix home of at least two segments; it drops a Windows home literal (no slash), which redactHome's own Windows rule still rewrites.
    home = os.path.expanduser("~")
    homes = sorted({h for h in (home, os.path.realpath(home)) if h.count("/") >= 2})
    # UUIDs run first; then user and host identity rules run before extra terms.
    post: list[Rule] = [("uuid", UUID, "[REDACTED UUID]")] if "uuid" in groups else []
    # WHY before the names: they are hidden beside _ too, and john_x would become USER_x. No name with the same word boundaries can start or end inside
    # such a term, so none is cut in two. With file_terms all terms are looked for at the same time.
    joined = [] if file_terms else [t for t in terms[2] if "_" in t and re.fullmatch(r"\w+", t)]
    if joined:
        post.append(("extra", re.compile(rf"(?<!\w)(?:{'|'.join(map(re.escape, joined))})(?!\w)", re.IGNORECASE), "[REDACTED]"))
    # file_terms (a non-empty --extra-file): every term list, including --extra, SANITIZE_REPORTS_EXTRA and the identities, uses edge-aware boundaries.
    # WHY word=ALNUM for the names of the account and the host: they are hidden next to _ too (name_backup); an extra term keeps the word boundary.
    for kind, rx, label in (
        ("identity", term_regex(terms[0], edge_aware=file_terms, word=ALNUM), "USER"),
        ("identity", term_regex(terms[1], edge_aware=file_terms, word=ALNUM), "HOST"),
        ("extra", term_regex(terms[2], edge_aware=file_terms), "[REDACTED]"),
    ):
        if rx is not None:
            post.append((kind, rx, label))
    return Rules(pre, homes, post)


def apply_rules(text: str, rules: list[Rule]) -> tuple[str, Counter[str]]:
    counts: Counter[str] = Counter()
    searched = Searched(text)
    # Made once for all gates: a rule only writes labels, which add no name and no sign a later rule looks for.
    lower = searched.lower
    seen: dict[str, bool] = {}
    for kind, rx, repl in rules:
        if not may_match(rx, lower, seen):
            continue
        def wrapped(m: re.Match[str], repl: Repl = repl, kind: str = kind) -> str:
            out = repl(m) if callable(repl) else repl
            if out != m.group(0):
                counts[kind] += 1
            return out

        if rx is PEM:
            # WHY cut at the last END marker: every BEGIN with no END after it scanned to the end of the text (quadratic on many BEGIN lines).
            # A match can only end at an END marker, so cutting there gives the same matches. A body that cannot cross a second BEGIN was
            # rejected: it leaves a truncated key block visible. No END marker: the old regex could not match either, text is unchanged.
            end = 0
            for m in PEM_END.finditer(text):
                end = m.end()
            text = rx.sub(wrapped, text[:end]) + text[end:]
            continue
        places = PLACES.get(rx)
        if places is None:
            text = rx.sub(wrapped, text)
            continue
        if searched.text is not text:
            searched = Searched(text)
        text = sub_at(rx, wrapped, searched, places)
    return text, counts


# Private keys (guard_keys). WHY here and not left to the core or to PEM: both hide from a header to a footer or to the end of the text, so a report that only
# mentions a header lost everything after it. Here the text after a header must look like key material to be hidden, and a header that is only mentioned is parked,
# so the core never sees it. The header takes every header the core or PEM takes.
KEY_HEADER = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----")
# WHY not the label [REDACTED PRIVATE KEY] too: a header ends the key before it. In a block that was masked in part the label stands for some of the
# lines, and the lines behind it stayed visible.
# WHY the lookbehind: without it every backslash of a long run would scan the rest of the run.
KEY_BREAK = re.compile(r"\r\n|[\r\n\u2028\u2029]|(?<!\\)\\+(?:r\\+n|[rn])")
# Base64 characters as JSON writers escape them; what a copy from a web page or a terminal leaves inside a line (shown by neutralize_controls) is ignored.
KEY_ESCAPE = re.compile(r"(?<!\\)\\+(?:/|u00(?:2[bBfF]|3[dD]))")
KEY_NOISE = re.compile(r"<U\+[0-9A-F]{4,6}>|\\x[0-9a-f]{2}|(?<!\\)\\+t")
# WHY possessive repeats (*+, ++): a pad and a run share the plus sign and the backslash, and giving characters back would be quadratic on a run of them.
KEY_PAD = r"[\s\"',+\-|>#*\\]*+"
KEY_PREFIX = re.compile(rf"{KEY_PAD}(?:\d{{1,7}}(?:[:|.)\u2192-]|\s){KEY_PAD})?")
KEY_PREFIX_MAX = 16
KEY_SUFFIX = " \t\xa0\"',;|\\)]}*"
KEY_CONTENT = re.compile(r"=?[A-Za-z0-9+/]+={0,3}")
KEY_RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
KEY_INFO_NAME = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):\s")
KEY_INFO = re.compile(r"[A-Z][A-Za-z0-9-]*:(?:\s|$)")
# A hash of a commit or a file: its length and its letters are not those of a key line.
KEY_DIGEST = re.compile(r"(?<![A-Za-z0-9+/=])(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})(?![A-Za-z0-9+/=])")
KEY_DIGITS = re.compile(r"\d+")
# A name with two digits at most, or in camel case.
KEY_NAMED = re.compile(r"(?:[a-z]+|[A-Z][a-z]+|[A-Z]+)[0-9]{0,2}|[A-Z]?[a-z]+(?:[A-Z][a-z]+)++")
KEY_WORD = re.compile(r"[A-Z]?[a-z]{0,27}|[A-Z]{1,15}|[0-9]{1,15}")
# The start of a key line that somebody cut: the dots, the closing quote or the tag right after it are not key text.
# WHY the second form of the run: the pad takes a plus sign, which can be the last character before the padding.
KEY_CUT = re.compile(rf"{KEY_PAD}(?P<run>(?:[A-Za-z0-9+/]|\\{{1,4}}(?:/|u002[bBfF]))++={{0,2}}+|(?<=\+)={{1,2}})(?=\.\.\.|\u2026|[\"'\\<])")
# WHY not before a letter or a digit: the apostrophe of "don't" closes nothing.
KEY_CLOSE = re.compile(r"<|(?P<slashes>\\*)[\"\x27](?![A-Za-z0-9])")
KEY_AFFIX_MAX = 200
KEY_NAME = re.compile(r"[^:=]*[:=]\s*")
# How far below its last line with key text a key can go on, and after how many foreign lines a short line is no longer read as its end.
KEY_REACH = 100
KEY_GAP_MAX = 5


class KeyLine(NamedTuple):
    """One line after a header. kind: "" (empty), "body", "info" (Version: 1) or "other"; material: it holds 16 or more key characters; pure: the
    length of its key text when the line holds nothing else and it looks random; odd: it holds nothing else, and that is no name; learned: only the text around another key line made it readable."""

    kind: str
    material: bool = False
    pure: int = 0
    odd: bool = False
    learned: bool = False


def key_material(run: str) -> bool:
    """16 or more base64 characters that are not a word, a number or a path of such."""
    return len(run) >= 16 and any(not KEY_WORD.fullmatch(part) for part in run.strip("=").split("/"))


def random_run(run: str) -> bool:
    # WHY no digit is asked of 40 characters: a random line of that length can have none; a long name in camel case is left out by named.
    kinds = ("[a-z]", "[A-Z]") if len(run) >= 40 and not named(run) else ("[a-z]", "[A-Z]", "[0-9+]")
    return key_material(run) and all(re.search(chars, run) for chars in kinds)


def named(run: str) -> bool:
    """A run made of names, numbers or a path of them, also with an equals sign after it (pwd="..."): not the short end of a key."""
    # Two equals signs are the padding of a key, never an assignment.
    return not run.endswith("==") and all(KEY_WORD.fullmatch(part) or KEY_NAMED.fullmatch(part) for part in run.strip("=").split("/"))


def closes(text: str, line: int, cut: re.Match[str]) -> bool:
    """The line that starts here is one run, and the string or the tag around the key ends right after it."""
    close = KEY_CLOSE.match(text, cut.end())
    if close is None or close["slashes"] is None or not cut["run"].endswith("="):
        return close is not None
    # WHY the count: after an equals sign the quote can open a value (pwd="..."). The quote that closes a JSON string has one backslash less than its breaks.
    before = text[max(0, line - KEY_AFFIX_MAX) : line].rstrip("rn")
    return text[line - 1 : line] in ("r", "n") and len(before) - len(before.rstrip("\\")) == len(close["slashes"]) + 1


def judge_key_line(line: str) -> KeyLine:
    prefix = KEY_PREFIX.match(line)
    start = prefix.end() if prefix else 0
    content = line[start:].rstrip(KEY_SUFFIX)
    groups = content.split()
    if len("".join(line[:start].split())) <= KEY_PREFIX_MAX:
        # WHY: the prefix takes a plus sign as the mark of a diff line, but it is also a base64 character; before = or another plus it is key text.
        if not content.strip("=") and line.rstrip(KEY_SUFFIX).endswith(("++", "+=", "+==")):
            return KeyLine("body", odd=bool(content))
        if not content:
            return KeyLine("")
        if KEY_CONTENT.fullmatch(content):
            # An equals sign at the end of the line is padding, unless an empty value follows it (pwd="").
            padded = content.endswith("=") and not line[start + len(content) :].startswith(("\"\"", "\x27\x27"))
            return KeyLine("body", key_material(content), len(content) if random_run(content) else 0, padded or not named(content))
        if len(groups) > 1 and all(KEY_CONTENT.fullmatch(group) for group in groups):
            # WHY equal lengths for short groups: a key cut into columns has them, a sentence without punctuation does not.
            columns = len(groups) > 2 and len(groups[0]) >= 4 and {len(group) for group in groups[:-1]} == {len(groups[0])}
            if any(key_material(group) for group in groups) or (columns and sum(not KEY_WORD.fullmatch(group) for group in groups) > 1):
                return KeyLine("body", True)
    if any(key_material(run) for run in KEY_RUN.findall(KEY_DIGEST.sub("", line))):
        return KeyLine("body", True)
    # A key written on one line keeps its headers in front of it.
    if KEY_INFO_NAME.match(line, start) and any(random_run(group) or (key_material(group) and not named(group)) for group in groups):
        return KeyLine("body", True)
    return KeyLine("info" if KEY_INFO.match(line, start) else "other")


def after_affix(line: str, affix: list[str]) -> str | None:
    """The rest of a line that starts like the affix (literal parts and, between them, any number), or None."""
    pos = 0
    for i, part in enumerate(affix):
        if i % 2:
            digits = KEY_DIGITS.match(line, pos)
            if digits is None:
                return None
            pos = digits.end()
        # WHY the dash: grep writes file:3: before a match and file-4- before the lines around it.
        elif line[pos : pos + len(part)].replace(":", "-") == part.replace(":", "-"):
            pos += len(part)
        else:
            return None
    return line[pos:]


# The text before and after the key text of a line, cut at its numbers; the text after it is stored reversed, so both are read from their outer end.
Affixes = tuple[list[str], list[str]]


def key_affixes(before: str, after: str) -> Affixes | None:
    if len(before) > KEY_AFFIX_MAX or len(after) > KEY_AFFIX_MAX or not (before + after).strip():
        return None
    return re.split(r"(\d+)", before), re.split(r"(\d+)", after[::-1])


def read_key_line(line: str, known: list[Affixes | None]) -> KeyLine:
    """Judge a line as written, then without the text that stands around the header or around the last full key line (a log time, a file name, a tag)."""
    best = judge_key_line(line)
    for affixes in known:
        if best.pure or best.kind == "" or (best.kind == "body" and not best.material):
            break
        if affixes is None:
            continue
        rest = after_affix(line, affixes[0])
        inner = after_affix((line if rest is None else rest)[::-1], affixes[1])
        if rest is None and (inner is None or not "".join(affixes[1]).strip()):
            continue
        judged = judge_key_line(inner[::-1] if inner is not None else rest or "")
        if judged.pure or (judged.kind in ("", "body") and best.kind != "body") or (judged.kind == "info" and best.kind == "other"):
            best = judged._replace(learned=True)
    return best


def masked_piece(line: str) -> bool:
    """Whether a line whose labels were taken out holds nothing but pieces of key text. WHY: a key line that an earlier run cut in two is too short for
    the other tests."""
    pieces = line.split()
    return all(KEY_CONTENT.fullmatch(piece) for piece in pieces) and any(not named(piece) for piece in pieces)


def key_region(text: str, head: re.Match[str], limit: int) -> list[tuple[int, int]]:
    """The spans to hide for one header, up to the next header (limit). A span that starts at the header hides it; no such span: it is only mentioned."""
    # WHY + 5: a footer and the next header can share their dashes.
    footer = f"-----END {head.group(1)}-----"
    stop = text.find(footer, head.end(), limit + 5)
    whole = (head.start(), stop + len(footer))
    region_end = limit if stop < 0 else stop
    ends = [(m.start(), m.end()) for m in KEY_BREAK.finditer(text, head.end(), region_end)]
    lines = list(zip([head.end(), *(end for _, end in ends)], [*(start for start, _ in ends), region_end], strict=True))

    def plain(start: int, end: int) -> str:
        return KEY_NOISE.sub("", KEY_ESCAPE.sub("/", PROTECT.sub(" ", text[start:end])))

    window = max(0, head.start() - KEY_AFFIX_MAX)
    before = KEY_BREAK.split(text[window : head.start()])
    lead, trail = plain(head.start() - len(before[-1]), head.start()), plain(*lines[0])
    # WHY twice: a name with an equals sign or a colon can stand before the first line only (key: > ...), and the rest of the lead before every line.
    known: list[Affixes | None] = [None, key_affixes(lead, trail), key_affixes(KEY_NAME.sub("", lead, count=1), trail)]
    spans: list[tuple[int, int]] = []
    start: int | None = head.start()  # the start of the open part, None between two parts
    last = head.end()  # the end of its last line with key text
    clean = True  # every line so far is a key line
    seen = written = learned = False  # key text was seen, any text was seen, a line was read only by the text around it
    inside = False  # a label stands in the open part, so what follows it can be the rest of the key
    empty = gap = reached = 0  # reached: the number of the last line with key text
    tail: tuple[int, int] | None = None  # the key-like lines at the end of the region

    def hide(first: int, end: int) -> None:
        # WHY the closing characters are given back: they close the string or the list that holds the key, not the key.
        spans.append((first, first + len(text[first:end].rstrip(KEY_SUFFIX + "\r\n"))))

    for i, (a, b) in enumerate(lines):
        if i > reached + KEY_REACH:
            tail = None
            break
        line = plain(a, b)
        read = read_key_line(line, known)
        # WHY the look at the next line: a tag after the header (<br>) is text around a key only when a key line ends with it too.
        if i == 0 and read.kind == "other" and known[1] is not None and len(lines) > 1:
            follower = plain(*lines[1])
            if after_affix(follower[::-1], known[1][1]) is not None and read_key_line(follower, known).kind != "other":
                read, learned = KeyLine(""), True
        if read.kind == "body" and (run := KEY_RUN.search(line)):
            known[0] = key_affixes(line[: run.start()], line[run.end() :])
        if PROTECT.search(text, a, b):
            if (start is not None or ((seen or inside) and gap <= KEY_GAP_MAX)) and masked_piece(line):
                read = KeyLine("body", material=True)
            # A label written by an earlier run stands for key text only inside a key: before it, the second run would hide more than the first. A footer
            # says that the lines up to it are the key.
            elif not (seen or stop >= 0 or KEY_RUN.search(line)):
                read = KeyLine("other")
                inside = inside or start is not None
            elif not read.kind:
                read = KeyLine("body")
        foreign = read.kind == "other" or (read.kind == "info" and seen)
        clean = clean and not foreign
        if foreign and (start is not None or "-----BEGIN " in text[a:b]):
            tail = None
            if start is not None:
                cut = KEY_CUT.match(text, a, b)
                if cut and (random_run(cut["run"]) or (key_material(cut["run"]) and closes(text, a, cut)) or (seen and (not named(cut["run"]) or closes(text, a, cut)))):
                    seen, last, reached = True, cut.end(), i
                if seen:
                    hide(start, last)
                start = None
            # Another block (a certificate) starts here: nothing after it belongs to this key.
            if "-----BEGIN " in text[a:b]:
                break
            gap += 1
        elif start is None:
            # WHY 40 before any key text was seen: a shorter run after a mentioned header can be an id. After key text, a short line is the end of the key.
            near = (seen or inside) and gap <= KEY_GAP_MAX
            if read.pure >= 40 or ((seen or inside) and read.material) or (near and read.odd):
                start, last, seen, empty, gap, tail, reached = a, b, True, 0, 0, None, i
            elif (cut := KEY_CUT.match(text, a, b)) and (
                # An equals sign right before the end of the string is padding too.
                (near and cut["run"].endswith("=") and closes(text, a, cut))
                or (not named(cut["run"]) and (near or (len(cut["run"]) >= (16 if seen else 40) and random_run(cut["run"]))))
            ):
                # The end of a JSON string, with the rest of the record after it.
                hide(a, cut.end())
                seen, gap, tail, reached = True, 0, None, i
            else:
                # Empty lines, headers and short lines of a key are no foreign lines.
                gap += read.kind == "other"
                if foreign:
                    tail = None
                elif read.kind == "body":
                    tail = (a if tail is None else tail[0], b)
        elif read.kind == "body":
            written, learned, empty, last, reached = True, learned or read.learned, 0, b, i
            seen = seen or read.material
        elif not read.kind:
            empty += i > 0
            if empty == 2 and seen:
                hide(start, last)
                start = None
    if stop >= 0 and clean and written and (seen or (len(lines) > 1 and not learned)):
        return [whole]
    if start is not None and seen:
        hide(start, last)
    if stop >= 0 and spans and tail is not None:
        hide(*tail)
    return spans


def longest_start(copies: set[str]) -> Callable[[str], str]:
    """A function that gives the longest of the copies that a text starts with, or ""."""
    # WHY sorted: every copy that starts the text stands before it in this order, and each copy between the two starts with it as well. So only the
    # last copy before the text and the copies that this one starts with can match. Trying each copy on each text was quadratic with many keys.
    ordered = sorted(copies)
    shorter: list[int] = []
    chain: list[int] = []
    for i, copy in enumerate(ordered):
        while chain and not copy.startswith(ordered[chain[-1]]):
            chain.pop()
        shorter.append(chain[-1] if chain else -1)
        chain.append(i)

    def find(text: str) -> str:
        i = bisect_right(ordered, text) - 1
        while i >= 0 and not text.startswith(ordered[i]):
            i = shorter[i]
        return ordered[i] if i >= 0 else ""

    return find


def guard_keys(text: str, nonce: str) -> tuple[str, list[str | None], int]:
    """Swap every private key and every header that is only mentioned for a sentinel [JANITOR-REDACTED:rs<nonce>k<i>]. Returns the text, for each sentinel
    the header to put back (None: a key, it becomes the label), and the number of keys."""
    marks = list(KEY_HEADER.finditer(text))
    out: list[str] = []
    kept: list[str | None] = []
    copies: set[str] = set()
    encoded = "-----BEGIN%20" in text
    pos = hidden = 0

    def sentinel(original: str | None) -> str:
        kept.append(original)
        return f"[JANITOR-REDACTED:rs{nonce}k{len(kept) - 1}]"

    for i, head in enumerate(marks):
        spans = key_region(text, head, marks[i + 1].start() if i + 1 < len(marks) else len(text))
        mentioned = not spans or spans[0][0] != head.start()
        for start, end in [head.span(), *spans] if mentioned else spans:
            start = max(start, pos)
            original = text[start:end] if start < head.end() and mentioned else None
            if original is None:
                hidden += 1
                if encoded:
                    copies.add(quote(text[start:end], safe="!~*'()"))
            out += [text[pos:start], sentinel(original)]
            pos = end
    text = "".join(out) + text[pos:]
    # WHY the copies: the core also hid a hidden key where the same text holds it URL-encoded. A cut key has no footer, so the copy itself says where it ends.
    first, *rest = text.split("-----BEGIN%20")
    pieces = [first]
    # The longest one, since a cut copy can be the start of a whole one.
    find = longest_start(copies)
    for part in rest:
        block = "-----BEGIN%20" + part
        copy = find(block)
        pieces.append(sentinel(None) + block[len(copy) :] if copy else block)
    return "".join(pieces), kept, hidden


# WHY a ceiling on the terms-file rounds (TRDD-LMW9LHXZ): a bracket label never enables a neighbour match, but the USER and HOST labels are
# words, so identities that end where another begins (user "host-admin", host "user-box" on "host-admin-box-admin-box-...") can rewrite one
# segment per round with no bound. Measured in-process on the post stage only: the inputs of the parametrized stability cases take at most 2
# changing rounds (generated-host) and the exhaustive check takes at most 1; 8 leaves a wide margin. A text that does not settle is an input error.
MAX_TERM_ROUNDS = 8


class TermRoundsError(Exception):
    """The identity and extra terms did not reach a fixpoint within MAX_TERM_ROUNDS rounds; the input is reported as an error and not written."""


def label_sources(nonce: str | None) -> list[str]:
    """The regex sources of the spans no term may enter: secret-shield markers, PROTECT labels and, with a nonce, the parked Core marks."""
    sources = [SHIELD_MARKER_SOURCE, PROTECT.pattern]
    if nonce is not None:
        sources.append(rf"\[REDACTED-{re.escape(nonce)}-\d+\]")
    return sources


def merge_hits(hits: list[Hit]) -> list[tuple[int, int, set[str]]]:
    """Unite overlapping (not merely adjacent) hits into (start, end, the names of the hits in it), left to right."""
    merged: list[tuple[int, int, set[str]]] = []
    for start, end, name in sorted(hits):
        if merged and start < merged[-1][1]:
            first, last, names = merged[-1]
            merged[-1] = (first, max(last, end), names | {name})
        else:
            merged.append((start, end, {name}))
    return merged


def term_hits(text: str, rules: list[Rule]) -> list[Hit]:
    """Every match of these rules on the SAME text, named by its label for an identity (USER, HOST) and by its kind otherwise."""
    return [(m.start(), m.end(), str(repl) if kind == "identity" else kind) for kind, rx, repl in rules for m in rx.finditer(text)]


def apply_term_rounds(text: str, rules: list[Rule], marker_span: re.Pattern[str], uuid_first: bool) -> tuple[str, Counter[str], int]:
    """Terms-file post rules: rounds until a round changes nothing. Returns the text, the counts and the number of changing rounds."""
    # WHY positions and not a count per round: a USER label is a word, so a later round can match it again as a part of a longer term; that is still one
    # location. The label text cannot tell (a report may hold the word HOST), so written holds where each earlier replacement stands in the current text.
    written: list[Hit] = []

    def gap_edits(start_at: int, end_at: int) -> list[tuple[int, int, str, str]]:
        # Find the user, host and extra matches on the SAME gap text before applying any of them: applying one rule first could cut or
        # create a match of the next, which is what made two runs differ. Overlapping matches (not merely adjacent ones) form one
        # component: any extra hit makes it one [REDACTED], otherwise USER wins over HOST.
        gap = text[start_at:end_at]
        found: list[tuple[int, int, str, str]] = []
        for start, end, names in merge_hits(term_hits(gap, rules)):
            kind, label = ("extra", "[REDACTED]") if "extra" in names else ("identity", "USER" if "USER" in names else "HOST")
            if label != gap[start:end]:
                found.append((start_at + start, start_at + end, kind, label))
        return found

    for rounds in range(MAX_TERM_ROUNDS + 1):
        edits: list[tuple[int, int, str, str]] = []
        pos = 0
        for m in marker_span.finditer(text):
            edits += gap_edits(pos, m.start())
            if uuid_first and UUID.fullmatch(m.group(0)):
                edits.append((m.start(), m.end(), "uuid", "[REDACTED UUID]"))
            pos = m.end()
        edits += gap_edits(pos, len(text))
        if not edits:
            return text, Counter(kind for _, _, kind in written), rounds
        out: list[str] = []
        moved: list[Hit] = []
        pos = size = i = 0
        # The last, empty edit at the end of the text carries the rest of the text and of the earlier replacements.
        for start, end, kind, label in [*edits, (len(text), len(text), "", "")]:
            while i < len(written) and written[i][0] < end:
                # An earlier replacement inside this edit is the same location: it is dropped here and counted as this edit.
                if written[i][1] <= start:
                    moved.append((written[i][0] - pos + size, written[i][1] - pos + size, written[i][2]))
                i += 1
            out += [text[pos:start], label]
            size += start - pos + len(label)
            if label:
                moved.append((size - len(label), size, kind))
            pos = end
        text, written = "".join(out), moved
    raise TermRoundsError(f"identity and extra terms did not settle within {MAX_TERM_ROUNDS} rounds")


# What the rules before the extra rule write: the labels, and the replacements of a name or a home path.
# WHY whole words for the two names: HOST inside HOSTING is a part of the term, not a label, and must still match in any letter case.
REWRITTEN = re.compile(PROTECT.pattern + r"|(?<![^\W_])(?:USER|HOST)(?![^\W_])|%USERPROFILE%|~")
NAME_LABEL_REST = re.compile(r"(?<![^\W_])(?:USER|HOST)_\w|\w_(?:USER|HOST)(?![^\W_])")


def leftover_source(form: str, nonce: str) -> str:
    """The regex source of one rendered term: a label also matches a parked Core mark, which stands for a label in the text."""
    # WHY the lookahead: a term that ends in an opening bracket must not take the bracket of a label or of a mark.
    # WHY (?-i:): only a replacement written by a rule counts, and those have one spelling; the word "user" of a report is not the label USER.
    literal = r"\[(?-i:(?!(?:JANITOR-)?REDACTED))"
    source = ""
    pos = 0
    for m in REWRITTEN.finditer(form):
        mark = rf"|\[REDACTED-{re.escape(nonce)}-\d+\]" if m.group(0).startswith("[") else ""
        source += re.escape(form[pos : m.start()]).replace(r"\[", literal) + f"(?-i:{re.escape(m.group(0))}{mark})"
        pos = m.end()
    return source + re.escape(form[pos:]).replace(r"\[", literal)


def leftover_regex(forms: list[str], nonce: str, *, edge_aware: bool) -> re.Pattern[str] | None:
    """One pattern for all rendered terms (group leftover), longest first, with the word boundaries of the extra rule."""
    rx = term_regex(sorted(forms, key=len, reverse=True), edge_aware=edge_aware, source=lambda form: leftover_source(form, nonce))
    if rx is None:
        return None
    # WHY the labels and marks are alternatives of their own: a whole one is consumed here, so no leftover can start inside it (HOST-key in "Type: HOST-key").
    # WHY the first-character test: most characters of a report start no form, and trying 50 forms at each of them made a long line slow.
    first = "".join(re.escape(c) for c in sorted({form[0] for form in forms}))
    return re.compile(rf"(?=[{first}])(?P<leftover>{rx.pattern})|(?-i:{'|'.join(label_sources(nonce))})", re.IGNORECASE)


def hide_leftovers(text: str, pattern: re.Pattern[str]) -> tuple[str, int]:
    """Hide the extra terms that an earlier rule rewrote ("USER Smith" of "John Smith", "~/plan" of a home path); return the text and the number of places.
    WHY last: the earlier rules must see the text as it was written. A term hidden before them cut a home path, a name or an address in two, and the rest of
    it stayed visible. Here every hit is text that would otherwise stay visible, so this step can only hide more."""
    total = 0
    # WHY rounds: a [REDACTED] written here can complete a term whose rendering starts or ends with that label. Bounded, so a hostile chain stays linear.
    for _ in range(MAX_TERM_ROUNDS):
        hits = 0

        def hide(m: re.Match[str]) -> str:
            nonlocal hits
            if m.group("leftover") is None:
                return m.group(0)
            hits += 1
            return "[REDACTED]"

        text = pattern.sub(hide, text)
        if not hits:
            break
        total += hits
    return text, total


def keeping_labels(rules: list[Rule], labels: re.Pattern[str]) -> list[Rule]:
    """These term rules, refusing a match that starts or ends inside a label an earlier run wrote (the term token in [REDACTED TOKEN]).
    WHY not a split of the text at the labels: a term that holds a whole label must still match."""

    def keep(repl: Repl) -> Repl:
        def replace(m: re.Match[str]) -> str:
            # WHY the spans are read again for each new text and kept with it: each rule rewrites the text before the next one runs.
            if m.string != seen[0]:
                seen[0] = m.string
                spans[:] = [span.span() for span in labels.finditer(m.string)]
            for edge in (m.start(), m.end()):
                i = bisect_left(spans, (edge,)) - 1
                if i >= 0 and spans[i][0] < edge < spans[i][1]:
                    return m.group(0)
            return repl(m) if callable(repl) else repl

        seen: list[str | None] = [None]
        spans: list[tuple[int, int]] = []
        return replace

    return [(kind, rx, keep(repl)) for kind, rx, repl in rules]


def apply_rules_outside_markers(
    text: str, rules: list[Rule], nonce: str | None = None, *, file_terms: bool = False
) -> tuple[str, Counter[str]]:
    # Keep the legacy argv/env path. For file terms,
    # also protect the PROTECT labels and parked Core marks from literal matching.
    marker_span = MARKER_SPAN
    if file_terms and rules:
        sources = label_sources(nonce)
        uuid_first = rules[0][0] == "uuid"
        if uuid_first:
            # Treat a UUID as a protected replacement, not a source of new identity or extra hits.
            sources.append(UUID.pattern)
            rules = rules[1:]
        marker_span = re.compile("|".join(sources))
        # WHY rounds: protected spans are recomputed on the current text each round, so a label written in one round is protected in the next.
        term_text, term_counts, _ = apply_term_rounds(text, rules, marker_span, uuid_first)
        return term_text, term_counts

    counts: Counter[str] = Counter()
    out: list[str] = []
    pos = 0
    labels = re.compile("|".join(label_sources(nonce)))
    for m in marker_span.finditer(text):
        gap, gap_counts = apply_rules(text[pos : m.start()], keeping_labels(rules, labels))
        out += [gap, m.group(0)]
        counts.update(gap_counts)
        pos = m.end()
    tail, tail_counts = apply_rules(text[pos:], keeping_labels(rules, labels))
    counts.update(tail_counts)
    return "".join(out) + tail, counts


SKIP_GIT = ".git"
SKIP_SYMLINK = "symbolic link"
SKIP_NOT_REGULAR = "missing or not a regular file"


class Collected(NamedTuple):
    """What the PATHs hold: the files to read, the folders that could not be read, the entries left out with the reason, and the numbers of the
    PATHs (from 1) that are symbolic links themselves."""

    files: list[Path]
    walk_errors: list[OSError]
    skipped: list[tuple[Path, str]]
    linked: list[int]


def collect(paths: list[Path]) -> Collected:
    found = Collected([], [], [], [])
    for number, p in enumerate(paths, start=1):
        # WHY abspath: "." inside a .git folder has no name of its own.
        if os.path.basename(os.path.abspath(p)) == ".git":
            found.skipped.append((p, SKIP_GIT))
        elif p.is_symlink():
            # WHY not a skip: the user asked for this PATH, and a run that read nothing of it must not end as clean.
            found.linked.append(number)
        elif p.is_dir():
            # os.walk drops every walk error silently by default: an unreadable directory vanished from the list and --scan exited 0
            # having read nothing in it (fail open). onerror hands each error to main, which counts it as a file error.
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=found.walk_errors.append):
                folder = Path(dirpath)
                # WHY files too: in a worktree or a submodule .git is a file, and rewriting its path breaks the checkout.
                found.skipped.extend((folder / name, SKIP_GIT) for name in [*dirnames, *filenames] if name == ".git")
                dirnames[:] = [d for d in dirnames if d != ".git"]
                found.skipped.extend((folder / d, SKIP_SYMLINK) for d in dirnames if os.path.islink(folder / d))
                found.files.extend(folder / f for f in filenames if f != ".git")
        else:
            found.files.append(p)
    return found


def require_unchanged(path: Path, read_stat: os.stat_result) -> os.stat_result:
    """Raise when the file is no longer the one that was read (read_stat, from its open descriptor); return its present stat."""
    now = path.lstat()
    if any(getattr(now, field) != getattr(read_stat, field) for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns")):
        raise OSError(errno.EBUSY, "the file changed while it was read; it was left as it is")
    return now


def write_atomic(path: Path, data: bytes, read_stat: os.stat_result) -> int:
    """Replace the file that was read (read_stat, from its open descriptor); return how many hard links it had."""
    mode = path.stat().st_mode & 0o7777
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".sanitize-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        # WHY compared here, as late as possible: text another program wrote after the read would be lost under the replace.
        now = require_unchanged(path, read_stat)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return now.st_nlink


def exit_status(proc: subprocess.Popen[str]) -> int | None:
    # After stdout EOF the child may not be reaped yet, so a bare poll() can return None and the message would say "exit status None".
    # Wait briefly for the real status; None only when the process is genuinely still running.
    try:
        return proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return None


class ShieldError(Exception):
    """The shield core failed; not an OSError on purpose, so a dead shield is never counted as a file error."""


class Shield:
    """One long-lived bun process running shield_bridge.ts, spoken to in JSON lines."""

    def __init__(self, bun: str) -> None:
        self._bun = bun
        self._proc: subprocess.Popen[str] | None = None

    def _start(self) -> subprocess.Popen[str]:
        if self._proc is None:
            # cwd is the bridge folder: bun reads bunfig.toml (preload) and .env from its working directory, and this tool runs as a
            # pre-commit inside arbitrary repos.
            # stderr goes to DEVNULL on purpose: bun's stderr text can quote the text being scanned (a parse error prints its source
            # line), so copying it into a ShieldError message would print a value, which this tool promises never to do. Messages
            # carry bun's exit status instead.
            try:
                # ubs:ignore -- Shield.close() stops and waits on this process; run_stdin and main both call it in a finally
                self._proc = subprocess.Popen(
                    [self._bun, "run", str(BRIDGE)],
                    cwd=BRIDGE.parent,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                )
            except OSError as e:
                # WHY not left as an OSError: main counts one as an error of the file it was reading, and goes on without a shield.
                raise ShieldError(f"cannot start bun ({type(e).__name__})") from None
        return self._proc

    def redact(self, text: str) -> tuple[str, dict[str, int]]:
        """The shield core redact() followed by the core payment-card pass: the bridge op "cards", which every run uses."""
        return self._request({"op": "cards", "t": text})

    def email(self, text: str) -> tuple[str, dict[str, int]]:
        """The shield core email pass, with git clone addresses hidden too (the bridge op "email"): addresses become [JANITOR-REDACTED:email]."""
        return self._request({"op": "email", "t": text})

    def home(self, text: str, homes: list[str]) -> tuple[str, dict[str, int]]:
        """The shield core redactHome: home paths of the given home literals (and every Users or home path) become ~ or %USERPROFILE%."""
        return self._request({"op": "home", "t": text, "homes": homes})

    def _request(self, request: dict[str, object]) -> tuple[str, dict[str, int]]:
        proc = self._start()
        # WHY an explicit check, not assert: bandit B101 (CI Mega-Linter), and an assert is gone under python -O.
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("bun bridge started without stdin/stdout pipes")
        payload = json.dumps(request) + "\n"
        # WHY a deadline: a hung child must stop the run with an error, never wait forever (same rule as GIT_TIMEOUT_S). The timer kills the
        # child, which ends readline with an empty line; the Event tells that case apart (Timer.finished is also set by cancel()).
        # Hardening: no stall has been observed.
        # WHY it starts before the write: a child that does not read blocks a payload larger than the pipe; the kill ends that write with an OSError.
        deadline = BRIDGE_TIMEOUT_BASE_S + len(payload) / BRIDGE_BYTES_PER_S
        expired = threading.Event()

        def on_deadline() -> None:
            expired.set()
            proc.kill()

        timer = threading.Timer(deadline, on_deadline)
        timer.start()
        try:
            proc.stdin.write(payload)
            proc.stdin.flush()
            line = proc.stdout.readline()
        except OSError as e:
            if expired.is_set():
                raise ShieldError(f"the shield process did not answer within {deadline:.0f} s") from None
            raise ShieldError(f"cannot write to the shield process ({type(e).__name__}, exit status {exit_status(proc)})") from None
        finally:
            timer.cancel()
        if not line:
            if expired.is_set():
                raise ShieldError(f"the shield process did not answer within {deadline:.0f} s")
            raise ShieldError(f"the shield process ended without an answer (exit status {exit_status(proc)})")
        try:
            resp = json.loads(line)
        except ValueError:
            raise ShieldError("the shield answered with invalid JSON") from None
        if not isinstance(resp, dict):
            raise ShieldError("the shield answer is not an object")
        if "error" in resp:
            raise ShieldError(str(resp["error"]))
        out, hits = resp.get("t"), resp.get("h")
        if not isinstance(out, str) or not isinstance(hits, dict):
            raise ShieldError("the shield answer lacks t or h")
        return out, hits

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None:
            if proc.stdin is None or proc.stdout is None:
                raise RuntimeError("bun bridge started without stdin/stdout pipes")
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()


# WHY this pass exists (TRDD-G3MYQGZ3): reports pasted from terminals carry ANSI colour codes, bells and invisible bidi or
# zero-width characters. They garble a report when it is read, and a bidi override can make text read differently from
# what it is. ANSI sequences carry no content, so they are removed; every other control is shown as visible text, so the
# reader still sees that one was there. Tab, LF and CR are ordinary text. NUL is refused earlier as binary input, and a
# BOM is left alone, both pinned by tests/test_stdin_mode.py.
# WHY the invisible ranges are built with chr() (TRDD-G3MYQGZ3): a literal zero-width or bidi character in this source
# would be the very Trojan-source hazard the pass exists to expose, and ruff rejects it (PLE2502, PLE2515).
# WHY 0x180E and the tag block 0xE0000-0xE007F: the Mongolian vowel separator is invisible, and Unicode tag characters carry invisible text aimed at LLM readers.
INVISIBLE_RANGES = ((0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069), (0xE0000, 0xE007F))
# The third alternative is any ESC sequence that is not CSI or OSC: optional intermediates, then one final byte, so ESC 7
# and ESC 8 (save and restore cursor) and ESC c (reset) are removed whole, not left behind as a visible escape plus a digit.
# WHY an OSC body stops at a line break: a stray ESC ] with no end on its line removed every line up to the next bell or escape. With no end it is not
# a sequence, and the third alternative must not take its two characters either, so the control-character step shows the escape.
# DCS, APC, PM and SOS have no body here: only their two-character start is removed and the text after it stays.
ANSI_SEQUENCE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\n\r\x0b\x0c\x85\u2028\u2029]*(?:\x07|\x1b\\)|\x1b(?!\])[ -/]*[0-~]|\x9b[0-?]*[ -/]*[@-~]"
)
CONTROL_CHARACTER = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in INVISIBLE_RANGES) + "]")


def neutralize_controls(text: str) -> tuple[str, int]:
    """Remove ANSI escape sequences and show every other control character as visible text; return the text and the count."""
    stripped, removed = ANSI_SEQUENCE.subn("", text)

    def show(m: re.Match[str]) -> str:
        code = ord(m.group(0))
        return f"\\x{code:02x}" if code < 0x100 else f"<U+{code:04X}>"

    shown, escaped = CONTROL_CHARACTER.subn(show, stripped)
    return shown, removed + escaped


def hide_rests(text: str, kinds: list[str], nonce: str) -> str:
    """Hide what is left of an unquoted value behind the parked marker of an assignment."""
    # WHY: since v0.4.x the core hides such a value itself, but only up to one of these characters, and CRED then no longer sees one value:
    # password=<8 characters>&<the rest> showed the rest. The end is that of the CRED value class.
    # A label inside the rest is not cut: it can hold a space, where the rest would end.
    rest = re.compile(rf"\[REDACTED-{nonce}-(\d+)\](?P<rest>[&|<>#()\[\]{{}}`\\](?:(?!\[(?:JANITOR-)?REDACTED)[^\s\"\x27,;])*)")

    def hide(m: re.Match[str]) -> str:
        # The backslashes at the end belong to the quote or the line break after them, as in cred_repl.
        inner = m["rest"].rstrip("\\")
        if kinds[int(m[1])] != "assignment" or not inner:
            return m[0]
        mark = m[0][: m.start("rest") - m.start()]
        tail = m["rest"][len(inner) :]
        left = text[max(0, m.start() - 200) : m.start()].rstrip(" \t")
        if not left.endswith(("=", ":")):
            # A flag and a blank (--password <value>): signs alone close something around the command.
            return mark + tail if re.search(r"[^\W_]", inner) else m[0]
        start = name_start(text, max(0, m.start() - 200) + len(left) - 1)
        return mark + kept_after(text, start, left.endswith("="), mark + inner) + tail

    return rest.sub(hide, text)


def sanitize_text(text: str, rules: Rules, shield: Shield, nonce: str, *, file_terms: bool = False) -> tuple[str, Counter[str]]:
    """Run Core, Python, email, home and terms in order, restoring original markers whose sentinels survive Core."""
    text, control_hits = neutralize_controls(text)
    # WHY before the first shield op: the core hides everything after a header it sees.
    text, kept_headers, key_hits = guard_keys(text, nonce)
    text, sep = add_separators(text)
    text, bold_hits = hide_bold_values(text)
    originals: list[str] = []

    def protect(m: re.Match[str]) -> str:
        originals.append(m.group(0))
        return f"[JANITOR-REDACTED:rs{nonce}x{len(originals) - 1}]"

    # WHY the shield call always uses the bridge op "cards" (TRDD-L1I0FP5T): the card rule is on for every run (the --group pii opt-in is retired), and the card pass runs inside the same bridge request as redact(), so it needs no second round trip and no flag.
    # A sentinel [JANITOR-REDACTED:rs<nonce>x<i>] cannot give a card hit: the nonce is hex and every digit in it, and in <i>, follows a letter or a digit, and the card start is refused after one.
    shielded, hits = shield.redact(PROTECT.sub(protect, text))
    kinds: list[str] = []

    def park(m: re.Match[str]) -> str:
        if m.group(1).startswith(f"rs{nonce}x"):
            return m.group(0)
        kinds.append(m.group(1))
        return f"[REDACTED-{nonce}-{len(kinds) - 1}]"

    parked = SHIELD_MARK.sub(park, shielded)
    restored = re.sub(rf"\[JANITOR-REDACTED:rs{nonce}x(\d+)\]", lambda m: originals[int(m.group(1))], parked)
    headers: dict[int, str] = {}

    def park_key(m: re.Match[str]) -> str:
        header = kept_headers[int(m.group(1))]
        kinds.append("private-key")
        if header is not None:
            headers[len(kinds) - 1] = header
        return f"[REDACTED-{nonce}-{len(kinds) - 1}]"

    # WHY parked like a core marker: the rules below skip that form, so a header after a credential key (private_key: ...) is not taken for its value.
    restored = quote_bare_cards(re.sub(rf"\[JANITOR-REDACTED:rs{nonce}k(\d+)\]", park_key, restored), kinds, nonce)
    pre_done, counts = apply_rules(hide_rests(restored, kinds, nonce), rules.pre)
    # WHY the email pass is a shield op run here and no longer a Python regex rule (TRDD-L1I0FP5T step B): the email rule is shared with the live shield, so the address grammar lives in the core only. It runs exactly where the old EMAIL rule ran (after the cred and url rules, so a url password is already a label; before the home op and the identity terms), which keeps the --group ssh-login output as it was.
    # The labels and the markers already in the text are swapped for sentinels again, as for the first call, so a literal marker in a report is never relabelled. The op hides git clone addresses too (rule G off), so this tool hides nothing less than the Python rule did.
    # NO_ADDRESS goes the same way: the op then sees no at sign there, and the signs come back with the labels.
    emailed, email_hits = hide_emails(NOT_FOR_EMAIL.sub(protect, pre_done), shield)
    for kind, n in email_hits.items():
        # Fail fast, as for the home op: the email op reports only email.
        if kind != "email":
            raise ShieldError("the shield email op returned an unknown hit kind")
        counts[LEGACY_KINDS[kind][1]] += n
    pre_done = re.sub(rf"\[JANITOR-REDACTED:rs{nonce}x(\d+)\]", lambda m: originals[int(m.group(1))], emailed.replace("[JANITOR-REDACTED:email]", LEGACY_KINDS["email"][0]))
    # The parked [REDACTED-<nonce>-N] markers are in the text here; the home rules match only Users, home and slug shapes, so they cannot touch a marker (tests/test_shield_bridge.py pins a marker next to a home path).
    homed, home_hits = shield.home(pre_done, rules.homes)
    for kind, n in home_hits.items():
        # Fail fast: redactHome reports only home-path; any other kind means the core changed under this tool.
        if kind != "home-path":
            raise ShieldError("the shield home op returned an unknown hit kind")
        counts["path"] += n
    # WHY here: every shield op is done, and an --extra term that is a part of a header is still hidden.
    homed = re.sub(rf"\[REDACTED-{nonce}-(\d+)\]", lambda m: headers.get(int(m.group(1)), m.group(0)), homed)
    term_done, term_counts = apply_rules_outside_markers(homed, rules.post, nonce, file_terms=file_terms)
    counts.update(term_counts)
    if rules.leftovers is not None:
        term_done, leftover_hits = hide_leftovers(term_done, rules.leftovers)
        if leftover_hits:
            counts["extra"] += leftover_hits
    out = re.sub(rf"\[REDACTED-{nonce}-(\d+)\]", lambda m: LEGACY_KINDS.get(kinds[int(m.group(1))], TOKEN_LEGACY)[0], term_done)
    for kind, n in hits.items():
        counts[LEGACY_KINDS.get(kind, TOKEN_LEGACY)[1]] += n
    if key_hits:
        counts["key"] += key_hits
    if bold_hits:
        counts["cred"] += bold_hits
    out, late_counts = drop_separators(out, sep, rules, file_terms=file_terms)
    counts.update(late_counts)
    if control_hits:
        counts["control"] += control_hits
    return out, counts


# Terms of letters and single spaces: no shield or pre rule can change them (each needs a digit or punctuation, or one long run of letters), so their
# rendering needs no shield call. Bearer is left out because it is the one word a rule joins to the word after it.
PLAIN_TERM = re.compile(r"(?!.*\bbearer\b)[^\W\d_]{1,15}(?: [^\W\d_]{1,15})*", re.IGNORECASE)


def render_term(term: str, rules: Rules, shield: Shield, nonce: str, *, file_terms: bool) -> str:
    """The term as the rules before the extra rule leave it."""
    rules = rules._replace(post=[r for r in rules.post if r[0] != "extra"], leftovers=None)
    if PLAIN_TERM.fullmatch(term):
        return apply_rules_outside_markers(term, rules.post, nonce, file_terms=file_terms)[0]
    return sanitize_text(term, rules, shield, nonce, file_terms=file_terms)[0]


def add_leftovers(rules: Rules, terms: list[str], shield: Shield, nonce: str, *, file_terms: bool = False) -> Rules:
    """These rules with the pattern of the last step of sanitize_text. Called once per run, with the nonce of the run (the pattern names the parked marks)."""
    forms: set[str] = set()
    for term in terms:
        try:
            rendered = [render_term(term, rules, shield, nonce, file_terms=file_terms)]
            # The ssh-login rule needs the command word, which stands before the term and not in it.
            if "@" in term and any(kind == "ssh-user" for kind, _, _ in rules.pre):
                command = render_term(f"ssh {term}", rules, shield, nonce, file_terms=file_terms)
                if command.startswith("ssh "):
                    rendered.append(command.removeprefix("ssh "))
        except TermRoundsError:
            # In a text the extra rule still takes this term whole; it only has no settled leftover, which is no reason to stop the run.
            continue
        # WHY the ends are stripped: a term that begins or ends with a quote or a backslash would take a piece of the JSON around it and break the line.
        # WHY at least 3 letters or digits of its own (the floor of term_problem): a form that is only a label or ~ would hide every such label.
        ends = "\"\x27\\"
        changed = {form.strip(ends) for form in rendered if form != term}
        # WHY two are enough beside an underscore: USER_li is the rest of a term. One would hide a name such as USER_1 of a program.
        forms |= {form for form in changed if sum(c.isalnum() for c in REWRITTEN.sub("", form)) >= (2 if NAME_LABEL_REST.search(form) and not REWRITTEN.sub("", form).strip("_").isdigit() else 3)}
    return rules._replace(leftovers=leftover_regex(list(forms), nonce, edge_aware=file_terms))


def run_stdin(
    args: argparse.Namespace,
    mode: str,
    groups: tuple[str, ...],
    terms: tuple[list[str], list[str], list[str]],
    bun: str,
    *,
    file_terms: bool = False,
) -> int:
    """--stdin filter: the whole of stdin goes through the same rules a file gets. Write mode puts the redacted text on stdout and the
    report on stderr; --dry-run and --scan print only the report on stdout (never the input). The input is held in memory and sent to
    bun as one JSON line, so there is no size cap."""
    # main checks both standard streams before reading input or terms.
    try:
        raw = sys.stdin.buffer.read()
    except OSError as e:
        print(f"<stdin>: error: {e.strerror or type(e).__name__}", file=sys.stderr)
        return 1
    if b"\0" in raw[:NUL_PROBE]:
        print("<stdin>: error: binary input (NUL byte)", file=sys.stderr)
        return 1
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        print("<stdin>: error: input is not valid UTF-8", file=sys.stderr)
        return 1
    rules = build_rules(terms, groups, file_terms=file_terms)
    shield = Shield(bun)
    nonce = secrets.token_hex(6)
    try:
        rules = add_leftovers(rules, terms[2], shield, nonce, file_terms=file_terms)
        new_text, counts = sanitize_text(text, rules, shield, nonce, file_terms=file_terms)
    except ShieldError as e:
        # Fail closed: nothing has been written to stdout yet.
        print(f"sanitize-reports: shield core failed: {e}", file=sys.stderr)
        return 4
    except TermRoundsError as e:
        # Same as a file error: nothing has been written to stdout yet, and the message carries no term.
        print(f"<stdin>: error: {e}", file=sys.stderr)
        return 1
    finally:
        shield.close()

    changed = new_text != text
    n = sum(counts.values()) if changed else 0
    if mode == "write":
        # ONE bytes write after redaction is complete: fail closed (a shield failure above leaves stdout empty, never half-redacted
        # text) and no text-mode newline or locale translation, so an input with no finding is echoed byte-exact (CRLF, BOM kept).
        # It runs before the report so a failed write never leaves a "changed" summary on stderr next to exit status 1.
        try:
            sys.stdout.buffer.write(new_text.encode("utf-8") if changed else raw)
            sys.stdout.buffer.flush()
        except OSError as e:
            # Point stdout at devnull so the interpreter's exit-time flush of the buffered bytes does not raise a second time.
            # WHY close the opened descriptor: dup2 copies it onto stdout, and the original would otherwise stay open until exit.
            # It stays open when os.open reused the stdout number itself (stdout was already closed): closing it would undo the dup2.
            # ubs:ignore -- a raw descriptor, not a file object: it is closed right below, or kept when it became stdout itself
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            if devnull != sys.stdout.fileno():
                os.close(devnull)
            print(f"<stdout>: error: {e.strerror or type(e).__name__}", file=sys.stderr)
            return 1
    # In write mode stdout carries the text, so the report goes to stderr; --json is refused there (main), so it always lands on stdout.
    report = sys.stderr if mode == "write" else sys.stdout
    if args.json:
        records = [{"path": "<stdin>", "replacements": n, "kinds": dict(sorted(counts.items()))}] if changed else []
        summary = {"changed": int(changed), "replacements": n, "skipped": 0, "errors": 0}
        print(json.dumps({"mode": mode, "files": records, "summary": summary}), file=report)
    else:
        if changed:
            kind_list = ", ".join(sorted(counts))
            print(f"<stdin>: {n} replacements ({kind_list})", file=report)
        verb = "changed" if mode == "write" else "would change"
        print(f"summary: {verb} {int(changed)} files, {n} replacements, 0 skipped, 0 errors", file=report)
    return 3 if mode == "scan" and changed else 0


class PrivateArgumentParser(argparse.ArgumentParser):
    """argparse quotes the rejected argument in its messages, and that argument can be a private term (a mistyped --extra, a stray word):
    these errors name the option only, never a value."""

    def parse_private(self, argv: list[str] | None) -> argparse.Namespace:
        """parse_args, with the unrecognized arguments reported by option name (the part before =) or by number."""
        args, rest = self.parse_known_args(argv)
        if rest:
            names = [a.partition("=")[0] for a in rest]
            # A name that begins like an option that takes a value may have the value glued to it (--extraTERM).
            shown = [n for n in names if re.fullmatch(r"--[A-Za-z][A-Za-z0-9-]*", n) and not n.startswith(("--e", "--user", "--host", "--group"))]
            if len(shown) < len(rest):
                shown.append(f"{len(rest) - len(shown)} not shown")
            self.error("unrecognized arguments: " + ", ".join(shown))
        return args

    def error(self, message: str) -> NoReturn:
        # The last " could match " and " (choose from " are the ones argparse wrote; an earlier one can be a part of the value.
        if m := re.match(r"ambiguous option: --?[A-Za-z-]*", message):
            message = f"{m.group(0)} could match " + message.rpartition(" could match ")[2]
        elif m := re.match(r"(argument [^:]+: )invalid choice", message):
            message = f"{m.group(1)}invalid choice (choose from " + message.rpartition(" (choose from ")[2]
        elif m := re.match(r"(argument [^:]+: )ignored explicit argument", message):
            message = f"{m.group(1)}takes no value"
        super().error(message)


READ_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def argument_parser() -> PrivateArgumentParser:
    ap = PrivateArgumentParser(prog="sanitize-reports", description="Redact paths, secrets, emails and identity terms in text files, in place.")
    mode_group = ap.add_mutually_exclusive_group()
    mode_group.add_argument("--dry-run", action="store_true", help="report what would change, write nothing")
    mode_group.add_argument("--scan", action="store_true", help="write nothing; exit 3 when any file would change (a finding)")
    ap.add_argument("--json", action="store_true", help="print one JSON document on stdout instead of the per-file text lines (any mode)")
    ap.add_argument(
        "--stdin",
        action="store_true",
        help="filter mode: redact standard input and write the result to stdout (report and summary on stderr); with --dry-run or --scan "
        "nothing but the report goes to stdout; takes no PATH; the whole input is held in memory, there is no size cap",
    )
    ap.add_argument("--extra", action="append", default=[], metavar="TERM", help="additional term to redact (repeatable)")
    # WHY hidden exact aliases: --extra-file made these abbreviations of --extra ambiguous, so commands that worked before it stopped with an error.
    ap.add_argument("--e", "--ex", "--ext", "--extr", dest="extra", action="append", metavar="TERM", help=argparse.SUPPRESS)
    ap.add_argument(
        "--extra-file",
        action="append",
        default=[],
        type=Path,
        metavar="FILE",
        help="load additional literal terms from a UTF-8 file (one per line, at least one), repeatable; use a private file outside report inputs",
    )
    ap.add_argument(
        "--user",
        action="append",
        default=[],
        metavar="NAME",
        help="account name to redact as USER, repeatable; REPLACES the detected account and home-folder names (it does not add to them)",
    )
    ap.add_argument(
        "--host",
        action="append",
        default=[],
        metavar="NAME",
        help="host name to redact as HOST, repeatable; REPLACES the detected host names, with no gethostname or scutil call (it does not add to them)",
    )
    ap.add_argument(
        "--group",
        action="append",
        default=[],
        choices=GROUPS,
        help="enable an opt-in redaction group, repeatable, off by default: ssh-login = the user in ssh/scp/sftp/rsync/mosh user@host (git stays); "
        "uuid = 8-4-4-4-12 hex ids such as session and message ids -> [REDACTED UUID] (the ID of a secret-shield marker stays); "
        "payment card numbers are always hidden by the shared shield core rule, with no flag; it hides LESS than the former Python rule by design: a bare 17 to 19 digit run "
        "with no card word before it, or a non-standard grouping, stays visible (KNOWN-MISSES.md of Emasoft/secrets-shield-core lists the misses); --group pii is retired and exits 2",
    )
    ap.add_argument("paths", nargs="*", metavar="PATH", help="files or directories (default: <git toplevel of cwd>/reports)")
    return ap


def check_terms(ap: PrivateArgumentParser, args: argparse.Namespace) -> None:
    """Strip the terms of the command line in place; one that the tool would not redact ends the run."""
    # WHY an explicit --user/--host/--extra value (or a non-empty SANITIZE_REPORTS_EXTRA entry) the tool would not redact is a usage
    # error and not silently dropped: identity_terms filters what term_problem rejects, so such a value would vanish and the run would
    # exit 0 as if it had redacted it (fail fast). The message names the flag and the reason, never the value: it may be a real name.
    # Empty SANITIZE_REPORTS_EXTRA entries (a trailing or doubled comma) are not terms and stay skipped.
    for flag, values in (("--user", args.user), ("--host", args.host), ("--extra", args.extra)):
        for i, raw in enumerate(values):
            v = raw.strip()
            problem = term_problem(v)
            if problem:
                ap.error(f"{flag}: {problem}")
            values[i] = v
    for entry in os.environ.get("SANITIZE_REPORTS_EXTRA", "").split(","):
        problem = term_problem(entry.strip()) if entry.strip() else None
        if problem:
            ap.error(f"SANITIZE_REPORTS_EXTRA: {problem}")


def read_terms_file(ap: PrivateArgumentParser, where: str, extra_file: Path, *, stdin: bool) -> tuple[os.stat_result, list[str]]:
    """The identity of a terms file on disk and its terms. Every problem ends the run."""
    # Check the descriptor before reading; opening a FIFO must not block first.
    # Fixed diagnostics keep the private filename and terms out of CLI output.
    try:
        fd = os.open(extra_file, READ_FLAGS)
        try:
            extra_file_stat = os.fstat(fd)
            if stat.S_ISDIR(extra_file_stat.st_mode):
                ap.error(f"{where}: cannot read the terms file")
            if not stat.S_ISREG(extra_file_stat.st_mode):
                ap.error(f"{where}: expected a regular file")
            if stdin:
                try:
                    stdin_stat = os.fstat(sys.stdin.fileno())
                except (OSError, ValueError):
                    ap.error(f"{where}: cannot verify report input separation")
                if stat.S_ISREG(stdin_stat.st_mode) and os.path.samestat(extra_file_stat, stdin_stat):
                    ap.error(f"{where}: terms file overlaps report inputs")
            with os.fdopen(fd, encoding="utf-8-sig", closefd=False) as terms_stream:
                extra_text = terms_stream.read()
        finally:
            os.close(fd)
    except OSError:
        ap.error(f"{where}: cannot read the terms file")
    except UnicodeError:
        ap.error(f"{where}: expected UTF-8 text")
    terms: list[str] = []
    for line_number, raw in enumerate(extra_text.split("\n"), start=1):
        if neutralize_controls(raw)[1]:
            ap.error(f"{where} line {line_number}: control characters are not allowed")
        v = raw.strip()
        if not v:
            continue
        problem = term_problem(v)
        if problem:
            ap.error(f"{where} line {line_number}: {problem}")
        terms.append(v)
    # WHY an error (fail fast, as for a term the tool would drop): a file with no term, such as one that was never filled in, would hide nothing and exit 0.
    if not terms:
        ap.error(f"{where}: the terms file holds no term")
    return extra_file_stat, terms


def find_targets(ap: PrivateArgumentParser, args: argparse.Namespace) -> list[Path]:
    """The files and folders to read: none with --stdin, the given paths, or the reports folder of this repository."""
    if args.stdin:
        return []
    if args.paths:
        return [Path(p) for p in args.paths]
    try:
        top = git_toplevel(os.getcwd())
    except subprocess.TimeoutExpired:
        # WHY ap.error and not a traceback: the CLI reports every failure as one fixed line with a set exit status.
        ap.error(f"git rev-parse --show-toplevel did not answer within {GIT_TIMEOUT_S} s")
    if top is None:
        ap.error("no PATH given and the current directory is not inside a git repository")
    return [Path(top) / "reports"]


def main(argv: list[str] | None = None) -> int:
    ap = argument_parser()
    args = ap.parse_private(argv)
    mode = "scan" if args.scan else "dry-run" if args.dry_run else "write"
    groups = tuple(g for g in GROUPS if g in args.group)

    check_terms(ap, args)

    # Reject incompatible modes before opening a private terms file.
    if args.stdin and args.paths:
        ap.error("--stdin reads standard input and takes no PATH")
    # WHY: Path("") is Path("."), so `sanitize-reports "$DIR"` with DIR unset would rewrite the current folder, and nothing keeps
    # the replaced text (issue #9).
    if "" in args.paths:
        ap.error("PATH is empty (an unset shell variable?); pass . for the current folder")
    if args.stdin and args.json and mode == "write":
        ap.error("--json cannot be combined with --stdin in write mode: stdout carries the redacted text (use --dry-run or --scan)")
    if args.stdin:
        if sys.stdin is None:
            print("<stdin>: error: standard input is closed", file=sys.stderr)
            return 1
        if sys.stdout is None:
            print("<stdout>: error: standard output is closed", file=sys.stderr)
            return 1

    file_terms = False
    extra_file_stats: list[os.stat_result] = []
    # WHY a loop (one check set per file): with a single value the last --extra-file silently replaced the earlier ones, so their terms stayed visible and
    # the run exited 0. Every file is read and checked here, before the first report is touched.
    for file_number, extra_file in enumerate(args.extra_file, start=1):
        # The position on the command line tells several files apart; the path is private and is never printed.
        where = "--extra-file" if len(args.extra_file) == 1 else f"--extra-file number {file_number}"
        extra_file_stat, file_lines = read_terms_file(ap, where, extra_file, stdin=args.stdin)
        extra_file_stats.append(extra_file_stat)
        args.extra += file_lines
        file_terms = True

    targets = find_targets(ap, args)
    # WHY a position and not the text once extra terms were given: a mistyped command can put a private term in the place of a PATH.
    has_terms = bool(args.extra) or any(entry.strip() for entry in os.environ.get("SANITIZE_REPORTS_EXTRA", "").split(","))

    def target_name(number: int) -> str:
        if has_terms:
            return f"PATH number {number}" if args.paths else "the reports folder of this git repository"
        return str(targets[number - 1])

    for number, t in enumerate(targets, start=1):
        # WHY the except: a name that is too long or a folder that cannot be searched raises here, and the traceback would print the PATH, which can be a term.
        try:
            problem = None if t.exists() or t.is_symlink() else "no such file or directory"
        except OSError:
            problem = "cannot read the file or directory"
        if problem:
            ap.error(f"{problem}: {target_name(number)}")

    preflight_files = None
    if extra_file_stats and not args.stdin:
        preflight_files = collect(targets)
        # Check every candidate before processing the first; inode comparison catches hardlinks.
        for candidate in preflight_files.files:
            try:
                candidate_stat = candidate.stat(follow_symlinks=False)
            except OSError:
                ap.error("--extra-file: cannot verify report input separation")
            if any(os.path.samestat(terms_stat, candidate_stat) for terms_stat in extra_file_stats):
                ap.error("--extra-file: terms file overlaps report inputs")

    bun = shutil.which("bun")
    # WHY two messages: telling someone with a broken plugin copy to install bun sends them the wrong way (shield_scan_cli.py splits the same way).
    if bun is None:
        print("sanitize-reports: bun is required (the secret shield core runs in bun): https://bun.sh", file=sys.stderr)
        return 4
    if not BRIDGE.is_file():
        print(f"sanitize-reports: the shield bridge is missing: {BRIDGE} (the plugin copy is incomplete; reinstall it)", file=sys.stderr)
        return 4

    terms = identity_terms(args.extra, args.user, args.host)
    if args.stdin:
        return run_stdin(args, mode, groups, terms, bun, file_terms=file_terms)
    rules = build_rules(terms, groups, file_terms=file_terms)
    changed = errors = total = 0
    file_records: list[dict[str, object]] = []
    skip_records: list[dict[str, str]] = []
    extra_rules = [rule for rule in rules.post if rule[0] == "extra"]

    def shown_name(entry: Path | str) -> str:
        # WHY the extra terms are hidden here: a file name can hold a private term.
        # WHY never the original name: a term inside a terminal code is removed with the code, so no rule matches and only the original still holds it.
        return apply_rules(neutralize_controls(str(entry))[0], extra_rules)[0]

    def skip(entry: Path, reason: str) -> None:
        shown = shown_name(entry)
        skip_records.append({"path": shown, "reason": reason})
        print(f"{shown}: skipped: {reason}", file=sys.stderr)

    shield = Shield(bun)
    # Keep the parked Core nonce shorter than a UUID: the no-extra post path still scans these placeholders.
    nonce = secrets.token_hex(6)

    try:
        rules = add_leftovers(rules, terms[2], shield, nonce, file_terms=file_terms)
        found = preflight_files if preflight_files is not None else collect(targets)
        for err in found.walk_errors:
            errors += 1
            print(f"{shown_name(str(err.filename))}: error: {err.strerror or type(err).__name__}", file=sys.stderr)
        for number in found.linked:
            errors += 1
            print(f"{neutralize_controls(target_name(number))[0]}: error: symbolic link, not followed", file=sys.stderr)
        for entry_path, reason in found.skipped:
            skip(entry_path, reason)
        for f in found.files:
            try:
                if f.is_symlink():
                    skip(f, SKIP_SYMLINK)
                    continue
                if not f.is_file():
                    skip(f, SKIP_NOT_REGULAR)
                    continue
                # Check the descriptor we read, not only the path seen by preflight.
                # This does not pin the destination of the later write_atomic call, which compares the path with opened_stat again.
                fd = os.open(f, READ_FLAGS | getattr(os, "O_NOFOLLOW", 0))
                try:
                    # WHY before the read: text added while the file is read then shows as a difference too.
                    opened_stat = os.fstat(fd)
                    if not stat.S_ISREG(opened_stat.st_mode):
                        skip(f, SKIP_NOT_REGULAR)
                        continue
                    if any(os.path.samestat(terms_stat, opened_stat) for terms_stat in extra_file_stats):
                        # Unlike preflight, this can happen after some reports were processed.
                        errors += 1
                        print("<report>: error: --extra-file: terms file overlaps report inputs", file=sys.stderr)
                        continue
                    with os.fdopen(fd, "rb", closefd=False) as report_stream:
                        raw = report_stream.read()
                finally:
                    os.close(fd)
                if b"\0" in raw[:NUL_PROBE]:
                    skip(f, "binary")
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    skip(f, "not UTF-8")
                    continue
                new_text, counts = sanitize_text(text, rules, shield, nonce, file_terms=file_terms)
                # WHY here too, in every mode: text added to a clean report during the run was never read, so the file must not count as clean.
                require_unchanged(f, opened_stat)
                if new_text == text:
                    continue
                links = write_atomic(f, new_text.encode("utf-8"), opened_stat) if mode == "write" else 1
                n = sum(counts.values())
                total += n
                changed += 1
                # WHY the name as it is without extra terms: the output of such a run stays byte for byte.
                file_records.append({"path": shown_name(f) if extra_rules else str(f), "replacements": n, "kinds": dict(sorted(counts.items()))})
                if not args.json:
                    kind_list = ", ".join(sorted(counts))
                    print(f"{shown_name(f)}: {n} replacements ({kind_list})")
                if links > 1:
                    # WHY an error after a good write: the replace gave this name a new file, so the old text lives on under the other name.
                    errors += 1
                    print(f"{shown_name(f)}: error: the file had another hard link, whose name still holds the old text", file=sys.stderr)
            except OSError as e:
                errors += 1
                # WHY the name is neutralized: a file name can carry ESC, bidi or control characters that would reach the terminal.
                print(f"{shown_name(f)}: error: {e.strerror or type(e).__name__}", file=sys.stderr)
            except TermRoundsError as e:
                # WHY a file error and not a partial write: the terms did not settle, so no output is known to be stable; the file is left
                # as it was. The message is fixed (no term, no text); only the neutralized path is shown, as for every file error.
                errors += 1
                print(f"{shown_name(f)}: error: {e}", file=sys.stderr)
    except ShieldError as e:
        # Fail closed: the file being processed was not written.
        print(f"sanitize-reports: shield core failed: {e}", file=sys.stderr)
        # WHY the aborted list: with --json nothing reached stdout, so a caller could not tell which files were already rewritten in
        # write mode. It goes to stderr; stdout stays empty on exit 4 as the module docstring says.
        if args.json and file_records:
            print(json.dumps({"aborted": True, "files": file_records}), file=sys.stderr)
        return 4
    finally:
        shield.close()

    skipped = len(skip_records)
    if args.json:
        summary = {"changed": changed, "replacements": total, "skipped": skipped, "errors": errors}
        document: dict[str, object] = {"mode": mode, "files": file_records, "summary": summary}
        # WHY only when something was skipped: a run that read every file keeps the document its callers already know.
        if skip_records:
            document["skipped"] = skip_records
        print(json.dumps(document))
    else:
        verb = "changed" if mode == "write" else "would change"
        print(f"summary: {verb} {changed} files, {total} replacements, {skipped} skipped, {errors} errors")
    # Precedence (module docstring): 1 before 3, because a scan that could not read every file has not proven what the findings are.
    if errors:
        return 1
    return 3 if mode == "scan" and changed else 0


if __name__ == "__main__":
    sys.exit(main())
