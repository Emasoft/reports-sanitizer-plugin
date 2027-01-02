"""Regex rules must run in linear time on long hostile lines (the cred, url and key rules were quadratic)."""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("sanitize_reports", ROOT / "src" / "sanitize_reports.py")
assert _spec is not None and _spec.loader is not None
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)

LIMIT_S = 5.0
# WHY the fixtures are built at run time: a literal key header or a user:password URL in the source trips the secret scanners that gate
# every commit and publish of this plugin, although the values here are fake.
DASHES = "-" * 5
BEGIN = f"{DASHES}BEGIN PRIVATE KEY{DASHES}"
END = f"{DASHES}END PRIVATE KEY{DASHES}"
URL_WITH_LOGIN = "https://user:" + "pa55" + "word@host/x"


def rule(kind: str) -> list[tuple]:
    return [r for r in sr.build_rules(([], [], []), ()).pre if r[0] == kind]


def timed(kind: str, text: str) -> tuple[str, float]:
    start = time.process_time()
    out, _ = sr.apply_rules(text, rule(kind))
    return out, time.process_time() - start


def test_cred_rule_linear_on_underscore_runs() -> None:
    """16000 "a_" segments on one line must not backtrack quadratically (old code: about 20 s)."""
    _, elapsed = timed("cred", "a_" * 16000)
    assert elapsed < LIMIT_S


def test_url_rule_linear_on_dotted_chain() -> None:
    """64000 "a." segments on one line must not backtrack quadratically (old code: over 5 s; 16000 took only 1.4 s, too little to fail)."""
    _, elapsed = timed("url", "a." * 64000)
    assert elapsed < LIMIT_S


def test_key_rule_linear_on_many_begin_lines() -> None:
    """16000 BEGIN lines with no END must not scan to the end of the text each time (4000 took only 1.6 s on the old code, too little to fail)."""
    _, elapsed = timed("key", f"{BEGIN}\n" * 16000)
    assert elapsed < LIMIT_S


def test_truncated_key_block_stays_hidden() -> None:
    """A BEGIN with no END before a complete block: the truncated body and the complete body are both hidden, as before."""
    text = f"{BEGIN}\nTRUNCATEDBODY\n{BEGIN}\nSECONDBODY\n{END}\ntail\n"
    out, _ = timed("key", text)
    assert "TRUNCATEDBODY" not in out
    assert "SECONDBODY" not in out
    assert out.endswith("tail\n")


def test_url_credential_after_long_dotted_chain_is_hidden() -> None:
    """A credential after a 40-segment dotted chain is still hidden (only the start of the chain stays visible)."""
    out, _ = timed("url", "a." * 40 + URL_WITH_LOGIN)
    assert "pa55word" not in out


def test_cred_key_segment_cap() -> None:
    """A quoted key with 32 segments and an unquoted key with 40 segments are both hidden."""
    quoted, _ = timed("cred", "\"" + "x_" * 32 + "secret\": \"abcdefgh12\"")
    assert "abcdefgh12" not in quoted
    unquoted, _ = timed("cred", "x_" * 40 + "secret=abcdefgh12")
    assert "abcdefgh12" not in unquoted


def test_file_name_with_escape_is_shown_escaped() -> None:
    """A file name carrying an ANSI sequence or a bidi override must not reach the terminal raw: ANSI is removed, bidi is shown."""
    shown, count = sr.neutralize_controls("report\x1b[31m" + chr(0x202E) + "dm.exe")
    assert shown == "report<U+202E>dm.exe"
    assert count == 2


def test_extra_file_terms_linear_on_hyphen_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    """WHY: fixpoint rounds over overlapping file terms ("alpha-" repeated, then "bravo") must not be quadratic on a long hyphen chain."""
    monkeypatch.delenv("SANITIZE_REPORTS_EXTRA", raising=False)
    # Built as main builds them for a non-empty terms file; explicit identities, so the real account and host names are never loaded.
    rules = sr.build_rules(sr.identity_terms(["alpha-", "bravo"], ["synthuserzz"], ["synthhostzz"]), (), file_terms=True).post
    text = "alpha-" * 16000 + "bravo"
    start = time.process_time()
    out, _ = sr.apply_rules_outside_markers(text, rules, None, file_terms=True)
    elapsed = time.process_time() - start
    assert out == "[REDACTED]" * 16001
    assert elapsed < LIMIT_S

BS = chr(92)
ESCAPED_KEY = "password" + BS + "\": " + BS + "\""


@pytest.mark.parametrize(
    "text",
    [
        ESCAPED_KEY + BS * 200_001,
        ESCAPED_KEY + (BS * 3 + "\"") * 60_000,
        ESCAPED_KEY + (BS * 2 + "u00e4") * 60_000,
        ESCAPED_KEY + (BS * 3 + "u00e4") * 60_000,
        ESCAPED_KEY + "a" * 200_000,
        (ESCAPED_KEY + BS * 2 + "n") * 16_000,
        ("password=" + BS * 3 + "\"") * 16_000,
        (ESCAPED_KEY + "abcdefg" + BS * 2) * 16_000,
    ],
    ids=["backslashes", "escaped-quotes", "inner-unicode", "outer-unicode", "no-close", "many-keys", "keys-in-value", "key-after-escape"],
)
def test_cred_rule_linear_on_escaped_values_without_an_end(text: str) -> None:
    """The escapes of a JSON-escaped value have one reading each, so a value with no closing quote must not backtrack."""
    _, elapsed = timed("cred", text)
    assert elapsed < LIMIT_S


NONCE = "abcdefabcdef"
MARK = f"[REDACTED-{NONCE}-0]"
# Rendered forms of 50 terms: home, identity and label leftovers, some of them the start of others.
FORMS = [f"~/client-{'acme-' * (i % 7)}{i}" for i in range(30)] + [f"USER Smith {i}" for i in range(10)] + [f"[REDACTED TOKEN] kestrel {i}" for i in range(9)] + ["[REDACTED]-abc"]


@pytest.mark.parametrize("edge_aware", [False, True], ids=["argument", "file"])
@pytest.mark.parametrize(
    "text",
    [
        "~/client-acme-acme-" * 10_000,
        "~" * 200_000,
        "USER Smith " * 18_000,
        MARK + " kestrel " + "x" * 200_000,
        (MARK + " kestrel ") * 7_000,
        f"[REDACTED-{NONCE}-" + "1" * 200_000,
        "[REDACTED " + "A" * 200_000,
        "[REDACTED" * 22_000,
        "[REDACTED-BY-SECRET-SHIELD. Type: " + "a" * 200_000,
        "[REDACTED]" + "-abc" * 50_000,
    ],
    ids=["home-near-miss", "tildes", "identity-near-miss", "long-line", "marks", "mark-digits", "label-letters", "label-starts", "shield-marker", "chain"],
)
def test_leftovers_linear_with_50_terms(text: str, edge_aware: bool) -> None:
    """The leftover pattern of 50 terms reads a hostile line in linear time, and the repeats of the step are bounded."""
    assert len(FORMS) == 50
    pattern = sr.leftover_regex(FORMS, NONCE, edge_aware=edge_aware)
    start = time.process_time()
    sr.hide_leftovers(text, pattern)
    assert time.process_time() - start < LIMIT_S
