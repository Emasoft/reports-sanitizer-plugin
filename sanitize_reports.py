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
import getpass
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path

NUL_PROBE = 8192
Repl = str | Callable[[re.Match[str]], str]

PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)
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
BEARER = re.compile(r"\b(Bearer)\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
SSH = re.compile(r"(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+)\s+AAAA[A-Za-z0-9+/=]+")
CRED = re.compile(
    r"(?P<pre>(?<![A-Za-z0-9])(?P<q>[\"\x27]?)(?:[A-Za-z0-9]+[_-])*"
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret"
    r"|auth[_-]?token|cookie|session[_-]?key)(?P=q)\s*[:=]\s*)"
    r"(?P<val>\"[^\"\s]{8,}\"|\x27[^\x27\s]{8,}\x27|[^\s\"\x27,;]{8,})",
    re.IGNORECASE,
)
URL_LOGIN = re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]*)://[^/\s:@\"\x27]+:[^/\s@\"\x27]+@")
# Maven <password>, .npmrc _authToken and Docker Hub dckr_ tokens are hidden by the shield core since janitor 9dcaa0a3 (labels mapped in LEGACY_KINDS).
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
SLUG_OTHER = re.compile(r"(?<![A-Za-z0-9])-Users-(?!Shared(?![A-Za-z0-9]))[A-Za-z0-9_.]+?(?=-|/|\s|$)")
TMP_VAR = re.compile(r"(?:/private)?/var/folders/[A-Za-z0-9_]+/[A-Za-z0-9_]+/T(?![A-Za-z0-9_])")
TMP_CLAUDE = re.compile(r"(?:/private)?/tmp/claude-\d+")
USER_PATH = re.compile(r"(?<![\w.~-])/(?:Users|home)/(?!Shared(?![\w.-]))[\w.-]+")
VOLUME = re.compile(r"(?<![\w.~-])/Volumes/(?!VOLUME(?![\w.-]))[^/\s\"\x27`)\]]+")
NOISY_NAMES = {"root", "user", "runner", "localhost"}

BRIDGE = Path(__file__).resolve().parent / "shield_bridge.ts"
PROTECT = re.compile(r"\[JANITOR-REDACTED:[A-Za-z0-9_-]+\]|\[REDACTED(?: [A-Z0-9][A-Z0-9 ]*)?\]")
SHIELD_MARK = re.compile(r"\[JANITOR-REDACTED:([A-Za-z0-9_-]+)\]")
# Shield kind -> (label shown in the output, counter name); every kind not listed is a plain token.
LEGACY_KINDS = {
    "private-key": ("[REDACTED PRIVATE KEY]", "key"),
    "bearer-token": ("[REDACTED]", "bearer"),
    "url-password": ("[REDACTED]", "url"),
    "assignment": ("[REDACTED]", "cred"),
    "connection-string-key": ("[REDACTED]", "cred"),
    "gitlab-session-cookie": ("[REDACTED]", "cred"),
    "xml-password": ("[REDACTED]", "cred"),
    "npmrc-auth-token": ("[REDACTED]", "cred"),
}
TOKEN_LEGACY = ("[REDACTED TOKEN]", "token")


def cred_repl(m: re.Match[str]) -> str:
    val = m.group("val")
    quoted = val[0] in "\"\x27"
    inner = val[1:-1] if quoted else val
    if inner.startswith("[REDACTED") or inner[0] in "$<{":
        return m.group(0)
    if not quoted and not (re.search(r"[A-Za-z]", inner) and re.search(r"\d", inner)):
        return m.group(0)
    q = val[0] if quoted else ""
    pre = m.group("pre")
    return f"{pre}{q}[REDACTED]{q}"


def email_repl(m: re.Match[str]) -> str:
    low = m.group(0).lower()
    domain = low.rsplit("@", 1)[1]
    if domain == "users.noreply.github.com" or low == "noreply@anthropic.com" or domain in ("example.com", "example.org"):
        return m.group(0)
    return "[REDACTED EMAIL]"


def git_toplevel(directory: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", directory, "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False
        )
    except FileNotFoundError:
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


def root_variants(root: str) -> set[str]:
    """Project root plus its realpath and any home-level symlink alias (e.g. ~/Code -> /Volumes/X/Code)."""
    real = os.path.realpath(root)
    variants = {root.rstrip("/"), real}
    home = os.path.expanduser("~")
    try:
        entries = list(os.scandir(home))
    except OSError:
        entries = []
    for entry in entries:
        if entry.is_symlink():
            target = os.path.realpath(entry.path)
            if real == target or real.startswith(target + "/"):
                variants.add(entry.path + real[len(target):])
    return {v for v in variants if v.count("/") >= 2}


def slug_of(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9-]", "-", path)


def identity_terms(extra: list[str]) -> tuple[list[str], list[str], list[str]]:
    users: set[str] = set()
    hosts: set[str] = set()
    for u in (getpass.getuser(), os.path.basename(os.path.expanduser("~"))):
        users.add(u)
    names = [socket.gethostname()]
    if sys.platform == "darwin":
        for key in ("LocalHostName", "ComputerName"):
            try:
                res = subprocess.run(["scutil", "--get", key], capture_output=True, text=True, timeout=5, check=False)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
            if res.returncode == 0 and res.stdout.strip():
                names.append(res.stdout.strip())
    for n in names:
        hosts.add(n.removesuffix(".local"))
    ex = list(extra)
    ex += [t for t in os.environ.get("SANITIZE_REPORTS_EXTRA", "").split(",")]

    def ok(t: str) -> bool:
        t = t.strip()
        return len(t) >= 3 and t.lower() not in NOISY_NAMES

    return (
        sorted({t for t in users if ok(t)}, key=len, reverse=True),
        sorted({t for t in hosts if ok(t)}, key=len, reverse=True),
        sorted({t.strip() for t in ex if ok(t)}, key=len, reverse=True),
    )


def term_regex(terms: list[str]) -> re.Pattern[str] | None:
    if not terms:
        return None
    return re.compile(r"(?<!\w)(?:" + "|".join(re.escape(t) for t in terms) + r")(?!\w)", re.IGNORECASE)


Rule = tuple[str, re.Pattern[str], Repl]

GROUPS = ("pii", "windows-home", "ssh-login")
# Opt-in groups (--group NAME), off by default. They run after the shield and before the Python rules above, so the markers they write
# ([REDACTED CARD], ~, [REDACTED]@) are never re-matched by those rules: cred_repl and email_repl skip them (tests/test_groups.py pins it).
# A card is 13 to 19 ASCII digits with at most one space or dash between digits, not inside a longer digit or word run, Luhn-valid and
# starting with a known issuer prefix of the right length (issuer_ok: Luhn alone passes 1 in 10 random runs, e.g. millisecond timestamps).
CARD = re.compile(r"(?<![A-Za-z0-9_])(?<![0-9][ -])[0-9](?:[ -]?[0-9]){12,18}(?![A-Za-z0-9_])(?![ -][0-9])")
# C:\Users\name, c:/users/name and the JSON-escaped C:\\Users\\name, replaced by ~ like the Unix /Users/name rule.
# The system profiles Public, Default, Default User and All Users are not identities and stay.
# The user segment may hold single inner spaces ("John Smith") only when a path separator follows it; without one it stops at the first space,
# so prose such as "C:\Users\bob is here" redacts just "bob". Why: with the old no-space class "C:\Users\John Smith\x" leaked "Smith".
WIN_HOME = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]:(?:\\\\|\\|/)(?i:Users)(?:\\\\|\\|/)(?!(?i:Public|Default|All)(?![\w.-]))"
    r"(?:[^\\/\s\"\x27`<>|:*?]+(?: [^\\/\s\"\x27`<>|:*?]+)*(?=\\|/)|[^\\/\s\"\x27`<>|:*?]+)"
)
# One ssh-family command line (up to a newline, ; | or &), then every user@host inside it; this also covers ssh:// and sftp:// URLs.
SSH_CMD = re.compile(r"(?<![\w.-])(?:ssh|scp|sftp|rsync|mosh)(?![\w.-])[^\n;|&]*")
SSH_USER = re.compile(r"(?<![\w.-])([^\s@:/\"\x27<>\[\]]+)@(?=[A-Za-z0-9\[])")

def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def issuer_ok(d: str) -> bool:
    """A known card issuer prefix whose length matches. Luhn alone passes about 1 in 10 random digit runs, so a 13-digit
    millisecond timestamp or an order number would be redacted as a card; the prefix and length check removes nearly all of them."""
    n = len(d)
    if d[0] == "4":  # Visa
        return n in (13, 16, 19)
    if 51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720:  # Mastercard
        return n == 16
    if d[:2] in ("34", "37"):  # American Express
        return n == 15
    if d[:4] == "6011" or 644 <= int(d[:3]) <= 649 or d[:2] == "65":  # Discover
        return 16 <= n <= 19
    if 3528 <= int(d[:4]) <= 3589:  # JCB
        return 16 <= n <= 19
    if 300 <= int(d[:3]) <= 305 or d[:2] in ("36", "38"):  # Diners Club
        return 14 <= n <= 19
    return False

def card_repl(m: re.Match[str]) -> str:
    digits = re.sub(r"[^0-9]", "", m.group(0))
    return "[REDACTED CARD]" if issuer_ok(digits) and luhn_ok(digits) else m.group(0)

def ssh_cmd_repl(m: re.Match[str]) -> str:
    # git is a service account, not an identity: git@github.com stays visible.
    return SSH_USER.sub(lambda u: u.group(0) if u.group(1).lower() == "git" else "[REDACTED]@", m.group(0))

def group_rules(groups: tuple[str, ...]) -> list[Rule]:
    rules: list[Rule] = []
    if "pii" in groups:
        rules.append(("card", CARD, card_repl))
    if "windows-home" in groups:
        rules.append(("home", WIN_HOME, "~"))
    if "ssh-login" in groups:
        rules.append(("ssh-user", SSH_CMD, ssh_cmd_repl))
    return rules


def build_rules(roots: tuple[str, ...], terms: tuple[list[str], list[str], list[str]], groups: tuple[str, ...]) -> list[Rule]:
    rules: list[Rule] = [
        *group_rules(groups),
        ("key", PEM, "[REDACTED PRIVATE KEY]"),
        ("token", TOKENS, "[REDACTED TOKEN]"),
        ("bearer", BEARER, lambda m: f"{m.group(1)} [REDACTED]"),
        ("ssh", SSH, "[REDACTED SSH KEY]"),
        ("cred", CRED, cred_repl),
        ("url", URL_LOGIN, lambda m: f"{m.group(1)}://[REDACTED]@"),
        ("email", EMAIL, email_repl),
    ]
    literals: list[tuple[str, str]] = []
    slugs: set[str] = set()
    for r in roots:
        for v in root_variants(r):
            literals.append((v, "$CLAUDE_PROJECT_DIR"))
            slugs.add(slug_of(v))
    for env in ("CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA"):
        val = os.environ.get(env, "").rstrip("/")
        if val.count("/") >= 2:
            literals.append((val, f"${env}"))
    for val, label in sorted(set(literals), key=lambda x: len(x[0]), reverse=True):
        rules.append(("path", re.compile(re.escape(val) + r"(?![\w-])"), lambda m, label=label: label))
    for s in sorted(slugs, key=len, reverse=True):
        rules.append(("path", re.compile(re.escape(s) + r"(?!\w)"), "<project-slug>"))
    home = os.path.expanduser("~")
    homes = {h for h in (home, os.path.realpath(home)) if h.count("/") >= 2}
    rules.append(("path", SLUG_OTHER, "-Users-USER"))
    for h in sorted(homes, key=len, reverse=True):
        rules.append(("path", re.compile(re.escape(h) + r"(?![\w-])"), "~"))
    rules += [
        ("path", TMP_VAR, "$TMPDIR"),
        ("path", TMP_CLAUDE, "/tmp/claude-UID"),
        ("path", USER_PATH, "~"),
        ("path", VOLUME, "/Volumes/VOLUME"),
    ]
    for kind, rx, label in (
        ("identity", term_regex(terms[0]), "USER"),
        ("identity", term_regex(terms[1]), "HOST"),
        ("extra", term_regex(terms[2]), "[REDACTED]"),
    ):
        if rx is not None:
            rules.append((kind, rx, label))
    return rules


def apply_rules(text: str, rules: list[Rule]) -> tuple[str, Counter[str]]:
    counts: Counter[str] = Counter()
    for kind, rx, repl in rules:

        def wrapped(m: re.Match[str], repl: Repl = repl, kind: str = kind) -> str:
            out = repl(m) if callable(repl) else repl
            if out != m.group(0):
                counts[kind] += 1
            return out

        text = rx.sub(wrapped, text)
    return text, counts


def collect(paths: list[Path]) -> tuple[list[Path], list[OSError]]:
    files: list[Path] = []
    walk_errors: list[OSError] = []
    for p in paths:
        if p.is_symlink():
            files.append(p)
        elif p.is_dir():
            # os.walk drops every walk error silently by default: an unreadable directory vanished from the list and --scan exited 0
            # having read nothing in it (fail open). onerror hands each error to main, which counts it as a file error.
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=walk_errors.append):
                dirnames[:] = [d for d in dirnames if d != ".git"]
                files += [Path(dirpath) / f for f in filenames]
        else:
            files.append(p)
    return files, walk_errors


def write_atomic(path: Path, data: bytes) -> None:
    mode = path.stat().st_mode & 0o7777
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".sanitize-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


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
            self._proc = subprocess.Popen(
                [self._bun, "run", str(BRIDGE)],
                cwd=BRIDGE.parent,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
            )
        return self._proc

    def redact(self, text: str) -> tuple[str, dict[str, int]]:
        proc = self._start()
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write(json.dumps({"t": text}) + "\n")
            proc.stdin.flush()
        except OSError as e:
            raise ShieldError(f"cannot write to the shield process ({type(e).__name__}, exit status {exit_status(proc)})") from None
        line = proc.stdout.readline()
        if not line:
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
            assert proc.stdin is not None and proc.stdout is not None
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


def sanitize_text(text: str, rules: list[Rule], shield: Shield, nonce: str) -> tuple[str, Counter[str]]:
    """Shield first, then every Python rule. Markers already in the text are swapped for sentinels so the shield never rewrites them."""
    originals: list[str] = []

    def protect(m: re.Match[str]) -> str:
        originals.append(m.group(0))
        return f"[JANITOR-REDACTED:rs{nonce}x{len(originals) - 1}]"

    shielded, hits = shield.redact(PROTECT.sub(protect, text))
    kinds: list[str] = []

    def park(m: re.Match[str]) -> str:
        if m.group(1).startswith(f"rs{nonce}x"):
            return m.group(0)
        kinds.append(m.group(1))
        return f"[REDACTED-{nonce}-{len(kinds) - 1}]"

    parked = SHIELD_MARK.sub(park, shielded)
    restored = re.sub(rf"\[JANITOR-REDACTED:rs{nonce}x(\d+)\]", lambda m: originals[int(m.group(1))], parked)
    out, counts = apply_rules(restored, rules)
    out = re.sub(rf"\[REDACTED-{nonce}-(\d+)\]", lambda m: LEGACY_KINDS.get(kinds[int(m.group(1))], TOKEN_LEGACY)[0], out)
    for kind, n in hits.items():
        counts[LEGACY_KINDS.get(kind, TOKEN_LEGACY)[1]] += n
    return out, counts


def run_stdin(args: argparse.Namespace, mode: str, groups: tuple[str, ...], terms: tuple[list[str], list[str], list[str]], bun: str) -> int:
    """--stdin filter: the whole of stdin goes through the same rules a file gets. Write mode puts the redacted text on stdout and the
    report on stderr; --dry-run and --scan print only the report on stdout (never the input). The input is held in memory and sent to
    bun as one JSON line, so there is no size cap."""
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
    roots: list[str] = []
    if args.project_root:
        roots.append(os.path.abspath(args.project_root))
    else:
        top = git_toplevel(os.getcwd())
        if top:
            roots.append(top)
    env_root = os.environ.get("CLAUDE_PROJECT_DIR")
    if env_root:
        roots.append(env_root)
    rules = build_rules(tuple(sorted(set(roots))), terms, groups)
    shield = Shield(bun)
    try:
        new_text, counts = sanitize_text(text, rules, shield, secrets.token_hex(6))
    except ShieldError as e:
        # Fail closed: nothing has been written to stdout yet.
        print(f"sanitize-reports: shield core failed: {e}", file=sys.stderr)
        return 4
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
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sanitize-reports", description="Redact paths, secrets, emails and identity terms in text files, in place.")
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
    ap.add_argument("--project-root", metavar="DIR", help="project root to replace with $CLAUDE_PROJECT_DIR (default: git toplevel of each file)")
    ap.add_argument("--extra", action="append", default=[], metavar="TERM", help="additional term to redact (repeatable)")
    ap.add_argument(
        "--group",
        action="append",
        default=[],
        choices=GROUPS,
        help="enable an opt-in redaction group, repeatable, off by default: pii = payment card numbers (Luhn-checked), "
        "windows-home = Windows home paths, ssh-login = the user in ssh/scp/sftp/rsync/mosh user@host (git stays)",
    )
    ap.add_argument("paths", nargs="*", metavar="PATH", help="files or directories (default: <git toplevel of cwd>/reports)")
    args = ap.parse_args(argv)
    mode = "scan" if args.scan else "dry-run" if args.dry_run else "write"
    groups = tuple(g for g in GROUPS if g in args.group)

    if args.stdin and args.paths:
        ap.error("--stdin reads standard input and takes no PATH")
    if args.stdin and args.json and mode == "write":
        ap.error("--json cannot be combined with --stdin in write mode: stdout carries the redacted text (use --dry-run or --scan)")
    targets: list[Path]
    if args.stdin:
        targets = []
    elif args.paths:
        targets = [Path(p) for p in args.paths]
    else:
        top = git_toplevel(os.getcwd())
        if top is None:
            ap.error("no PATH given and the current directory is not inside a git repository")
        targets = [Path(top) / "reports"]
    for t in targets:
        if not (t.exists() or t.is_symlink()):
            ap.error(f"no such file or directory: {t}")
    if args.project_root and not os.path.isdir(args.project_root):
        ap.error(f"--project-root is not a directory: {args.project_root}")

    bun = shutil.which("bun")
    if bun is None or not BRIDGE.is_file():
        print("sanitize-reports: bun is required (the secret shield core runs in bun): https://bun.sh", file=sys.stderr)
        return 4

    terms = identity_terms(args.extra)
    if args.stdin:
        return run_stdin(args, mode, groups, terms, bun)
    rules_cache: dict[tuple[str, ...], list[Rule]] = {}
    toplevel_cache: dict[str, str | None] = {}
    env_root = os.environ.get("CLAUDE_PROJECT_DIR")
    changed = skipped = errors = total = 0
    file_records: list[dict[str, object]] = []
    shield = Shield(bun)
    nonce = secrets.token_hex(6)

    try:
        files, walk_errors = collect(targets)
        for err in walk_errors:
            errors += 1
            print(f"{err.filename}: error: {err.strerror or type(err).__name__}", file=sys.stderr)
        for f in files:
            try:
                if f.is_symlink() or not f.is_file():
                    skipped += 1
                    continue
                raw = f.read_bytes()
                if b"\0" in raw[:NUL_PROBE]:
                    skipped += 1
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    skipped += 1
                    continue
                parent = str(f.resolve().parent)
                roots: list[str] = []
                if args.project_root:
                    roots.append(os.path.abspath(args.project_root))
                else:
                    if parent not in toplevel_cache:
                        toplevel_cache[parent] = git_toplevel(parent)
                    if toplevel_cache[parent]:
                        roots.append(toplevel_cache[parent])
                if env_root:
                    roots.append(env_root)
                key = tuple(sorted(set(roots)))
                if key not in rules_cache:
                    rules_cache[key] = build_rules(key, terms, groups)
                new_text, counts = sanitize_text(text, rules_cache[key], shield, nonce)
                if new_text == text:
                    continue
                if mode == "write":
                    write_atomic(f, new_text.encode("utf-8"))
                n = sum(counts.values())
                total += n
                changed += 1
                file_records.append({"path": str(f), "replacements": n, "kinds": dict(sorted(counts.items()))})
                if not args.json:
                    kind_list = ", ".join(sorted(counts))
                    print(f"{f}: {n} replacements ({kind_list})")
            except OSError as e:
                errors += 1
                print(f"{f}: error: {e.strerror or type(e).__name__}", file=sys.stderr)
    except ShieldError as e:
        # Fail closed: the file being processed was not written.
        print(f"sanitize-reports: shield core failed: {e}", file=sys.stderr)
        return 4
    finally:
        shield.close()

    if args.json:
        summary = {"changed": changed, "replacements": total, "skipped": skipped, "errors": errors}
        print(json.dumps({"mode": mode, "files": file_records, "summary": summary}))
    else:
        verb = "changed" if mode == "write" else "would change"
        print(f"summary: {verb} {changed} files, {total} replacements, {skipped} skipped, {errors} errors")
    # Precedence (module docstring): 1 before 3, because a scan that could not read every file has not proven what the findings are.
    if errors:
        return 1
    return 3 if mode == "scan" and changed else 0


if __name__ == "__main__":
    sys.exit(main())
