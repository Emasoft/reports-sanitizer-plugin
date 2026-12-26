#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# WHY this header: its scan child shield_scan_cli.py needs 3.12; a stock macOS python3 (3.9) died on it with ModuleNotFoundError and exit 1, which that command defines as "findings".
"""gitignore-audit: lists files the .gitignore of a git repo should cover and appends the patterns the user picks by number.

Usage: uv run --no-project gitignore_audit.py [--repo PATH] [--json] [--apply SELECTION [--expect ID]] [--no-secret-scan]
Candidates are files git does not ignore (tracked, and untracked-not-ignored) that match a private or generated class (CLASS_TABLE),
plus untracked files in which the vendored secrets-shield scanner finds a secret (exact-path patterns; only the path and the kind are shown).
SELECTION: `all`, numbers and ranges to include (`1,3,5-7`), or one `!` followed by numbers and ranges to leave out (`--apply '!2,4'` = every row but 2 and 4). Always quote it: an unquoted `!` is history expansion in an interactive zsh or bash.
Only the .gitignore of the target repo is written, and the git index is never touched: for tracked matches the
`git -C <top level> rm --cached -- <path>` lines are printed for the caller to run. A tracked file that .gitignore already covers gets its own row with that line.
A run ended by SIGINT, SIGTERM or SIGHUP removes its temp copies, ends the scanner and exits 128 plus the signal number.
Exit codes: 0 nothing to add (or --apply done), 1 git or file error, 2 usage error, 3 candidates exist (list mode)."""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import string
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCAN_CLI = ROOT / "shield_scan_cli.py"

# WHY timeouts: a hung git or scanner child would hang the caller (a skill run) forever. Git answers in seconds; the scan only sees capped files.
GIT_TIMEOUT_S = 60
SCAN_TIMEOUT_S = 900

# WHY the secret check has caps: scan.ts reads every file whole and a whole repo can hold GBs of media or build output. A text file over 1 MiB
# is almost never a hand-written secret holder, and a binary file (a NUL byte in the first 8 KiB) is not text the shield passes can read.
SCAN_MAX_BYTES = 1024 * 1024
BINARY_PROBE_BYTES = 8192

# scan.ts exit codes the caller handles (shield_scan_cli.py passes them through; 4 is the wrapper: bun is not on PATH).
SCAN_COMPLETE_CLEAN, SCAN_FINDINGS, SCAN_INCOMPLETE, SCAN_NO_BUN = 0, 1, 3, 4

# WHY these three: by default they end a run without running `finally`, which left the temp copies of untracked files and a running scanner.
# WHY getattr: Windows has no SIGHUP, and naming it would end the tool at import there.
STOP_SIGNALS = tuple(getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name))

# Stop signals that arrived inside _hold_stops; None outside it.
_held: list[int] | None = None


class Stopped(BaseException):
    """A stop signal arrived. BaseException, so no `except Exception` on the way out swallows it."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def _stop(signum: int, _frame: object) -> None:
    if _held is not None:
        _held.append(signum)
        return
    # WHY the later ones are ignored: a second Ctrl-C would cut the cleanup short.
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise Stopped(signum)


@contextlib.contextmanager
def _hold_stops() -> Iterator[None]:
    """Delay a stop signal until the block is done: a start or a removal cut in the middle leaves a process or files behind."""
    global _held
    outer, _held = _held, []
    try:
        yield
    finally:
        got, _held = _held, outer
        if got:
            _stop(got[0], None)


def _catch_stops() -> None:
    for number in STOP_SIGNALS:
        # WHY: a signal the caller set to be ignored (nohup) stays ignored.
        if signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, _stop)


class AuditError(Exception):
    """A git, file or scanner failure: exit 1."""


class UsageError(Exception):
    """A bad argument value: exit 2."""


@dataclass(frozen=True)
class Rule:
    pattern: str  # the line appended to .gitignore
    cls: str
    reason: str
    kind: str  # "file": glob on the file name; "dir": glob on any folder name above the file
    glob: str
    except_globs: tuple[str, ...] = ()
    also: tuple[str, ...] = ()  # extra lines appended together with the pattern (negations)


ENV_KEEP = (".env.example", ".env.sample", ".env.template")

# The class table: every pattern the audit can propose, in the order of the list.
# cspell:ignore htmlcov
CLASS_TABLE: tuple[Rule, ...] = (
    Rule(".env", "env-file", "holds private environment values", "file", ".env"),
    Rule(".env.*", "env-file", "holds private environment values (templates stay tracked)", "file", ".env.*", ENV_KEEP, tuple("!" + k for k in ENV_KEEP)),
    Rule("*.pem", "key-or-cert", "private key or certificate", "file", "*.pem"),
    Rule("*.key", "key-or-cert", "private key", "file", "*.key"),
    Rule("*.p12", "key-or-cert", "private key bundle", "file", "*.p12"),
    Rule("*.pfx", "key-or-cert", "private key bundle", "file", "*.pfx"),
    Rule("id_rsa*", "key-or-cert", "SSH private key", "file", "id_rsa*"),
    Rule("id_ed25519*", "key-or-cert", "SSH private key", "file", "id_ed25519*"),
    Rule("credentials.json", "credential-file", "service credentials", "file", "credentials.json"),
    Rule("*.keystore", "credential-file", "signing keystore", "file", "*.keystore"),
    Rule(".netrc", "credential-file", "holds login passwords", "file", ".netrc"),
    Rule(".npmrc", "credential-file", "may hold registry auth tokens", "file", ".npmrc"),
    Rule("*.log", "log", "log output, may carry private data", "file", "*.log"),
    Rule(".DS_Store", "os-editor-litter", "macOS folder metadata", "file", ".DS_Store"),
    Rule("Thumbs.db", "os-editor-litter", "Windows thumbnail cache", "file", "Thumbs.db"),
    Rule(".idea/", "os-editor-litter", "JetBrains editor state", "dir", ".idea"),
    Rule("*.swp", "os-editor-litter", "vim swap file", "file", "*.swp"),
    Rule("node_modules/", "dependency-or-build", "installed dependencies", "dir", "node_modules"),
    Rule(".venv/", "dependency-or-build", "Python virtual environment", "dir", ".venv"),
    Rule("venv/", "dependency-or-build", "Python virtual environment", "dir", "venv"),
    Rule("__pycache__/", "dependency-or-build", "Python bytecode cache", "dir", "__pycache__"),
    Rule("dist/", "dependency-or-build", "build output", "dir", "dist"),
    Rule("build/", "dependency-or-build", "build output", "dir", "build"),
    Rule("*.pyc", "dependency-or-build", "Python bytecode", "file", "*.pyc"),
    Rule(".pytest_cache/", "cache", "pytest cache", "dir", ".pytest_cache"),
    Rule(".ruff_cache/", "cache", "ruff cache", "dir", ".ruff_cache"),
    Rule(".mypy_cache/", "cache", "mypy cache", "dir", ".mypy_cache"),
    Rule(".coverage", "cache", "coverage data", "file", ".coverage"),
    Rule("htmlcov/", "cache", "coverage report", "dir", "htmlcov"),
    Rule("*_dev/", "scratch-folder", "private scratch folder (the *_dev convention)", "dir", "*_dev"),
)


@dataclass
class Candidate:
    pattern: str
    cls: str
    reason: str
    paths: list[str]
    tracked_paths: list[str]
    also: tuple[str, ...] = ()
    number: int = 0
    ignored: bool = False  # tracked although .gitignore covers it: --apply adds no line for this row

    def as_dict(self) -> dict[str, object]:
        return {
            "number": self.number,
            "pattern": self.pattern,
            "class": self.cls,
            "reason": self.reason,
            "matches": len(self.paths),
            "tracked": bool(self.tracked_paths),
            "tracked_matches": len(self.tracked_paths),
        }


# WHY ASCII only: the letter classes of any_case fold A-Z and nothing else, and the match must not list what the line cannot ignore.
ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _fold(text: str) -> str:
    return text.translate(ASCII_LOWER)


def rule_matches(rule: Rule, path: str) -> bool:
    parts = path.split("/")
    if rule.kind == "dir":
        return any(fnmatch.fnmatchcase(part, rule.glob) for part in parts[:-1])
    name = _fold(parts[-1])
    return fnmatch.fnmatchcase(name, _fold(rule.glob)) and not any(fnmatch.fnmatchcase(name, _fold(ex)) for ex in rule.except_globs)


def any_case(pattern: str) -> str:
    """The .gitignore line that matches pattern in every letter case, also where file names are case-sensitive."""
    return re.sub("[A-Za-z]", lambda m: f"[{m.group().lower()}{m.group().upper()}]", pattern)


def needs_any_case(rule: Rule, path: str) -> bool:
    """True when path is a match of the rule, or one of its templates, only once letter case is ignored."""
    if rule.kind != "file":
        return False
    name = path.split("/")[-1]
    if any(fnmatch.fnmatchcase(name, ex) for ex in rule.except_globs):
        return False
    if any(fnmatch.fnmatchcase(_fold(name), _fold(ex)) for ex in rule.except_globs):
        return True
    return rule_matches(rule, path) and not fnmatch.fnmatchcase(name, rule.glob)


def git_z(repo: Path, *args: str) -> list[str]:
    """Run git in repo and return the NUL-separated paths it printed."""
    # WHY shutil.which: bandit B607 flags a bare program name; an absolute path also pins which git runs.
    git = shutil.which("git")
    if git is None:
        raise AuditError("git is not on PATH")
    try:
        proc = subprocess.run([git, "-C", str(repo), *args], capture_output=True, check=False, timeout=GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise AuditError(f"git {args[0]} failed: {type(e).__name__}") from e
    if proc.returncode != 0:
        raise AuditError(f"git {args[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return [os.fsdecode(p) for p in proc.stdout.split(b"\0") if p]


def repo_toplevel(start: Path) -> Path:
    # WHY no -z: rev-parse does not take it; the folder comes back newline-terminated, and a newline inside a folder name is not supported.
    paths = git_z(start, "rev-parse", "--show-toplevel")
    if len(paths) != 1:
        raise AuditError("git rev-parse --show-toplevel gave no folder")
    return Path(paths[0].rstrip("\n"))


def gitignore_exists(gitignore: Path) -> bool:
    """False when there is none; a symbolic link, also a dangling one, is refused: git does not follow it and a write would."""
    try:
        st = gitignore.lstat()
    except FileNotFoundError:
        return False
    except OSError as e:
        raise AuditError(f"cannot read {gitignore}: {type(e).__name__}") from e
    if stat.S_ISLNK(st.st_mode):
        raise AuditError(f"{gitignore} is a symbolic link; it is neither read nor written")
    return True


def read_ignore_lines(gitignore: Path) -> set[str]:
    if not gitignore_exists(gitignore):
        return set()
    try:
        text = gitignore.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise AuditError(f"cannot read {gitignore}: {type(e).__name__}") from e
    return {line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")}


def pattern_present(pattern: str, lines: set[str]) -> bool:
    # A folder pattern `x/` is also covered by an existing `x` line; every other pattern must match as the exact line.
    return pattern in lines or (pattern.endswith("/") and pattern[:-1] in lines)


def exact_pattern(path: str) -> str:
    # Leading / anchors it to the repo root; the glob characters and a trailing space of the file name are escaped so the line names only this file.
    escaped = re.sub(r"([\\*?\[])", r"\\\1", path)
    if escaped.endswith(" "):
        escaped = escaped[:-1] + "\\ "
    return "/" + escaped

def _char_class(*ranges: tuple[int, int]) -> str:
    # Built with chr() so this source holds no invisible character itself.
    return "[" + "".join(re.escape(chr(low)) + "-" + re.escape(chr(high)) for low, high in ranges) + "]"

# WHY: a crafted untracked file name could put ESC or bidi characters in the terminal and in the list the caller relays verbatim.
# C0/C1 controls, zero-width and bidi marks (U+200B-200F, U+202A-202E, U+2060-2064, U+2066-2069).
UNSAFE_CHARS = re.compile(_char_class((0x00, 0x1F), (0x7F, 0x9F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069)))

def shown(text: str) -> str:
    """text with every control, bidi and zero-width character made visible: `\\xNN` below U+0100, `<U+NNNN>` above."""
    return UNSAFE_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}" if ord(m.group()) < 0x100 else f"<U+{ord(m.group()):04X}>", text)

def list_id(candidates: list[Candidate]) -> str:
    # WHY: --apply rebuilds the list from a fresh scan and maps the numbers onto it, so a changed repo could append the wrong patterns; the id lets --expect refuse that.
    payload = json.dumps([[c.number, c.pattern, c.cls, sorted(c.paths), c.ignored] for c in candidates])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def is_scannable(repo: Path, rel: str) -> bool:
    full = repo / rel
    try:
        st = full.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > SCAN_MAX_BYTES:
            return False
        with full.open("rb") as handle:
            return b"\0" not in handle.read(BINARY_PROBE_BYTES)
    except OSError as e:
        raise AuditError(f"cannot read {rel}: {type(e).__name__}") from e


def _run_scan(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Run the scan child under SCAN_TIMEOUT_S; on a timeout or a stop signal end its whole process group, bun and its workers included."""
    proc: subprocess.Popen[str] | None = None
    try:
        with _hold_stops():
            # WHY a group of its own: ending only the Python wrapper left bun running on the temp copies.
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, process_group=0)
        out, err = proc.communicate(timeout=SCAN_TIMEOUT_S)
        return subprocess.CompletedProcess(argv, proc.returncode, out, err)
    finally:
        # WHY only while the child is not reaped: until then its number cannot belong to another process group.
        if proc is not None and proc.returncode is None:
            with _hold_stops():
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    if hasattr(os, "killpg"):
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()  # Windows has no process groups to signal: only the direct child can be ended
                proc.wait()


def scan_secrets(repo: Path, files: list[str]) -> dict[str, list[str]]:
    """Return {path: sorted finding kinds} for the files in which the vendored scanner finds a secret. Never holds a value."""
    if not files:
        return {}
    # WHY a copy of the files in a temp folder: scan.ts takes one root and no file list, and its default scope outside a git repo is every
    # file of the folder. --out sits beside the copy, in the same system temp folder, outside any git work tree (scan.ts refuses otherwise).
    work = Path(tempfile.mkdtemp(prefix="gitignore-audit-"))
    try:
        tree = work / "tree"
        # WHY the OSError wrap: a file that vanished or is unreadable escaped main (which catches only UsageError and AuditError) as a traceback, exit 1, no message.
        try:
            for rel in files:
                dest = tree / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo / rel, dest)
        except OSError as e:
            raise AuditError(f"cannot copy a file for the secret scan: {type(e).__name__}") from e
        out = work / "findings.jsonl"
        try:
            # ubs:ignore -- the timeout below is the bound; the child is shield_scan_cli.py of this plugin with absolute paths only
            proc = _run_scan([sys.executable, str(SCAN_CLI), "--out", str(out), str(tree)])
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AuditError(f"the secret scan failed: {type(e).__name__}") from e
        if proc.returncode == SCAN_NO_BUN:
            print("gitignore-audit: warning: bun is not on PATH, the secret check was skipped (https://bun.sh)", file=sys.stderr)
            return {}
        if proc.returncode not in (SCAN_COMPLETE_CLEAN, SCAN_FINDINGS, SCAN_INCOMPLETE):
            raise AuditError(f"the secret scan failed with exit {proc.returncode}: {proc.stderr.strip()}")
        if proc.returncode == SCAN_INCOMPLETE:
            print("gitignore-audit: warning: the secret scan was incomplete, some files were not checked", file=sys.stderr)
        # WHY the exists check: a clean scan may write no findings file; but "findings" with no file is a broken scan that must not read as clean.
        if not out.exists():
            if proc.returncode == SCAN_FINDINGS:
                raise AuditError("the secret scan reported findings but wrote no findings file")
            return {}
        try:
            text = out.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise AuditError(f"cannot read the findings file of the secret scan: {type(e).__name__}") from e
        found: dict[str, set[str]] = {}
        real_tree = os.path.realpath(tree)
        for line in text.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError as e:
                raise AuditError("the findings file of the secret scan is not valid JSON") from e
            # WHY the dict check: a line that is valid JSON but not an object would raise AttributeError on .get and escape main.
            if not isinstance(record, dict):
                raise AuditError("a line of the findings file of the secret scan is not a JSON object")
            if record.get("type") != "finding":
                continue
            # WHY the KeyError wrap: a finding record without path or kind escaped main as a traceback.
            try:
                raw = str(record["path"])
                kind = str(record["kind"])
            except KeyError as e:
                raise AuditError("a finding of the secret scan lacks path or kind") from e
            rel = os.path.relpath(raw, real_tree) if os.path.isabs(raw) else raw
            found.setdefault(Path(rel).as_posix(), set()).add(kind)
        return {path: sorted(kinds) for path, kinds in found.items()}
    finally:
        # WHY held: a stop signal during the removal would leave part of the copies behind.
        with _hold_stops():
            shutil.rmtree(work)


def build_candidates(repo: Path, secret_scan: bool) -> list[Candidate]:
    tracked = git_z(repo, "ls-files", "-z")
    untracked = git_z(repo, "ls-files", "-z", "--others", "--exclude-standard")
    tracked_set = set(tracked)
    every = sorted(tracked_set | set(untracked))
    # Tracked files that a .gitignore covers: git goes on tracking them, so the line protects nothing.
    # WHY not --exclude-standard: it adds this user's own excludes, and another clone would still see a file that only those cover.
    ignored = set(git_z(repo, "ls-files", "-z", "--cached", "--ignored", "--exclude-per-directory=.gitignore"))
    reported: set[str] = set()
    lines = read_ignore_lines(repo / ".gitignore")
    candidates: list[Candidate] = []
    for rule in CLASS_TABLE:
        paths = [p for p in every if rule_matches(rule, p)]
        wide = any_case(rule.pattern) if rule.kind == "file" else rule.pattern
        plain_present = pattern_present(rule.pattern, lines)
        wide_present = rule.kind == "file" and pattern_present(wide, lines)
        # WHY whatever pattern covers them (`/.env`, a folder line): a second line would change nothing.
        # WHY reported: a file of two classes would get two rows with the same command.
        covered = [p for p in paths if p in ignored and p not in reported]
        if covered:
            reported.update(covered)
            line = wide if wide_present and not plain_present else rule.pattern
            candidates.append(Candidate(line, rule.cls, "already ignored but tracked", covered, covered, ignored=True))
        paths = [p for p in paths if p not in ignored]
        if wide_present:
            continue
        if plain_present:
            # WHY: the plain line does not ignore another letter case where file names are case-sensitive.
            paths = [p for p in paths if needs_any_case(rule, p)]
        if not paths:
            continue
        line, also = rule.pattern, rule.also
        # WHY every file and not only the matches: a template in another case must stay unignored too, and templates are not matches.
        if any(needs_any_case(rule, p) for p in every):
            line, also = wide, tuple(any_case(k) for k in rule.also)
        candidates.append(Candidate(line, rule.cls, rule.reason, paths, [p for p in paths if p in tracked_set], also))
    if secret_scan:
        dir_rules = [r for r in CLASS_TABLE if r.kind == "dir"]
        # WHY untracked files outside the listed folders only: a tracked file is already published (ignoring it does not help), and the folders the class table
        # lists (node_modules/, .venv/, dist/ ...) hold thousands of files that the folder pattern covers whole.
        to_scan = [p for p in untracked if not any(rule_matches(r, p) for r in dir_rules) and is_scannable(repo, p)]
        for path, kinds in sorted(scan_secrets(repo, to_scan).items()):
            # A file a class pattern already lists is covered by that row; a second row for the same file would only confuse the numbering.
            if any(rule_matches(r, path) for r in CLASS_TABLE):
                continue
            if "\n" in path:
                print("gitignore-audit: warning: a file name with a newline cannot be written to .gitignore, skipped", file=sys.stderr)
                continue
            # WHY: a control or bidi character in an exact pattern would reach the terminal and the .gitignore; refused like a newline already is.
            if shown(path) != path:
                print("gitignore-audit: warning: a file name with a control or bidi character cannot be written to .gitignore, skipped", file=sys.stderr)
                continue
            pattern = exact_pattern(path)
            if not pattern_present(pattern, lines):
                candidates.append(Candidate(pattern, "secret-finding", "secrets-shield found: " + ", ".join(kinds), [path], []))
    for number, row in enumerate(candidates, start=1):
        row.number = number
    return candidates


def parse_numbers(text: str, size: int) -> set[int]:
    chosen: set[int] = set()
    for token in text.split(","):
        token = token.strip()
        match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", token)
        if match is None:
            raise UsageError(f"bad selection item {token!r}: use numbers and ranges such as 1,3,5-7")
        low = int(match.group(1))
        high = int(match.group(2)) if match.group(2) is not None else low
        if low > high:
            raise UsageError(f"bad range {token!r}: the first number is above the second")
        if low < 1 or high > size:
            raise UsageError(f"{token!r} is out of range: the list has {size} row(s)")
        chosen.update(range(low, high + 1))
    return chosen


def parse_selection(text: str, size: int) -> list[int]:
    """`all`, `1,3,5-7` (include), or `!2,4` (every row but 2 and 4) -> the sorted row numbers chosen. Anything else raises UsageError."""
    norm = text.strip().lower()
    if norm == "all":
        return list(range(1, size + 1))
    # WHY one leading ! and no per-item !: a mix of included and excluded items has no single meaning, so `1,!2` fails the number check below.
    if norm.startswith("!"):
        return sorted(set(range(1, size + 1)) - parse_numbers(norm[1:], size))
    return sorted(parse_numbers(norm, size))


def untrack_lines(repo: Path, paths: list[str]) -> list[str]:
    """One command per tracked path, naming the repo so it runs from any folder; a comment where no safe command can be printed."""
    top = str(repo)
    out: list[str] = []
    for path in paths:
        # WHY no command for an unsafe name: printed escaped, a git rm line would name a file that does not exist, and printed raw the
        # name would reach the terminal; such a file is named, escaped, as something to untrack by hand.
        if shown(path) != path:
            out.append(f"# not runnable as shown (control or bidi characters in the name), untrack it by hand: {shown(path)}")
        elif shown(top) != top:
            out.append(f"# not runnable as shown (control or bidi characters in the repo folder name), untrack it by hand: {shown(path)}")
        else:
            out.append(f"git -C {shlex.quote(top)} rm --cached -- {shlex.quote(path)}")
    return out


def print_list(candidates: list[Candidate], repo: Path) -> None:
    print(f"gitignore-audit: {repo}")
    for row in candidates:
        tracked = "  TRACKED" if row.tracked_paths else ""
        # WHY shown(): the pattern may hold a file name taken from the repo (see UNSAFE_CHARS).
        print(f"{row.number:>3}. {shown(row.pattern)}  [{row.cls}]  matches: {len(row.paths)}{tracked}  - {row.reason}")
        if row.ignored:
            for line in untrack_lines(repo, row.paths):
                print(f"     {line}")
        elif row.tracked_paths:
            print(f"     already tracked: adding the pattern will not untrack {len(row.tracked_paths)} file(s); see the git rm --cached lines after --apply")
    print(f"list id: {list_id(candidates)} (pass --expect {list_id(candidates)} with --apply)")


def apply_selection(repo: Path, candidates: list[Candidate], selection: str) -> None:
    chosen = [candidates[i - 1] for i in parse_selection(selection, len(candidates))]
    gitignore = repo / ".gitignore"
    lines = read_ignore_lines(gitignore)
    added: list[str] = []
    for item in chosen:
        if not item.ignored and not pattern_present(item.pattern, lines) and item.pattern not in added:
            added.append(item.pattern)
            # WHY no presence check on the keep lines: git takes the last matching line, so one above the new pattern does nothing.
            added.extend(item.also)
    if added:
        try:
            existing = gitignore.read_bytes() if gitignore_exists(gitignore) else b""
            # WHY the newline check: appending to a last line without a final newline would glue the first new pattern onto it.
            prefix = b"\n" if existing and not existing.endswith(b"\n") else b""
            with gitignore.open("ab") as handle:
                handle.write(prefix + "".join(line + "\n" for line in added).encode("utf-8"))
        except OSError as e:
            raise AuditError(f"cannot write {gitignore}: {type(e).__name__}") from e
    print(f"appended to {gitignore}:" if added else "nothing appended: every chosen pattern is already in .gitignore")
    for line in added:
        # WHY shown() on the printed lines: see UNSAFE_CHARS.
        print(f"  {shown(line)}")
    tracked = sorted({p for item in chosen for p in item.tracked_paths})
    if tracked:
        print("tracked files matching the chosen patterns (the index is not touched; run these only after confirming):")
        for line in untrack_lines(repo, tracked):
            print(line)


def _audit(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(prog="gitignore_audit.py", description="List files the .gitignore should cover; --apply appends the chosen patterns.")
    parser.add_argument("--repo", help="the repo to audit (default: the git toplevel of the current folder)")
    parser.add_argument("--json", action="store_true", help="print the list as JSON")
    parser.add_argument("--apply", metavar="SELECTION", help="all | 1,3,5-7 (include) | !2,4 (every row but 2 and 4); quote it: --apply '!2,4'")
    parser.add_argument("--no-secret-scan", action="store_true", help="skip the secrets-shield check of untracked files")
    parser.add_argument("--expect", metavar="ID", help="with --apply: the list id the list showed; refuses to write when the fresh list has another id")
    args = parser.parse_args(argv)  # exits 2 on a usage error
    if args.json and args.apply is not None:
        print("gitignore-audit: --json cannot be combined with --apply", file=sys.stderr)
        return 2
    # WHY: a silently ignored --expect would let the caller believe the list was checked.
    if args.expect is not None and args.apply is None:
        print("gitignore-audit: --expect needs --apply", file=sys.stderr)
        return 2
    # WHY: an empty value (an unset shell variable) would silently mean the current folder, and --apply writes its .gitignore (issue #9).
    if args.repo == "":
        print("gitignore-audit: --repo is empty; pass . for the current folder", file=sys.stderr)
        return 2
    try:
        repo = repo_toplevel(Path(args.repo) if args.repo else Path.cwd())
        candidates = build_candidates(repo, not args.no_secret_scan)
        if args.apply is not None:
            # WHY: the numbers map onto a fresh scan; a changed repo could make them name other rows, so a given list id must still match.
            if args.expect is not None and args.expect != list_id(candidates):
                raise UsageError(f"the list changed since it was shown (list id {list_id(candidates)}, expected {args.expect}); list it again")
            apply_selection(repo, candidates, args.apply)
            return 0
    except UsageError as e:
        print(f"gitignore-audit: {e}", file=sys.stderr)
        return 2
    except AuditError as e:
        print(f"gitignore-audit: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"repo": str(repo), "list_id": list_id(candidates), "candidates": [c.as_dict() for c in candidates]}, indent=2))
    elif candidates:
        print_list(candidates, repo)
    else:
        print("gitignore-audit: nothing to add")
    return 3 if candidates else 0


def main(argv: list[str] | None = None) -> int:
    _catch_stops()
    try:
        return _audit(argv)
    except Stopped as e:
        return 128 + e.signum


if __name__ == "__main__":
    sys.exit(main())
