# Reports Sanitizer

Claude Code plugin `reports-sanitizer` (repository `Emasoft/reports-sanitizer-plugin`, Python project name `report-sanitizer`). It hides secrets, private paths and names in text report files with a plain script, no LLM. This repository is the only source of the project: everything needed to develop it is tracked here.

**Start here:** read [docs/HANDOFF.md](docs/HANDOFF.md). It holds the state of every pull request, the decisions that wait for the owner, and the next steps. Keep it current: change it in the same commit as the work it describes.

## Layout

| Path | What it is |
| --- | --- |
| `src/sanitize_reports.py` | the sanitizer, command `sanitize-reports` |
| `src/shield_bridge.ts` | runs under bun, connects the sanitizer with the vendored core |
| `src/shield_scan_cli.py` | command `shield-scan`, runs the scanner of the core |
| `src/gitignore_audit.py` | script of the skill `gitignore-audit` |
| `vendor/secrets-shield-core/` | pinned copy of `Emasoft/secrets-shield-core`. Never edit it by hand |
| `hooks/hooks.json`, `scripts/install_commands.sh` | `SessionStart` hook: links both commands into `~/.local/bin` |
| `scripts/publish.py`, `scripts/cpv_network_resilience.py` | release pipeline, a CPV template |
| `scripts/sync_core.py` | checks the vendored core against its pin |
| `scripts/dev/` | checks for development: comparisons of two versions, speed, CI wait |
| `git-hooks/` | commit gate and push gate |
| `design/` | task cards (TRDD), rules to approve, the spec |
| `.claude/project/memory/` | project notes: pipeline order, vendoring, publishing |
| `reports/` | final reports, each one sanitized before its commit |

Paths inside the plugin are relative to `${CLAUDE_PLUGIN_ROOT}` (skills, hooks) or to the file itself (`Path(__file__)`). Never write a path of one machine, a user name or a host name into a tracked file.

## Set up a new machine or a cloud session

```bash
git config core.hooksPath git-hooks
git config user.name "Emasoft"
git config user.email "713559+Emasoft@users.noreply.github.com"
git remote set-head origin main
```

Needed on PATH: `uv`, `bun` (1.3.14 in CI), `git`, `gh`. The push hook refuses every push without `trufflehog`. One test needs `gitleaks`; `.github/workflows/ci.yml` has its pinned version and checksum. `shellcheck` and `shfmt` check the shell scripts.

The commit gate of the owner's machine (secret scan and Ultimate Bug Scanner, part of the ai-maestro-janitor plugin) does not exist in the cloud: `git-hooks/pre-commit` then prints a warning and lets the commit pass. So before each commit there, run the secret scan yourself and compare it with `main`, because the tests and documents hold known made-up values (23 findings on 2027-01-02, all read, none real):

```bash
uv run --no-project src/shield_scan_cli.py --out "$(mktemp -d)/findings.jsonl" .   # exit 1 means findings; prints the path of the list
```

Every finding in a file that you changed has to be looked at. The list holds path, kind and line, never a value.

## What is not tracked, and how to get it back

| Not tracked | Command |
| --- | --- |
| `.venv/` | `uv sync --extra dev` |
| caches (`.pytest_cache`, `.ruff_cache`, `__pycache__`, `.mypy_cache`) | made again by their tools |
| `*_dev/` folders, `*.log` | scratch space, never needed |
| the full core with its tests | `git clone https://github.com/Emasoft/secrets-shield-core` at the commit in `vendor/secrets-shield-core/UPSTREAM.json` |

**Move the pin of the core** to a released tag, from a clone of the core at that tag, in bash:

```bash
args=()
for file in core/*.ts core/rules/*.ts scan/*.ts licenses/* LICENSE NOTICE; do args+=(--only "$file"); done
python3 tools/vendor_into.py --into <this repository> --dir vendor/secrets-shield-core --ref <tag> "${args[@]}"
```

Then run `uv run --no-project scripts/sync_core.py --check <core clone>` and the full suite.

**Binaries for all platforms:** this plugin ships none, and there is none to regenerate. The Python scripts run with `uv`, the bridge and the scanner run as TypeScript with `bun`; the user's own `uv` and `bun` fit the platform. The only binary file in the repository is `assets/icon.png`. If a compiled file is ever added, the owner's rule is that users never compile: build it for macOS (arm64, x64), Linux (x64, arm64, each glibc and musl) and Windows (x64, arm64) before the release, for the bridge for example with

```bash
for target in darwin-arm64 darwin-x64 linux-x64 linux-arm64 linux-x64-musl linux-arm64-musl windows-x64 windows-arm64; do
  bun build --compile --target="bun-$target" src/shield_bridge.ts --outfile "bin/$target/shield-bridge"
done
```

record a sha256 for each file, and load it through its explicit path. This command was not run here; check first that the installed bun knows every target.

## Checks

```bash
uv run --extra dev pytest -q                     # the full suite, before a push
uv run --extra dev pytest -q tests/test_x.py     # one file, any time
uvx ruff check --config .ruff.toml .
uvx mypy --ignore-missing-imports src/sanitize_reports.py
uvx bandit -c .bandit.yml -r src scripts/dev
npx --yes cspell --no-progress --config .cspell.json "**/*.md" "src/**" "tests/**"
scripts/dev/check_branch.sh origin/main HEAD     # all of it on fresh clones, with strict CPV validation and Checkov
```

- The temp folder of the suite must not lie inside a git repository: nine tests fail there.
- Strict CPV validation needs a clone whose `origin` is the GitHub address; `check_branch.sh` takes care of it. Zero CRITICAL, MAJOR, MINOR and NIT findings are required, warnings are allowed.
- A change of a redaction rule is done only when the comparisons of `scripts/dev/` show no value that the old version hides. Reviews found leaks in this project several times after a green suite.
- `check_branch.sh` exits 1 when a check fails or crashes. It does not judge the numbers of the comparisons: read them.
- No test or measurement may create more than 4 GB.

## Rules of the owner

- Work on a branch, open a pull request, let all checks pass. Never merge, publish or push to `main` without the owner's clear yes for that step. Never use `--admin` and never weaken a gate, a scanner rule or an exclusion.
- A test value that looks like a secret is not split or encoded to get past a scanner. Use a value that the gate accepts.
- Stage files by name, never `git add -A`. Commit often, with the reason in the message and the card in the subject, for example `(TRDD-B9TH95IR)`. Commit messages follow `.commitlintrc.json`.
- Write on GitHub only in repositories of Emasoft. Start each text with "I'm the main agent responsible for the report-sanitizer project." Never write a bare at-name: put it in backticks.
- Report a fault of a tool as an issue in its Emasoft repository. A bug of the core is fixed in `Emasoft/secrets-shield-core`, never in `vendor/`.
- Design cards are written by the main agent only. Read a whole card before you work on it; its STATE block wins over the rest.
- State exactly what was checked and what was not. Never print a real secret, also not in a report.
