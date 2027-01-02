#!/usr/bin/env bash
# Every check before a push, on fresh clones: strict CPV validation, the secret scan of Checkov, the full suite, and the comparisons of two versions.
# Usage: scripts/dev/check_branch.sh [OLD_REF [NEW_REF]]   (default: origin/main and HEAD; only committed work is checked)
# WHY fresh clones: CPV judges untracked files too, and it fetches the baseline of the vendored core from the GitHub address of origin.
set -u

repo=$(git rev-parse --show-toplevel) || exit 2
old_ref=${1:-origin/main}
new_ref=${2:-HEAD}
here=$(cd "$(dirname "$0")" && pwd -P)
# The tag in .github/workflows/ci.yml: both gates have to judge with the same validator.
cpv=$(sed -n 's/.*claude-plugins-validation@\(v[0-9.]*\).*/\1/p' "$repo/.github/workflows/ci.yml" | head -n 1)
# WHY the system temp folder: nine tests need a folder that lies in no git repository.
work=$(mktemp -d) || exit 2
SECRETS_SHIELD_VAULT_DIR="$work/vault"
export SECRETS_SHIELD_VAULT_DIR
mkdir "$SECRETS_SHIELD_VAULT_DIR"

copy() { # NAME REF
	git clone -q --no-checkout "$repo" "$work/$1" && git -C "$work/$1" checkout -q --detach "$(git -C "$repo" rev-parse "$2^{commit}")" &&
		git -C "$work/$1" remote set-url origin https://github.com/Emasoft/reports-sanitizer-plugin.git
}
copy old "$old_ref" && copy cpv "$new_ref" && copy new "$new_ref" || exit 2
echo "work folder: $work"

(
	cd "$work/cpv" && PLUGIN_SKIP_GITHUB_INTEGRITY=1 uvx --from "git+https://github.com/Emasoft/claude-plugins-validation@$cpv" --with pyyaml \
		cpv-remote-validate plugin . --strict >"$work/cpv.txt" 2>&1
	echo $? >"$work/cpv.exit"
) &
(
	cd "$work/new" && uv run --extra dev --with pytest-xdist pytest -q -p no:cacheprovider -n auto >"$work/suite.txt" 2>&1
	echo $? >"$work/suite.exit"
) &
(
	# WHY these options: CI scans every file for secrets, and a plain checkov run does not.
	cd "$work/cpv" && uvx checkov -d . --framework secrets --enable-secret-scan-all-files --compact --quiet >"$work/checkov.txt" 2>&1
	echo $? >"$work/checkov.exit"
) &
wait
grep "^SUMMARY: CRITICAL=" "$work/cpv.txt"
tail -n 1 "$work/suite.txt"

# Run one script of this folder; its exit code is kept for the end.
compare() { # NAME ARGUMENT...
	name=$1
	shift
	python3 "$here/$name.py" "$@" >"$work/$name.txt" 2>&1
	echo $? >"$work/$name.exit"
}
compare compare_masked_keys "$work/old" "$work/new" 1 40 &
for name in compare_fuzz compare_strict compare_two_values compare_random compare_markup; do
	compare "$name" "$work/old" "$work/new" 1 &
done
compare exact_commands "$work/new" 1 40 &
compare same_rules "$work/new" 1 40 &
wait
compare cpu_credential_step "$work/old" "$work/new" 60 "$repo/reports" "$repo/design"
grep -h "^seed\|^[0-9]* {\|times" "$work"/*.txt

# WHY only crashes and not numbers: whether a value shown only by the new version is a leak has to be read.
failed=0
for result in "$work"/*.exit; do
	code=$(cat "$result")
	if [ "$code" -ne 0 ]; then
		echo "FAILED: $(basename "$result" .exit), exit $code" >&2
		failed=1
	fi
done
echo "details: $work"
exit $failed
