#!/bin/bash
# Usage: ci-wait.sh PR... ; ends when no check of these pull requests is pending, or after 40 minutes.
end=$((SECONDS + 2400))
sleep 60
while [ $SECONDS -lt $end ]; do
	report=""
	open=0
	for n in "$@"; do
		# gh exits non-zero for pending or failed checks, so only the text counts.
		json=$(gh pr checks "$n" --repo Emasoft/reports-sanitizer-plugin --json name,bucket 2>/dev/null)
		total=$(jq 'length' <<<"$json" 2>/dev/null || echo 0)
		pending=$(jq '[.[]|select(.bucket=="pending")]|length' <<<"$json" 2>/dev/null || echo 1)
		bad=$(jq -r '[.[]|select(.bucket=="fail" or .bucket=="cancel")|.name]|join("; ")' <<<"$json" 2>/dev/null)
		if [ "${total:-0}" -lt 10 ] || [ "${pending:-1}" -gt 0 ]; then open=1; fi
		report+="PR $n: $total checks, $pending pending, failed: ${bad:-none}"$'\n'
	done
	if [ $open -eq 0 ]; then
		printf '%s' "$report"
		exit 0
	fi
	sleep 45
done
printf 'TIMED OUT\n%s' "$report"
exit 3
