#!/bin/sh
# Link the commands of this plugin into ~/.local/bin. The SessionStart hook (hooks/hooks.json) runs it, so the links follow each plugin update.
# WHY links and not copies: both scripts find their shield core beside their own resolved path.
# WHY it never fails a session: a folder that cannot be written is no reason to stop Claude Code; the message says what was left undone.
set -u

[ -n "${HOME:-}" ] || exit 0
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P) || exit 0
bin="$HOME/.local/bin"
made=""

link_command() {
	link="$bin/$1"
	source="$root/src/$2"
	[ -f "$source" ] || return 0
	if [ -L "$link" ]; then
		target=$(readlink "$link")
		[ "$target" = "$source" ] && return 0
		# WHY only these two: a working link to somebody's own clone is their choice. Every version of the plugin has its own folder beside this one.
		if [ -e "$link" ]; then
			case "$target" in
			"$(dirname -- "$root")"/*/src/"$2" | "$(dirname -- "$root")"/*/"$2") ;;
			*) return 0 ;;
			esac
		fi
	elif [ -e "$link" ]; then
		return 0
	fi
	mkdir -p "$bin" 2>/dev/null
	ln -sf "$source" "$link" 2>/dev/null
	# WHY the link is read again and not the exit status: a session that starts at the same time may have made the same link first.
	if [ "$(readlink "$link" 2>/dev/null)" = "$source" ]; then
		made="$made $1"
	else
		echo "reports-sanitizer: could not link $1 into ~/.local/bin" >&2
	fi
}

link_command sanitize-reports sanitize_reports.py
link_command shield-scan shield_scan_cli.py

if [ -n "$made" ]; then
	echo "reports-sanitizer: linked into ~/.local/bin:$made"
	case ":${PATH:-}:" in
	*":$bin:"*) ;;
	*) echo "reports-sanitizer: ~/.local/bin is not on PATH; add it to your shell profile to use these commands" ;;
	esac
fi
exit 0
