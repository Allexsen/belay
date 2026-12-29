#!/bin/sh
# The Claude Code plugin is pinned to this release (test/expect/state-chunks.md
# PL-1): the version in claude-plugin/hooks/pin and in its plugin.json is the
# release's tag, and, given the release's SHA256SUMS, every sha256 in the pin
# is that release's binary's. A plugin pinned to another release must not go
# out beside this one: a chunked state is refused by older binaries (FM-1).
#
#   check-plugin-pin.sh TAG [SHA256SUMS] [PLUGIN_DIR]
#
# Exits 0 when they agree, 1 naming each difference, 2 on bad usage. The pin
# is written after the release's binaries exist (their sha256s are in it), so
# this runs when the draft is published (release.yml, plugin-pin), against
# the default branch the plugin is installed from.
tag=$1 sums=$2 dir=${3:-claude-plugin}
[ -n "$tag" ] || { echo "usage: $0 TAG [SHA256SUMS] [PLUGIN_DIR]" >&2; exit 2; }
pin="$dir/hooks/pin" json="$dir/.claude-plugin/plugin.json" codex="$dir/.codex-plugin/plugin.json"
[ -f "$pin" ] && [ -f "$json" ] || { echo "$0: no $pin or $json" >&2; exit 2; }
fail=0
got=$(awk '$1 == "version" { print $2; exit }' "$pin")
[ "$got" = "$tag" ] || { echo "$pin: pinned to ${got:-nothing}, the release is $tag" >&2; fail=1; }
want=${tag#v}
for f in "$json" "$codex"; do
	[ -f "$f" ] || [ "$f" = "$json" ] || continue		# a plugin from before Codex had a manifest of its own
	got=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$f" | head -n 1)
	[ "$got" = "$want" ] || { echo "$f: version ${got:-none}, the release is $want" >&2; fail=1; }
done
if [ -n "$sums" ]; then
	[ -f "$sums" ] || { echo "$0: no $sums" >&2; exit 2; }
	n=0
	for target in $(awk '$1 != "version" && $1 != "macos-min" && $1 !~ /^#/ && NF == 2 { print $1 }' "$pin"); do
		n=$((n + 1))
		pinned=$(awk -v t="$target" '$1 == t { print $2; exit }' "$pin")
		released=$(awk -v f="belay-$tag-$target" '{ sub(/^\*/, "", $2) } $2 == f { print $1; exit }' "$sums")
		[ "$pinned" = "$released" ] || { echo "$pin: $target is pinned to ${pinned:-nothing}, the release's is ${released:-missing}" >&2; fail=1; }
	done
	[ "$n" -gt 0 ] || { echo "$pin: no binary pinned" >&2; fail=1; }
	# and none is left out: a platform without its line is told that there is no binary for it
	for target in $(sed -n "s/^[0-9a-f]* [ *]belay-$tag-//p" "$sums" | grep -v '\.wasm$'); do
		awk -v t="$target" '$1 == t { found = 1 } END { exit !found }' "$pin" || { echo "$pin: the release has a binary for $target, not pinned" >&2; fail=1; }
	done
fi
[ "$fail" = 0 ] && echo "plugin pinned to $tag"
exit $fail
