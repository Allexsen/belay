#!/bin/sh
# fetch-release.sh DIR: the release claude-plugin/hooks/pin names, for this machine, in DIR.
# Prints its path. A download whose sha256 is not the pin's keeps the name BINARY.part, is never made
# executable and never run; the next run writes over it.
# A plugin is pinned to a release just before that is published, when only its draft exists. Then, and only
# when the pin names this tree's own version, it says so and prints nothing (exit 0): the tree is the release's,
# which was compared with the release before it when it was made.
set -eu
dir=$1
pin=claude-plugin/hooks/pin
case "$(uname -s)-$(uname -m)" in
Linux-x86_64) t=linux-x86_64 ;;
Linux-aarch64) t=linux-arm64 ;;
Darwin-arm64) t=macos-arm64 ;;
Darwin-x86_64) t=macos-x86_64 ;;
*)
	echo "fetch-release: no release for $(uname -s) $(uname -m)" >&2
	exit 1
	;;
esac
v=$(awk '$1 == "version" { print $2; exit }' "$pin")
want=$(awk -v t="$t" '$1 == t { print $2; exit }' "$pin")
if [ -z "$v" ] || [ ${#want} != 64 ]; then
	echo "fetch-release: $pin names no release for $t" >&2
	exit 1
fi
sum() {
	if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-64
}
f=$dir/belay-$v-$t
if [ ! -f "$f" ] || [ "$(sum "$f")" != "$want" ]; then
	mkdir -p "$dir"
	code=$(curl -fsSL --retry 3 --max-time 120 -w '%{http_code}' -o "$f.part" "https://github.com/Allexsen/belay/releases/download/$v/belay-$v-$t") || {
		if [ "$code" = 404 ] && grep -qF "BELAY_VERSION_STRING \"${v#v}\"" include/belay/belay.h; then
			echo "fetch-release: $v is this tree's own release and not public yet: nothing to compare" >&2
			exit 0
		fi
		echo "fetch-release: no $v for $t (HTTP $code)" >&2
		exit 1
	}
	if [ "$(sum "$f.part")" != "$want" ]; then
		echo "fetch-release: $v for $t is not what $pin says" >&2
		exit 1
	fi
	chmod +x "$f.part"
	mv "$f.part" "$f"
fi
echo "$f"
