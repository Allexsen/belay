#!/bin/sh
# fetch-release.sh DIR: the release claude-plugin/hooks/pin names, for this machine, in DIR.
# Prints its path. A download whose sha256 is not the pin's keeps the name BINARY.part, is never made
# executable and never run; the next run writes over it.
set -eu
dir=$1
pin=claude-plugin/hooks/pin
case "$(uname -s)-$(uname -m)" in
Linux-x86_64) t=linux-x86_64 ;;
Linux-aarch64) t=linux-arm64 ;;
Darwin-arm64) t=macos-arm64 ;;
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
	curl -fsSL --retry 3 --max-time 120 -o "$f.part" "https://github.com/Allexsen/belay/releases/download/$v/belay-$v-$t" >&2
	if [ "$(sum "$f.part")" != "$want" ]; then
		echo "fetch-release: $v for $t is not what $pin says" >&2
		exit 1
	fi
	chmod +x "$f.part"
	mv "$f.part" "$f"
fi
echo "$f"
