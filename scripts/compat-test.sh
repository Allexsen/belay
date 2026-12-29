#!/bin/sh
# States and bundles between the last release and this build (docs/spec/compatibility.md).
#
#   scripts/compat-test.sh OLD NEW      two belay binaries
#
# What OLD wrote, NEW reads: the same manifests, diffs and log, byte for byte, before and after a prune;
# it undoes a turn OLD recorded and goes on with the state. What NEW wrote, OLD reads the same, or refuses:
# exit 4 from every command, naming the release the state needs, and not a byte of the state changed.
# Bundles go both ways. Writes only below a directory of its own in $TMPDIR.
set -eu
[ $# = 2 ] || { echo "usage: $0 OLD NEW" >&2; exit 2; }
abs() { case $1 in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac; }
OLD=$(abs "$1") NEW=$(abs "$2")
T=$(mktemp -d "${TMPDIR:-/tmp}/belay-compat.XXXXXX")
trap 'rm -rf "${T:?}"' EXIT
trap 'exit 1' HUP INT TERM
P=$T/project
fail() { echo "compat: FAIL: $*" >&2; exit 1; }
on() { st=$1 bin=$2; shift 2; BELAY_STATE_DIR="$st" "$bin" "$@"; }                   # on STATE BINARY ARGS...
sums() { (cd "$1" && find . -type f -exec cksum {} + | LC_ALL=C sort); }
G="git -c user.name=t -c user.email=t@example.com -c init.defaultBranch=main -c gc.auto=0"

project() {     # $1: how many small files. Text, a binary git has and one it has not, a secret, a link, an empty file
	rm -rf "${P:?}"; mkdir -p "$P/src" "$P/img"
	awk -v n="$1" -v d="$P/src" 'BEGIN { for (i = 1; i <= n; i++) { f = d "/f" i ".txt"; for (k = 0; k < 30; k++) print "line", k, "of", i > f; close(f) } }'
	printf 'a\0b' > "$P/img/in-git.bin"; echo notes/ > "$P/.gitignore"; : > "$P/empty"; ln -s src/f1.txt "$P/link"
	(cd "$P" && $G init -q . && $G add . && $G commit -qm start)
	mkdir "$P/notes"; printf 'c\0d' > "$P/notes/own.bin"; echo mine > "$P/notes/own.txt"; echo KEY=1 > "$P/.env"
}
turn() {        # $1 state, $2 binary: two checkpoints with a change between, then a step of an agent's turn
	on "$1" "$2" check --scope "$P" > /dev/null
	echo more >> "$P/src/f2.txt"; rm "$P/src/f3.txt"; mv "$P/src/f4.txt" "$P/src/moved.txt"; echo KEY=2 > "$P/.env"
	on "$1" "$2" mark --scope "$P" > /dev/null
	on "$1" "$2" watch step --scope "$P" --session s --first-ok > /dev/null
	on "$1" "$2" watch step --scope "$P" --session s --begin c1 > /dev/null
	(cd "$P" && rm -r notes && echo gone > src/f5.txt && printf 'x\0y' > img/in-git.bin)
	on "$1" "$2" watch step --scope "$P" --session s --finish c1 > /dev/null
}
ids() { ls "$1"/scopes/*/checkpoints | sort -n; }
answers() {     # $1 state, $2 binary, $3 where: what it says of every checkpoint, on a copy of the state
	rm -rf "${T:?}/copy" "$3"; cp -pR "$1" "$T/copy"; mkdir "$3"
	on "$T/copy" "$2" log --scope "$P" --json > "$3/log"
	prev=
	for i in $(ids "$1"); do
		on "$T/copy" "$2" manifest --scope "$P" --id "$i" > "$3/manifest-$i"
		[ -z "$prev" ] || on "$T/copy" "$2" diff --scope "$P" --since "$prev" --to "$i" --json > "$3/diff-$prev-$i"
		prev=$i
	done
}
same() { diff -r "$1" "$2" > "$T/d" 2>&1 || { head -5 "$T/d" | cut -c1-300 >&2; fail "$3"; }; }

echo "compat: old: $("$OLD" --version); new: $("$NEW" --version)"

# ---- what OLD wrote ----
project 200; turn "$T/a" "$OLD"
answers "$T/a" "$OLD" "$T/o"; answers "$T/a" "$NEW" "$T/n"
same "$T/o" "$T/n" "the new build says something else of the old release's state"
[ "$(ls "$T/o" | wc -l)" -ge 8 ] || fail "too few checkpoints to compare"
cp -pR "$T/a" "$T/a2"
on "$T/a2" "$NEW" undo --scope "$P" > "$T/undo" || { cat "$T/undo" >&2; fail "the new build does not undo the old release's turn"; }
[ "$(cat "$P/notes/own.txt")" = mine ] && printf 'c\0d' | cmp -s - "$P/notes/own.bin" && printf 'a\0b' | cmp -s - "$P/img/in-git.bin" &&
	[ "$(wc -l < "$P/src/f5.txt")" -eq 30 ] || { cat "$T/undo" >&2; fail "the undo of the old release's turn is not whole"; }
on "$T/a" "$NEW" prune --scope "$P" --keep-last 99 > /dev/null
answers "$T/a" "$NEW" "$T/p"
same "$T/o" "$T/p" "a prune of the old release's state changed what it says"
on "$T/a" "$NEW" watch step --scope "$P" --session s > /dev/null        # what the undo put back
echo again >> "$P/src/f6.txt"
on "$T/a" "$NEW" watch step --scope "$P" --session s > "$T/line"
grep -q f6.txt "$T/line" || { cat "$T/line" >&2; fail "the new build does not go on with the old release's record"; }

# ---- what NEW wrote: with few files, and with many ----
for n in 20 200; do
	project $n; turn "$T/b$n" "$NEW"
	answers "$T/b$n" "$NEW" "$T/n"
	sums "$T/b$n" > "$T/before"
	if on "$T/b$n" "$OLD" log --scope "$P" --json > "$T/out" 2> "$T/err"; then
		answers "$T/b$n" "$OLD" "$T/o"
		same "$T/n" "$T/o" "the old release says something else of the new build's state ($n files)"
		rm -rf "${T:?}/b2"; cp -pR "$T/b$n" "$T/b2"
		on "$T/b$n" "$OLD" mark --scope "$P" > /dev/null || fail "the old release cannot go on with the new build's state ($n files)"
		on "$T/b$n" "$NEW" log --scope "$P" --json > /dev/null || fail "and then the new build cannot"
		# a step that lost files git does not have (watch-v1 LN-8): the old release shows it, and takes it back
		on "$T/b2" "$OLD" watch receipt --scope "$P" --session s > "$T/out"
		grep -q 'notes/own.txt' "$T/out" || { cat "$T/out" >&2; fail "the old release does not show the new build's step"; }
		on "$T/b2" "$OLD" undo --scope "$P" > "$T/undo" || { cat "$T/undo" >&2; fail "the old release does not undo the new build's turn"; }
		[ "$(cat "$P/notes/own.txt")" = mine ] || { cat "$T/undo" >&2; fail "the old release's undo of the new build's turn is not whole"; }
		echo "compat: $n files: the old release reads the new build's state"
		continue
	fi
	for c in "log" "check" "mark" "diff --since 1" "manifest --id 1" "prune --keep-last 1" "watch step --session s" "undo" "baseline export --out $T/x"; do
		set +e; on "$T/b$n" "$OLD" $(echo "$c" | cut -d' ' -f1-2 | grep -E '^(watch step|baseline export)$' || echo "${c%% *}") --scope "$P" \
			$(echo "$c" | sed -E 's/^(watch step|baseline export|[a-z]+) ?//') > "$T/out" 2> "$T/err"; got=$?; set -e
		[ $got = 4 ] || { cat "$T/err" >&2; fail "old release, $c: exit $got, not 4 ($n files)"; }
		cat "$T/out" "$T/err" > "$T/said"              # a step says it on standard output (watch-v1 LN)
		grep -q 'needs belay' "$T/said" || { cat "$T/said" >&2; fail "old release, $c: it does not say which release the state needs"; }
	done
	sums "$T/b$n" > "$T/after"
	cmp -s "$T/before" "$T/after" || { diff "$T/before" "$T/after" | head -5 >&2; fail "the old release changed a state it refuses"; }
	echo "compat: $n files: the old release refuses the new build's state and leaves it as it is"
done

# ---- bundles, both ways ----
echo '{"belay_protect": 2, "protect": [{"path": "src/f1.txt", "mode": ["no_write"]}]}' > "$T/spec"
for way in "$OLD $NEW" "$NEW $OLD"; do
	set -- $way
	project 30; rm -rf "${T:?}/s1" "${T:?}/s2"
	sha=$(on "$T/s1" "$1" baseline export --scope "$P" --protect "$T/spec" --out "$T/bundle.$$" --json | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')
	[ ${#sha} = 64 ] || fail "$1: no bundle"
	on "$T/s2" "$2" check --scope "$P" > /dev/null
	on "$T/s2" "$2" verify --scope "$P" --baseline "$T/bundle.$$" --baseline-sha256 "$sha" --protect "$T/spec" --exit-code > "$T/out" 2>&1 ||
		{ cat "$T/out" >&2; fail "$2 finds something in an unchanged project, by a bundle of $1"; }
	echo changed >> "$P/src/f1.txt"
	set +e; on "$T/s2" "$2" verify --scope "$P" --baseline "$T/bundle.$$" --baseline-sha256 "$sha" --protect "$T/spec" --exit-code > "$T/out" 2>&1; got=$?; set -e
	[ $got = 1 ] || { cat "$T/out" >&2; fail "$2: exit $got for a changed protected file, by a bundle of $1"; }
	rm -f "$T/bundle.$$"
done
echo "compat: ok"
