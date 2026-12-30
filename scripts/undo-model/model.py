"""The independent model of `belay undo`: what an undo must do and say, worked out a second time.

What it models: the rows UN-1 to UN-17, with UN-6a, UN-13a, UN-13b, UN-16a and UN-K1 to UN-K9, of the undo
pin (test/expect/: the undo pin).  It was written from the pin's text and the published specs alone, never
from belay's sources or tests, so that it can disagree with them; keep it so, and change it in another
change than the code it checks.

Files: model.py the rules (pure: no belay, no disk); run.py runs scenarios in throwaway directories, records
them with belay, asks for undos and compares (its comments list what the pin leaves open and is accepted
either way); gen.py the hand and seeded scenarios; selftest.py breaks one rule at a time and checks that
the comparison notices.

Run:  make undo-model, or  BELAY_BIN=bin/belay python3 -I -B scripts/undo-model/run.py [--seeds A-B] [--jobs N] [-v]
      (without BELAY_BIN: bin/belay below the current directory), and  python3 -I -B scripts/undo-model/selftest.py.
      UMODEL_HEAVY=1 puts `belay exclude` and shut directories in most random scenarios.

Inputs
  history: a list of events, oldest first
     {'ev':'step', 'calls':[(session, turn|None, callid)], 'session':s|None, 'interrupted':bool,
      'before':tree, 'after':tree, 'gbefore':{repo:gitstate}, 'gafter':{..},
      'githas':{path: bool}  (nearest repository above the file has its bytes, at this step)}
     {'ev':'gitproof', 'on':bool, 'tree':tree, 'githas':{..}}
     {'ev':'prune', 'toprepo':set of sha the watched directory's own repository has}
     {'ev':'undo', 'redo':bool, 'cut':bool (killed: UN-16), 'progress':bool (a cut one left something seen),
      'unit':key|None, 'key':what was asked (a turn, or a step), 'own':[the unit's step indexes],
      'put':int, 'left':int, 'step_index':index of its step|None, 'redo_of':index of the undo event it took}
  tree: {path(bytes): Entry}
  req: {'session':s|None, 'step':N|None, 'redo':bool, 'all':bool, 'open':bool, 'gitnow':{repo:{...}}}
Output: plans(history, req, mutant) -> the list of acceptable Outcomes (more than one where the pin
can be read two ways).  `mutant` breaks one rule, for selftest.py and the coverage table.
"""
import collections
import itertools

Entry = collections.namedtuple("Entry", "t mode sha size text stamp")   # t: d f l p

LIMIT = 10 * 1024 * 1024
STORE_MAX = 64 * 1024
INSTALLED = {b"node_modules", b"bower_components", b".venv", b"venv", b"site-packages", b"__pycache__",
             b".next", b".nuxt", b".svelte-kit", b".turbo", b".parcel-cache", b".gradle", b".tox", b".nox",
             b".mypy_cache", b".pytest_cache", b".ruff_cache", b".terraform"}

R_SINCE = "changed since"
R_MIXED = "changed while another call ran"
R_INTR = "changed after a call was interrupted"
R_BIG = "no copy: over 10 MiB"
R_CRED = "no copy: credentials are never copied"
R_GIT = "no copy: git no longer has it"
R_NOKEPT = "no copy was kept"
R_UNREAD_BEFORE = "not read before"
R_UNREAD_SINCE = "not read since"
R_REFUSED = "Permission denied"
R_LOCK = "git is running, or left index.lock behind"
R_NOCOMMIT = "git no longer has the commit of "
UNKNOWN = "?"

# mutant name -> rule id it breaks
MUTANTS = {
    "unit-is-step": "UN-2", "older-first": "UN-2", "no-pass-over": "UN-2", "any-session": "UN-2",
    "mixed-is-own": "UN-3", "nobody-is-own": "UN-3", "interrupted-is-own": "UN-3", "all-ignored": "UN-3",
    "redo-nothing": "UN-4",
    "taken-not-done": "UN-3",
    "kept-dir-silent": "UN-10", "installed-only-retried": "UN-16a", "reread-is-known": "UN-6a", "preview-looks": "UN-14", "unread-again-named": "UN-6a",
    "seen-change-left": "UN-6a", "unknown-before-counted": "UN-12", "all-not-back": "UN-16a",
    "no-changed-since": "UN-6", "no-chain-check": "UN-6",
    "mtime-counts": "UN-7", "mode-ignored": "UN-7",
    "no-copy-needed": "UN-8", "wrong-reason": "UN-8",
    "no-move": "UN-8a",
    "dirs-ignored": "UN-10", "remove-full-dirs": "UN-10",
    "special-put-back": "UN-11",
    "installed-undone": "UN-12", "target-always-whole": "UN-12",
    "git-never-back": "UN-13",
    "git-always-back": "UN-13a",
    "limit-19": "UN-14", "word-changed": "UN-14",
    "empty-redone": "UN-4", "net-nothing-named": "UN-6",
    "unread-ignored": "UN-6a", "unread-mentioned-never": "UN-6a", "refused-is-done": "UN-16a",
    "lock-ignored": "UN-13a", "commit-not-asked": "UN-13a", "outside-unnamed": "UN-13b",
    "partial-not-done": "UN-16a", "failed-is-done": "UN-16a",
    "exit-zero": "UN-17",
    "redo-takes-strangers": "UN-4",
    "back-too-silent": "UN-14", "stash-unsaid": "UN-14", "stash-taken-named": "UN-14", "left-uncut": "UN-14",
    "cut-is-done": "UN-16", "cut-is-not-asked": "UN-16",
    "no-keep": "UN-K1", "keep-everything": "UN-K1",
    "git-gets-copy": "UN-K6",
    "no-from-git": "UN-K6b",
    "gitproof-ignored": "UN-K7",
    "prune-keeps": "UN-K9",
}


def comps(p):
    return p.split(b"/")


def is_credential(p):
    c = comps(p.lower())     # watch-v1 WD-4: a built-in row is matched ASCII-case-insensitively
    b = c[-1]                # BR-81 to BR-94, BR-99, BR-100
    if b == b".env" or b.startswith(b".env.") or b.endswith((b".pem", b".key", b".p12", b".pfx",
                                                             b".keystore", b".jks")):
        return True
    if b.startswith((b"id_rsa", b"id_ed25519", b"id_ecdsa")) or b in (b".netrc", b".git-credentials"):
        return True
    if len(c) > 1 and c[-2] == b".kube" and b == b"config":
        return True
    return any(x in (b".ssh", b".aws") for x in c[:-1])


def under(p, d):
    return p.startswith(d + b"/")


def known(tree, hidden, p):
    """UN-6a: the entry at p as a record knows it, None for absent, UNKNOWN for not read."""
    unread, excluded = hidden
    if any(under(p, d) for d in unread) or any(p == e or under(p, e) for e in excluded):
        return UNKNOWN
    return tree.get(p)


NOTHING = (frozenset(), frozenset())


def git_split(p):
    """(repo dir prefix, path inside .git) or None."""
    c = comps(p)
    if b".git" not in c:
        return None
    i = c.index(b".git")
    return b"/".join(c[:i]), b"/".join(c[i + 1:])


def git_plain(p):
    """A path judged as a file like any other (not part of git's own state)."""
    g = git_split(p)
    if g is None:
        return True
    inner = g[1]
    return inner == b"config" or inner.startswith((b"hooks/", b"info/"))


TEMP = b".belay-undo-"


def temp(p):
    """UN-9: a name an undo writes under before it puts a file in place."""
    return comps(p)[-1].startswith(TEMP)


def installed_top(p, trees, mutant=None):
    """The top-most installed/built directory at or above p, or None."""
    c = comps(p)
    for i in range(len(c)):
        d = b"/".join(c[:i + 1])
        if not any(t.get(d) is not None and t[d].t == "d" for t in trees):
            continue
        if c[i] in INSTALLED:
            return d
        if c[i] == b"target" and (mutant == "target-always-whole"
                                  or any(d + b"/CACHEDIR.TAG" in t for t in trees)):
            return d
    return None


def same(a, b, mutant=None):
    """UN-7."""
    if a is None or b is None:
        return a is None and b is None
    if a.t != b.t:
        return False
    if mutant == "mtime-counts" and a.t == "f" and a.stamp != b.stamp:
        return False
    if a.t != "l" and a.mode != b.mode and mutant != "mode-ignored":
        return False
    return a.sha == b.sha


def store_takes(e):
    return e.size <= STORE_MAX and e.text


_copies = {}


def copies(history, mutant=None, pruned=False):
    key = (id(history), len(history), mutant, pruned)
    if key not in _copies:
        _copies[key] = (history, _count_copies(history, mutant, pruned))
    return _copies[key][1]


def _count_copies(history, mutant, pruned=False):
    """(shas with a copy of belay's own, shas that were skipped because git had them). UN-K."""
    own, store, skipped = set(), set(), set()
    proof = False

    def look(tree, githas):
        for p, e in tree.items():
            if e.t != "f" or is_credential(p) and mutant != "keep-everything":
                continue
            g = git_split(p)
            if g and (g[1].startswith(b"objects/") or g[1].startswith(b"lfs/")):
                continue
            if store_takes(e):          # store/ takes small text files wherever they lie (cli.md)
                store.add(e.sha)
                continue
            if installed_top(p, [tree]) is not None:      # UN-K1: keep/ does not
                continue
            if (e.size > LIMIT and mutant != "keep-everything") or mutant == "no-keep":
                continue
            if githas.get(p) and not proof and mutant not in ("git-gets-copy", "keep-everything"):
                skipped.add(e.sha)
                continue
            own.add(e.sha)
            if githas.get(p):
                skipped.add(e.sha)

    for ev in history:
        if ev["ev"] == "step":
            look(ev["after"], ev.get("githas", {}))
            if pruned and not proof:     # UN-K9 "in a prune", one belay ran of its own since this step
                held = own & {e.sha for p, e in ev["after"].items() if e.t == "f" and ev.get("githas", {}).get(p)}
                skipped |= held
                own -= held
        elif ev["ev"] == "gitproof" and mutant != "gitproof-ignored":
            proof = ev["on"]
            if proof:
                look(ev["tree"], ev["githas"])
            else:
                skipped |= own & ev["anygit"]      # still a content UN-K1 took, now git's alone
                own -= ev["anygit"]
        elif ev["ev"] == "prune" and not proof and mutant != "prune-keeps":
            skipped |= own & ev["toprepo"]
            own -= ev["toprepo"]
    return own | store, skipped


def unit_keys(step, mutant=None):
    keys = []
    for s, turn, cid in step["calls"]:
        if s == "belay-undo":
            continue
        if turn is None or mutant == "unit-is-step":
            keys.append((s, "call", cid))
        else:
            keys.append((s, "turn", turn))
    return sorted(set(keys))


def changed_paths(step, mutant=None):
    b, a = step["before"], step["after"]
    hb, ha = step.get("hb", NOTHING), step.get("ha", NOTHING)
    out = []
    for p in set(b) | set(a):
        x, y = known(b, hb, p), known(a, ha, p)
        if git_plain(p) and x is not UNKNOWN and y is not UNKNOWN and not same(x, y, mutant):
            out.append(p)
    return out


def git_changed(step, repo):
    """Did anything UN-13 puts back move (the index by what it says, UN-13a)?"""
    return parts(step["gbefore"].get(repo)) != parts(step["gafter"].get(repo))


def git_touched(step, repo):
    """... or anything else under .git (objects, other files)."""
    b, a = step["gbefore"].get(repo), step["gafter"].get(repo)
    if b is None or a is None:
        return b is not a
    return git_changed(step, repo) or b.get("objects") != a.get("objects") or b.get("other") != a.get("other")


def step_repos(step):
    return set(step["gbefore"]) | set(step["gafter"])


def recorded_change(step):
    b, a = step["before"], step["after"]
    for p in set(b) | set(a):
        x, y = b.get(p), a.get(p)
        if x is None or y is None or x.t != y.t or x.mode != y.mode or x.sha != y.sha:
            return True
        if x.t != "d" and x.stamp != y.stamp:
            return True
    return False


def numbered(history):
    """{step number: [indexes of steps with it]} (LN-13)."""
    count = collections.Counter()
    out = collections.defaultdict(list)
    for i, ev in enumerate(history):
        if ev["ev"] == "step" and recorded_change(ev):
            s = ev["session"]
            count[s] += 1
            out[count[s]].append(i)
    return out


class Outcome:
    def __init__(self, kind):
        self.kind = kind          # 'undo' 'nothing' 'nothing-redo' 'nostep' 'running'
        self.actions = {}         # path -> (word, Entry|None)
        self.gone = set()         # sources of a move
        self.left = {}            # path -> frozenset of reasons, or None: any reason
        self.maybe = set()        # paths that may be named as left or not
        self.special = set()
        self.installed = {}       # top -> set of acceptable counts
        self.git = {}             # repo -> ('back', target state) | ('left', reason)
        self.free = set()         # paths the pin says nothing certain about
        self.maybe_git = set()
        self.exit = {0}
        self.unit = None
        self.redo_of = None
        self.start = None
        self.took = []            # second-kind steps this `all` takes
        self.unread = set()
        self.refused = False
        self.outside = False
        self.outside_maybe = False
        self.own = []             # the unit's step indexes
        self.key_ = None          # what was asked
        self.cut_round = False    # an ask of it was cut short, and none has gone through since
        self.strangers = set()    # UN-4: paths of the turn someone else wrote while an undo's call was open
        self.keeps = {}           # a directory that stays because it is not empty -> what is in it

    def key(self):
        return (self.kind, sorted((p, w, e[:3] if e else None) for p, (w, e) in self.actions.items()),
                sorted(self.gone), sorted((p, sorted(r or [])) for p, r in self.left.items()),
                sorted(self.special), sorted((p, sorted(c)) for p, c in self.installed.items()),
                sorted((r, g[0], repr(sorted(g[1].items())) if g[0] == "back" else "") for r, g in self.git.items()), sorted(self.exit), sorted(self.took),
                sorted(self.keeps), self.redo_of, self.outside, self.outside_maybe, self.refused)


def done_units(history, mutant, variant):
    """(units that are done, second-kind steps an `all` has taken). UN-16a, UN-3, UN-4."""
    done, taken = {}, collections.Counter()
    pending, progressed = set(), set()       # units with an ask cut short since the last that went through
    for n, ev in enumerate(history):
        if ev["ev"] != "undo" or ev["unit"] is None:
            continue
        unit = ev["unit"]
        if ev.get("cut"):
            if not asked(history, n, mutant, variant):
                continue
            if mutant == "cut-is-done" and ev["redo_of"] is None:
                done[unit] = True
                continue
            # UN-16: a redo cut short counts as gone through for what `undo` takes, and an undo cut short is
            # not done for it: asked again, the rest is done
            done.pop(unit, None)
            pending.add(unit)
            if ev["progress"]:
                progressed.add(unit)
            if ev["redo_of"] is not None:
                for i in history[ev["redo_of"]].get("took", ()):
                    taken.pop(i, None)
            continue
        put, left = ev["put"], ev["left"]
        finishes = unit in pending
        pending.discard(unit)
        if ev["redo_of"] is not None:
            progressed.discard(unit)
            if put or finishes or (mutant == "empty-redone"):     # the turn is then as if it had not been undone
                # "the turn is then as if it had not been undone": every undo of it, or this one
                again = history[ev["redo_of"]]["unit"]
                earlier = any(e is not history[ev["redo_of"]] and e["ev"] == "undo" and e["unit"] == again
                              and e["put"] and e["redo_of"] is None for e in history[:ev["redo_of"]])
                if not (earlier and variant["redo_keeps_earlier"]):
                    done.pop(again, None)
                for i in history[ev["redo_of"]].get("took", ()):
                    taken.pop(i, None)
            continue
        if (put or variant["idle_all_takes"]) and mutant != "taken-not-done":
            for i in ev.get("took", ()):
                taken[i] = 1
        if finishes and (put or unit in progressed or not left) and not ev.get("refused"):
            done[unit] = True      # UN-16: the rest is done; UN-16a: put back in part is done
            continue
        if put and left and mutant == "partial-not-done":
            continue
        # UN-16a
        never = left and mutant != "installed-only-retried" and (
            ev["left_only"] == "never" or (ev["left_only"] == "kept-by-never" and variant["keeper_installed"]))
        if ev.get("refused") and mutant != "refused-is-done":
            done.pop(ev["unit"], None)      # "tried again ... when the system refused something"
            continue
        if put or (never and not put) or (left and mutant == "failed-is-done") \
                or (not left and variant["takenback_done"]):
            done[ev["unit"]] = True
    return done, set(taken)


def asked(history, n, mutant, variant):
    """UN-16: "one cut short before that [the record saying what it is] ... counts as not asked for".  From
    outside, one that left anything was past it; one that left nothing may be on either side."""
    if mutant == "cut-is-not-asked":
        return False
    return history[n]["progress"] or not variant["cut_unasked %d" % n]


def redo_takes(history, mutant, variant):
    """What `redo` takes: (the undo event it takes back, all asks of its round, was one cut short?), or None.

    UN-4: "the newest undo that changed something and is not yet redone".  UN-16: an undo cut short counts as
    gone through, and "one `redo` takes back all of them, up to the last `redo` that went through"."""
    chains = collections.defaultdict(list)          # what was asked -> its asks not yet redone
    empty = mutant == "empty-redone"
    for n, ev in enumerate(history):
        if ev["ev"] != "undo":
            continue
        if ev.get("cut"):
            if asked(history, n, mutant, variant):
                chains[ev["key"]].append(n)
        elif ev["redo_of"] is None:
            chains[ev["key"]].append(n)
        elif ev["put"] or empty or any(history[m].get("cut") for m in chains[ev["key"]]):
            if any(history[m].get("cut") for m in chains[ev["key"]]):
                chains[ev["key"]] = []
            else:
                chains[ev["key"]] = [m for m in chains[ev["key"]] if m != ev["redo_of"]]
    best = None
    for chain in chains.values():
        cut = any(history[m].get("cut") for m in chain)
        undos = [m for m in chain if history[m]["redo_of"] is None
                 and (cut or history[m]["put"] or empty)]
        if undos and (best is None or undos[-1] > best[0]):
            best = (undos[-1], chain if cut else [undos[-1]], cut)
    return best


def sides(history, idx, mutant):
    """The unit's two sides: before its first change of each path, and after its last."""
    first, last = {}, {}
    for i in idx:
        st = history[i]
        for p in changed_paths(st, mutant):
            first.setdefault(p, st["before"].get(p))
            last[p] = st["after"].get(p)
    return first, last


def git_sides(history, idx, repo):
    first, last = {}, {}
    for i in idx:
        st = history[i]
        a, b = parts(st["gbefore"].get(repo)), parts(st["gafter"].get(repo))
        for c in set(a) | set(b):
            if a.get(c) != b.get(c):
                first.setdefault(c, a.get(c))
                last[c] = b.get(c)
    return first, last


def unit_steps(history, mutant):
    """unit -> ([own step indexes], [(second-kind index, reason)])."""
    units = collections.defaultdict(lambda: ([], []))
    nobody = []
    for i, ev in enumerate(history):
        if ev["ev"] != "step" or any(c[0] == "belay-undo" for c in ev["calls"]):
            continue
        keys = unit_keys(ev, mutant)
        if not keys:
            nobody.append(i)
            continue
        if len(keys) > 1 and mutant != "mixed-is-own":
            for k in keys:
                units[k][1].append((i, R_MIXED))
        elif ev["interrupted"] and mutant != "interrupted-is-own":
            units[keys[0]][1].append((i, R_INTR))
        else:
            for k in keys:
                units[k][0].append(i)
    if mutant == "nobody-is-own":
        for i in nobody:
            prev = [k for k, (own, _) in units.items() if own and own[0] < i]
            if prev:
                units[max(prev, key=lambda k: units[k][0][0])][0].append(i)
        for own, _ in units.values():
            own.sort()
    return units


def unread_changes(st):
    """Did the step change something one of its two records did not read?"""
    hb, ha = st.get("hb", NOTHING), st.get("ha", NOTHING)
    if hb == NOTHING and ha == NOTHING:
        return False
    tb, ta = st.get("tb", st["before"]), st.get("ta", st["after"])
    for p in set(tb) | set(ta) | set(st["before"]) | set(st["after"]):
        if not git_plain(p):
            continue
        b, a = known(st["before"], hb, p), known(st["after"], ha, p)
        if (b is UNKNOWN or a is UNKNOWN) and (
                (b is UNKNOWN) != (a is UNKNOWN) and (b if a is UNKNOWN else a) is not None
                or not same(tb.get(p), ta.get(p))):
            return True
    return False


def as_it_was(was, is_):
    """UN-6a: "there as before the unit, by its inode, size, bits and times"; absent both times too."""
    if was is None or is_ is None:
        return was is is_
    return was[:4] == is_[:4] and (was.t == "d" or was.stamp == is_.stamp)


def unseen(p, target, nowh, req, mutant, variant):
    """In a directory shut now.  One the undo would open a preview cannot look at, and names (UN-14); in
    one it does not open, whether belay can look is open."""
    shut_by = [d for d in nowh[0] if under(p, d)]
    if not shut_by:
        return False
    if all(target.get(d) is not None and target[d].mode & 0o400 for d in shut_by):
        return req["dry"] and mutant != "preview-looks"
    return variant["look_after_open"]


def above(p, top):
    """The directories on the way from p up to top, top included."""
    while p != top and b"/" in p:
        p = p.rsplit(b"/", 1)[0]
        yield p


def net_changed(history, idx, mutant):
    first, last = {}, {}
    gfirst, glast = {}, {}
    for i in idx:
        st = history[i]
        for p in changed_paths(st, mutant):
            first.setdefault(p, st["before"].get(p))
            last[p] = st["after"].get(p)
        for r in step_repos(st):
            if git_changed(st, r):
                gfirst.setdefault(r, parts(st["gbefore"].get(r)))
                glast[r] = parts(st["gafter"].get(r))
    return (any(not same(first[p], last[p], mutant) for p in first)
            or any(gfirst[r] != glast[r] for r in gfirst))


def still_there(history, idx, now):
    """Is anything those steps changed not back as it was before them?"""
    first, gfirst = {}, {}
    for i in idx:
        st = history[i]
        for p in changed_paths(st):
            first.setdefault(p, st["before"].get(p))
        for r in step_repos(st):
            if git_changed(st, r):
                gfirst.setdefault(r, st["gbefore"].get(r))
    last = [e for e in history if e["ev"] == "step"][-1]
    return any(not same(now.get(p), e) for p, e in first.items()) or any(
        parts(last["gafter"].get(r)) != parts(g) for r, g in gfirst.items())


FLAGS = ("cand_mixed", "takenback_done", "mixed_before_left", "mk_parent", "idle_all_takes",
         "keeper_installed", "again_whole", "mixed_git_blocks",
         "opens_dirs", "look_after_open", "unread_cand",
         "root_unnamed",
         "redo_keeps_earlier", "self_pruned", "installed_dir_named", "cut_unasked", "later_stranger_named",
         "cut_done")


class _Choice(dict):
    """The readings chosen so far; a flag asked for first is read False and noted, to be tried True too."""

    def __init__(self, fixed):
        super().__init__(fixed)
        self.asked = []

    def __missing__(self, k):
        assert k.split(" ")[0] in FLAGS
        self.asked.append(k)
        self[k] = False
        return False


def plans(history, req, mutant=None):
    out, seen, todo = [], [], [{}]
    while todo:
        fixed = todo.pop()
        v = _Choice(fixed)
        o = plan(history, req, mutant, v)
        for n, k in enumerate(v.asked):
            todo.append(dict(fixed, **{x: False for x in v.asked[:n]}, **{k: True}))
        k = o.key()
        if k not in seen:
            seen.append(k)
            out.append(o)
    return out


def plan(history, req, mutant, variant):
    # UN-16: one killed with every path already written may have been cut short, or have been done
    done_ = [n for n, e in enumerate(history) if e.get("full") and variant["cut_done %d" % n]]
    if done_:
        history = [dict(e, cut=False) if n in done_ else e for n, e in enumerate(history)]
    if req["open"]:
        o = Outcome("running")
        o.exit = {0, 1, 3, 4}
        return o
    steps = [i for i, e in enumerate(history) if e["ev"] == "step"]
    # UN-16: what one cut short left under temporary names goes, whatever is asked
    now = {p: e for p, e in history[steps[-1]]["after"].items() if not temp(p)}
    gnow = history[steps[-1]]["gafter"]
    do_all = req["all"] and mutant != "all-ignored"
    unit, own, second, redo_of = None, [], [], None

    round_, cut_round, unit_own = [], False, []
    if req["redo"]:
        took_ = None if mutant == "redo-nothing" else redo_takes(history, mutant, variant)
        if took_ is None:
            o = Outcome("nothing-redo")
            o.exit = {0}
            return o
        redo_of, round_, cut_round = took_
        unit = history[redo_of]["unit"]
        own = [history[m]["step_index"] for m in round_ if history[m]["step_index"] is not None]
        unit_own = sorted({i for m in round_ for i in history[m]["own"]})
    elif req["step"] is not None:
        nums = numbered(history).get(req["step"], [])
        if not nums:
            o = Outcome("nostep")
            o.exit = {0, 1, 2, 3}
            return o
        own = [nums[0]]
        unit = ("step", nums[0])
    else:
        units = unit_steps(history, mutant)
        done, taken = done_units(history, mutant, variant)
        cands = []
        for k, (o_, s_) in units.items():
            if req["session"] is not None and k[0] != req["session"] and mutant != "any-session":
                continue
            rest = [i for i, _ in s_ if i not in taken]     # UN-3: not those an `all` already took
            if k in done:
                # UN-16a: only `all` goes back, and to what UN-3 left of it
                if not do_all or mutant == "all-not-back" or not rest or not still_there(history, rest, now):
                    continue
                idx = rest + (list(o_) if variant["again_whole"] else [])
            else:
                idx = list(o_)
                if do_all or variant["cand_mixed"]:
                    idx += rest
            idx.sort()
            if not idx:
                continue
            # UN-2 or UN-16a: a unit all of whose changes are ones a record did not read
            unread = [i for i in idx if variant["unread_cand"] and unread_changes(history[i])]
            if mutant != "no-pass-over" and not net_changed(history, idx, mutant) and not unread:
                continue
            latest = [i for i in idx if changed_paths(history[i], mutant) or i in unread
                      or any(git_changed(history[i], r) for r in step_repos(history[i]))]
            if mutant == "no-pass-over":
                latest = idx
            if not latest:
                continue
            cands.append((latest[-1], k))
        if not cands:
            return Outcome("nothing")
        cands.sort()
        unit = cands[0][1] if mutant == "older-first" else cands[-1][1]
        own = list(units[unit][0])
        second = [(i, r) for i, r in units[unit][1] if i not in taken]
        if unit in done and not variant["again_whole"]:
            own = []

    took = []
    if do_all:
        took = [i for i, _ in second]
        own = sorted(own + took)
        second = []

    o = Outcome("undo")
    o.unit, o.redo_of, o.took = unit, redo_of, took
    o.own = unit_own if req["redo"] else list(own)
    o.key_ = history[redo_of]["key"] if req["redo"] else unit if req["step"] is None else ("step", tuple(own))
    # an ask of this turn was cut short, and none has gone through since: its paths may be on either side
    if not req["redo"]:
        for n, e in enumerate(history):
            if e["ev"] == "undo" and e["key"] == o.key_:
                if not e.get("cut"):
                    cut_round = False
                elif asked(history, n, mutant, variant):
                    cut_round = True
    o.cut_round = cut_round
    o.start = history[own[0]] if own else None     # the step the unit began with

    have, skipped = map(set, copies(history, mutant))
    maybe_pruned = have - copies(history, mutant, True)[0]     # own copies of what git held at some step since
    # only where the Claude Code hooks record: the plugin's prune runs once a day by itself (cli.md)
    if not any(c[1] is not None for e in history if e["ev"] == "step" for c in e["calls"]):
        maybe_pruned = set()
    gitobjs = req["gitnow"]   # {repo prefix: set of sha that repo has}; b"^" = one above the directory

    def from_git(path, sha):
        if mutant == "no-from-git":
            return False
        for r, s in gitobjs.items():
            if sha in s and (r in (b"", b"^") or path.startswith(r + b"/")):
                return True
        return False

    def avail(path, e):
        if mutant == "no-copy-needed":
            return True
        if e.sha in have and e.sha in maybe_pruned and not from_git(path, e.sha) \
                and variant["self_pruned " + e.sha]:
            have.discard(e.sha)
            skipped.add(e.sha)
        if e.sha in have:
            return True
        # UN-K6b takes "such a content" from git: one UN-K1 takes, at some path, that git had (UN-K6a)
        return e.sha in skipped and from_git(path, e.sha)

    def why(path, e):
        r = set()
        if is_credential(path):
            r.add(R_CRED)
        if e.size > LIMIT:
            r.add(R_BIG)
        if not r:
            r.add(R_GIT if e.sha in skipped else R_NOKEPT)
        if mutant == "wrong-reason":
            r = {R_NOKEPT} if R_NOKEPT not in r else {R_BIG}
        return frozenset(r)

    # ---- targets
    target, left_at, ok = {}, {}, {}
    for i in own:
        st = history[i]
        for p in changed_paths(st, mutant):
            if p not in target:
                target[p], ok[p] = st["before"].get(p), True
            elif mutant != "no-chain-check" and not same(st["before"].get(p), left_at[p], mutant):
                ok[p] = False
            left_at[p] = st["after"].get(p)
    if req["redo"] and mutant != "redo-takes-strangers":
        # UN-4: of what changed while an undo's call was open, only what it was to write is its
        was, end = sides(history, unit_own, mutant)
        wrote, others = {}, set()
        for m in round_:
            a = history[m]
            if a["step_index"] is None:
                continue
            st = history[a["step_index"]]
            side = end if a["redo_of"] is not None else was
            for p in changed_paths(st, mutant):
                if p not in was:
                    continue
                if not same(st["after"].get(p), side[p], mutant):
                    others.add(p)
                elif a["redo_of"] is None:
                    wrote.setdefault(p, (st["before"].get(p), st["after"].get(p)))
        target, left_at, ok = {}, {}, {}
        for p, (back, left_) in wrote.items():
            target[p], left_at[p], ok[p] = back, left_, True
        for p in others - set(wrote):
            if not same(now.get(p), end[p], mutant):
                target[p], left_at[p], ok[p] = end[p], was[p], False
        # a path of the turn the undo never wrote, written after its call was closed: "what that undo ...
        # changed" does not have it, "someone wrote ... after it was cut short" may
        if cut_round:
            for p in set(end) - set(wrote) - others:
                if not same(now.get(p), end[p], mutant) and not same(now.get(p), was[p], mutant) \
                        and variant["later_stranger_named"]:
                    target[p], left_at[p], ok[p] = end[p], was[p], False
        o.strangers = {p for p in others if not same(now.get(p), end[p], mutant)}
    # UN-6a: what a record did not know
    first_step = history[own[0]] if own else None
    unread_left = {}
    if own and mutant != "unread-ignored":
        nowh = history[steps[-1]].get("ha", NOTHING)
        tnow = history[steps[-1]].get("ta", now)
        tb = first_step.get("tb", first_step["before"])
        every = set()
        for i in own:
            st = history[i]
            for t in ("before", "after"):
                every |= set(st[t])
            for h in ("hb", "ha"):
                for e in st.get(h, NOTHING)[1]:
                    every.add(e)
        for p in every:
            if not git_plain(p):
                continue
            seen = [(known(history[i]["before"], history[i].get("hb", NOTHING), p),
                     known(history[i]["after"], history[i].get("ha", NOTHING), p)) for i in own]
            if not any(x is UNKNOWN or y is UNKNOWN for x, y in seen):
                continue
            b0 = seen[0][0]
            afters = [y for _, y in seen if y is not UNKNOWN]
            hidden_root = any(p in history[i].get(h, NOTHING)[1] for i in own for h in ("hb", "ha"))
            # "What no record of the unit knew ... is not known to belay, and not named": below a left-out
            # path that is so by construction; the left-out path itself can be read either way
            if hidden_root and not any(v is not UNKNOWN and v is not None for pair in seen for v in pair) \
                    and variant["root_unnamed"]:
                target.pop(p, None)
                continue
            if b0 is UNKNOWN:          # "What a record did not know before the unit is left and named"
                target.pop(p, None)
                # "but not what is unread again at the unit's end or now, whatever was read between"
                again = seen[-1][1] is UNKNOWN or known(now, nowh, p) is UNKNOWN
                if again and mutant != "unread-again-named":
                    continue
                if any(y is not None for y in afters) or (hidden_root and afters):
                    unread_left[p] = frozenset([R_UNREAD_BEFORE])
                continue
            last = seen[-1][1]
            cur = known(now, nowh, p)
            if last is UNKNOWN:
                # "what an earlier call of the unit is seen to have changed, and is now, read again, as that
                # call left it, is put back like any other"
                if p in target and cur is not UNKNOWN and same(cur, left_at[p], mutant) \
                        and mutant not in ("seen-change-left", "reread-is-known"):
                    continue
                target.pop(p, None)
                if cur is not UNKNOWN and mutant == "reread-is-known":
                    if not same(cur, b0, mutant):
                        unread_left[p] = frozenset([R_SINCE])
                    continue
                shut_by = [d for d in nowh[0] if under(p, d)]
                looked = all(d in target and target[d] is not None and target[d].mode & 0o400
                             and known(now, (frozenset(), nowh[1]), d) is not UNKNOWN for d in shut_by)
                was, is_ = tb.get(p), tnow.get(p)
                there = as_it_was(was, is_)
                if not there and mutant != "unread-mentioned-never":
                    unread_left[p] = frozenset([R_UNREAD_SINCE])
                elif not looked:          # as before, but belay may not be able to look
                    if variant["look_after_open"]:
                        unread_left[p] = frozenset([R_UNREAD_SINCE])
                elif shut_by and req["dry"] and mutant != "preview-looks":
                    unread_left[p] = frozenset([R_UNREAD_SINCE])    # UN-14: a preview cannot look, and names
                continue
            # known before and at the end: an ordinary path, whatever the record missed between
            if not same(b0, last, mutant):
                target[p], left_at[p], ok[p] = b0, last, True
            else:
                target.pop(p, None)
    # UN-6: "A path the unit itself left as it was before is not its change, whatever it is now."
    if mutant != "net-nothing-named":
        for p in [p for p in target if same(target[p], left_at[p], mutant)]:
            del target[p]
    # UN-6a: what the undo's own record does not know
    if own:
        nowh = history[steps[-1]].get("ha", NOTHING)
        tnow = history[steps[-1]].get("ta", now)
        for p in list(target):
            if known(now, nowh, p) is UNKNOWN:
                if not as_it_was(target[p], tnow.get(p)) or unseen(p, target, nowh, req, mutant, variant):
                    unread_left[p] = frozenset([R_UNREAD_SINCE])
                del target[p]
    secpaths = {}
    for i, reason in second:
        st = history[i]
        for p in changed_paths(st, mutant):
            secpaths.setdefault(p, []).append((i, reason, st["before"].get(p)))
    # UN-6a for what only a mixed step knew before it was no longer read
    if second and mutant != "unread-ignored":
        nowh = history[steps[-1]].get("ha", NOTHING)
        tnow = history[steps[-1]].get("ta", now)
        for i, _ in second:
            st = history[i]
            for p, e in st["before"].items():
                if p in target or p in secpaths or p in unread_left or not git_plain(p) \
                        or known(st["after"], st.get("ha", NOTHING), p) is not UNKNOWN:
                    continue
                if any(known(history[j]["after"], history[j].get("ha", NOTHING), p) is not UNKNOWN
                       for j, _ in second if j > i):
                    continue
                if not as_it_was(e, tnow.get(p)) or unseen(p, target, nowh, req, mutant, variant):
                    unread_left[p] = frozenset([R_UNREAD_SINCE])
    for p in list(unread_left):
        mine = own + [i for i, _ in second]
        # "What no record of the unit knew ... is not known to belay, and not named"
        unknown = all(known(history[i]["before"], history[i].get("hb", NOTHING), p) is UNKNOWN
                      and known(history[i]["after"], history[i].get("ha", NOTHING), p) is UNKNOWN for i in mine)
        if unknown:
            del unread_left[p]
    trees = [now] + [history[i]["before"] for i in own] + [history[i]["after"] for i in own]
    trees += [history[i]["after"] for i, _ in second]
    trees += [history[i]["before"] for i, _ in second]

    inst = collections.defaultdict(set)
    mine = sorted(own + [i for i, _ in second])      # a unit with only mixed steps has a "before" too
    tb0 = history[mine[0]].get("tb", history[mine[0]]["before"]) if mine else {}
    tn0 = history[steps[-1]].get("ta", now)
    want = {}          # path -> target entry to reach
    for p in set(target) | set(secpaths):
        top = None if mutant == "installed-undone" else installed_top(p, trees, mutant)
        cur = now.get(p)
        if top is not None:
            tg = target[p] if p in target else secpaths[p][0][2]
            cur = tn0.get(p) if cur is None else cur      # on the disk, read or not
            if not same(cur, tg, mutant):
                inst[top].add(p)
            continue
        if p in secpaths:
            first_i, reason, before = secpaths[p][0]
            tg = target.get(p, before)
            if same(cur, tg, mutant):
                o.maybe.add(p)
                continue
            own_after = [i for i in own if p in changed_paths(history[i], mutant)]
            mixed_first = p in target and max(i for i, _, _ in secpaths[p]) < min(own_after)
            if not (mixed_first and not variant["mixed_before_left"]):
                o.left[p] = frozenset(r for _, r, _ in secpaths[p])
                continue
            o.maybe.add(p)
        tg = target[p]
        if same(cur, tg, mutant):
            continue
        if (tg is not None and tg.t == "p" or cur is not None and cur.t == "p") and mutant != "special-put-back":
            o.special.add(p)
            continue
        if mutant != "no-changed-since" and (not ok[p] or not same(cur, left_at[p], mutant)):
            o.left[p] = frozenset([R_SINCE])
            continue
        want[p] = tg
    for p, why_ in unread_left.items():
        top = installed_top(p, trees, mutant)
        if top is not None:
            if p == top and variant["installed_dir_named"]:
                o.left[p] = why_        # the installed directory itself is named, or counted
                o.unread.add(p)
                continue
            # UN-12: "only when it is seen not to be as before the unit, so not when what it was before is
            # not known"
            if mutant == "unknown-before-counted" or R_UNREAD_BEFORE not in why_ \
                    and not as_it_was(tb0.get(p), tn0.get(p)):
                inst[top].add(p)
        else:
            # UN-3's reason is as true where a mixed step changed it too
            o.left[p] = why_ | frozenset(r for _, r, _ in secpaths.get(p, ()))
            o.unread.add(p)
    for top, ps in inst.items():
        below = [p for p in ps if p != top]
        # UN-12 "as before the unit" reads "by its ... times" for a directory too, or not
        newer = sum(1 for p in {a for q in ps for a in above(q, top)} - ps
                    if p in tb0 and p in tn0 and tb0[p].stamp != tn0[p].stamp)
        o.installed[top] = {n + k for n in (len(below), len(ps)) for k in range(newer + 1)} - {0}

    # ---- copies and moves
    made = [q for q in target if target[q] is None and now.get(q) is not None and now[q].t == "f"
            and ok.get(q) and same(now[q], left_at[q], mutant) and installed_top(q, trees) is None]
    moved_src = {}
    for p in sorted(want):
        tg, cur = want[p], now.get(p)
        cur_ok = cur is None or cur.t != "f" or (tg is not None and tg.t == "f" and tg.sha == cur.sha) \
            or avail(p, cur)
        if not cur_ok:
            continue
        if tg is None or tg.t != "f" or (cur is not None and cur.t == "f" and cur.sha == tg.sha):
            continue
        if avail(p, tg) or mutant == "no-move":
            continue
        for q in sorted(made):
            if now[q].sha == tg.sha and q not in moved_src.values():
                moved_src[p] = q
                break

    acts = {}
    for p, tg in want.items():
        cur = now.get(p)
        if p in moved_src.values():
            continue
        content = not (cur is not None and tg is not None and cur.t == "f" and tg.t == "f" and cur.sha == tg.sha)
        if content and cur is not None and cur.t == "f" and not avail(p, cur):
            o.left[p] = why(p, cur)
            continue
        if p in moved_src:
            acts[p] = ("moved back", tg)
            continue
        if content and tg is not None and tg.t == "f" and not avail(p, tg):
            o.left[p] = why(p, tg)
            continue
        word = "removed" if tg is None else "restored" if cur is None else "changed back"
        if mutant == "word-changed" and word == "restored":
            word = "changed back"
        if mutant == "dirs-ignored" and (cur is None or cur.t == "d") and (tg is None or tg.t == "d"):
            continue
        acts[p] = (word, tg)

    # ---- directories
    gone = {moved_src[p] for p in acts if p in moved_src}
    changed = True
    while changed:
        changed = False
        for p in sorted(acts, key=len, reverse=True):
            if p not in acts:
                continue
            tg, cur = acts[p][1], now.get(p)
            if cur is not None and cur.t == "d" and (tg is None or tg.t != "d") and mutant != "remove-full-dirs":
                # what a record did not read is on the disk all the same
                disk = history[steps[-1]].get("ta", now) if steps else now
                kids = [k for k in set(now) | set(disk) if k.startswith(p + b"/")]
                stay = [k for k in kids if not (k in gone or (k in acts and acts[k][1] is None))]
                if stay:
                    del acts[p]
                    if mutant != "kept-dir-silent":
                        o.keeps[p] = sorted(stay)      # UN-10: named, unless what keeps it is
                    changed = True
                    continue
            par = p.rsplit(b"/", 1)[0] if b"/" in p else None
            if tg is not None and par is not None:
                pe = acts[par][1] if par in acts else (None if par in gone else now.get(par))
                if pe is None or pe.t != "d":
                    if pe is None and par not in acts and par not in o.left and par not in o.keeps and variant["mk_parent"]:
                        continue
                    del acts[p]
                    o.left[p] = None
                    changed = True
        for dst in list(gone):
            if not any(moved_src.get(p) == dst for p in acts):
                gone.discard(dst)
                changed = True
    # a directory without write permission that the undo does not itself give its bits back to
    def shut(d):
        e = now.get(d)
        if e is None or e.t != "d" or e.mode & 0o200:
            return False
        return not (d in acts and acts[d][1] is not None and acts[d][1].t == "d" and acts[d][1].mode & 0o200)

    if not variant["opens_dirs"]:
        for p in sorted(acts):
            tg, cur = acts[p][1], now.get(p)
            if cur is not None and tg is not None and cur.t == "d" and tg.t == "d":
                continue          # bits only
            if p and shut(p.rsplit(b"/", 1)[0] if b"/" in p else b""):
                del acts[p]
                o.left[p] = frozenset([R_REFUSED])
                o.refused = True
        gone = {q for q in gone if any(moved_src.get(p) == q for p in acts)}
    o.actions, o.gone = acts, gone
    # UN-10: a directory the unit made is "named when something is [left in it], unless that is named itself"
    for p in sorted(o.unread):
        if tb0.get(p) is None and any(under(q, p) for q in o.left):
            o.left.pop(p, None)
            o.maybe.add(p)
    # UN-10: a directory named for what is in it says it for what was not read there
    for p in sorted(o.unread):
        if any(under(p, d) for d in o.keeps):
            o.left.pop(p, None)
            o.maybe.add(p)

    # ---- git
    repos = set()
    for i in own + [i for i, _ in second]:
        st = history[i]
        repos |= {r for r in step_repos(st) if git_touched(st, r)}
    for r in repos:
        reason, chain = None, True
        first, last = {}, {}          # per part of git's state: before the unit's first change, after its last
        made_repo = removed_obj = other = False
        for i in own:
            st = history[i]
            b, a = st["gbefore"].get(r), st["gafter"].get(r)
            if (b is None) != (a is None):
                made_repo = True
            if b is None or a is None:
                continue
            removed_obj |= not set(b["objects"]) <= set(a["objects"])
            other |= b["other"] != a["other"]
            pb, pa = parts(b), parts(a)
            for c in set(pb) | set(pa):
                if pb.get(c) == pa.get(c):
                    continue
                if c not in first:
                    first[c] = pb.get(c)
                elif pb.get(c) != last[c]:
                    chain = False
                last[c] = pa.get(c)
        if mutant != "net-nothing-named":          # UN-6, for a part of git's state too
            for c in [c for c in first if first[c] == last[c]]:
                del first[c], last[c]
        if req["redo"] and cut_round:
            # UN-16: every part goes to the one side, whichever it was on
            gwas, gend = git_sides(history, unit_own, r)
            moved = set()
            for i in own:
                pb, pa = parts(history[i]["gbefore"].get(r)), parts(history[i]["gafter"].get(r))
                moved |= {c for c in set(pb) | set(pa) if pb.get(c) != pa.get(c)}
            first = {c: gend[c] for c in gwas if c in moved}
            last = {c: gwas[c] for c in first}
            chain = True
        mixed, mixed_parts, was = [], set(), {}
        for i, why_ in second:
            pb, pa = parts(history[i]["gbefore"].get(r)), parts(history[i]["gafter"].get(r))
            d = {c for c in set(pb) | set(pa) if pb.get(c) != pa.get(c)}
            if d:
                mixed.append(why_)
                mixed_parts |= d
                for c in d:
                    was.setdefault(c, pb.get(c))
        cur = gnow.get(r)
        pc = parts(cur)
        # git already as before what was mixed: said or not, as with a file
        if mixed and not first and not made_repo and all(pc.get(c) == v for c, v in was.items()):
            o.maybe_git.add(r)
            continue
        if made_repo:
            reason = "made or removed"
        elif not first and not mixed:
            if removed_obj or other:
                o.maybe_git.add(r)     # packed, or the like, and nothing of git's state moved: pin silent
            continue
        elif removed_obj:
            reason = "objects removed"
        elif other:
            reason = "something else under .git"
        elif mixed and (variant["mixed_git_blocks"] or not first or mixed_parts & set(first)):
            reason = mixed[0]
        elif cur is None:
            reason = R_SINCE             # someone else took the repository away
        elif cur["lock"] and mutant != "lock-ignored":
            reason = R_LOCK
        elif all(pc.get(c) == v for c, v in first.items()):
            continue
        elif not chain or any(pc.get(c) != v and not (cut_round and pc.get(c) == first[c]) for c, v in last.items()):
            reason = R_SINCE
        if reason is None and mutant != "commit-not-asked":
            have = req["present"].get(r, ())
            for c, v in first.items():
                named = v if c[0] == "ref" else v[:-1] if c == ("HEAD",) and v and not v.startswith(b"ref:") else None
                if named and named.strip() not in have:
                    reason = R_NOCOMMIT
        if reason == R_LOCK and mutant != "refused-is-done":
            o.refused = True
        if mutant == "git-never-back":
            reason = reason or "never"
        if mutant == "git-always-back" and reason and first:
            reason = None
        if reason is None:
            want_git = dict(pc)
            for c, v in first.items():
                if v is None:
                    want_git.pop(c, None)
                else:
                    want_git[c] = v
            o.git[r] = ("back", want_git)
        else:
            o.git[r] = ("left", reason)
        if reason == "made or removed":
            pre = (r + b"/" if r else b"") + b".git"
            for p in set(o.actions) | set(o.left) | set(target):
                if p == pre or p.startswith(pre + b"/"):
                    o.free.add(p)

    if mutant != "outside-unnamed" and req["step"] is None and not req["redo"]:
        o.outside = any(history[i].get("headmoved") for i in own)
        o.outside_maybe = not o.outside and any(history[i].get("headmoved") for i, _ in second)

    if o.left or o.outside or o.special or o.installed or o.keeps or any(g[0] == "left" for g in o.git.values()):
        o.exit = {1}
    if mutant == "exit-zero":
        o.exit = {0}
    return o


def parts(g):
    """git's state as separate paths (UN-13): HEAD, the index (by what it says), each ref, each log or
    operation file."""
    if g is None:
        return {}
    if "parts" in g:
        return g["parts"]
    head, refs, index, _, files = g["state"]
    out = {("HEAD",): head, ("index",): index}
    for line in refs:
        name, _, sha = line.partition(b" ")
        out[("ref", name)] = sha
    for name, data in files:
        out[("file", name)] = data
    return out


def head_commit(p):
    head = p.get(("HEAD",), b"").strip()
    if head.startswith(b"ref: "):
        return p.get(("ref", head[5:]))
    return head or None


def left_only(o):
    """'never' when all that was left is installed, built or not read (UN-16a)."""
    if not (o.installed or o.unread) or set(o.left) - o.unread or o.special or o.outside \
            or any(g[0] == "left" for g in o.git.values()):
        return None
    if not o.keeps:
        return "never"
    below = lambda k: k in o.unread or any(k == t or k.startswith(t + b"/") for t in o.installed)
    if all(below(k) or k in o.keeps for stay in o.keeps.values() for k in stay):
        return "kept-by-never"
    return None


def left_limit(mutant=None):
    return 10 ** 9 if mutant == "left-uncut" else 19 if mutant == "limit-19" else 20


def shown_limit(mutant=None):
    return 19 if mutant == "limit-19" else 20


def back_too(now_parts, want_parts, mutant=None):
    """UN-14: (the branches, other than the one named, that the undo makes again or moves; does an entry come
    back to the stash's log).  An entry is its stash commit: git rewrites a line's old name when the one before
    it is dropped."""
    head = want_parts.get(("HEAD",), b"").strip()
    named = head[5:] if head.startswith(b"ref: ") else None
    branches = {c[1][len(b"refs/heads/"):].decode() for c, v in want_parts.items()
                if c[0] == "ref" and c[1].startswith(b"refs/heads/") and c[1] != named and now_parts.get(c) != v}
    log = ("file", b"logs/refs/stash")
    def entries(p):
        return collections.Counter(line.split()[1] for line in p.get(log, b"").splitlines())
    stash = bool(entries(want_parts) - entries(now_parts))
    if mutant == "stash-taken-named":
        stash = now_parts.get(log) != want_parts.get(log)
    if mutant == "back-too-silent":
        branches = set()
    if mutant == "stash-unsaid":
        stash = False
    return branches, stash


def apply(now, o):
    """The tree the outcome asks for."""
    t = {p: e for p, e in now.items() if not temp(p)}
    for p in o.gone:
        t.pop(p, None)
    for p, (_, e) in o.actions.items():
        if e is None:
            t.pop(p, None)
        else:
            t[p] = e
    return t
