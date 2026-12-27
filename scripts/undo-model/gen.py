"""Scenarios: by hand (one or more for each rule) and seeded random ones.

A scenario is {'name', 'ops', 'sub': scope is tree/proj (a repository may lie above it)}.
Ops: ('w', path, (kind, n)), ('rm', p), ('mv', a, b), ('mkdir', p), ('chmod', p, mode), ('ln', target, p),
('fifo', p), ('touch', p), ('git', repo, *args) with repo '.' | 'sub' | '^', ('begin'|'finish', s, cid),
('tick', s), ('start'|'prompt'|'stop', s, turn), ('pre'|'post', s, turn, cid), ('undo', {...}),
('gitproof', bool), ('prune',).
"""
import os
import random

_n = [0]


def W(path, kind="t", n=None):
    if n is None:
        _n[0] += 1
        n = _n[0]
    return ("w", path, (kind, n))


def rm(p):
    return ("rm", p)


def mv(a, b):
    return ("mv", a, b)


def U(**kw):
    return ("undo", kw)


def call(cid, *ops, s="S1"):
    return [("begin", s, cid)] + list(ops) + [("finish", s, cid)]


def turn(t, *ops, s="S1", cid=None):
    cid = cid or "c" + t
    return [("prompt", s, t), ("pre", s, t, cid)] + list(ops) + [("post", s, t, cid), ("stop", s, t)]


def git(*args, repo="."):
    return ("git", repo) + args


def base(*ops):
    return list(ops) + [("tick", "S1")]


def repo(*files, r="."):
    return [git("init", "-q", "-b", "main", repo=r)] + list(files) + [git("add", "-A", repo=r),
                                                                      git("commit", "-qm", "0", repo=r)]


def hand():
    out = []

    def S(name, *parts, sub=False, wt=False):
        _n[0] = 1000 * (len(out) + 1)
        ops = []
        for p in parts:
            ops += p if isinstance(p, list) else [p]
        out.append({"name": name, "ops": ops, "sub": sub, "wt": wt})

    def T(name, *parts, sub=False, wt=False):
        S(name, *parts, sub=sub, wt=wt)

    T("basic-kinds", base(W("a"), W("d/b", "b"), W("d/c"), ("ln", "a", "l"), W("sp ace"), W("n\nl"), W("ü/é"),
                          ("mkdir", "empty"), ("chmod", "a", 0o600)),
      call("c1", W("a"), rm("d/b"), ("chmod", "d/c", 0o755), rm("l"), ("ln", "d/c", "l"), rm("sp ace"), rm("n\nl"),
           W("new/deep/f"), ("mkdir", "newempty"), rm("empty"), W("ü/é", "b")),
      U(), U())
    T("previous-and-redo", base(W("a"), W("b")), call("c1", W("a")), call("c2", W("b"), W("made")),
      U(), U(), U(), U(redo=True), U(redo=True), U(redo=True), U())
    T("turns", [("start", "S1", None)], base(W("a"), W("b")),
      [("prompt", "S1", "t1"), ("pre", "S1", "t1", "c1"), W("a"), ("post", "S1", "t1", "c1"),
       ("pre", "S1", "t1", "c2"), W("b"), ("post", "S1", "t1", "c2"), ("stop", "S1", "t1")],
      U(), U())
    T("turns-hook", [("start", "S1", None)], turn("t1", W("a")), turn("t2", W("b")),
      U(via="hook", session="S1"), U(via="hook", session="S1", redo=True), U(via="hook", session="S1", dry=True),
      U(via="hook", session="S1"), U(via="hook", session="S1"), U(via="hook", session="S1"))
    T("pass-over", base(W("a", "t", 1)), call("c1", W("b")), call("c2", W("a", "t", 1)), U(), U())
    T("changed-and-back-in-a-turn", base(W("a", "t", 1), W("b")), call("c1", W("b")),
      turn("t2", W("a", "t", 2), ("post", "S1", "t2", "ct2"), ("pre", "S1", "t2", "ct2b"), W("a", "t", 1),
           cid="ct2")[:-2] + [("post", "S1", "t2", "ct2b"), ("stop", "S1", "t2")], U(), U())
    T("installed-only-done", base(W("a")), call("c1", W("a")), call("c2", W("node_modules/i")), U(), U(), U())
    both = [("begin", "S1", "c1"), W("a"), ("begin", "S2", "c2"), W("b"), ("finish", "S1", "c1"), W("c"),
            ("finish", "S2", "c2")]
    T("all-goes-back", base(W("a"), W("b"), W("c")), both, U(), U(all=True), U())
    T("all-takes-for-the-others", base(W("a"), W("b"), W("c")), both, U(all=True), U(), U(all=True))
    T("kept-dir", base(W("a")), call("c1", W("made/deep/f"), ("mkdir", "made2")), W("made/deep/user"), ("tick", "S1"),
      U())
    T("taken-back", base(W("a", "t", 1), W("b", "t", 2)), call("c0", W("b")), call("c1", W("a", "t", 3)),
      W("a", "t", 1), ("tick", "S1"), U(), U())
    T("sessions", base(W("a"), W("b")), call("c1", W("a"), s="S1"), call("c2", W("b"), s="S2"),
      U(session="S1"), U(), U())
    T("changed-since", base(W("a"), W("b"), W("c"), W("d")),
      call("c1", W("a"), W("b"), rm("c"), W("new")), W("a"), W("c"), W("new"), U())
    T("chain", base(W("a", "t", 1), W("b")),
      [("prompt", "S1", "t1"), ("pre", "S1", "t1", "c1"), W("a", "t", 2), W("b"), ("post", "S1", "t1", "c1"),
       W("a", "t", 3), ("pre", "S1", "t1", "c2"), W("a", "t", 4), ("post", "S1", "t1", "c2"), ("stop", "S1", "t1")],
      U())
    T("back-to-target", base(W("a", "t", 1), W("b")), call("c1", W("a", "t", 2), W("b")), W("a", "t", 1), U())
    T("nobody", base(W("a"), W("b")), call("c1", W("a")), W("b"), ("tick", "S1"), U(), U())
    T("mtime-only", base(W("a", "t", 1)), call("c1", W("a")), ("touch", "a"), U())
    T("same-content-rewrite", base(W("a", "t", 1), W("b")), call("c1", W("b")), call("c2", W("a", "t", 1)),
      ("touch", "b"), U())
    T("two-sessions", base(W("a"), W("b"), W("c")),
      [("begin", "S1", "c1"), W("a"), ("begin", "S2", "c2"), W("b"), ("finish", "S1", "c1"), W("c"),
       ("finish", "S2", "c2")], U(dry=True), U(), U())
    T("two-sessions-all", base(W("a"), W("b"), W("c")),
      [("begin", "S1", "c1"), W("a"), ("begin", "S2", "c2"), W("b"), ("finish", "S1", "c1"), W("c"),
       ("finish", "S2", "c2")], U(all=True, session="S1"))
    T("interrupted", [("start", "S1", None)], base(W("a"), W("b")),
      [("prompt", "S1", "t1"), ("pre", "S1", "t1", "c1"), W("a"), ("post", "S1", "t1", "c1"),
       ("pre", "S1", "t1", "c2"), W("b"), ("prompt", "S1", "t2"), ("stop", "S1", "t2")],
      U(), U(redo=True), U(all=True))
    T("interrupted-direct", [("start", "S1", None)], base(W("a"), W("b")),
      [("prompt", "S1", "t1"), ("pre", "S1", "t1", "c1"), W("a"), W("b")], U(via="hook", session="S1"))
    T("still-running", base(W("a")), [("begin", "S1", "c1"), W("a"), U(), ("finish", "S1", "c1")], U())
    T("step", base(W("a"), W("b"), W("u")), call("c1", W("a")), W("u"), ("tick", "S1"), call("c2", W("b")),
      U(step=2), U(step=1))
    T("step-missing", base(W("a")), call("c1", W("a")), U(step=9))
    T("credentials", base(W(".env"), W("k.pem"), W("id_rsa"), W(".ssh/config"), W(".kube/config"), W("a")),
      call("c1", W(".env"), rm("k.pem"), W("id_rsa"), rm(".ssh"), W(".kube/config"), W(".env.new"), W("a"),
           ("chmod", "a", 0o700)), U(), U())
    T("credentials-java", base(W("release.keystore", "b"), W("app.JKS", "b"), W("d/Up.KeyStore"),
                               W("node_modules/p/x.jks"), W("x.jks/in", "b"), W("trust.jks", "b")),
      call("c1", W("release.keystore", "b", 2), rm("app.JKS"), W("d/Up.KeyStore"), W("x.jks/in", "b", 2),
           mv("trust.jks", "trust.old"), W("new.keystore")), U(), U())
    T("big", base(W("big", "big"), W("edge", "max"), W("a")),
      call("c1", W("big", "big"), W("edge", "b"), W("a", "big")), U())
    T("over-64k", base(W("t", "t64"), W("z", "b")), call("c1", W("t", "t64"), rm("z"), W("m", "t64")), U(), U(redo=True))
    T("moved", base(W(".env"), W("big", "big"), W("d/.env.local"), W("keep")),
      call("c1", mv(".env", ".env.old"), mv("big", "new/big.moved"), mv("d", "e"), W("keep")), U(), U(redo=True))
    T("moved-then-changed", base(W(".env")), call("c1", mv(".env", ".env.old")), W(".env.old"), U())
    T("dirs", base(("mkdir", "gone"), W("gone/x"), ("chmod", "gone", 0o750), ("mkdir", "m")),
      call("c1", rm("gone"), ("chmod", "m", 0o700), W("made/f"), ("mkdir", "made/e")), U())
    T("dir-user-added", base(W("a")), call("c1", W("made/f"), ("mkdir", "made2")), W("made/user"), W("made2/u"),
      ("tick", "S1"), U())
    T("file-dir-swap", base(W("x"), W("y/z"), ("ln", "x", "l")),
      call("c1", rm("x"), W("x/q"), rm("y"), W("y"), rm("l"), ("mkdir", "l")), U(), U(redo=True))
    T("special", base(W("a"), ("fifo", "p0"), W("r")),
      call("c1", ("fifo", "p1"), ("fifo", "d/p"), rm("p0"), rm("r"), ("fifo", "r"), W("a")), U())
    T("special-only", base(W("a")), call("c0", W("a")), call("c1", ("fifo", "p1")), U(), U())
    T("installed", base(W("node_modules/m/i"), W("sub/__pycache__/c", "b"), W(".venv/x"), W("a")),
      call("c1", W("node_modules/m/i"), W("node_modules/n/j"), W("sub/__pycache__/c", "b"), rm(".venv"), W("a"),
           W("venv/y"), W("dist/kept")), U(), U())
    T("target-tag", base(W("target/CACHEDIR.TAG", "t", 1), W("target/o"), W("p/target/o")),
      call("c1", W("target/o"), W("p/target/o")), U())
    T("limit", base(W("a")), call("c1", *[W("f%02d" % i) for i in range(27)]), U(dry=True), U())
    T("partial-done", base(W("a"), W("b"), W("c")), call("c0", W("c")), call("c1", W("a"), W("b")), W("a"), U(), U())
    T("failed-retried", base(W("a"), W("c", "t", 7)), call("c0", W("c", "t", 8)), call("c1", W("a", "t", 9)),
      W("a", "t", 10), U(), ("tick", "S1"), U(), W("a", "t", 9), U())
    T("dry-writes-nothing", base(W("a")), call("c1", W("a")), U(dry=True), U(), U(dry=True, redo=True))
    T("all-nothing-mixed", base(W("a")), [("begin", "S1", "c1"), ("begin", "S2", "c2"), W("a"),
                                          ("finish", "S1", "c1"), ("finish", "S2", "c2")], U(), U(all=True))

    def D(p, mode):
        return ("dchmod", p, mode)

    def X(how, p):
        return ("exclude", how, p)

    two = base(W("d/a"), W("d/b"), W("u"))
    # UN-6
    T("net-nothing", base(W("a")), call("c1", W("f"), W("a")), call("c1b", ("tick", "S1")),
      [("begin", "S1", "c2"), W("g", "t", 1), ("tick", "S1"), rm("g"), W("a"), ("finish", "S1", "c2")], W("g"),
      ("tick", "S1"), U(), U())
    T("net-nothing-turn", [("start", "S1", None)], base(W("a")),
      [("prompt", "S1", "t1"), ("pre", "S1", "t1", "c1"), W("f"), W("a"), ("post", "S1", "t1", "c1"),
       ("pre", "S1", "t1", "c2"), rm("f"), ("post", "S1", "t1", "c2"), ("stop", "S1", "t1")], W("f"), U())
    # UN-6a
    T("unread-again", two, X("add", "d"), ("tick", "S1"), call("c1", X("remove", "d"), W("u")),
      X("add", "d"), ("tick", "S1"), U())
    T("seen-change-reread", two, call("c1", rm("d/a"), W("u")), X("add", "d"), ("tick", "S1"), X("remove", "d"),
      ("tick", "S1"), U())
    T("seen-change-then-left-out", two, ("start", "S1", None), ("tick", "S1"), ("prompt", "S1", "t1"),
      ("pre", "S1", "t1", "c1"), rm("d/a"), W("u"), ("post", "S1", "t1", "c1"), ("pre", "S1", "t1", "c2"),
      X("add", "d"), ("post", "S1", "t1", "c2"), ("stop", "S1", "t1"), X("remove", "d"), U())
    T("installed-unknown-before", base(W("u"), W("node_modules/x")), X("add", "node_modules"), ("tick", "S1"),
      call("c1", X("remove", "node_modules"), W("node_modules/x"), W("u")), U())
    T("preview-shut", two, call("c1", D("d", 0), W("u")), U(dry=True), U())
    T("unreadable-by-call", two, call("c1", W("u"), D("d", 0)), U(), U())
    T("unreadable-given-back", two, call("c1", W("u"), D("d", 0)), D("d", 0o755), ("tick", "S1"), U())
    T("unreadable-changed-behind", two, call("c1", W("u"), D("d", 0)), D("d", 0o755), W("d/a"), D("d", 0),
      ("tick", "S1"), U())
    T("readable-by-call", two, D("d", 0), ("tick", "S1"), call("c1", D("d", 0o755), W("u")), U(), U())
    T("readable-between", two, D("d", 0), ("tick", "S1"), call("c1", W("u")), D("d", 0o755), ("tick", "S1"), U())
    T("exclude-add-in-call", two, call("c1", X("add", "d"), W("u")), U())
    T("exclude-add-and-change", two, call("c1", X("add", "d"), W("d/a"), W("u")), U())
    T("exclude-remove-in-call", two, X("add", "d"), ("tick", "S1"), call("c1", X("remove", "d"), W("u")), U(), U())
    T("exclude-between", two, call("c1", W("d/a"), W("u")), X("add", "d"), ("tick", "S1"), U())
    T("exclude-remove-between", two, X("add", "d"), ("tick", "S1"), call("c1", W("u"), W("d/a")),
      X("remove", "d"), ("tick", "S1"), U())
    T("excluded-removed", two, X("add", "d"), ("tick", "S1"), call("c1", rm("d"), W("u")), U(), U())
    T("excluded-made", base(W("u")), X("add", "n"), ("tick", "S1"), call("c1", W("n/x"), W("u")), U())
    # the watched directory itself
    T("chmod-root", base(W("a")), call("c1", D(".", 0o750), W("a")), U(), U(redo=True))
    T("chmod-root-only", base(W("a")), call("c1", D(".", 0o700)), U(), U())
    T("chmod-root-readonly", base(W("a")), call("c1", W("a"), W("new"), D(".", 0o555)), U())
    # UN-16a: the system refuses
    T("read-only-after", base(W("a"), W("ro/f"), W("ro/g")), call("c0", W("a")),
      call("c1", W("a"), W("ro/f"), rm("ro/g")), D("ro", 0o555), ("tick", "S1"), U(), D("ro", 0o755), ("tick", "S1"),
      U(), U())
    T("read-only-all-refused", base(W("a"), W("ro/f")), call("c0", W("a")), call("c1", W("ro/f"), W("ro/new")),
      D("ro", 0o555), U(), D("ro", 0o755), U(), U())
    T("read-only-by-call", base(W("ro/f")), call("c1", W("ro/f"), W("ro/n"), D("ro", 0o555)), U())
    # UN-4
    T("redo-skips-empty", base(W("a"), W("node_modules/x")), call("c1", W("a")), call("c2", W("node_modules/x")),
      U(), U(), U(redo=True), U(), U())
    T("reread-after-unread", two, call("c1", W("d/a"), D("d", 0)), D("d", 0o755), ("tick", "S1"), U())
    T("redo-older-after-empty", base(W("a"), W("node_modules/x")), call("c1", W("node_modules/x")),
      call("c2", W("a")), U(), U(), U(redo=True), U())
    # git
    T("amend-then-pruned", repo(W("a", "t", 1)), git("config", "core.logAllRefUpdates", "false"), rm(".git/logs"),
      ("tick", "S1"),
      call("c1", W("a", "t", 2), git("commit", "-qa", "--amend", "-m", "2")),
      git("prune", "--expire=now"), ("tick", "S1"), U())
    T("redo-after-prune", repo(W("a", "t", 1)), ("tick", "S1"),
      call("c1", W("a", "t", 2), git("commit", "-qam", "2")), U(), git("prune", "--expire=now"), ("tick", "S1"),
      U(redo=True), U())
    T("index-lock-retried", repo(W("a", "t", 1)), ("tick", "S1"),
      call("c1", W("a", "t", 2), git("commit", "-qam", "2")), W(".git/index.lock"), U(),
      rm(".git/index.lock"), ("tick", "S1"), U(), U())
    T("git-status-only", repo(W("a", "t", 1), W("b", "t", 2)), ("tick", "S1"),
      call("c1", W("a"), ("touch", "b"), git("add", "b")), W("b"), git("add", "b"), ("tick", "S1"), U())
    # UN-13b
    wt = [("worktree",), ("sleep", 1.1), ("tick", "S1")]
    T("worktree-commit", wt, call("c1", W("f"), git("commit", "-qam", "c")), U(), U(redo=True), wt=True)
    T("worktree-files-only", wt, git("commit", "--allow-empty", "-qm", "user"), ("sleep", 1.1), ("tick", "S1"),
      call("c1", W("f")), ("sleep", 1.1), git("commit", "--allow-empty", "-qm", "user2"), U(), wt=True)
    T("below-top-commit", repo(W("proj/f"), r="^"), ("sleep", 1.1), ("tick", "S1"),
      call("c1", W("f"), git("commit", "-qam", "c", repo="^")), U(), sub=True)
    T("below-top-files-only", repo(W("proj/f"), r="^"), ("sleep", 1.1), ("tick", "S1"),
      call("c1", W("f")), ("sleep", 1.1), git("commit", "-qam", "u", repo="^"), ("tick", "S1"), U(), sub=True)

    # git
    g = repo(W("bin", "b"), W("t"), W("big", "t64"), W("sub/i", "b"))
    T("git-commit", g, ("tick", "S1"), call("c1", W("t"), W("n"), git("add", "-A"), git("commit", "-qm", "1")),
      U(), U(redo=True), U())
    T("git-from-git", g, ("tick", "S1"), call("c1", rm("bin"), W("big", "t64"), rm("sub")), U(), U(redo=True))
    T("git-repacked", g, git("repack", "-adq"), git("prune-packed"), ("tick", "S1"), call("c1", rm("bin"), rm("big")), U())
    T("git-deleted", g, ("tick", "S1"), call("c1", rm(".git"), rm("bin"), rm("big"), rm("t")), U())
    T("git-deleted-proof", g, ("tick", "S1"), ("gitproof", True), call("c1", rm(".git"), rm("bin"), rm("big")), U())
    T("git-proof-off", g, ("tick", "S1"), ("gitproof", True), ("gitproof", False),
      call("c1", rm(".git"), rm("bin"), rm("big")), U())
    T("git-nothing-had", repo(W("a")), W("u", "b"), ("tick", "S1"), call("c1", rm(".git"), rm("u")), U())
    T("git-k9-no-prune", repo(W("a")), W("u", "b", 1), ("tick", "S1"), git("add", "u"), git("commit", "-qm", "u"),
      ("tick", "S1"), call("c1", rm(".git"), rm("u")), U())
    T("git-k9-prune", repo(W("a")), W("u", "b", 1), ("tick", "S1"), git("add", "u"), git("commit", "-qm", "u"),
      ("tick", "S1"), ("prune",), call("c1", rm(".git"), rm("u")), U())
    T("git-gone-object", repo(W("a")), W("u", "b", 1), git("add", "u"), ("tick", "S1"),
      call("c1", git("rm", "-qf", "u"), git("prune")), U())
    T("git-object-returns", repo(W("a")), W("u", "b", 1), git("add", "u"), ("tick", "S1"),
      git("rm", "-q", "--cached", "u"), git("prune"), ("tick", "S1"), call("c1", rm("u")), U())
    T("git-reset-checkout", repo(W("a", "t", 1)), W("a", "t", 2), git("commit", "-qam", "2"), ("tick", "S1"),
      call("c1", git("checkout", "-qb", "side"), git("reset", "-q", "--hard", "HEAD~1")), U(), U(redo=True))
    T("git-stash", repo(W("a", "t", 1), W("b")), W("a", "t", 2), W("new"), ("tick", "S1"),
      call("c1", git("stash", "push", "-qu")), U())
    T("git-user-after", repo(W("a", "t", 1)), ("tick", "S1"),
      call("c1", W("a", "t", 2), git("commit", "-qam", "2")), W("b"), git("add", "b"), git("commit", "-qm", "u"),
      ("tick", "S1"), U())
    T("git-index-lock", repo(W("a", "t", 1)), ("tick", "S1"), call("c1", W("a", "t", 2), git("add", "a")),
      W(".git/index.lock"), U())
    T("git-hooks", repo(W("a")), ("tick", "S1"),
      call("c1", W(".git/hooks/pre-push"), W(".git/config", "gitcfg"), W(".git/info/exclude")), U())
    T("git-init", base(W("a")), call("c1", git("init", "-q", "-b", "main"), W("a")), U())
    T("git-gc", repo(W("a", "t", 1)), ("tick", "S1"),
      call("c1", W("a", "t", 2), git("commit", "-qam", "2"), git("gc", "-q", "--prune=now")), U())
    T("git-above", repo(W("proj/bin", "b"), W("proj/t"), r="^"), ("tick", "S1"),
      call("c1", rm("bin"), W("t")), U(), sub=True)
    T("git-above-deleted", repo(W("proj/bin", "b"), r="^"), ("tick", "S1"),
      call("c1", rm("bin"), git("update-ref", "-d", "refs/heads/main", repo="^")), U(), sub=True)
    T("git-nested", repo(W("lib/bin", "b"), r="lib") + [W("a")], ("tick", "S1"),
      call("c1", rm("lib/bin"), W("a")), U())
    T("git-nested-k9", repo(W("lib/a"), r="lib"), W("lib/u", "b", 1), ("tick", "S1"), git("add", "u", repo="lib"),
      git("commit", "-qm", "u", repo="lib"), ("tick", "S1"), ("prune",), call("c1", rm("lib/.git"), rm("lib/u")), U())
    return out


POOL = ["a", "b.txt", "d/c", "d/e/f", "sp ace", "n\nl", "ü.txt", ".env", "cfg/k.pem", "cfg/app.jks",
        "Rel.KEYSTORE", "x", "x/y",
        "node_modules/p/i", "target/o", "q/r/s"]


def edit(r, pool, gitrepo=False):
    p = r.choice(pool)
    k = r.random()
    if k < 0.46:
        return W(p, r.choices(["t", "b", "t64"], [66, 29, 5])[0], r.randrange(1, 10 ** 8))
    if k < 0.62:
        return rm(p if r.random() < 0.8 else p.split("/")[0])
    if k < 0.72:
        return mv(p, r.choice(pool + ["moved", ".env.old", "m/n"]))
    if k < 0.78:
        return ("chmod", p, r.choice([0o600, 0o755, 0o644]))
    if k < 0.83:
        return ("ln", r.choice(pool), p)
    if k < 0.86:
        return ("fifo", "pipe%d" % r.randrange(3))
    if k < 0.90:
        return ("mkdir", r.choice(["e1", "d/e2", p]))
    if k < 0.93:
        return ("touch", p)
    if gitrepo:
        return r.choice([git("add", "-A"), git("commit", "-qam", "m%d" % r.randrange(10 ** 6)),
                         git("checkout", "-qb", "br%d" % r.randrange(9)), git("reset", "-q", "--hard"),
                         git("stash", "push", "-qu")])
    return W(p, "t", r.randrange(1, 4))


def rand(seed):
    r = random.Random(seed)
    # `belay exclude` and shut directories are rare in use: each is in about one scenario in twenty here,
    # beside the hand ones.  UMODEL_HEAVY=1 puts them in most, for looking at those rules.
    heavy = bool(os.environ.get("UMODEL_HEAVY"))
    rare = random.Random("rare %d" % seed)
    has_exclude = heavy or rare.random() < 0.05
    has_shut = heavy or rare.random() < 0.05
    g = seed % (5 if heavy else 3) == 0
    pool = POOL[:]
    ops = []
    if r.random() < 0.4:
        ops.append(W("target/CACHEDIR.TAG", "t", 5))
    for p in r.sample(pool, 8):
        ops.append(W(p, r.choices(["t", "b"], [3, 1])[0], r.randrange(1, 10 ** 8)))
    if g:
        ops += [git("init", "-q", "-b", "main"), git("add", "-A"), git("commit", "-qm", "0")]
    hooks = r.random() < 0.55
    two = r.random() < (0.4 if heavy else 0.45)
    if hooks:
        ops.append(("start", "S1", None))
    ops.append(("tick", "S1"))
    tn = cn = 0

    excluded = set()

    def special():
        k = r.random()
        if (k < 0.35 and not has_shut) or (0.35 <= k < 0.6 and not has_exclude):
            return ("sleep", 0)
        if k < 0.35:
            return ("dchmod", r.choice(["d", "x", "q", "q/r", "cfg", "."]), None)
        if k < 0.6:
            d = r.choice(["d", "x", "q", "node_modules", "e1"])
            how = "remove" if d in excluded else "add"
            excluded.symmetric_difference_update([d])
            return ("exclude", how, d)
        return ("sleep", 0)

    def fix(op):
        if op[0] == "dchmod" and op[2] is None:
            # the watched directory is never made unreadable
            return ("dchmod", op[1], r.choice([0o755, 0o750, 0o700] if op[1] == "." else
                                              [0, 0o555, 0o755, 0o755, 0o755, 0o700]))
        return op

    def edits(a=1, b=4):
        out = [edit(r, pool, g) for _ in range(r.randrange(a, b))]
        if r.random() < (0.22 if heavy else 0.5):
            op = fix(special())
            if op[0] != "sleep":
                out.insert(r.randrange(len(out) + 1), op)
        return out

    def proof():
        if g and r.random() < 0.15:
            ops.append(("gitproof", r.random() < 0.7))

    for _ in range(r.randrange(2, 5)):
        proof()
        s = r.choice(["S1", "S2"]) if two else "S1"
        k = r.random()
        if two and k < 0.22:
            a, b = "c%d" % (cn + 1), "c%d" % (cn + 2)
            cn += 2
            ops += [("begin", "S1", a)] + edits() + [("begin", "S2", b)] + edits() + [("finish", "S1", a)]
            ops += edits(0, 3) + [("finish", "S2", b)]
        elif hooks:
            tn += 1
            t = "t%d" % tn
            ops.append(("prompt", s, t))
            for _ in range(r.randrange(1, 3)):
                cn += 1
                ops += [("pre", s, t, "c%d" % cn)] + edits() + [("post", s, t, "c%d" % cn)]
                if r.random() < 0.2:
                    ops += edits(1, 2)
            if r.random() < 0.15:
                cn += 1
                ops += [("pre", s, t, "c%d" % cn)] + edits()
                tn += 1
                ops += [("prompt", s, "t%d" % tn), ("stop", s, "t%d" % tn)]
            else:
                ops.append(("stop", s, t))
        else:
            cn += 1
            ops += call("c%d" % cn, *edits(1, 5), s=s)
        if r.random() < 0.35:
            ops += edits(1, 3) + [("tick", "S1")]
    if g and r.random() < 0.2:
        cn += 1
        ops += call("c%d" % cn, rm(".git"), *edits())
    if g and r.random() < 0.2:
        ops += [git("repack", "-adq"), ("tick", "S1")]
    if r.random() < 0.08 and not two and not any(o[0] in ("dchmod", "exclude") for o in ops):
        ops.append(U(step=r.randrange(1, 4), dry=r.random() < 0.3))
        return {"name": "seed %d" % seed, "ops": ops, "sub": False}
    for _ in range(r.randrange(1, 5)):
        kw = {}
        k = r.random()
        redo = 0.15 if heavy else 0.27
        if k < redo:
            kw["redo"] = True
        elif k < redo + 0.15:
            kw["all"] = True
        if r.random() < 0.12:
            kw["dry"] = True
        if two and r.random() < 0.2 and not kw.get("redo"):
            kw["session"] = r.choice(["S1", "S2"])
        ops.append(U(**kw))
        if g and r.random() < 0.08:
            ops += [git("prune", "--expire=now"), ("tick", "S1"), U(redo=True)]
        if r.random() < 0.1 and has_shut:
            d = r.choice(["d", "x", "q", "cfg"])
            ops += [("dchmod", d, r.choice([0o555, 0o755])), ("tick", "S1"), U(), ("dchmod", d, 0o755),
                    ("tick", "S1")]
        if r.random() < 0.2:
            ops += edits(1, 2) + [("tick", "S1")]
    return {"name": "seed %d" % seed, "ops": ops, "sub": False}
