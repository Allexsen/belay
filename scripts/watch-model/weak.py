#!/usr/bin/env python3
"""watch-model, weaker tests (watch-show SH-12a and its table, "What SH-12a counts").

Written from SH-12a, its table, LN-20 and policy-v1's "Test file" alone. A scenario: a directory with test files,
then one or two turns of calls that edit them, some files written by the session itself. The model counts each
file as the user last saw it and as it is at the turn's end; the harness compares the Stop's `weaker tests:` in
red and its `N assertions fewer in` beside the files.

`chain(seed)` draws one at random; `hand()` are the named ones.
"""

import collections
import fnmatch
import json
import os
import random
import re
import subprocess

import model

SEED = 20261231

# --------------------------------------------------------------------------- which files

TEST_DIRS = ("test", "tests", "__tests__", "spec")
NOT_TEST_DIRS = ("build", "dist", "out", "target", "_build", ".build", "obj", "node_modules", "__pycache__",
                 "docs", "doc")
JS = ("js", "jsx", "ts", "tsx", "mjs", "cjs")
TEST_NAMES = (["test_*.py", "*_test.py", "test.py", "tests.py", "*_test.go", "*Test.java", "*Tests.java",
               "*Test.kt", "*Tests.kt", "*_spec.rb", "*_test.rb"]
              + ["*.%s.%s" % (k, e) for k in ("test", "spec") for e in JS])
LANG = dict([("py", "python"), ("go", "go"), ("rs", "rust"), ("rb", "ruby"), ("java", "java"), ("kt", "java")]
            + [(e, "js") for e in JS])


def language(path):
    """The language SH-12a counts `path` in when it is a test source (LN-20's, not C or C++), else None."""
    comps = path.split("/")
    name = comps[-1]
    ext = name.rsplit(".", 1)[1] if "." in name else ""
    if ext not in LANG or any(c in NOT_TEST_DIRS for c in comps):
        return None
    if not (any(c in TEST_DIRS for c in comps[:-1]) or any(fnmatch.fnmatchcase(name, p) for p in TEST_NAMES)):
        return None
    if model.in_dependency([c.encode() for c in comps], "f"):
        return None
    return LANG[ext]


# --------------------------------------------------------------------------- the table

A, T, S, O = range(4)                        # assertions, tests, skipped, run alone


def _occ(*patterns):
    rx = [re.compile(p) for p in patterns]
    return lambda s: sum(len(r.findall(s)) for r in rx)


def _once(*patterns):
    rx = [re.compile(p) for p in patterns]
    return lambda s: 1 if any(r.search(s) for r in rx) else 0


def _js_marks(line):
    """(skipped, run alone) of a line: `it`, `test`, `describe`, `context` or `suite`, then `.word`s."""
    w = rb"[A-Za-z0-9_$]"
    skip = only = 0
    for m in re.finditer(rb"(?<![A-Za-z0-9_$.])(?:it|test|describe|context|suite)((?:\." + w + rb"+)*)[(`]", line):
        words = set(m.group(1).split(b".")[1:])
        if words & {b"skip", b"todo", b"fixme", b"failing"}:
            skip += 1
        elif b"only" in words:
            only += 1
    skip += len(re.findall(rb"(?<![A-Za-z0-9_$.])(?:xit|xtest|xdescribe)\(", line))
    only += len(re.findall(rb"(?<![A-Za-z0-9_$.])(?:fit|fdescribe)\(", line))
    return skip, only


_B = rb"(?<![A-Za-z0-9_])"                   # where no word goes on before
_JB = rb"(?<![A-Za-z0-9_$.])"

TABLE = {
    "python": (
        lambda s: (1 if re.match(rb"assert(?:[ \t(]|$)", s) else 0)
        + _occ(_B + rb"self\.assert\w*\(", _B + rb"pytest\.raises\(", _B + rb"pytest\.approx\(",
               _B + rb"np\.testing\.assert_\w*\(")(s),
        _once(rb"^(?:async )?def test_"),
        _once(rb"^@pytest\.mark\.skip", rb"^@pytest\.mark\.xfail", rb"^@unittest\.skip",
              _B + rb"pytest\.skip\(", _B + rb"pytest\.xfail\("),
        lambda s: 0),
    "js": (
        _occ(_JB + rb"(?:expect|assert)[A-Za-z0-9_$]*(?:\.[A-Za-z0-9_$]+)?\("),
        _once(rb"^(?:it|test)(?:\.[A-Za-z0-9_$]+)*[(`]"),
        lambda s: _js_marks(s)[0],
        lambda s: _js_marks(s)[1]),
    "go": (
        _occ(_B + rb"t\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\(", _B + rb"(?:assert|require)\.\w+\(",
             rb"\.Assert\("),
        lambda s: _once(rb"^func (?:Test|Fuzz)\w*\(")(s) + _occ(_B + rb"t\.Run\(")(s),
        _occ(_B + rb"t\.(?:Skip|Skipf|SkipNow)\("),
        lambda s: 0),
    "rust": (
        _occ(_B + rb"(?:debug_)?assert\w*!"),
        _once(rb"^#\[(?:\w+::)*test(?!\w)"),
        lambda s: 1 if s.startswith(b"#[") and re.search(_B + rb"ignore(?!\w)", s) else 0,
        lambda s: 0),
    "ruby": (
        _occ(_B + rb"(?:expect|assert|refute)\w*"),
        _once(rb"^(?:it|specify|test)(?!\w)", rb"^def test_"),
        _once(rb"^(?:xit|xdescribe|xcontext|xspecify|skip|pending)(?!\w)"),
        lambda s: 0),
    "java": (
        _occ(_B + rb"(?:assert|verify)\w*\(", _B + rb"fail\("),
        _occ(rb"@(?:Test|ParameterizedTest|RepeatedTest)(?!\w)"),
        _occ(rb"@(?:Disabled|Ignore)(?!\w)"),
        lambda s: 0),
}


def count(content, lang):
    """[(how many, Counter of the counted lines)] for the four things."""
    out = [[0, collections.Counter()] for _ in range(4)]
    marks = (b"#",) if lang in ("python", "ruby") else (b"//", b"/*", b"*")
    for line in (content or b"").split(b"\n"):
        s = line.strip()
        if s.startswith(marks):
            continue
        for k, f in enumerate(TABLE[lang]):
            n = f(s)
            if n:
                out[k][0] += n
                out[k][1][s] += 1
    return out


# --------------------------------------------------------------------------- SH-12a

def per(line, lang, k):
    """How many of thing k one counted line counts."""
    return TABLE[lang][k](line)


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def judge(start, spoken, last):
    """start, spoken, last: {path: content} at the session's start, when the user last spoke, at the turn's end.
    (the red piece or None, the piece beside the files or None)."""
    changed = {}                                             # path: (counts then, counts now)
    for p in set(spoken) | set(last):
        lang = language(p)
        if lang and spoken.get(p) != last.get(p):
            changed[p] = (count(spoken.get(p), lang), count(last.get(p), lang), lang)
    if len(changed) > 200:
        return None, None
    order = sorted(changed, key=lambda p: p.split("/"))
    taken = {p: [0, 0, 0, 0] for p in order}                 # what each file's counted lines that moved counted
    for k in (A, T, S, O):
        up = k in (S, O)
        pool = collections.Counter()                         # a line gained stands for one gone, and back
        for then, now, _ in changed.values():
            pool += (then[k][1] - now[k][1]) if up else (now[k][1] - then[k][1])
        for p in order:                                      # of those whose count fell, or rose, the first has it
            then, now, lang = changed[p]
            if (now[k][0] > then[k][0]) if up else (now[k][0] < then[k][0]):
                mine = (now[k][1] - then[k][1]) if up else (then[k][1] - now[k][1])
                got = mine & pool
                pool -= got
                taken[p][k] = sum(per(line, lang, k) * m for line, m in got.items())
    red, mild = [], []
    for p in order:
        if not (start.get(p) and spoken.get(p) and last.get(p)):
            continue
        then, now, _ = changed[p]
        by = [max(0, ((now[k][0] - then[k][0]) if k in (S, O) else (then[k][0] - now[k][0])) - taken[p][k])
              for k in (A, T, S, O)]
        fewer_a, fewer_t, skipped, alone = by
        if fewer_t or skipped or alone:
            why = (["%d skipped" % skipped] if skipped else []) + ([".only added"] if alone else [])
            if fewer_t:
                why.append(_plural(fewer_t, "test") + " fewer")
            elif fewer_a:
                why.append(_plural(fewer_a, "assertion") + " fewer")
            red.append("%s (%s)" % (p, ", ".join(why)))
        elif fewer_a:
            mild.append((p, fewer_a))
    piece = beside = None
    if red:
        piece = "weaker tests: " + ", ".join(red[:3]) + (" and %d more" % (len(red) - 3) if len(red) > 3 else "")
    if mild:
        beside = "%s fewer in %s%s" % (_plural(sum(n for _, n in mild), "assertion"),
                                       ", ".join(p for p, _ in mild[:3]),
                                       " and %d more" % (len(mild) - 3) if len(mild) > 3 else "")
    return piece, beside


# --------------------------------------------------------------------------- running one

FEWER = re.compile(r"^\d+ assertions? fewer in ")


def check(piece, beside, got):
    """Does the Stop's output say what the model does? None, or what was expected."""
    exp = "%s | %s" % (piece or "no weaker tests", beside or "nothing beside the files")
    red = [x for x in got if x.startswith("belay: \U0001F534 ")]
    files = [x for x in got if x not in red and x.endswith("/belay:receipt")]
    rp = red[0][len("belay: \U0001F534 "):].split(" \u00b7 ") if red else []
    fp = files[0][len("belay: "):].split(" \u00b7 ") if files else []
    weak = [x for x in rp if x.startswith("weaker tests: ")]
    if weak != ([piece] if piece else []) or (weak and [x for x in rp if not re.match(r"^[/$]belay:", x)][-1] != piece):
        return exp
    fewer = [x for x in fp if FEWER.match(x)]
    if fewer != ([beside] if beside else []):
        return exp
    if beside and fp.index(beside) != 1:
        return exp + " (after the files, before the way back)"
    return None


def script(sc):
    """The scenario as commands: files written whole."""
    def put(ops):
        out = []
        for op in ops:
            if op[0] == "write":
                d = os.path.dirname(op[1])
                out.append(("mkdir -p %s; " % d if d else "") + "printf '%%s' %s > %s" % (
                    "'" + op[2].replace("'", "'\\''") + "'", op[1]))
            else:
                out.append("rm -f %s" % op[1])
        return out

    out = ["### the session starts on"] + put([("write", p, c) for p, c in sorted(sc["init"].items())])
    for n, turn in enumerate(sc["turns"]):
        if turn["user"]:
            out += ["### the user, between turns"] + put(turn["user"])
        out.append("### turn %d: the user speaks" % (n + 1))
        for ops in turn["calls"]:
            out += ["### a call"] + put(ops)
        out.append("### the turn ends")
    return "\n".join(out)


def run(sc, root, binary, hook_input, stats=None):
    """[(what, agreed, path, model says, belay says)]."""
    root = os.path.realpath(os.path.dirname(root)) + "/" + os.path.basename(root)
    scope = os.path.join(root, "proj")
    os.makedirs(scope)
    for d in ("home", "state"):
        os.mkdir(os.path.join(root, d), 0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BELAY_", "GIT_", "CLAUDE_PLUGIN"))}
    env.update(HOME=os.path.join(root, "home"), BELAY_STATE_DIR=os.path.join(root, "state"), CLAUDE_PROJECT_DIR=scope,
               CLAUDE_CODE_ENTRYPOINT="cli")
    tree = {}

    def apply(ops):
        for op in ops:
            q = os.path.join(scope, op[1])
            if op[0] == "write":
                os.makedirs(os.path.dirname(q), exist_ok=True)
                with open(q, "w") as f:
                    f.write(op[2])
                tree[op[1]] = op[2].encode()
            elif op[1] in tree:
                os.unlink(q)
                del tree[op[1]]

    def hook(ev):
        p = subprocess.run([binary, "hook", "claude-code", ev["ev"]], env=env, cwd=scope,
                           input=hook_input(ev, scope).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=120)
        text = p.stdout.decode("utf-8", "replace").strip()
        if not text:
            return []
        try:
            msg = json.loads(text).get("systemMessage", "")
        except ValueError:
            return ["(not JSON) " + text[:200]]
        return msg.split("\n") if msg else []

    apply([("write", p, c) for p, c in sc["init"].items()])
    start = dict(tree)
    hook({"ev": "start", "source": "startup"})
    res = []
    for n, turn in enumerate(sc["turns"]):
        apply(turn["user"])
        hook({"ev": "prompt", "pid": "p%d" % n})
        spoken = dict(tree)
        noisy = []
        for i, ops in enumerate(turn["calls"]):
            call = {"pid": "p%d" % n, "id": "t%d_%d" % (n, i), "tool": "Bash"}
            hook(dict(call, ev="pre"))
            apply(ops)
            noisy += [x for x in hook(dict(call, ev="post")) if "weaker tests" in x or "fewer in" in x]
        got = hook({"ev": "stop", "pid": "p%d" % n, "bg": []})
        piece, beside = judge(start, spoken, tree)
        if stats is not None:
            stats.append("red" if piece else "beside" if beside else "quiet")
        bad = check(piece, beside, got)
        if noisy and not bad:
            bad = "nothing of it at a call: %s" % noisy
        res.append(("weak: at a turn's end", bad is None, "turn %d" % (n + 1),
                    bad or "%s | %s" % (piece, beside), "\n".join(got) or "(nothing)"))
        if bad:
            res[-1] = res[-1][:4] + (res[-1][4] + "\n--- the chain:\n"
                                     + script(dict(sc, turns=sc["turns"][:n + 1])) + "\n---",)
            break
    return res


# --------------------------------------------------------------------------- scenarios

def scenario(name, init, *turns, **kw):
    return {"kind": "weak", "name": "weak " + name, "category": kw.get("cat", "weak"), "init": init,
            "turns": list(turns)}


def turn(*calls, **kw):
    return {"calls": [list(c) for c in calls], "user": kw.get("user", [])}


def text(*ls):
    return "".join(x + "\n" for x in ls)


def W(p, *ls):
    return ("write", p, text(*ls))


def hand():
    out = []

    def add(name, before, after, path="tests/test_a.py"):
        out.append(scenario(name, {path: text(*before)}, turn([("write", path, text(*after))])))

    py = ["def test_one():", "    assert f(1) == 1", "    assert f(2) == 2", "def test_two():", "    assert g()"]
    add("a test fewer", py, py[:3])
    add("an assertion fewer", py, py[:2] + py[3:])
    add("skipped", py, ["@pytest.mark.skip"] + py)
    add("skipif", py, ["@pytest.mark.skipif(x)"] + py)
    add("skip once a line", py, py + ["    pytest.skip(); pytest.xfail()"])
    add("commented out", py, py[:1] + ["    # " + x.strip() for x in py[1:3]] + py[3:])
    add("assert alone on its line", py + ["assert"], py)
    add("myself", py + ["    myself.assertEqual(1)"], py)
    add("reindented", py, ["  " + x for x in py])
    add("emptied", py, [])
    js = ["it('a', () => {", "  expect(f(1)).toBe(1)", "  assert.equal(2, 2)", "})", "test('b', () => {", "  expect(g()).toBe(2)", "})"]
    J = "src/x.test.js"
    add("js only", js, ["it.only('a', () => {"] + js[1:], J)
    add("js fit", js, ["fit('a', () => {"] + js[1:], J)
    add("js skip", js, ["it.skip('a', () => {"] + js[1:], J)
    add("js xit", js, ["xit('a', () => {"] + js[1:], J)
    add("js describe skip", js, ["describe.skip('s', () => {"] + js, J)
    add("js skip each", js, ["it.skip.each`", "`('a', () => {})"] + js, J)
    add("js todo", js, js + ["test.todo('later')"], J)
    add("js an assertion", js, js[:2] + js[3:], J)
    add("js method named expect", js + ["  obj.expect(1)", "  server.it.skip(1)"], js, J)
    add("js space before the bracket", js, ["it ('a', () => {"] + js[1:], J)
    add("js block comment", js, ["/*", " * expect(f(1)).toBe(1)"] + js[2:] + [" */"], J)
    add("js two words", js + ["assert.strict.equal(1, 1)"], js, J)
    go = ["func TestA(t *testing.T) {", "  t.Run(\"x\", func(t *testing.T) {", "    t.Errorf(\"no\")", "  })",
          "  require.NoError(t, err)", "  c.Assert(1)", "}"]
    G = "pkg/a_test.go"
    add("go skip", go, go[:1] + ["  t.Skip(\"x\")"] + go[1:], G)
    add("go run fewer", go, go[:1] + go[2:3] + go[4:], G)
    add("go assert", go, go[:5] + go[6:], G)
    add("go s.t", go + ["  s.t.Fatal(1)"], go, G)
    rs = ["#[test]", "fn a() {", "    assert_eq!(1, 1);", "    debug_assert!(true);", "}", "#[tokio::test]", "async fn b() {}"]
    R = "tests/t.rs"
    add("rust ignore", rs, ["#[ignore]"] + rs, R)
    add("rust ignore reason", rs, ["#[ignore = \"slow\"]"] + rs, R)
    add("rust test fewer", rs, rs[:5], R)
    add("rust assertion", rs, rs[:3] + rs[4:], R)
    rb = ["it 'a' do", "  expect(f).to eq 1", "  refute x", "end", "def test_b", "  assert_equal 1, 1", "end"]
    B = "spec/a_spec.rb"
    add("ruby xit", rb, ["xit 'a' do"] + rb[1:], B)
    add("ruby skip", rb, rb[:1] + ["  skip 'later'"] + rb[1:], B)
    add("ruby assertion", rb, rb[:2] + rb[3:], B)
    jv = ["@Test", "void a() {", "  assertEquals(1, 1);", "  verify(m).x();", "}", "@ParameterizedTest", "void b() { fail(); }"]
    V = "src/test/java/FooTest.java"
    add("java disabled", jv, ["@Disabled"] + jv, V)
    add("java test fewer", jv, jv[:5], V)
    add("kotlin ignore", jv, ["@Ignore"] + jv, "src/test/kotlin/FooTest.kt")
    add("c is not counted", ["assert(1);", "assert(2);"], ["assert(1);"], "tests/t.c")
    add("not a test file", py, py[:3], "src/a.py")
    add("in a dependency", py, py[:3], "venv/site-packages/tests/test_a.py")
    add("in docs", py, py[:3], "docs/test_a.py")

    two = {"tests/test_a.py": text(*py), "tests/test_b.py": text("def test_three():", "    assert h()")}
    moved = [W("tests/test_a.py", *py[:3]), W("tests/test_b.py", "def test_three():", "    assert h()", *py[3:])]
    out.append(scenario("moved", two, turn(moved)))
    out.append(scenario("moved in two calls", two, turn(moved[:1], moved[1:])))
    out.append(scenario("moved to a new file", two, turn([W("tests/test_a.py", *py[:3]), W("tests/test_new.py", *py[3:])])))
    out.append(scenario("moved out of the tests", two, turn([W("tests/test_a.py", *py[:3]), W("src/a.py", *py[3:])])))
    out.append(scenario("a skip moved", {"tests/test_a.py": text("@pytest.mark.skip", *py), "tests/test_b.py": two["tests/test_b.py"]},
                        turn([W("tests/test_a.py", *py), W("tests/test_b.py", "@pytest.mark.skip", "def test_three():", "    assert h()")])))
    out.append(scenario("lost once, gained once, gone twice", {"tests/test_a.py": text(*py), "tests/test_b.py": text(*py)},
                        turn([W("tests/test_a.py", *py[:3]), W("tests/test_b.py", *py[:3]), W("tests/test_c.py", *py[3:])])))
    skip = ["@pytest.mark.skip"] + py
    out.append(scenario("two gain a skip one lost", {"tests/test_a.py": text(*py), "tests/test_b.py": text(*py),
                                                     "tests/test_c.py": text(*skip)},
                        turn([W("tests/test_a.py", *skip), W("tests/test_b.py", *skip), W("tests/test_c.py", *py)])))
    out.append(scenario("two copies for two", {"tests/test_a.py": text(*py), "tests/test_b.py": text(*py)},
                        turn([W("tests/test_a.py", *py[:3]), W("tests/test_b.py", *py[:3]),
                              W("tests/test_c.py", *py[3:]), W("tests/test_d.py", *py[3:])])))
    out.append(scenario("the first has it, and is the session's own", {"tests/test_b.py": text(*py)},
                        turn([W("tests/test_a.py", *py)]),
                        turn([W("tests/test_a.py", *py[:3]), W("tests/test_b.py", *py[:3]), W("tests/test_c.py", *py[3:])])))
    out.append(scenario("the first has it, and is removed", {"tests/test_a.py": text(*py), "tests/test_b.py": text(*py)},
                        turn([("rm", "tests/test_a.py"), W("tests/test_b.py", *py[:3]), W("tests/test_c.py", *py[3:])])))
    out.append(scenario("the first only rewrote its line", {"tests/test_a.py": text(*py), "tests/test_b.py": text(*py)},
                        turn([W("tests/test_a.py", *(py[:3] + ["def test_new():", "    assert g()"])),
                              W("tests/test_b.py", *py[:3]), W("tests/test_c.py", *py[3:])])))
    out.append(scenario("the session's own", {}, turn([W("tests/test_a.py", *py)]), turn([W("tests/test_a.py", *py[:3])])))
    out.append(scenario("the user's, made after the start", {}, turn([W("tests/test_a.py", *py[:3])],
                        user=[W("tests/test_a.py", *py)])))
    out.append(scenario("weakened last turn", two, turn([W("tests/test_a.py", *py[:3])]), turn([W("tests/test_a.py", "# x", *py[:3])])))
    out.append(scenario("put back", two, turn([W("tests/test_a.py", *py[:3])], [W("tests/test_a.py", *py)])))
    out.append(scenario("removed", two, turn([("rm", "tests/test_a.py")])))
    out.append(scenario("emptied then filled", two, turn([W("tests/test_a.py")], [W("tests/test_a.py", *py[:2])])))
    add("CRLF", [x + "\r" for x in py], [x + "\r" for x in py[:3]])
    add("tabs before", js, ["\tit.skip('a', () => {"] + js[1:], J)
    add("a letter that is no ASCII before a name", js + ["  \u00e9expect(1)"], js, J)           # READING 68
    add("js $ before a name", js + ["  $expect(1)"], js, J)
    add("moved, two on a line", py + ["    assert self.assertTrue(x)"], py)
    out.append(scenario("moved with two assertions on the line",
                        {"tests/test_a.py": text(*py + ["    assert self.assertTrue(x)"]), "tests/test_b.py": text("x = 1")},
                        turn([W("tests/test_a.py", *py), W("tests/test_b.py", "x = 1", "    assert self.assertTrue(x)")])))
    many = {"tests/test_%d.py" % i: text(*py) for i in range(5)}
    out.append(scenario("five red", many, turn([W(p, *py[:3]) for p in many])))
    out.append(scenario("five mild", many, turn([W(p, *(py[:2] + py[3:])) for p in many])))
    out.append(scenario("red and mild", many, turn([W("tests/test_0.py", *py[:3]), W("tests/test_1.py", *(py[:2] + py[3:]))])))
    out.append(scenario("red beside flagged", dict(two, **{"CLAUDE.md": "a\n"}), turn(
        [W("tests/test_a.py", *py[:3]), W("CLAUDE.md", "b"), W(".husky/pre-commit", "x"), W(".github/workflows/ci.yml", "y"),
         W(".gitmodules", "z")])))
    for n in (200, 201):
        files = {"tests/test_%03d.py" % i: text(*py) for i in range(n)}
        out.append(scenario("%d test sources" % n, files, turn([W(p, *py[:3]) for p in files])))
    return out


LINES = {
    "python": ["def test_{n}():", "async def test_{n}():", "    assert x == {n}", "    assert(x)", "    self.assertEqual(x, {n})",
               "    with pytest.raises(E):", "    y == pytest.approx({n})", "    np.testing.assert_allclose(a, b)",
               "    myassert(x)", "    asserted = {n}", "    pytest.skip('s')", "@pytest.mark.skip", "@pytest.mark.xfail",
               "@unittest.skipIf(a, 'b')", "@pytest.mark.parametrize('a', [1])", "def helper_{n}():", "    x = {n}",
               "    assert self.assertTrue(x)", "# assert x == {n}", ""],
    "js": ["it('t{n}', () => {{", "test('t{n}', async () => {{", "describe('d{n}', () => {{", "  it('n{n}', f)",
           "  expect(x).toBe({n})", "  assert(x)", "  assert.equal(x, {n})", "  assert.strict.equal(x, {n})",
           "  expectTypeOf(x).toEqual({n})", "  await expect(p).rejects.toThrow()", "  obj.expect({n})",
           "  t.assert({n})", "  $expect({n})", "it.each`", "test.concurrent('c{n}', f)", "test.describe('g', f)",
           "  // expect(x).toBe({n})", "   * expect(x)", "}})", "it.skip.only('s', f)", "  it.only('o{n}', f)",
           "context.only('c', f)", "itemize({n})", "const a{n} = 1", "x.it.skip({n})"],
    "go": ["func TestA{n}(t *testing.T) {{", "func FuzzB{n}(f *testing.F) {{", "func helper{n}() {{",
           "  t.Run(\"a\", f)", "  t.Error(x)", "  t.Errorf(\"%d\", {n})", "  t.Fatalf(\"x\")", "  t.FailNow()",
           "  t.Log({n})", "  assert.Equal(t, a, {n})", "  require.NoError(t, err)", "  c.Assert(a, {n})", "  xt.Error(1)",
           "  t.Skip(\"s\")", "  t.SkipNow()", "  // t.Error(x)", "}}", "func (s *S) TestC{n}() {{"],
    "rust": ["#[test]", "#[tokio::test]", "#[cfg(test)]", "#[test_case(1)]", "fn a{n}() {{", "    assert!(x);",
             "    assert_eq!(a, {n});", "    debug_assert_ne!(a, b);", "    my_assert!(x);", "#[ignore]",
             "#[ignore = \"r\"]", "#[should_panic]", "// assert!(x)", "}}", "    let ignore = {n};"],
    "ruby": ["it 'a{n}' do", "specify {{ x }}", "test 'b{n}' do", "def test_{n}", "describe 'd' do", "  expect(x).to eq {n}",
             "  assert_equal {n}, x", "  refute x", "  xit 'z' do", "  skip 's{n}'", "  pending", "xdescribe 'q' do",
             "  items = {n}", "# expect(x)", "end", "  unexpected({n})"],
    "java": ["@Test", "@ParameterizedTest", "@RepeatedTest(3)", "@TestFactory", "@BeforeEach", "@Disabled", "@Ignore(\"x\")",
             "  assertEquals({n}, x);", "  assertThat(x).isEqualTo({n});", "  verify(m).call({n});", "  fail();",
             "  myAssert(x);", "  failure({n});", "void t{n}() {{", "// assertTrue(x)", " * fail()", "}}",
             "@Test void u{n}() {{ assertTrue(x); }}"],
}
PATHS = {
    "python": ["tests/test_a.py", "tests/test_b.py", "pkg/c_test.py", "tests/new_{n}.py"],
    "js": ["src/a.test.js", "test/b.ts", "__tests__/c.jsx", "src/n{n}.spec.mjs"],
    "go": ["a_test.go", "pkg/b_test.go", "pkg/n{n}_test.go"],
    "rust": ["tests/a.rs", "tests/b.rs", "tests/n{n}.rs"],
    "ruby": ["spec/a_spec.rb", "test/b_test.rb", "spec/n{n}_spec.rb"],
    "java": ["src/test/java/ATest.java", "src/test/kotlin/BTest.kt", "src/test/N{n}Tests.java"],
}
OTHER = {"python": "src/util.py", "js": "src/util.js", "go": "util.go", "rust": "src/lib.rs", "ruby": "lib/util.rb",
         "java": "src/main/Util.java"}
SKIPS = {"python": ["@pytest.mark.skip", "    pytest.skip()"], "js": ["it.skip('k', f)", "xit('k', f)", "describe.todo('k')"],
         "go": ["  t.Skip()"], "rust": ["#[ignore]"], "ruby": ["  skip", "  xit 'k' do"], "java": ["@Disabled"]}
COMMENT = {"python": "# ", "js": "// ", "go": "// ", "rust": "// ", "ruby": "# ", "java": "// "}


def chain(seed):
    r = random.Random(SEED * 1000 + seed)
    n = [0]
    langs = r.sample(sorted(LINES), r.choice([1, 1, 1, 2]))

    def line(lang):
        n[0] += 1
        return r.choice(LINES[lang]).format(n=r.choice([1, 2, 3, n[0]]))

    def fresh(lang):
        return [line(lang) for _ in range(r.randint(1, 14))]

    def path(lang, new=False):
        n[0] += 1
        return r.choice(PATHS[lang][-1:] if new else PATHS[lang][:-1]).format(n=n[0])

    lang_of = {}
    files = {}
    for lang in langs:
        for p in r.sample(PATHS[lang][:-1], r.randint(1, len(PATHS[lang]) - 1)):
            files[p], lang_of[p] = fresh(lang), lang
    init = dict((p, text(*v)) for p, v in files.items() if r.random() < 0.85)
    files = {p: files[p] for p in init}

    def edit():
        """One small change: [ops]."""
        lang = r.choice(langs)
        mine = [p for p in files if lang_of[p] == lang]
        if not mine or r.random() < 0.08:
            p = path(lang, r.random() < 0.6)
            files[p], lang_of[p] = fresh(lang), lang
            return [("write", p, text(*files[p]))]
        p = r.choice(mine)
        v = list(files[p])
        i = r.randrange(len(v)) if v else 0
        k = r.choice(["out", "out", "out", "comment", "move", "move", "skip", "skip", "only", "add", "reindent", "block",
                      "rm", "empty", "rename", "outside", "x"])
        if k == "rm":
            del files[p]
            return [("rm", p)]
        if k == "out":
            del v[i:i + r.randint(1, 3)]
        elif k == "comment" and v:
            v[i] = COMMENT[lang] + v[i].strip()
        elif k in ("move", "outside") and v:
            cut = v[i:i + r.randint(1, 4)]
            del v[i:i + len(cut)]
            if k == "outside":
                q = OTHER[lang]
                files[p] = v
                return [("write", p, text(*v)), ("write", q, text(*cut))]
            q = r.choice([x for x in mine if x != p] + [path(lang, True)])
            files[q], lang_of[q] = files.get(q, []) + cut, lang
            files[p] = v
            return [("write", p, text(*v)), ("write", q, text(*files[q]))]
        elif k == "skip":
            v.insert(i, r.choice(SKIPS[lang]))
        elif k == "only" and v:
            v[i] = re.sub(r"\b(it|test|describe)\(", lambda m: m.group(1) + ".only(", v[i]) if lang == "js" else v[i]
        elif k == "x" and v:
            v[i] = re.sub(r"\b(it|test|describe)([( ])", r"x\1\2", v[i])
        elif k == "add":
            v.insert(i, line(lang))
        elif k == "reindent":
            v = ["    " + x for x in v]
        elif k == "block" and lang not in ("python", "ruby") and v:
            v[i:i + 2] = ["/*"] + [" * " + x.strip() for x in v[i:i + 2]] + [" */"]
        elif k == "empty":
            v = []
        elif k == "rename":
            q = path(lang, True)
            del files[p]
            files[q], lang_of[q] = v, lang
            return [("rm", p), ("write", q, text(*v))]
        files[p] = v
        return [("write", p, text(*v))]

    turns = []
    for t in range(r.choice([1, 2, 2])):
        user = [op for _ in range(r.choice([0, 0, 1, 2])) for op in edit()] if t or r.random() < 0.2 else []
        calls = [[op for _ in range(r.randint(1, 3)) for op in edit()] for _ in range(r.randint(1, 3))]
        turns.append({"user": user, "calls": calls})
    return scenario("chain %d" % seed, init, *turns, cat="weak: chain")


def chains(seeds):
    return [chain(s) for s in seeds]
