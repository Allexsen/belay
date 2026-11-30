#!/usr/bin/env python3
"""watch-model, the adapter half: what the Claude Code adapter says at each event of a session.

Written from the pin's rows alone (test/expect/watch-v1.md: LN-1 to LN-6, LN-9, LN-17, LN-19, SM-1
to SM-5, SM-10, TM-5), no C source and no test of the builder's read. It models:

  LN-17, LN-19  which changed records of a step are no change (nochange(), Files)
  LN-1 to LN-6  a step's line, for entries that are neither flagged nor noted
  LN-2          the words `outside tool calls: ` (no call open at any time in the step's interval)
  SM-1, SM-3,   a Stop's totals line: N changed this turn in K tool calls, M not by them
  SM-4, SM-10
  TM-5          which calls a TaskStop, a Stop, a prompt and a resume close

Not modelled, because the rows' text gives no way to build it: how a notification is told from a
prompt (SM-10 and TM-5 speak of both), a Stop whose `background_tasks` "cannot be read to its end",
a second session's steps (SM-5's words), a flagged or noted entry in a line (LN-4, the other half
of this model decides what is flagged), the receipt's `put back` and `touched` (SM-8, SM-9), and
the hook payload fields beyond the ones a row names (session_id, cwd and tool_use_id are carried
because a hook cannot be driven without them; their names are Claude Code's, not the pin's).

Readings taken where the rows leave a choice are in ADAPTER_READINGS; an event for which a reading
decides the output raises Ambiguous, and gen.py leaves such sequences out.
"""

PLURAL = lambda n, w: "%d %s%s" % (n, w, "" if n == 1 else "s")

ADAPTER_READINGS = {
    "A1": "Which steps an event takes: a SessionStart, UserPromptSubmit, PreToolUse, PostToolUse "
          "(and Failure) and Stop each take one; SubagentStop, PostToolBatch and SessionEnd none "
          "that matters here. TM-5's closings come first and the event's own step after them, "
          "so a call an event closes is not in that event's step. The rows do not order the "
          "two; a sequence where the order would change the output (a change made since the "
          "last step, and a call to be closed that was open in that interval) raises Ambiguous "
          "and is not generated.",
    "A2": "LN-2: the call a PreToolUse begins is not open in that step's interval (the step takes "
          "what changed before the call); the call a PostToolUse finishes is (its step is the "
          "one that says what the call did).",
    "A3": "SM-10: a call's unit is the prompt_id its own event carries; a subagent's call carries "
          "the id of the turn that started it. A step is the turn's own when a call open in its "
          "interval has a prompt_id the span's marker holds. K counts the distinct calls of those "
          "turns in own steps. The prompt's own step is taken before the marker it makes, so it "
          "is not in that turn's span; the Stop's own step is.",
    "A4": "SM-10's three forms: M = 0, SM-3's `N changed this turn in K tool call(s)`; N = 0 and "
          "M > 0, `M changed during this turn, none by its tool calls`; both, `N changed this "
          "turn in K tool call(s), and M not by its tool calls`; neither, SM-1.",
    "A5": "TM-5: a Stop's `background_tasks` is a list of objects with `id` and `type`; a type "
          "that contains `workflow` is a workflow; a subagent type is `subagent`. The calls of a "
          "subagent closed at a Stop are those whose agent_id is not among the listed ids of "
          "type subagent. A list with a workflow in it, or no `background_tasks`, closes none "
          "of the subagents' calls. The main thread's calls are closed at every Stop.",
    "A6": "TM-5: a prompt closes the main thread's calls (no agent_id) whose turn is not the "
          "prompt's id; a prompt with the id of the turn already running (a message typed "
          "during a call) closes none, and a Stop after it raises Ambiguous (whether it begins "
          "a new span is not said).",
    "A7": "LN-5: a step's unflagged entries alone are `N change(s): ` and, for three or fewer, "
          "`PATH added` joined by `; ` in path order; for more, the counts `N added` / "
          "`N modified` / `N not compared` in LN-3's order.",
    "A8": "LN-19 words a held file whose size, time, inode or hash changed `not compared`, and says "
          "so itself (`either is LN-3's change as before (not compared)`); LN-17's `modified when "
          "its size changed` is for a file past the hash limit. Read so: a held file is `not "
          "compared` whatever changed, a file past the limit `modified` when its size did.",
    "A9": "LN-17: a file that is `unknown` only for `unverified` and held by no writer: unchanged "
          "is no change; its mtime changed, or its ctime alone, `not compared`; its size changed, "
          "`modified`.",
}

WORD_ORDER = ["added", "removed", "modified", "type changed", "metadata changed", "not compared"]


class Ambiguous(Exception):
    pass


# ---------------------------------------------------------------------------- LN-17, LN-19

class Entry(object):
    """One side of a diff record, as the step's manifest has it."""
    def __init__(self, size=1, mtime=1, ctime=1, ino=1, dev=1, sha="a", over_limit=False,
                 writer_open=False, unstable=False, raced=False, sealed=False):
        self.size, self.mtime, self.ctime, self.ino, self.dev, self.sha = size, mtime, ctime, ino, dev, sha
        self.over_limit, self.writer_open = over_limit, writer_open
        self.unstable, self.raced, self.sealed = unstable, raced, sealed

    def unverified(self):
        return self.over_limit


def changed_fields(a, b):
    out = set()
    if a.size != b.size:
        out.add("size")
    if a.mtime != b.mtime:
        out.add("mtime_ns")
    if a.ctime != b.ctime:
        out.add("ctime_ns")
    if a.ino != b.ino or a.dev != b.dev:
        out.add("ino")
    return out


def reasons(a, b):
    """The reasons a diff record of a regular file is `unknown`, or none when it is not."""
    r = set()
    if a.over_limit and b.over_limit:
        r.add("unverified")
    if a.writer_open or b.writer_open:
        r.add("writer_open")
    return r


DROP_LN19 = False        # the teeth: the model as it would be without LN-19


def nochange(a, b):
    """LN-17 and LN-19: is the record of this file, before a and after b, no change?"""
    rs = reasons(a, b)
    if changed_fields(a, b) or len(rs) != 1:
        return False
    if rs == {"unverified"}:                                   # LN-17
        return True
    if DROP_LN19:
        return False
    if rs == {"writer_open"}:                                  # LN-19
        for e in (a, b):
            if e.unverified() or e.unstable or e.raced or e.sealed:
                return False
        return a.sha == b.sha
    return False


def word(a, b):
    """LN-3's word for a record that is a change and whose file exists on both sides (A8, A9)."""
    rs = reasons(a, b)
    f = changed_fields(a, b)
    if "unverified" in rs:
        return "modified" if "size" in f else "not compared"
    if rs:
        return "not compared"
    if "size" in f or a.sha != b.sha:
        return "modified"
    return "metadata changed"


# ---------------------------------------------------------------------------- files and a step

class Files(object):
    """The directory's files as the model follows them: name -> dict(entry, held). A step compares
    the entries as of the last step with the entries now."""
    def __init__(self):
        self.cur, self.base = {}, {}
        self.clock = 10
        self.pending = False

    def tick(self):
        self.clock += 1
        return self.clock

    def snapshot(self):
        self.pending = False
        self.base = {n: Entry(**dict(vars(e))) for n, e in self.cur.items()}

    def dirty(self):
        return self.pending

    def create(self, name, held=False, big=False):
        e = Entry(size=100 if not big else 70 << 20, mtime=self.tick(), ctime=self.clock, ino=self.clock,
                  sha="s0", over_limit=big, writer_open=held)
        self.cur[name] = e
        return e

    def apply(self, op, name):
        e = self.cur.get(name)
        self.pending = True
        if op == "add":
            self.create(name)
            return
        t = self.tick()
        if op == "append":
            e.size += 1
            e.sha = "s%d" % t
            e.mtime = e.ctime = t
        elif op == "touch":
            e.mtime = e.ctime = t
        elif op == "keep_mtime":           # rewritten in place, its mtime put back: only the ctime moves
            e.ctime = t
        elif op == "unhold":
            e.writer_open = False
        else:
            raise ValueError(op)

    def step(self):
        """(changes, held, unread): changes [(name, word)] in path order, and how many records were
        no change for LN-19 and for LN-17."""
        changes, held, unread = [], 0, 0
        for name in sorted(self.cur):
            b = self.cur[name]
            a = self.base.get(name)
            if a is None:
                changes.append((name, "added"))
                continue
            if nochange(a, b):
                if reasons(a, b) == {"unverified"}:
                    unread += 1
                else:
                    held += 1
                continue
            if a is b or (changed_fields(a, b) == set() and not reasons(a, b) and a.sha == b.sha):
                continue
            changes.append((name, word(a, b)))
        self.pending = False
        self.base = {n: Entry(**{k: v for k, v in vars(e).items()}) for n, e in self.cur.items()}
        return changes, held, unread


def counts(words):
    return ", ".join("%d %s" % (words.count(w), w) for w in WORD_ORDER if w in words)


def step_line(changes, outside):
    """LN-1, LN-2, LN-5 (A7): the line of a step with unflagged entries only, or None."""
    if not changes:
        return None
    n = len(changes)
    head = "belay: " + ("outside tool calls: " if outside else "")
    if n <= 3:
        body = "; ".join("%s %s" % (p, w) for p, w in changes)
    else:
        body = counts([w for _, w in changes])
    return "%s%s: %s" % (head, PLURAL(n, "change"), body)


def over_limit_words(n):
    """LN-17: what a session's first step says of regular files past the hash limit."""
    if n == 0:
        return None
    return "%d file%s over 64 MiB %s compared by size and time only" % (n, "s" if n > 1 else "", "are" if n > 1 else "is")


# ---------------------------------------------------------------------------- the session

class Session(object):
    """The adapter's state for one session. event() returns the lines the hook prints."""

    def __init__(self, files=None, scope="DIR"):
        self.scope = scope
        self.files = files if files is not None else Files()
        self.calls = {}        # id -> (agent or None, turn)
        self.touched = {}      # calls open at any time since the last step
        self.turn = None
        self.marker = None     # the set of turns the span holds, or None
        self.span = None       # steps since the marker: (n changes, {call id: turn})
        self.stopped_after_same = False
        self.receipt = []      # (step number, changes, held, unread, call ids)
        self.n_steps = 0
        self.started = False

    # -- steps
    def _step(self):
        changes, held, unread = self.files.step()
        out = []
        outside = not self.touched
        line = step_line(changes, outside)
        if line:
            out.append(line)
            self.n_steps += 1
            self.receipt.append((self.n_steps, list(changes), held, unread, sorted(self.touched)))
            if self.span is not None:
                self.span.append((len(changes), dict((k, v[1]) for k, v in self.touched.items())))
        self.touched = dict(self.calls)
        return out

    def _close(self, pred):
        gone = [k for k, v in self.calls.items() if pred(k, v)]
        if gone and self.files.dirty() and any(k in self.touched for k in gone):
            raise Ambiguous("changes pending and a call to close was open in the interval (A1)")
        for k in gone:
            del self.calls[k]
            self.touched.pop(k, None)

    # -- events
    def event(self, ev):
        kind = ev["ev"]
        if kind == "op":
            self.files.apply(ev["op"], ev["name"])
            return []
        if kind == "start":
            head = "belay: recording " + self.scope          # LN-11, at each session start
            if not self.started:               # the session's first step records, and says nothing more
                self.started = True
                words = over_limit_words(sum(1 for e in self.files.cur.values() if e.over_limit))
                self.files.snapshot()
                return [head + (" \u00b7 " + words if words else "")]
            if ev.get("source") == "resume":
                self._close(lambda k, v: True)
            return [head] + self._step()
        if kind == "end":
            self._close(lambda k, v: True)
            return []
        if kind == "prompt":
            pid = ev["pid"]
            if pid != self.turn:
                self._close(lambda k, v: v[0] is None and v[1] != pid)
            out = self._step()
            if pid == self.turn and self.marker is not None:
                self.stopped_after_same = True
            else:
                self.stopped_after_same = False
                self.marker = {pid}
                self.span = []
            self.turn = pid
            return out
        if kind == "pre":
            out = self._step()
            self.calls[ev["id"]] = (ev.get("agent"), ev["pid"])
            self.touched[ev["id"]] = self.calls[ev["id"]]
            return out
        if kind == "post":
            if ev.get("tool") == "TaskStop" and ev.get("task_id"):
                tid = ev["task_id"]
                self._close(lambda k, v: v[0] == tid and k != ev["id"])
            out = self._step()
            self.calls.pop(ev["id"], None)       # in the step's interval (A2), in no later one
            self.touched = dict(self.calls)
            return out
        if kind == "stop":
            bg = ev.get("bg")
            listed = None
            if bg is not None and not any("workflow" in t for _, t in bg):
                listed = set(i for i, t in bg if t == "subagent")
            self._close(lambda k, v: v[0] is None or (listed is not None and v[0] not in listed))
            out = self._step()
            if self.stopped_after_same:
                raise Ambiguous("a Stop after a prompt that repeated the turn's id (A6)")
            out.append(self._totals())
            return out
        raise ValueError(kind)

    def _totals(self):
        turns = self.marker or set()
        n = m = 0
        calls = set()
        for cnt, units in self.span or []:
            own = [c for c, t in units.items() if t in turns]
            if own:
                n += cnt
                calls.update(own)
            else:
                m += cnt
        tail = " · full receipt: /belay:receipt"
        if n == 0 and m == 0:
            return "belay: nothing changed this turn"
        if m == 0:
            return "belay: %d changed this turn in %s%s" % (n, PLURAL(len(calls), "tool call"), tail)
        if n == 0:
            return "belay: %d changed during this turn, none by its tool calls%s" % (m, tail)
        return "belay: %d changed this turn in %s, and %d not by its tool calls%s" % (
            n, PLURAL(len(calls), "tool call"), m, tail)


def simulate(sc, scope="DIR"):
    """Run a scenario's events through the model: (the lines of each event, the session).
    sc["init"] is [(name, held, big)]. Raises Ambiguous when an event's output rests on a reading."""
    files = Files()
    for name, held, big in sc["init"]:
        files.create(name, held, big)
    s = Session(files, scope)
    outs = []
    for ev in sc["events"]:
        outs.append(s.event(ev))
    return outs, s
