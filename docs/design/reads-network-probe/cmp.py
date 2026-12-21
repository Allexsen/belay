"""Compare two runs' tool results, aligned by command: the model sometimes sends a command twice."""
import difflib, json, sys

def load(f):
    pre, post = [], {}
    for line in open(f):
        d = json.loads(line)
        if d["ev"] == "PreToolUse": pre.append(d)
        else: post[d["id"]] = d
    return [(p["input"]["command"], post.get(p["id"], {}).get("ev"), post.get(p["id"], {}).get("resp")) for p in pre]

a, b = load(sys.argv[1]), load(sys.argv[2])
norm = lambda r: json.dumps(r, sort_keys=True).replace(sys.argv[3], "P").replace(sys.argv[4], "P")
same = 0
for op, i, j, k, m in difflib.SequenceMatcher(None, [x[0] for x in a], [y[0] for y in b], autojunk=False).get_opcodes():
    if op != "equal":
        print("only in one run:", [x[0] for x in a[i:j]], [y[0] for y in b[k:m]])
        continue
    for x, y in zip(a[i:j], b[k:m]):
        ok = x[1] == y[1] and norm(x[2]) == norm(y[2])
        same += ok
        if not ok: print("DIFF", repr(x[0])[:60], "\n  plain   ", x[1], norm(x[2])[:200], "\n  recorded", y[1], norm(y[2])[:200])
print("same", same, "of", len(a), len(b))
