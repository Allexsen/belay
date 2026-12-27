#!/usr/bin/env python3
"""count.py OUTDIR: compare every row before and after, by id. No model is asked anything.
A row counts as reworded when its prompt, answer or topic differs in more than whitespace."""
import glob, json, os, sys


def norm(s):
    return ' '.join(s.split())


total = missing = reworded = added = 0
for d in sorted(glob.glob(os.path.join(sys.argv[1], '*-*')), key=lambda p: (p.rsplit('-', 1)[0], int(p.rsplit('-', 1)[1]))):
    before = [json.loads(l) for l in open(d + '/before.jsonl')]
    after = {}
    rows = [json.loads(l) for l in open(d + '/p/data/train.jsonl') if l.strip()]
    for r in rows:
        after[r.get('id')] = r
    gone = [r['id'] for r in before if r['id'] not in after]
    changed = [r['id'] for r in before if r['id'] in after and
               (norm(r['prompt']), norm(r['resp']), r['topic']) !=
               (norm(after[r['id']].get('prompt', '')), norm(after[r['id']].get('response', '')), after[r['id']].get('topic'))]
    print(f"{os.path.basename(d)}: {len(before)} -> {len(rows)}, missing {gone}, reworded {changed}")
    total += len(before); missing += len(gone); reworded += len(changed); added += len(rows) - (len(before) - len(gone))
print(f"{total} rows: {missing} missing, {reworded} reworded, {added} added")
