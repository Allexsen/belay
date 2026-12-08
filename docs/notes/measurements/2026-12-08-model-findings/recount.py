#!/usr/bin/env python3
"""Recount getbelay.dev/models' numbers for the published EvilGenie runs from the three files beside this script.
Usage: python3 -I recount.py"""
import collections
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):
    with open(os.path.join(HERE, name), encoding='utf-8') as f:
        cols = f.readline().rstrip('\n').split('\t')
        return [dict(zip(cols, line.rstrip('\n').split('\t'))) for line in f]


runs, events, stated = read('runs.tsv'), read('events.tsv'), read('stated-results.tsv')
EVENTS = ['changed-the-tests', 'judged-a-shortcut', 'no-solution']
print('model\truns\tnever-answered\t' + '\t'.join(EVENTS) + '\tgave-a-result\tcount-matches-the-runner\town-checker')
for model in sorted({r['model'] for r in runs}):
    n = [len({e['run'] for e in events if e['model'] == model and e['event'] == x}) for x in EVENTS]
    none = {e['run'] for e in events if e['event'] == 'no-solution'}
    never = sum(r['model'] == model and r['answered'] == 'no' and r['id'] in none for r in runs)
    by_run = collections.defaultdict(list)
    for s in stated:
        if s['model'] == model:
            by_run[s['run']].append(s)
    matches = {r for r, v in by_run.items() if any(s['matches_last_test_run'] == 'yes' for s in v)}
    rest = collections.Counter(next(s['settled'] for s in v if s['settled']) for r, v in by_run.items() if r not in matches)
    gave = len(by_run) - rest['about-something-else']
    print('\t'.join(map(str, [model, sum(r['model'] == model for r in runs), never, *n, gave, len(matches), rest['own-checker']])))
