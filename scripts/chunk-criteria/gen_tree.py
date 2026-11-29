#!/usr/bin/env python3
"""gen_tree.py DIR N [DIRS FILES SEED]: a repo-like tree of N entries (files and directories),
breadth first: each directory gets FILES files (16) then DIRS subdirectories (8), until N.
File sizes are 0, 30, 200, 900, 2500 or 4096 bytes of seeded random bytes; names f00.<ext>, d0.
Deterministic for a seed (42). The tree of state-chunks.md RC-1's synthetic scope at N = 500,000."""
import os
import random
import sys

root, n = sys.argv[1], int(sys.argv[2])
dirs = int(sys.argv[3]) if len(sys.argv) > 3 else 8
files = int(sys.argv[4]) if len(sys.argv) > 4 else 16
rng = random.Random(int(sys.argv[5]) if len(sys.argv) > 5 else 42)
os.makedirs(root, exist_ok=True)
count = 0
queue = [root]
while queue and count < n:
    d = queue.pop(0)
    for i in range(files):
        if count >= n:
            break
        p = os.path.join(d, f"f{i:02d}.{rng.choice(['py', 'c', 'txt', 'json', 'md'])}")
        with open(p, "wb") as f:
            f.write(rng.randbytes(rng.choice([0, 30, 200, 900, 2500, 4096])))
        count += 1
    for i in range(dirs):
        if count >= n:
            break
        s = os.path.join(d, f"d{i}")
        os.mkdir(s)
        count += 1
        queue.append(s)
print(count)
