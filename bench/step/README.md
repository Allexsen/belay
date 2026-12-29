# bench/step: what a watch step costs

`step.py` times `belay watch step`, what the plugin runs before and after each tool call, on trees it makes and removes.

```sh
python3 bench/step/step.py bin/belay            # or several builds, side by side
```

2026-12-28, 28 cores, ext4, Linux 6.18 (WSL2), files warm; medians of 5:

| files | bare walk | v0.1.0-beta.1: nothing changed | one file edited | v0.1.0-beta.2: nothing changed | one file edited |
|---|---|---|---|---|---|
| 5,000 | 8 ms | 121 ms | 158 ms | 9 ms | 56 ms |
| 20,000 | 32 ms | 447 ms | 554 ms | 25 ms | 149 ms |
| 66,000 | 106 ms | 1,392 ms | 1,723 ms | 74 ms | 442 ms |

The bare walk is Python's `os.scandir` and a stat of each entry. The rules these numbers hold belay to:
[quiet-step.md](../../test/expect/quiet-step.md) QS-8, [edit-step.md](../../test/expect/edit-step.md) ES-5.
