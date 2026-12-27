---
description: Put back what Claude's last turn changed, its Bash commands included (preview, redo, step N, git-proof)
argument-hint: "[preview | redo | step N | all | git-proof [off]]"
disable-model-invocation: true
---
belay's hook answers this command itself and stops it before it reaches you. If you are reading
this, that hook did not run, and nothing was undone. Reply with one line and nothing else: "belay did
not undo anything: its hook did not run. In a terminal: `belay undo --scope .`". Undo nothing yourself.
