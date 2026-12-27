---
name: undo
description: Put back what the last turn changed on disk, its shell commands included. A word after it - preview, redo, step 3, all, git-proof
---
A message that begins with `$belay:undo` is answered by belay's hook and never reaches you. If you are reading this, nothing
was undone. Reply with one line and nothing else: "Nothing was undone: `$belay:undo` works at the start of a message, once
belay's hooks are trusted (/hooks)". Undo nothing yourself.
