# Reads and network, per step

Proposed 2026-12-21; the behaviour is pinned in [watch-access.md](../../test/expect/watch-access.md). Both are built
for the Claude Code plugin: reads in `src/watch/readwatch.c`, connections in `callrec.c` and `secrets.c`, the record in
`access.c`. Before this, belay recorded what a tool call changed on disk. A call that reads `.env` and sends it somewhere changes
nothing, so its record is empty.

## What works without root

Probed on Linux 6.18 (WSL2, x86_64) with Claude Code 2.1.332. The kit is in
[reads-network-probe/](reads-network-probe/).

| question | answer |
|---|---|
| Can a plugin get inside a Bash call? | Yes. A SessionStart hook may write shell code to `CLAUDE_ENV_FILE`, which Claude Code runs before each Bash command, in the same shell. That code re-runs the same shell under a recorder. |
| Do permission rules still hold? | Yes: under it, a denied `rm` was refused and allowed commands ran. The earlier probe stopped because rewriting the command in a PreToolUse hook made deny rules miss. |
| Do commands behave the same? | 18 of 18 gave the same result: working directory, quoting, heredocs, exit codes. Background calls too. |
| Can it see connections? | Yes: `curl`, Python, Node, git and `gh` (Go, static). A seccomp filter stops only `connect` and address-carrying sends, the recorder notes them, and they go on. |
| Host names? | From the DNS answer, for programs that use the C library's resolver (curl, Python, Node, git). Go resolves by itself: an address only. |
| Can it see reads of credentials files? | Yes, with inotify marks on those files, and with no recorder in the call: `cat`, `cp`, `grep -r`, `source`, Python, Node, `tar` show; `git status`, `ls`, `find` and `stat` do not. |

| cost | plain | recorded |
|---|---|---|
| starting a command | 0.3 ms | 1.0 ms |
| 5,000 local connections | 0.27 s | 0.40 s |
| `make -j8` of belay | 2.10 s | 2.18 s |
| the same, stopping at every file open too | 2.10 s | 2.63 s |

These are the prototype's. What was built adds about 3.2 ms to starting a command (0.7 ms without it, 3.9 ms with; 60 runs
each, twice, x86_64): it also writes the call's file and reads the credentials files.

## Was a secret sent?

HTTPS is encrypted inside the program, so what passes through the connection says nothing. Hooking the encryption
library (`LD_PRELOAD`) saw curl's plaintext, not Node's, and the Python run under it crashed. A proxy that decrypts would
see everything, but it means belay reading all of the agent's traffic, and every tool trusting belay's certificate.

What works: **at the moment a program connects, look for the values in the credentials files in that program's arguments
and memory.** It needs only what the recorder already has. A fake secret, a local HTTPS server:

| the program that connects | holds the value |
|---|---|
| `curl -d @.env`; Python and Node reading `.env` and posting it | found |
| `base64 .env \| curl -d @-` | found, by its base64 form |
| a later call with the value typed into the command | found |
| Python taking it from the environment for a header | found |
| curl, Python, Node, git, with no secret around | not found |
| `cat .env; curl ...`: read in the same call, not by curl | not found |
| `.env` exported, then an unrelated curl or Node | not found |
| `.env` exported, then an unrelated Python | **found**: Python copies its environment |
| `gzip .env \| curl` | missed |
| the file read only after the connection was made | missed |

It took 0.3 to 3 ms a connection, and 87 ms for Node, which reserves 600 MB; skipping pages never used should cut that.
So belay can say that a program *had* `API_KEY` when it connected to a host. That is what a program does when it uses the
key as intended, too: the host is what tells them apart.

## What follows from it

- **Reads: credentials files only, on by default.** Recording every open costs a quarter of a build and says little.
- **Network: opt-in.** The filter needs `no_new_privs`, and under it **`sudo` fails** in the agent's commands. A tool that
  only watches must not break that unasked.
- **The recorder must outlive the command.** With an early prototype that left first, a background `curl` failed: its
  connections had nobody to answer them. It now stays until the last process of the call is gone.

## What a review found

An independent review of the first build broke it in fifteen ways; the ones worth remembering for anything like it:

- A resumed session finds what its first start wrote in `CLAUDE_ENV_FILE`: two copies of the lines ran each other for ever.
- A signal in the middle of a stopped connect failed it, until the filter asked for `WAIT_KILLABLE_RECV` (Linux 5.19).
- The recorder carried the command's words in its own arguments, so a `pkill -f` for one background server ended it, and
  the connections of the others with it.
- "Nothing found a moment ago" was taken for "nothing now": a file read between two requests was missed.

A second pass, over the fixes, found six more. The two worth remembering:

- A value of hundreds of kilobytes in a project's `.env` overran the buffer a program's memory is read into. A credentials
  file is written by whoever wrote the project: values over 8 KiB are not taken now.
- Giving the command a process group of its own, one of the first fixes, left its processes running when Claude Code ended
  the shell's group. They share one again.

A third, over those: with a big program's looks limited, a connection not looked into repeated the last answer as if it were
its own, and so missed a second secret without a word. It is marked now.

## What it will not see

- Reads and connections of MCP servers, and of anything the agent does outside Bash and its own tools.
- Reads of files not on the credentials list.
- What was sent. It says which program held which value while connecting where; not finding one is no proof either.
- A secret that was compressed or encrypted first, or read after the connection was made.
- UDP that is connected first (HTTP/3), and connections made through io_uring, or by a 32-bit program on a 64-bit machine.
- Which program read a credentials file. An editor that reads `.env` during the call looks the same.
- macOS: neither mechanism exists there. The agent's own Read and WebFetch calls still show, since the hook says them.

## Order

1. Reads: the agent's own tools from the hook's input, then the marks during Bash calls.
2. Network, opt-in, with the look for held values.
3. The same from the command line (`belay call -- COMMAND`), for Codex and others.

Not tried yet: Claude Code's Bash sandbox, subagents, zsh as the shell of a whole Claude Code session (its lines work in zsh 5.9
run by hand).
