# Reads and network, per step

Proposed 2026-12-21; the behaviour is pinned in [watch-access.md](../../test/expect/watch-access.md). Nothing of it is
built. belay today records what a tool call changed on disk. A call that reads `.env` and sends it somewhere changes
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
| Host names? | From the DNS query, for programs that use glibc's resolver (curl, Python, Node). Go resolves by itself: an address only. |
| Can it see reads of credentials files? | Yes, with inotify marks on those files, and with no recorder in the call: `cat`, `cp`, `grep -r`, `source`, Python, Node, `tar` show; `git status`, `ls`, `find` and `stat` do not. |

| cost | plain | recorded |
|---|---|---|
| starting a command | 0.3 ms | 1.0 ms |
| 5,000 local connections | 0.27 s | 0.40 s |
| `make -j8` of belay | 2.10 s | 2.18 s |
| the same, stopping at every file open too | 2.10 s | 2.63 s |

## What follows from it

- **Reads: credentials files only, on by default.** Recording every open costs a quarter of a build and says little.
- **Network: opt-in.** The filter needs `no_new_privs`, and under it **`sudo` fails** in the agent's commands. A tool that
  only watches must not break that unasked.
- **The recorder must outlive the command.** With an early prototype that left first, a background `curl` failed: its
  connections had nobody to answer them. It now stays until the last process of the call is gone.

## What it will not see

- Reads and connections of MCP servers, and of anything the agent does outside Bash and its own tools.
- Reads of files not on the credentials list.
- What was sent. A read and a connection in one call are two facts, not proof that one went into the other.
- Connections made through io_uring, or by a 32-bit program on a 64-bit machine.
- Which program read a credentials file. An editor that reads `.env` during the call looks the same.
- macOS: neither mechanism exists there. The agent's own Read and WebFetch calls still show, since the hook says them.

## Order

1. Reads: the agent's own tools from the hook's input, then the marks during Bash calls.
2. Network, opt-in.
3. The same from the command line (`belay call -- COMMAND`), for Codex and others.

Not tried yet: arm64, zsh as the shell, Claude Code's Bash sandbox, subagents.
