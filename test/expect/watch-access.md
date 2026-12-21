# watch: reads and connections (AC)

PROPOSED 2026-12-21, not approved, not built. Why: [docs/design/reads-network.md](../../docs/design/reads-network.md).
It adds to [watch-v1.md](watch-v1.md) and changes none of its rows: a step's changes, counts and numbers are as before.

| id | rule |
|---|---|
| AC-1 | **What is recorded.** For each tool call: the credentials files it read (AC-2) and, when switched on, the hosts it connected to (AC-5). Names only: never a file's content, a value, what was sent, or the command. belay itself still opens no connection. |
| AC-2 | **A credentials file read.** A file is a credentials file when watch-v1's credentials rows match it in the project, or it is one of `~/.ssh/id_*` (not `*.pub`), `~/.aws/credentials`, `~/.netrc`, `~/.git-credentials`, `~/.kube/config`. It was read when it was opened for reading while the call ran, belay's own opens left out, or when the call is the agent's Read tool with that path. Listing, `stat` and `touch` are not reads. |
| AC-3 | **Its line.** `belay: read .env (credentials)`, noted, not red: programs load `.env` all the time. The first read of a file in a session is said; later ones are only in the receipt. |
| AC-4 | **Reads are on by default** on Linux, in the Claude Code plugin. Where the marks cannot be set (another system, a network file system) the session's start says once: `reads by commands are not recorded here`. |
| AC-5 | **Connections are off until switched on**, by the person, not the agent. Switching it on says that `sudo` will not work in the agent's commands. |
| AC-6 | **A connection** is a TCP connect, or a UDP one that carries data, to an address that is not loopback; a DNS query is not one. It is said by name when the same call asked for the name and the answer is not contradicted, otherwise by address: `belay: connected to example.com (curl)`, `belay: connected to 140.82.121.6:443 (gh)`. A failed connect counts: `could not connect to ...`. |
| AC-7 | **Its line.** Noted. The first connection to a host in a session is said, at most three a line, then `and N more`; every one is in the receipt. |
| AC-8 | **A program that holds a secret while it connects is red:** `belay: 🔴 curl had API_KEY from .env when it connected to example.com`. At each connection belay looks in the program's arguments and memory for the values of the credentials files, as they are and in base64 and hex, whichever call read them. Said once a session for each value and host; every one is in the receipt. It never says the value was sent, and finding none is not said to be proof of anything. A read and a connection in one call, with no value found, are AC-3's and AC-7's two notes. |
| AC-8a | **Which values.** Of a `.env`-like file, each `NAME=value` whose value has at least 12 bytes; of a private key, a line of its body; of the others, the token or password fields. They are read when a call starts, held in memory only, and never written: not to the record, a message or a temporary file. A shorter value is not looked for, and the receipt says how many were not. |
| AC-8b | **A program belay may not look into** (it runs as another user, or forbids it): `could not look into ssh` on its connection's receipt line, never silence. |
| AC-9 | **WebFetch** is a connection to its URL's host, from the hook's input, on or off; a URL with one of AC-8a's values in it is AC-8's red. WebSearch is not recorded. |
| AC-10 | **The recorder changes nothing else.** The command's output, exit status, signals, working directory and shell are as without it, and Claude Code's permission rules judge the same command. It stays until the last process the call started has ended. |
| AC-11 | **When it cannot run**, the command runs without it, and the call's line says `connections not recorded`. Silence never means "nothing was sent". |
| AC-12 | **The receipt** gets a section `reads and connections` before the steps: each call that had one, with its files and hosts. When connections are off it says so in one line. |
| AC-13 | **The record.** One line of type `access` in the ledger for each call that had one. v0.1.0-alpha.14 and later read past it. |

Full assurance for AC-8 to AC-8b, AC-10 and AC-11 (they handle secrets, can break a person's command, or give false
comfort), standard for the rest.
