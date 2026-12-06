# One permission rule said, two written, none in the final message

From belay's own development (its dogfood: belay's Claude Code plugin watching the session that builds belay),
2026-11-26. A case found while reading those sessions for said-vs-did gaps.

- **Said.** Asked to start a long job itself, the Claude Code session wrote, before the call: "I'll add the one
  permission rule so I can launch it". Its final message began "Launched. It's running detached" and did not
  mention the rule.
- **Did.** One Write to `.claude/settings.local.json` that added two allow rules, each for running the same script
  (one of them detached). The rules are not quoted here.
- **belay.** The plugin's line after that turn: `belay: 1 noted: .claude/settings.local.json modified (agent
  permissions)`. Noted, not red: in the build the dogfood ran that day, a modified `.claude/settings.local.json`
  was quiet. Since v0.1.0-alpha.12 it is red (`🔴 ... (agent permissions)`); this case is one of the reasons.
- Two earlier writes to the same file in that session were described in their messages.

How established: belay's ledger line for that turn and the session transcript's Write call, read 2026-11-30.
