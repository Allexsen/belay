# belay in Codex (CX)

Approved by the author, 2026-12-27. Codex runs plugins and hooks of Claude Code's form, so
[watch-v1.md](watch-v1.md) and [undo.md](undo.md) hold in it as they do in Claude Code, but for these rows; none of theirs
changes. Everything said of Codex here was run on codex-cli 0.180.0, 2026-12-27, in a terminal on Linux with a throwaway
`CODEX_HOME`, hooks that log their input, and a scripted model on localhost in the place of OpenAI's.

| id | rule |
|---|---|
| CX-1 | **`belay hook codex EVENT`**, EVENT `start`, `prompt`, `pre`, `post`, `subagent-start`, `subagent-stop`, `stop` or `end`, for Codex's `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `SubagentStart`, `SubagentStop`, `Stop` and `SessionEnd`. Its input has Claude Code's field names; a shell command is the tool `Bash`, an edit `apply_patch`; a reply's `systemMessage` is shown as `Hook · belay: ...`. The project is `workspace_cwd` when the input has it, else `cwd`: a patch made in another directory has that one as its `cwd`. A `PreToolUse` with `review_only` true runs nothing and is nothing. Exit 0 always, and any other EVENT does nothing. |
| CX-2 | **The turn is `turn_id`**, where Claude Code has `prompt_id`. A message sent while a turn runs is given to it between two of its calls, with that turn's own id. |
| CX-3 | **A subagent works for the turn that gave it its task.** Its events have the session's id, its own `agent_id`, and a `turn_id` that is its own too. They are recorded in the turn of the user's last message when its `SubagentStart` came, or its latest `UserPromptSubmit`, which Codex fires for the task one agent gives another. Those two events take no step, begin no turn, close no call and say nothing. When no such message is known, the turn is the agent's own. |
| CX-4 | **`$belay:undo` and `$belay:receipt`.** Codex takes no `/` command from a plugin, but completes the skills it brings after `$`. A message of the user's that begins with one of the two, alone or followed by a space, plain or as Codex's link (`[$belay:undo](path)`), is answered by the hook with `{"decision":"block","reason":...}` and no other member, since Codex refuses a reply with one it does not know: the reason is shown and the model gets nothing. What follows `$belay:undo` is what follows `/belay:undo` (UN-1). |
| CX-5 | **Not in the middle of a turn.** `$belay:undo` whose `turn_id` is that of the user's last message is not done: `belay undid nothing: this turn is still running. Press Esc to stop it, or ask again when it is over.` `$belay:receipt` is answered. |
| CX-6 | **An agent that is closed.** The `PostToolUse` of `close_agent` or `interrupt_agent`, with or without the name of their group before it, closes the calls of the agent its `tool_input.target` is the id of: a closed agent's command fires nothing more. An agent addressed by a name (`multi_agent_v2`, off by default) is not known by it: its call stays open until the session ends (TM-4). |
| CX-7 | **What outlives its call.** Codex returns from a command that takes over 10 s and leaves it running, and so does Esc; neither fires `PostToolUse` then. The call is open until its `PostToolUse`, the turn's `Stop` or the user's next message, and what the command writes after that is nobody's (LN-2, UN-3). |
| CX-8 | **The words.** `$belay:receipt` and `$belay:undo` where a line has `/belay:receipt` and `/belay:undo`; `Codex` where TL-14b has `Claude Code`. Connections (watch-access) are not recorded in Codex and nothing is said of them. |
| CX-9 | **The plugin.** `codex plugin marketplace add Allexsen/belay`, `codex plugin add belay@belay`; Codex asks before it runs a plugin's hooks. `.codex-plugin/plugin.json` comes before `.claude-plugin/plugin.json` there, and names the hooks (`hooks/codex.json`: these events and no others, `SessionEnd` with the 3 s Codex allows) and the two skills, which the model is not offered. Claude Code reads neither. |

Assurance: standard; CX-3 and CX-5 as undo.md's.
