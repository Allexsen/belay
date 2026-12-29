# Setups

belay records the same everywhere. What differs is who reads it.

## Your own machine

The two commands in the [README](../README.md), and nothing to set. A call is silent unless something in it needs you,
the turn ends with one line, `/belay:undo` takes the turn back.

## A team

Commit one file, `.belay-donttouch`, at the project's top. Whatever it lists is said in red, whoever's agent changes it:

```
migrations
package-lock.json
**/*.lock
terraform
```

```
belay: 🔴 don't-touch path changed: migrations/001.sql, yarn.lock
```

Git hooks, agent rules, CI, package sources and credentials are on belay's own list already. Each person installs the
plugin, in Claude Code or Codex; the file works for all of them.
[How a pattern is written](../claude-plugin/README.md#what-is-flagged).

## Runs nobody watches

In [Inspect](https://inspect.aisi.org.uk/): [pybelay](../python/README.md), two additions to a Task.

In any other harness, one command before the agent and one after it:

```sh
belay check --scope DIR
belay diff --scope DIR --since 1 --json > changes.ndjson
```

`changes.ndjson` has a line for each path that differs ([its format](spec/diff-v1.md)). To fail a run that touched
the tests, `belay verify` ([how](cli.md#verify-what-the-changes-mean)). A file changed and put back in between is the same
at the end, and so not there: that takes a record of each call. The plugin makes one with `claude -p` too, and
`belay watch receipt --scope DIR` prints it afterwards.

## A Linux server

```sh
sudo belay watch start --system
sudo belay watch receipt --system
```

One before the work, one after it. The receipt names what matters first: sudo rules, SSH keys, users, services, cron
jobs, packages.

```
sudo
  sudo rule added in etc/sudoers.d/deploy: deploy ALL=(ALL) NOPASSWD: ALL
cron
  cron job added in etc/cron.d/x: * * * * * root true (in no package)
```

The first command reads the machine's files once and that takes long: 23 minutes on a GitHub Actions runner, whose image is
full of tools. The receipt then took 41 seconds. Experimental ([what it covers](cli.md#watch---system)).
