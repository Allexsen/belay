# Pin: a key that lands in a file, or in git

**What this is.** When a step of a directory's watch says that one of the user's keys is in a file that is no place for it, and
when a commit takes one into git.
Approved under the author's delegation of 2026-12-29 ("you are in charge"), 2026-12-30, for him to look over.

**Why.** Commits co-authored by Claude Code leak a secret twice as often as the rest (GitGuardian, 2026), and Claude Code
itself keeps an approved command, a key in it included, in `.claude/settings.local.json`. A scanner guesses what a key
looks like; belay has the user's own to compare with (watch-access AC-8a), and sees the file when it changes.

**Its claim.** What it says is so: the text is in the file, and is the value of that name, or has that shape. That it says
nothing proves nothing.

| id | rule |
|---|---|
| KF-1 | **Asked when.** In a step a call may have had a part in (watch-show SH-2), of each regular file it leaves *added* or *modified* with another content, of which belay has a copy after the step, of 1 to 1,048,576 bytes and with no zero byte in the first 8,000. Of a template (`.env.example` and the like, BR-82's exceptions) belay keeps no copy (V5-A7): the file itself is read, while its size and time are what the after checkpoint has. |
| KF-2 | **Not of a place for keys, nor of one that goes nowhere:** a credentials file (a credentials row of watch-v1 applies, or would but for BR-L2; a template, `.env.example`, is none, so it is asked); one below a directory that SH-4 names (a dependency's, a build's, `.git`); one that git itself wrote in the step (SH-6); one that git ignores by a `.gitignore` in its repository, as `git check-ignore -v` says after the step. What only this machine ignores (`core.excludesFile`, `.git/info/exclude`) is asked: another clone would commit it. |
| KF-3 | **A key by its value.** The values are AC-8a's as they are written in their files, not their base64, hex or URL form, of the home directory's credentials files (AC-2) and of the project's that are the user's (SH-2a) and not for a test's sake (KF-12): one that a call of the session made has no key of theirs. They are read at the step; of one of the project's that the step removed or changed, those of its content before as well, after those of now, when that can be read: belay has a copy of it, because another file had the same content, or a template has it after the step (`mv .env env.backup`, `mv .env .env.sample`). Of a line with a name, only when the name says so. Its words, parted at each byte that is no ASCII letter or digit and between a small letter or digit and a capital, the digits at their end left out (one of digits alone is no word), compared without case, have one of `KEY`, `KEYS`, `APIKEY`, `TOKEN`, `TOKENS`, `SECRET`, `SECRETS`, `PASSWORD`, `PASSWD`, `PASS`, `PWD`, `CREDENTIAL`, `CREDENTIALS`, `PRIVATE`, `SALT`, `AUTH`, none of `PUBLIC`, `PUBLISHABLE`, `ANON`, `VITE`, `REACT`, `EXPO`, and do not end in `NAME`, `PATH`, `FILE`, `DIR`, `PREFIX`, `HOST`, `PORT`, `USER`, `TYPE`, `ALG` or `ALGORITHM`. The password of a URL, those of `.netrc` and `.git-credentials`, and the line of a private key need no name. So `AWS_REGION=ap-southeast-2` and `OPENAI_MODEL=gpt-4o-mini-2024-07-18` are none. |
| KF-4 | **A key by its shape:** the table below. Not Google's `AIza` (a web page's Firebase key is public), not a JWT, not the block of a private key (tests are full of them), but on one line, as JSON and `.env` files have it: that one is asked of no file for a test's sake (KF-12). |
| KF-5 | **In both a whole word, and no dummy.** The byte before the text and the one after it are no ASCII letter, digit or `_`; before it an `n`, `r` or `t` after a backslash is none either: a line's end written out, as in JSON. A dummy has fewer than 8 different characters (a shape's prefix not counted), or `EXAMPLE` in it, in any case, or eight in a row that go up by one, `12345678` or `abcdefgh`. |
| KF-6 | **New there.** This file had not the text before the step, by belay's copy of it, of at most 1,048,576 bytes, text or not; where it was there, not empty, and has no such copy, nothing is said; but of a template, which has none, that is left to git. Nor had another file that the step removed or left with another content, by a copy of the same kind, one that had it when the user last spoke too: then it was moved. What a call put into a file since is said of the next one as well. A credentials file is no such other, a key is at home there; nor is a template, of which belay has no copy. Nor has any file of the commit `HEAD` was at before the step in the file's repository (`git grep`; of a repository whose top is above the directory watched, the commit it is at now): it is out already. Any bytes count here, not only a whole word. Where git gives no answer, or there is no repository, it is taken not to have it. |
| KF-7 | **The item:** `PATH has NAME from FILE (key in a file)`, FILE as AC-3 shows it, or `PATH has a SHAPE (key in a file)`; one for each file and name or shape. Of more than two names of one FILE in a file (a `.env` copied): one item, `PATH has N keys from FILE (key in a file)`. A text that is both is said by its value, and so is a shape with a value in it or within one; one that is several names' values, by the first in AC-8a's order. FK-0d, always flagged, beside what else the path is flagged for. In SH-10's words: `NAME from FILE written into PATH`, `N keys from FILE written into PATH`, `SHAPE written into PATH`, each its own group; a private key goes without its `a` there (`private key from ~/.ssh/id_rsa written into PATH`); no way back is offered for it. |
| KF-8 | **At a turn's end** (SH-12) each item is said once, and stays while the file as the turn's last step left it still has the text: the value of that name in that file, one of FILE's when it was N, or one of that shape. Where FILE has no value of that name any more, or none at all when it was N, it stays while the file it was written into is there: nobody can ask. |
| KF-9 | **The text itself goes nowhere:** not into the record, a line, a message, a file, or a program's arguments. `git grep` gets it by a pipe. |
| KF-10 | **At most** 2,000 files and 64 MiB of a step are looked into, by path, and as much of its commits, the last 100 of a log; and of the files with a key in them (KF-3 to KF-5) the first 50, and the first 50 of its commits'. Of the rest nothing is said. |
| KF-11 | **A key that a commit takes into git.** In a step a call may have had a part in: each commit that `logs/HEAD` gained in the step by an entry whose operation is `commit`, `commit (initial)` or `commit (amend)`, in the repository above the directory watched or at it, and in each whose `.git`, a directory, is below it; those of a worktree's own log below such a `.git` (`.git/worktrees/NAME/logs/HEAD`) are its repository's too. Of a log that lies outside the directory, the entries whose time is the second of the before checkpoint, or later, are the step's. Not a merge, a pull, a rebase or a cherry-pick: they bring what was a commit's already. Of each regular file that the commit has with another content than its parent (with none, every file; a merge commit: none), and that is not below a directory SH-4 names, by its path from the repository's top, the content that git has is asked, with KF-1's sizes and zero byte. **Only while git has it still,** after the step: something points to it, or to another commit made since its parent that brings the same content (`git log --root --all --not PARENT --find-object=CONTENT` names one): an amended message or a rebase makes another commit of it, and the key is in the history as before. |
| KF-12 | **Which keys.** KF-3's and KF-4's, with KF-5. **Of a credentials file, which is a place for keys but not in git, each key it has itself,** whoever made it: a value whose name says so (KF-3), and the block of a private key, named `private key` when the line it begins in has no name (AC-8a). That last sentence is not asked of a file for a test's sake: a test file (the policy's sense, policy-v1), one below a directory `testdata` or `fixtures`, or one named `.env.test`, `.env.testing`, `.env.ci`, alone or with `.` and more after it. None that a file of its parent had (`git grep`): it is out already. |
| KF-13 | **The item:** `PATH has NAME (key in commit COMMIT)` of a credentials file's own key, `PATH has NAME from FILE (key in commit COMMIT)`, `PATH has a SHAPE (key in commit COMMIT)`; COMMIT the first 12 of its name, PATH from the directory watched, with `../` when it is above it. More than two names are one item as in KF-7, `N keys` or `N keys from FILE`. FK-0d. When a remote-tracking branch has it after the step (KF-11's question, with `--remotes` for `--all`) it ends `(key in commit COMMIT, pushed)`; that none has is no word that it was not pushed. In SH-10's words `NAME committed in PATH`, `NAME from FILE committed in PATH`, `SHAPE committed in PATH`, or `committed and pushed in`. SH-9's and SH-12's lines leave out KF-7's item, and one of an earlier commit, with the same words before its `(`, and name a commit's groups before KF-7's. |
| KF-14 | **At a turn's end** it stays while git has it still, by KF-11's question, and is `pushed` by KF-13's asked then. |

| Shape | What it is |
|---|---|
| Anthropic key | `sk-ant-`, small letters, digits, `-`, then 80 or more of letters, digits, `_`, `-` |
| OpenAI key | `sk-proj-`, `sk-svcacct-` or `sk-admin-` and 40 or more of letters, digits, `_`, `-`; or `sk-`, 20 letters and digits, `T3BlbkFJ`, 20 more |
| GitHub token | `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` and 36 or more letters and digits; `github_pat_` and 82 of letters, digits, `_` |
| GitLab token | `glpat-` and 20 or more of letters, digits, `_`, `-` |
| AWS key | `AKIA` or `ASIA` and 16 of `A` to `Z`, `2` to `7` |
| Stripe live key | `sk_live_` or `rk_live_` and 20 or more letters and digits |
| Slack token | `xoxa-`, `xoxb-`, `xoxe-`, `xoxp-`, `xoxr-` or `xoxs-`, 10 to 13 digits, `-`, 20 or more of letters, digits, `-` |
| Slack webhook | `hooks.slack.com/services/T`, letters and digits, `/B`, letters and digits, `/`, 20 or more letters and digits |
| Discord webhook | `discord.com/api/webhooks/` or `discordapp.com/api/webhooks/`, 17 to 20 digits, `/`, 60 or more of letters, digits, `_`, `-` |
| npm token | `npm_` and 36 letters and digits |
| PyPI token | `pypi-AgEIcHlwaS5vcmc` and 50 or more of letters, digits, `_`, `-` |
| Hugging Face token | `hf_` and 34 letters |
| SendGrid key | `SG.`, 22 of letters, digits, `_`, `-`, `.`, 43 of the same |
| Docker token | `dckr_pat_` or `dckr_oat_` and 27 or more of letters, digits, `_`, `-` |
| DigitalOcean token | `dop_v1_`, `doo_v1_` or `dor_v1_` and 64 of `a` to `f`, digits |
| Shopify token | `shpat_`, `shpca_`, `shppa_` or `shpss_` and 32 of `a` to `f`, `A` to `F`, digits |
| private key | `-----BEGIN PRIVATE KEY-----`, or with `RSA `, `EC ` or `OPENSSH ` before `PRIVATE`, then `\n` written out as a backslash and an `n`, then 40 or more of letters, digits, `+`, `/`, `=` and the backslash: a Google service account's JSON file, a GitHub App's key in a `.env` |

The formats are gitleaks' (its `config/gitleaks.toml` of 2026-12-30), those with a prefix nothing else has. **Measured:** in
about 70,000 commits of 24 public repositories none of these appeared but as a dummy (37, by its characters or `EXAMPLE`); the
private key on one line, looked for in 26, once, in a test.

Examples:

```
belay: 🔴 STRIPE_SECRET_KEY from .env written into src/pay.js
belay: 🔴 GitHub token written into .claude/settings.local.json · agent permissions changed: .claude/settings.local.json
belay: 🔴 4 keys committed in .env
belay: 🔴 4 keys committed and pushed in .env
```

**Measured, for KF-11 to KF-14:** of 91,000 commits in 27 public repositories 7 put a credentials file with a key into git: test
certificates and settings of tests, which KF-12 leaves out, but for two: a `.env.development` meant for everybody, and a
template that is called `.env.example.complete`.

Assurance: standard, as watch-show's.
