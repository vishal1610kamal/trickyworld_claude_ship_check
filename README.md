# claude-ship-check: what to check before you type /ship

Claude Code's `/ship` command (Claude Code 2.1.330 and later, launched with Claude Ship on 23 November 2026)
commits your change, opens a GitHub pull request, reviews it, and then *watches* it for up to seven days: it
pushes fixes, merges the base branch in and answers review comments, with your own `gh` and `git` sign-ins.
`/steward` starts the same watch without the review. Anthropic's documentation says what that means on your
computer ([/ship and /steward](https://code.claude.com/docs/en/ship-command)):

- During a watch, Claude's fetches, merges, commits and pushes run as `git -c core.hooksPath=/dev/null ...`, so
  your git hooks, secret scanners included, don't run on them.
- Code from the base branch, other people's pushes to your branch and your own tests run on your machine, with
  your credentials.
- Claude follows `.claude/skills/steward/SKILL.md` from your checkout, and anyone who can merge to the
  repository can write that file.
- Auto-merge, or a message you type while Claude is idle, can lead to a merge.
- On GitLab, Bitbucket or Azure DevOps, Claude Code reads the host's web API with the sign-in that git keeps for
  it, without asking first.

A Claude Approvals policy (`.claude/approvals.yml`) can also let a pull request merge with nobody but its author
looking ([Approvals and your GitHub rules](https://code.claude.com/docs/en/approvals-github-rules#merges-without-human-review)).

`shipcheck` looks for those cases on your machine, in your checkout and in your GitHub settings before you start.
It only reads: local files, `git` and `gh` commands that change nothing, and `gh api` GET requests.

This is the code behind the TrickyWorld article
[Claude Ship: 5 Risks Before You Run /ship](https://www.trickyworld.in/artificial-intelligence-machine-learning/ai-agents/claude-ship-risks-before-you-run-ship/).

## Run it

Python 3.10 or newer, standard library only. The GitHub checks need the GitHub CLI, signed in.

```
git clone https://github.com/vishal1610kamal/trickyworld_claude_ship_check
cd trickyworld_claude_ship_check
python3 -m shipcheck preflight --repo ~/code/your-app            # this machine, the checkout, GitHub
python3 -m shipcheck preflight --repo ~/code/your-app --offline  # skip the GitHub reads
python3 -m shipcheck policy ~/code/your-app/.claude/approvals.yml
python3 -m shipcheck steward ~/code/your-app/.claude/skills/steward/SKILL.md
```

`--json` prints machine-readable findings and `-v` also lists the checks that passed. The exit code is 0 when
nothing blocks a watch and no risk was found, 1 when there is at least one BLOCK or RISK, and 2 for bad
arguments.

Levels: **BLOCK** means /ship or a watch won't start (or Approvals is likely to refuse the file), **RISK** a way
for code to merge unreviewed, for a secret to go up unchecked or for someone else's code to run, **WARN** worth
fixing, **INFO** worth knowing.

## What it checks

| Where | Check |
|---|---|
| This machine | Native Windows (no watch starts; use WSL). Claude Code 2.1.330+ (2.1.331+ advised), gh 2.63+, git 2.38+. gh signed in, and token scopes such as `workflow` or `admin:org`. Variables that hide /ship by turning off feature-flag fetching: `DISABLE_TELEMETRY` (any value, even 0), `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` (any value), `DO_NOT_TRACK=1`, `CLAUDE_CODE_DISABLE_FEATURE_FLAGS=1`, `DISABLE_GROWTHBOOK=1`, and `CLAUDE_CODE_DISABLE_SHIP`. Empty, relative or in-checkout `PATH` entries. |
| Claude Code settings (managed, user, project, local) | `bypassPermissions` as the default mode. Deny rules that forbid `git push`, `git commit` or `gh` (no watch). Ask rules on `Bash(git push *)`, which don't match the watch's `git -c core.hooksPath=/dev/null push` form, versus `Bash(git *)`, which does. A project `PreToolUse` or `PermissionRequest` hook on shell commands (no watch). `skillOverrides` and `disableBundledSkills`. `sandbox.network.deniedDomains`. |
| This checkout | Git hooks the watch skips (`core.hooksPath`, `.git/hooks`, pre-commit, Husky, Lefthook, Overcommit) and whether a secret scanner is among them. The push remote: github.com, GitHub Enterprise, or https on gitlab.com, bitbucket.org or dev.azure.com (git sign-in sent to the host's API). Uncommitted files with secret-looking names (what /ship itself checks) and well-known token formats inside uncommitted changes (what it doesn't; values are never printed in full). Detached HEAD, rebase in progress, default branch. |
| Steward file | Lines that tell Claude to merge or turn on auto-merge, approve, pipe a download into a shell, skip hooks, force-push, install something or run a script. Lines under a "Never" heading, or that forbid the action, don't count. |
| GitHub (`gh api`, GET only) | Auto-merge on the pull request. Someone else's pull request, or PR Steward's label (no watch). Branch rules on the base branch: required approving reviews, stale-approval settings. The default branch's `.claude/approvals.yml` (the copy Approvals applies), linted. Whether **Claude Approvals** is a required check, and from the Claude app (ID 1236702) rather than any source. Claude's approval as GitHub's one required approval. Who can push to your branch. A steward file on the default branch that differs from your checkout's. |
| `.claude/approvals.yml` | The author alone meeting a verdict (`seats: 1`, or Claude's approval filling the rest). `seats: 0`, and verdicts meant for bots. `claude: approves` with no `claude/code_review` answer on the way to it. Claude's approval filling a seat. A listed person meeting a set on their own change. `ANY pr/authors` in a lighter override. Lighter verdicts that read a classifier, which the pull request's text can steer. `reuse` that lets earlier authors count. `findings` lists that let authors close their own findings. Rules that stop automatic Code Reviews. Files no rule covers. Who must approve a change to the policy file itself. Observe mode. Keys and values Approvals refuses. |

Every finding links the Anthropic documentation page it comes from.

## Example

A throwaway repository set up to show the findings, checked on this Ubuntu 22.04 machine with its own gh 2.4.0
and git 2.34.1 (full output in [`results/preflight-demo.txt`](results/preflight-demo.txt)):

```
== This machine
BLOCK gh 2.4.0 is too old for a watch
WARN  git 2.34.1 is older than 2.38

== This checkout
RISK  Your secret scanner won't see a watch's commits (gitleaks) [~/demo]
RISK  1 token-like value(s) in uncommitted changes [~/demo]
RISK  The steward file tells Claude to merge or to turn on auto-merge [.claude/skills/steward/SKILL.md]
RISK  The author alone can meet this verdict [rule 1 (Everything: one person, and Claude approves.)]
RISK  Claude can approve with no review [rule 1 (Everything: one person, and Claude approves.)]
RISK  Nobody has to approve pull requests that bots open [rule 2 (Dependency bumps by bots need nobody.)]
WARN  This policy stops automatic Code Reviews [.claude/approvals.yml]
WARN  A change to this policy file can need only its author [.claude/approvals.yml]
```

### Your Linux packages are probably too old

A watch needs gh 2.63 or later. gh 2.63.0 came out on 27 November 2024 (2.106.0 is current), but no Ubuntu LTS
or Debian release ships it (packages.ubuntu.com and packages.debian.org, 30 November 2026):

| Release | gh | git | A watch starts? |
|---|---|---|---|
| Ubuntu 26.04 LTS (what `wsl --install` installs as "Ubuntu") | 2.46.0 | 2.53.0 | No: gh too old |
| Ubuntu 24.04 LTS | 2.45.0 | 2.43.0 | No: gh too old |
| Ubuntu 22.04 LTS | 2.4.0 | 2.34.1 | No: gh and git too old |
| Debian 13 | 2.46.0 | 2.47.3 | No: gh too old |
| Debian 12 | 2.23.0 | 2.39.5 | No: gh too old |

Install gh from GitHub's own package repository ([cli.github.com](https://cli.github.com/)), and inside WSL,
check `gh --version` there: a gh on the Windows side doesn't count.

## Public survey, 30 November 2026

`python3 -m shipcheck survey` asks GitHub's code search for public `.claude/approvals.yml` and
`.claude/skills/steward/SKILL.md` files, downloads them and runs the same checks, and reads each policy
repository's branch rules. The counts are in [`results/survey-2026-11-30.json`](results/survey-2026-11-30.json)
(no repository names; `--names` adds them to your own copy). Code search covers the default branches of indexed
repositories only, so this is a sample, not a census.

- On 30 November 2026 (06:16 UTC), code search returned 44 files named `approvals.yml` or `approvals.yaml` under a
  `.claude` folder: 30 policies at a repository's root, 9 in subdirectories, 4 at other paths (not policies) and 1
  in another tool's format at the root.
- Of the 30 root policies, **16 only observe** and 14 enforce. Of the 14 that enforce, **6** are a required check
  on the default branch, all from the Claude app, and **8 aren't required**, so on GitHub they decide nothing.
- **24 of 30** let the author alone meet at least one verdict, mostly through Anthropic's starter override (Code
  Review passes, `seats: 1`). **12** have a verdict that asks nobody: 6 for pull requests that Renovate or
  Dependabot open, the others for docs, tests, version bumps or wider sets of changes. **7** let the author alone change the policy file. **2** let Claude approve with no review behind it,
  **2** leave files no rule covers, **3** stop automatic Code Reviews on some files, and **6** let a listed person
  meet a set on their own change.
- **221** public repositories have `.claude/skills/steward/SKILL.md` at the top. **137** tell Claude to run
  commands or scripts from the repository, **38** include an install or download command, and the checker flags
  **13** for merge instructions. Read by hand, **12** of those tell Claude to merge a green pull request or turn on
  auto-merge; one describes a CI job.

## Limits

- It is a lint, not a validator: the Claude Approvals check on a pull request that changes the policy file is the
  authority on what Approvals accepts. It reads version 1 policies only.
- The steward scan reads lines, not intent. A line can describe automation rather than instruct Claude: in the
  survey, the checker flagged 13 files for merge instructions and, read by hand, 12 of them
  tell Claude to merge or turn on auto-merge.
- Classic branch protection's review settings need admin access to read; without it the tool says it couldn't
  read them. Rulesets and required checks are readable with read access.
- A machine user, a user account that a script or agent drives, counts as a person in Approvals. The tool can't
  tell one from a person.
- It hasn't been run against a live watch: this machine's gh 2.4.0 is too old to start one.

## Tests

```
python3 -m unittest discover -s tests -t .
```

95 tests pass on Python 3.10.12, 3.11.14, 3.12.12 and 3.13.11. The YAML reader is compared with PyYAML when it is
installed; set `SHIPCHECK_CORPUS=<folder>` to compare it on more files (it matched PyYAML on all 44 public policy
files the survey downloaded). Test tokens are built at run time, so no key-shaped string sits in the source.

## Sources

- Anthropic: [Introducing Claude Ship](https://claude.com/resources/articles/introducing-claude-ship) (23 Nov 2026)
- Claude Code docs: [/ship and /steward](https://code.claude.com/docs/en/ship-command),
  [troubleshooting](https://code.claude.com/docs/en/ship-command-troubleshooting),
  [Claude Approvals](https://code.claude.com/docs/en/approvals),
  [setup](https://code.claude.com/docs/en/approvals-setup),
  [GitHub rules](https://code.claude.com/docs/en/approvals-github-rules),
  [policy reference](https://code.claude.com/docs/en/approvals-policy),
  [PR Steward on a pull request](https://code.claude.com/docs/en/pr-steward-pull-requests),
  [PR Steward access](https://code.claude.com/docs/en/pr-steward-security),
  [environment variables](https://code.claude.com/docs/en/env-vars)
- GitHub REST API: pull requests, branches, rules for a branch, code search

## License

MIT
