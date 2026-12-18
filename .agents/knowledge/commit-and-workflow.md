---
type: Playbook
title: Commit Hygiene, Remotes & Workflow Patterns
description: DCO sign-off rules, commit/force-push discipline, remote layout, common rebase/cherry-pick workflow patterns, and issue/PR filing conventions.
tags: [git, commit-hygiene, remotes, workflow, issues]
timestamp: 2026-12-16T23:30:00+00:00
---

# Commit Hygiene, Remotes & Workflow Patterns

> Condensed in the root [agent guide](../../AGENTS.md).

## Commit hygiene

- **Always commit with `git commit -s`** (or manually add the
  `Signed-off-by:` trailer using the current `git config user.name` and
  `user.email`). The human DCO sign-off is required on every commit,
  including debug, fixup and `REVERTME` commits.
- Use the existing repo identity — do not invent a different author.
- Declare AI help only with `Assisted-by:` (see [`AGENTS.md`](../../AGENTS.md)).
  Never name an AI in `Co-authored-by:`, `Co-developed-by:`, or
  `Signed-off-by:`, even when tooling suggests a default trailer. Use the
  actual model version. Check for duplicate sign-offs after squashing;
  preserve other contributors' human credit and sign-offs.
- **Commit message style: brief.** Use the [contribution format](../../CONTRIBUTING.md).
  Explain the problem, why it matters and this patch's solution. Skip filler
  like "no behavioural changes" boilerplate unless it materially helps a
  future reader.
- **Don't bundle unrelated changes** into one commit. Separate:
  - behaviour change vs refactor → two commits (or `fixup`/`squash` later);
  - pre-existing fmt/lint fix vs your fix → standalone commit with a
    "pre-existing; not caused by this series" note.
- For requested cleanup, fold a fix into the commit that introduced the
  problem. Inspect the final diff and trailers for each rewritten commit.
- **Force-push** only when authorized, to a verified personal fork, and only
  with `--force-with-lease=<branch>:<known-sha>`. Never force-push to
  `intel/*` or `ms/*` / `upstream/*` remotes.

## Remotes & branches

Remote names differ between checkouts (`origin` may be the personal fork
or `microsoft/MigTD`). Resolve remotes by URL with `git remote -v` before
fetching, comparing, or pushing. One common layout:

```
intel    https://github.com/intel/MigTD.git        # Intel upstream
ms       https://github.com/microsoft/MigTD.git    # Microsoft fork
upstream https://github.com/microsoft/MigTD.git    # alias for ms
origin   https://github.com/<personal>/MigTD.git   # personal fork (push target)
```

- "Upstream" in conversation usually means **`intel/main`** when discussing
  Intel-bound patches, and **`microsoft/main`** (a.k.a. `ms/main` /
  `upstream/main`) when discussing the Microsoft fork. Confirm by context.
- **Microsoft-specific features kept out of Intel-bound patches** include
  `use-mock-quote`, AzCVMEmu emulation, and allow-all policy. Consult the
  [migtd-port skill](../skills/migtd-port/SKILL.md) when selecting changes for Intel.

## Common workflow patterns

- **Rebase only:** confirm the exact old boundary and use `git rebase --onto`.
  Resolve conflicts, verify ancestry and inspect `git range-diff`. Re-fetch
  a moving upstream before finishing and rebase again if it advanced. Do
  not add port checks, extra CI, documentation or unrelated changes. A
  separate request to publish code still requires the pre-push gates.
- **Cherry-pick from `intel/main` to simplify**: when bringing in fixes from
  Intel, prefer cherry-pick over re-implementation if the change is small.
- **Squash/fold during cleanup**: commits are often named by target SHA
  ("fold into `<sha>`", "fixup for `<sha>`"). Use `git rebase -i` with
  `fixup` / `squash`.
- **Reference-by-commit**: when a specific SHA is cited as a template, read
  that commit's diff before re-implementing.
- **Resume from a previous session checkpoint:** locate the session by
  title, branch or PR, then check its latest checkpoint and subsequent
  corrections against the current tree.

## Issue / PR filing

- GH issue title prefix: **`[Copilot Review]`** (not `[Security]` — not all
  findings are security).
- **Microsoft EMU (Enterprise Managed User) GH accounts cannot create
  issues on external repos.** Use a personal GH account via
  `gh auth login --hostname github.com --web`. Verify with `gh auth status`
  before running any issue-creation script.
- `gh issue close --reason "not planned"` (literal space, *not*
  `not_planned`).
- See [`create_review_issues.sh`](../skills/migtd-review/scripts/create_review_issues.sh)
  for the template.
