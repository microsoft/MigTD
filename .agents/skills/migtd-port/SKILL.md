---
name: migtd-port
description: Compare Microsoft MigTD integration changes with an Intel-based target, identify missing or partial patches, and selectively forward-port them. Use for integration-to-integration2 ports and upstream candidate assessment. Not for a plain rebase or a parent repository gitlink update.
---

# MigTD Port (integration → intel/main)

## 1. Choose the requested operation

- **Rebase only:** replay the requested range and resolve necessary conflicts.
  Verify ancestry and `git range-diff`. For a moving upstream fetch it again
  before finishing and rebase again if it advanced. Respect pinned SHAs.
  Stop there: no selective picks, extra CI, formatting, docs or unrelated fixes.
- **Assessment:** compare and report the dispositions below. Do not touch
  the worktree, prepare dependencies or start tests.
- **Selective port:** carry just the requested missing behavior onto the
  target. Read the [review playbook](../migtd-review/SKILL.md) before
  resolving behavioral conflicts. Use the verification ladder below.

## 2. Pin and compare both tips

Resolve remotes by URL: `origin` can be a personal fork or `microsoft/MigTD`.
Fetch the requested remote refs, record both SHAs, and confirm the target
base (often `intel/MigTD`'s `main`). Preserve local-only source commits.
Run from the MigTD worktree root:

```bash
.agents/skills/migtd-port/scripts/find-port-candidates.sh \
    --source <source-sha> --target <target-sha>
```

The default base is the merge base. `--base <sha>` sets an **exclusive**
source boundary. The table covers source-only non-merge commits; inspect
`git log --merges <base>..<source>` separately for merge resolutions.

- `PID -` means an equivalent patch occurred in target history. A later
  commit can undo it. `SIM` compares subjects; the displayed target SHA
  is a **subject** match, not necessarily the matching patch.
- Neither signal decides a pick or skip. An unmatched patch may already
  be present after a squash. Read `git show <sha>`, later edits and reverts
  on both branches, and the actual code and tests at both tips.
- Record source SHA, target evidence, dependencies, disposition and reason.
  Skip equivalent or superseded behavior, adapt partial changes and pick
  missing ones. Keep target-only improvements, CI pins, newer dependencies
  and `sh_script/fuzzing.sh`. Do not discard a mixed commit wholesale.

## 3. Track decisions

For a long port, create a fresh session-local SQLite table for the compared
pair. Use `--sql` for seed statements instead of the display table. Every
row starts at `review`. Never overwrite earlier decisions on resume.

```sql
CREATE TABLE picks (
  seq INTEGER PRIMARY KEY, hash TEXT UNIQUE NOT NULL, subject TEXT,
  status TEXT NOT NULL, note TEXT, pick_order INTEGER
);
SELECT seq, hash, subject, note FROM picks WHERE status='review' ORDER BY seq;
```

Set `status` to `pick`, `adapt` or `skip` **after** comparison. Record
evidence in `note`; mark a carried change `done` with its resulting SHA
and pick order after checking it. Reconcile the ledger with HEAD on resume.

## 4. Apply and verify a selective port

Use a clean isolated target worktree, keep a local backup ref and apply
reviewed changes in dependency order. Follow [AGENTS.md](../../../AGENTS.md)
for setup after checkout or dependency changes and for documentation-only
changes. Run EMU **serially**: scenarios share port 8001, logs and binaries.

1. **Each code pick:** `.agents/skills/migtd-port/scripts/port-verify.sh --no-fmt-apply`
   checks format, runs `cargo xtask lib-test --crates migtd` and two fast
   EMU cases. Format only touched files. Use `--no-emu` only for non-boundary
   changes. Stop at failures before taking another pick.
2. **Batch milestone:** generate the signed and rotation fixtures with
   `./sh_script/build_AzCVMEmu_policy_and_test.sh --mock-report --skip-test`
   before `.agents/skills/migtd-port/scripts/emu-milestone.sh`. Its eight
   scenarios do not replace the full gate.
3. **Before pushing code:** run `.agents/skills/migtd-review/scripts/run-ci-gauntlet.sh`.
   See the [verification checklist](../../knowledge/verification-and-checklist.md).
   If local CI is excluded, leave any unmet publication gate explicit and
   keep the work local.
4. Review `git diff <target-sha> HEAD` for accidental regressions. Compare
   ported behavior against the source tip, including conflict resolutions.
   Report unexplained differences and unreviewed decisions. Publish only
   when authorized and only to a personal fork.

## 5. Conflict-resolution patterns & gotchas

- **Prefer the target's structure.** When a pick conflicts because the target refactored a
  function signature or moved code, re-express the *intent* of the `integration` commit on
  top of the target's structure — do not drag the old structure back.
- **Check ported comments against the resulting code.** Keep the reasons
  for active workarounds, not obsolete source behavior or a narrative of
  the conflict. Record lasting design choices in the
  [decisions log](../../knowledge/decisions-log.md). Git records the change history.
- **Gate on what the target gates on.** Example from the integration2 port: init-TDINFO /
  servtd code is gated on `policy_v2` on the target, not `all(vmcall-raw, policy_v2)`.
  Keep the target's gate.
- **Preserve the signer-anchor contract.** When porting the SAN-independent
  anchor, carry its producers, fixtures, comments, and verification paths
  together. Bind root certificate DER, full Subject DN DER, and dedicated EKU,
  not SAN. Verify producer/runtime agreement after resolving conflicts; see
  [the contract](../../../doc/policy_v2.md#direct-signer-anchor-enrollment).
- **Split partial picks.** In a clean worktree use `git cherry-pick -n`,
  adapt only the missing hunks and inspect `git diff --cached` and `git diff`
  before committing. Record what was excluded and why.
- **Combine related picks** when several `integration` commits implement one logical change
  (e.g. all "truncate long logs" tweaks) — fold them into one commit. Ask the user before
  combining if it's non-obvious.
- **Watch `git rerere`.** Inspect automatic resolutions for stale edits,
  such as duplicate `igvm-attest` keys in `Cargo.toml`.
- **Dropping an obsolete commit** mid-stack: `git rebase --onto <sha>~1 <sha> <branch>`.
  Re-run the milestone tier afterward — a "clean" drop can still change behaviour.
- **Feature-build footguns**: migtd default feature is `virtio-vsock` (no `vmcall-raw`); lib
  tests with the `main` feature need `--lib` (bin `main` symbol clash, E0428); SPDM builds
  need `export SPDM_CONFIG="$(pwd)/config/spdm_config.json"` (the scripts set this). For the
  broader feature-gating map (which crates compile under which feature), see migtd-review
  `references/build-features.md`.

---

## 6. Commit message conventions

- Use `type(scope): summary` and a short body explaining the problem, why
  the change is needed and what this particular patch does.
- Add a **`Signed-off-by:`** trailer (DCO — upstream PRs require it). `git commit -s`.
- For AI-assisted work, add `Assisted-by: AGENT_NAME:MODEL_VERSION` per
  [`AGENTS.md`](../../../AGENTS.md). Never name an AI in `Co-developed-by:`,
  `Co-authored-by:`, or `Signed-off-by:`.
- Cherry-picks: keep `git cherry-pick -x` (adds `(cherry picked from commit …)`) when the
  provenance is useful for an upstream PR; drop it when squashing/reworking.
- Keep PR branches single-purpose (one logical change per upstream PR), e.g. `hash_fix`,
  `spdm-rebind-error-propagation` — cherry-pick the relevant commit(s) onto a fresh
  `intel/main`-based branch rather than pushing the whole port.

---

## 7. References

- `references/port-playbook.md` — durable heuristics + the worked integration→integration2
  example (categories, counts, the specific keep/skip decisions and why).
- [Review playbook](../migtd-review/SKILL.md) — trust model, feature
  selection and local verification.
