---
type: Playbook
title: MigTD Port Playbook — integration → intel/main
description: Durable heuristics and worked example for forward-porting Microsoft-fork MigTD changes onto an intel/main-based branch.
tags: [port, cherry-pick, integration, intel-main]
timestamp: 2026-07-10T19:26:55+00:00
---

# Port playbook — durable heuristics + worked example

Companion to `SKILL.md`. The first half is reusable for **any** `integration → intel/main`
port; the second half is the **worked integration → integration2 port (June 2026)** kept as
a concrete reference for the kinds of decisions that recur.

---

## Part A — durable heuristics

### Deciding what to carry

For every row from `find-port-candidates.sh`, including patch-ID and subject
matches, read the **actual diff** and ask, in order:

1. **Does the source still need this behavior?** Inspect `git show <sha>` and
   `git log -p <sha>..<source> -- <paths>` for superseding fixes or reverts.
   Identify the requested behavior at the source tip, not a transient state.
2. **Is that behavior present at the target tip?** Trace the relevant code,
   tests, feature flags and subsequent edits, including any target-side
   reverts. Record the evidence. Skip only the equivalent part.
3. **What belongs to the target?** Preserve its CI, newer dependency pins,
   fuzz script and improvements. Resolve dependencies before picking. For
   mixed commits, identify the missing hunks and adapt them to the target.
4. **Is this a port or an assessment?** Report the dispositions in either
   case. Apply and verify changes only for a requested port.

### How to interpret the hints

- Similar subjects can name different changes. The SHA on the subject line
  is a place to start reading, not a disposition.
- `git cherry` compares normalized patches. A `-` does not exclude a later
  revert. A `+` does not exclude a squash or a different implementation.
  Review merges and the final tree separately.
- A clean three-way application proves neither necessity nor correctness.

### Convergence invariant

After the port, the target's **behaviour** should match `integration`'s tip for the ported
areas, while **keeping** the target's CI/dependency posture and any fix it already carries in
a better form. When in doubt, diff the specific module against `integration` tip and reconcile
deliberately — do not assume "more commits = closer".

---

## Part B — worked example: integration → integration2 (June 2026)

The examples below describe that port only. The scan starting at `88f4ae7e`
covered 93 rows; a narrower 64-row window had 28 picks and 36 skips. Neither
the counts, historical status labels nor user-specific exclusions are rules
for a new port. Recompute the range and compare current tips.

### Notable keep decisions

- **policy_v2 gating** (user-confirmed): gate init_td_info / servtd_ext code on `policy_v2`,
  **not** `all(vmcall-raw, policy_v2)` (the latter came from a skipped commit). Keep the
  target's `policy_v2` gate.
- **Truncating long logs**: several `integration` commits combined into one logical pick.
- **REVERT_ME #40/#42**: kept only the surviving parts (logging threshold doubling
  256/128/32; use-mock-quote allowlist gating); dropped the superseded soft-fails.
- **Partial pick of the REPORTDATA-bypass commit**: applied the bypass + script; dropped the
  unrelated ratls/mrowner and ServtdExt-optional hunks (pre-scope / out-of-scope).

### Notable skip decisions

- **SERVTD_EXT opt-out feature** (`f408a0c25`, `90f97e2bf`, `f9d966e18`, `0f4c2fd86`):
  **skipped by user constraint — assume SERVTD_EXT is always opt-in.** `read_servtd_ext()`
  returns `ServtdExt` (not `Option`). The opt-out series was entangled with a pre-scope
  refactor adding `init_policy_hash` to `client_rebinding` (5-arg vs target's 4-arg) and a
  `setup_evaluation_data_with_tdinfo` that doesn't exist on the target.
- **`fix(clippy): silence derivable_impls`** (`9912691ba`): `skip-coupled` — only needed
  because of the skipped init_td_info re-gating; the target doesn't have the offending impl.
- **User-requested skips**: UB-in-FFI-return-type fix, `unify init_td_info handling`, peak-heap
  logging, post-rebase fmt/cleanup, `enable jq for rebind-skip-ra` CI tweak.
- **Obsolete after squash** (`51efdbb1`, "port PR #825 cfg structure"): its `main.rs` import
  became net-zero and its `mig_policy` gating referenced `rebinding::InitData`, which the
  function no longer uses (signature changed to `&[u8; TD_INFO_SIZE]`). Dropped via
  `git rebase --onto 51efdbb1~1 51efdbb1`; re-verified clean (lib-test all configs, emu 8/8).

### Migration / rebinding facts confirmed during the port (target = integration2)

- `verify_servtd_info_hash` computes a **direct** `SHA384(masked_tdinfo)` (not the old
  composite `init_servtd_info_hash`). `verify_init_tdinfo` wraps it.
- Migration-dest `authenticate_migration_source_with_init_tdinfo` verifies init-TDINFO
  integrity + allowlist, gated `#[cfg(not(any(AzCVMEmu, test_mock_report, use-mock-quote)))]`
  (real-HW only). Both migration and rebinding use `get_local_tcb_evaluation_info()` (local
  TCB) as the policy reference — neither uses init as a relative reference.
- `verify_servtd_attr` only checks `cur == EXPECTED_SERVTD_ATTR` (0x0); the `cur == init_attr`
  check was removed.
- `finalize_spdm_session<Fut, T>` preserves `decode_spdm_session_err` error mapping.

### Validation commands used

```bash
cargo xtask lib-test --crates migtd          # migtd unit tests + targeted feature matrix
.agents/skills/migtd-port/scripts/fast-emu-check.sh    # per-pick smoke (skip-ra + spdm skip-ra)
.agents/skills/migtd-port/scripts/emu-milestone.sh     # 8-scenario checkpoint
.agents/skills/migtd-review/scripts/run-ci-gauntlet.sh # full CI parity before push
export SPDM_CONFIG="$(pwd)/config/spdm_config.json"     # required for any spdm build
```

Safety tags created (pattern to repeat): `integration2-backup-before-cherrypick`,
`integration2-before-drop-51efdbb1`.
