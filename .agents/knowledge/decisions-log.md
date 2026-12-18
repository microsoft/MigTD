---
type: Reference
title: Engineering Decisions Log
description: Concrete, non-obvious engineering decisions (feature/commit kept vs. dropped, and why) with commit SHAs and verification steps. Append-only; grows over time.
tags: [decisions-log, living-document]
timestamp: 2026-12-16T23:30:00+00:00
---

# Engineering Decisions Log

> This is a **decision log**, not a design doc. [Domain
> Facts](domain-facts.md) and [Anti-patterns](anti-patterns.md) hold standing
> rules. Keep entries short. Cite the implementing commit. Append new entries.
> Follow the root [agent guide](../../AGENTS.md) update ritual.

- **Dropped the peer-leaf-certificate-expiration check**
  (`crypto::validate_peer_leaf_expiration`, previously enforced in
  `mig_policy.rs` for both the Policy and ServTDTCBMapping issuer chains on
  `integration2`). Reason: it rejects a destination whose signing cert
  expires before the source's, which blocks legitimate cert/key-rotation
  operations where a newly-issued destination cert intentionally has a
  shorter overlap/validity window than the cert it is rotating away from.
  Simplifies rotation operations. Dropped via
  `git rebase --onto <parent> <commit> integration2` (no later commit
  touched `src/crypto/src/lib.rs`, `src/crypto/src/x509.rs`, or
  `src/migtd/src/mig_policy.rs`, so the drop was conflict-free); verified
  by a tree-diff-equivalence check plus `cargo fmt --check` and
  `cargo xtask lib-test --crates migtd` (60 passed) before and after.

- **Dropped all `init_td_info` trace-logging and its dedup accessor**
  (`migration::trace_td_info()`/`trace_init_td_info_from_host()` full-buffer
  dumps, and the `MigtdMigrationInformation::init_td_info_or_local()`
  accessor that centralized the "VMM-provided vs. local fallback" pattern +
  its own minimal trace lines). Reason: the upcoming design removes
  `init_td_info` from the wire protocol entirely, so both the diagnostic
  logging and the accessor that exists purely to serve it become dead
  weight — no point carrying debugging aids and helper functions for data
  that won't exist. Dropped via two `git rebase --onto`/`--skip` steps
  (the accessor's own commit had to be skipped too, once identified as
  serving the same soon-to-be-removed field); 3 real conflicts arose where
  later commits built directly on the accessor/trace calls — resolved by
  keeping the surrounding functional code and stripping only the
  init_td_info-tracing lines. Verified: no `trace_td_info` /
  `init_td_info_or_local` references remain anywhere in `src/`; `cargo fmt
  --check` clean; `cargo xtask lib-test --crates migtd` (60 passed,
  unchanged); `fast-emu-check.sh` (skip-RA + SPDM skip-RA) both PASS.

- **Removed the Init_TDINFO allowlist check against the destination's local
  TCB mapping.** Do not restore a local
  `servtd_lookup_by_tdinfo_hash(init_tdinfo)` gate in migration or rebind.
  An older destination cannot be expected to list future MigTD releases or
  signer-key rotations; requiring that entry breaks bidirectional migration
  between independently issued images.

- **Clarified the required one-hash init/current SVN check.** Removing the
  destination-local allowlist does not remove the init-hash lookup. The
  verifier must use the authenticated source's verified JSON mapping or CoRIM
  to resolve both `ServtdExt.init_servtd_info_hash` and the source's current
  report `tdinfo_hash`, then reject `init SVN > current SVN`. This is now
  enforced in both migration and rebinding; the legacy wire Init_TDINFO is
  retained only for protocol compatibility and ignored.

- **Allowed an authenticated local fallback for the initial MigTD hash.**
  The current source hash remains source-authoritative. When the source mapping
  predates the initial release, migration and rebinding may resolve
  `ServtdExt.init_servtd_info_hash` through the authenticated local cumulative
  mapping; conflicting assignments fail closed. Arbitrary historical
  multi-hop paths remain unsupported when neither endpoint knows the initial
  hash. Mappings are append-only and release revocation is leaf-CRL based.
  Design discussion: microsoft/MigTD#236.

- **Define signer anchors using stable certificate identity.** Bind the root
  certificate, full byte-exact leaf Subject DN, and dedicated EKU, and use the
  same identity in JSON peer-chain checks. SAN is not a stable identifier
  across signing-certificate issuance and is not bound or replaced with a
  hard-coded value. Keep chain/signature/CRL verification. Producers, PEM/direct
  enrollment, firmware, and offline hashing use the same formula. See
  [the anchor contract](../../doc/policy_v2.md#direct-signer-anchor-enrollment)
  and `src/policy/src/v2/measurement.rs`.

- **Confirm port duplicates by code, not subjects.** Subject similarity and
  patch-id only suggest that a commit is already upstream. Reviewers repeatedly
  found commits skipped on title matches whose code was missing or only
  partially present. Before skipping, compare the actual diff with the target.
  See [migtd-port](../skills/migtd-port/SKILL.md).

- **AI attribution uses only `Assisted-by:`.** Earlier guidance allowed AI
  `Co-developed-by:` and `Co-authored-by:` trailers, which contradicted
  [`AGENTS.md`](../../AGENTS.md). Removed in favor of the single
  `Assisted-by:` trailer next to the human DCO sign-off.

- **Separate assessment, rebase and port.** A plain rebase requires conflict
  resolution and history verification, not the selective port's per-pick CI.
  The [candidate report](../skills/migtd-port/scripts/find-port-candidates.sh)
  starts every patch in review; a later revert can invalidate a patch-ID hit.

- **Compare EMU cases by command, not count.** The extra local CoRIM rebind
  masked a missing `policy-v2-self` case when both lists had the same length.
  Keep the [workflow matrix](../../.github/workflows/integration-emu.yml)
  separate from local regressions and supporting checks.

- **Keep code comments about the current implementation.** Obsolete behavior
  can be mistaken for a requirement. Explain the current constraint and its
  rationale inline, record design tradeoffs here and leave revision history
  to Git. Commit messages can describe the prior behavior a patch changes.
  See the [review guidance](../skills/migtd-review/SKILL.md#11-things-to-avoid).
