---
type: Playbook
title: Setup, Verification Gauntlet & Pre-done Checklist
description: Mandatory post-checkout setup, the five-CI-workflow verification gauntlet, common EMU invocations, and the pre-done checklist.
tags: [ci, verification, emu, setup, checklist]
timestamp: 2026-07-10T19:26:55+00:00
---

# Setup, Verification Gauntlet & Pre-done Checklist

> Condensed in the root [agent guide](../../AGENTS.md).

## Mandatory setup after fresh checkout / submodule update / `git clean`

```bash
bash sh_script/preparation.sh
```

This applies the `spdm-rs` patches to the ring source selected by MigTD's
workspace override, `deps/td-shim/library/ring`
(`EphemeralPrivateKey::export_private_key_bytes`/`from_private_key_bytes` and
`digest::Context::to_bytes`/`from_bytes`). See
[`doc/dependency_preparation.md`](../../doc/dependency_preparation.md) for why
spdm-rs's own ring copy is not selected. **Skipping preparation produces build
errors that look like a real baseline regression but aren't.** CI runs it
automatically; **locally you must run it manually** after:

- a fresh clone,
- `git clean -fdx`,
- any `git submodule update`,
- switching to a branch with different submodule SHAs.

If td-shim preparation cannot reset ring to its required commit in a shallow
checkout, fetch that exact commit into `deps/td-shim/library/ring` before
retrying. `deps/td-shim/sh_script/preparation.sh` does not stop at the failed
reset; subsequent cleanup/patch failures are not evidence of a source regression.

On a completely fresh checkout, `cargo fmt --check` can fail to resolve
`deps/spdm-rs/spdmlib/src/config.rs` before its build script has generated it.
After preparation, bootstrap it with:

```bash
SPDM_CONFIG="$PWD/config/spdm_config.json" cargo check -p spdmlib --features chunk-cap
```

The repository's SPDM configuration requires `chunk-cap`; without it,
`spdmlib/build.rs` rejects the configured transport buffer sizes.

SGX 2.31/DCAP 1.28 builds `libservtd_attest.a` under
`QuoteVerification/servtd/lib/linux`, not the legacy QuoteGeneration path.
Keep the pruning guard, Rust link search and EMU archive fixup on that path.
Git-free exports use the SDK's `servtd_attest_preparation OFFLINE_BUILD=1`;
the SDK no longer has `external/sgx-emm/create_symlink.sh`.
Run `bash src/attestation/test-prune-unused-linux-sgx.sh` for pruning changes.

## Pre-push verification for MigTD code

Start with the smallest applicable check. Before pushing code, require the
full local gauntlet and any additional applicable checks in
[AGENTS.md](../../AGENTS.md). Assessment, documentation-only changes and a
plain rebase do not trigger this workflow. If a required check cannot run,
report it as outstanding and do not publish.

```bash
.agents/skills/migtd-review/scripts/run-ci-gauntlet.sh
.agents/skills/migtd-review/scripts/run-ci-gauntlet.sh --list
.agents/skills/migtd-review/scripts/run-ci-gauntlet.sh --from main   # resume
.agents/skills/migtd-review/scripts/run-ci-gauntlet.sh --only emu    # one stage
```

After `prep`, the local stages are **format → deny → library → main → emu**.
The [EMU workflow](../../.github/workflows/integration-emu.yml) has 21
matrix cases. The [runner](../skills/migtd-review/scripts/run-ci-gauntlet.sh)
includes `policy-v2-self` and adds a local `corim-rebind` regression (22
emulator invocations). TLS evidence, quote reuse, artifact/verifier and
CoRIM contract checks are not additional scenarios. Compare commands and
fixtures, not just totals, when the matrix changes.

Stop at the first mandatory failure. Fix the cause and resume from that
stage. `--only` is a targeted check, not evidence of a full run. A local
pass is distinct from the hosted workflow results for a particular SHA.

Generated JSON mappings use `svnMappings[].tdMeasurements.servtdInfoHash`.
The asymmetric CoRIM fixture generator must read that field, not the legacy
`tdinfo_hash` spelling (`sh_script/gen_asymmetric_servtd_corim_fixture.sh`).

`cargo test` alone is **not sufficient** for changes to:

- `event_log` / RTMR replay
- policy parsing / verification (`policy/src/v2/`, `mig_policy.rs`)
- migration session / handshake / rebind paths
- SPDM transport (`src/spdm/`)
- crypto / cert / PEM parsing (`src/crypto/`)
- any vmcall transport

For those, **always** run the EMU integration tests (full or a relevant
subset via `./migtdemu.sh`).

### Common single-scenario EMU invocations

```bash
./migtdemu.sh --skip-ra --debug --both --no-sudo --log-level info
./migtdemu.sh --features spdm_attestation --skip-ra --debug --both --no-sudo --log-level info
./migtdemu.sh --operation rebind --policy-v2 \
    --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
    --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
    --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
    --skip-ra --debug --both --no-sudo --log-level info
./sh_script/build_AzCVMEmu_policy_and_test.sh --mock-report   # fixture generation and smoke tests
```

Intel commit `49683d20` replaced the two-phase EMU CLI operations with
`--operation rebind`. Keep local scripts and their runtime-log checks on this
single-phase spelling.

Policy-v2 rebinding also requires `--policy-v2`; naming a v2 policy file does
not select that mode. Keep separate v1 rebind cases without the flag.

**Do not run multiple `migtdemu.sh` invocations concurrently** — it hardcodes
TCP port 8001, pins to `taskset -c 0`, and writes a shared `target/release/migtd`
artefact.

See [AzCVMEmu build & run](azcvmemu-build-and-run.md) for feature-flag details
and [integration testing](integration-testing.md) for the QEMU/vsock test layer.

## Quick checklist before "I'm done"

1. `bash sh_script/preparation.sh` ran since last submodule change?
2. `cargo fmt --check` clean (only your touched files)?
3. `cargo clippy ... -- -D warnings` clean on in-scope features?
4. `cargo test` clean for crates you touched?
5. EMU tests run for boundary-code changes (event_log, policy, crypto, spdm,
   vmcall)?
6. All five mirrored CI workflows pass via `run-ci-gauntlet.sh`, plus other applicable checks?
7. Every commit is `-s` signed-off by the configured human, including debug / `REVERTME`?
8. Commit messages brief and accurate (problem + high-level solution)?
9. No unrelated changes piled into one commit?
10. If authorized to push, verified the personal fork and remote SHA
    (explicit `--force-with-lease=<branch>:<known-sha>` for a rewrite)?
