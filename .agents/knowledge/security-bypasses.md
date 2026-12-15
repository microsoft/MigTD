---
type: Reference
title: MigTD Security Bypasses — Feature Comparison
description: Catalogue of verification checks bypassed under AzCVMEmu/test_mock_report/use-mock-quote build features, and why each is bypassed.
tags: [security, build-features, attestation, spdm, tls]
timestamp: 2026-07-26T00:14:16+00:00
---

# MigTD Security Bypasses — Feature Comparison

This document catalogues the verification checks bypassed under the
development/test build features, and explains **why** each is bypassed.

> **None of these bypasses are acceptable in production.** They exist solely
> to enable development/testing on non-production environments.

> Locations are given by function (line numbers drift). The legacy wire
> Init_TDINFO is ignored; continuity is enforced through authenticated
> one-hash mappings and `ServtdExt`.

---

## Feature Semantics

| Feature | Environment | TDX HW | `tdcall_report` | Quote (QGS/IMDS) |
|---------|-------------|:---:|:---:|:---:|
| `AzCVMEmu` | Desktop emulator (no TDX) | ✗ | Emulated (REPORTDATA not bound) | Emulated |
| `test_mock_report` | Emulated (implies AzCVMEmu) | ✗ | Emulated | Emulated |
| `use-mock-quote` | **Real TDX hardware** | ✓ | **Real** (REPORTDATA correctly bound) | Static mock data |
| `test-reject-first-migration` | **Real TDX hardware** | ✓ | Real | First `StartMigration` returns `PolicyUnsatisfiedError`; later requests use the normal path |
| `test-timeout-migration` | **Real TDX hardware** | ✓ | Real | Every `StartMigration` waits eight minutes, then returns `NetworkError` |

- **`AzCVMEmu` / `test_mock_report`**: no hardware — `tdcall_report` is emulated
  and does **not** embed caller-supplied REPORTDATA, so every REPORTDATA-derived
  check must be bypassed.
- **`use-mock-quote`**: real TDX — `tdcall_report` binds REPORTDATA correctly,
  so quote-derived migration checks are bypassed while TDREPORT-derived rebind
  checks remain available.

---

## Local quote-to-report binding

- `quote::verify_local_quote`, `mig_policy::verify_local_tcb_evidence`, and
  `mig_policy::get_local_tcb_evaluation_info` use
  `quote::verify_local_report_binding` after cryptographic quote verification.
- Real quotes must match the live TDREPORT. `use-mock-quote` skips only this
  comparison because its static quote cannot describe a real hardware report.
  Policy-v2 quote verification still uses the verified policy collateral.
- `quote::verify_local_report` remains an unconditional strict comparison.
  Rebind TDREPORT verification and REPORTDATA binding are unchanged.
- Matching mock quotes and reports in EMU can hide hardware mismatches. The
  library CI matrix includes `use-mock-quote` and a deliberately mismatched
  local-report binding regression in `quote::tests`.

## SPDM Migration Path

| # | Check | `AzCVMEmu` | `use-mock-quote` | Location | Reason |
|---|-------|:---:|:---:|------|--------|
| 1 | REPORTDATA TH1 binding — v1 | **Bypassed** | **Bypassed** | `spdm_rsp::rsp_verify_peer_attestation_v1`, `spdm_req` (requester) | Migration verifies REPORTDATA from quote supplemental data; mock quote is static |
| 2 | REPORTDATA TH1 binding — v2 | **Bypassed** | **Bypassed** | `spdm_rsp::rsp_verify_peer_attestation_v2`, `spdm_req` (requester) | Same — quote supplemental data is mocked |

> Gate note: the v1 REPORTDATA check is additionally disabled under
> `test_disable_ra_and_accept_all`.

---

## SPDM Rebinding Path (prepare-rebind)

| # | Check | `AzCVMEmu` | `use-mock-quote` | Location | Reason |
|---|-------|:---:|:---:|------|--------|
| 5 | REPORTDATA TH1 binding (responder) | **Bypassed** | **Enforced** | `spdm_rsp` rebind handler (`#[cfg(not(any(AzCVMEmu, test_mock_report)))]`) | Rebind uses only `tdcall_report` (no quotes); real HW binds REPORTDATA correctly |
| 6 | REPORTDATA TH1 binding (requester) | **Bypassed** | **Enforced** | `spdm_req::...rebind...` (`#[cfg(not(any(AzCVMEmu, test_mock_report)))]`, `verify_tdreport_data_binding`) | Same |
| 7 | Mapped init/current SVN continuity | **Enforced** | **Enforced** | `mig_policy::verify_init_servtd_svn_order` | Initial SVN resolves through authenticated source/local mappings; current SVN remains source-report-derived |

---

## TLS Path (non-SPDM)

| # | Check | `AzCVMEmu` | `use-mock-quote` | Location | Reason |
|---|-------|:---:|:---:|------|--------|
| 8 | Public-key hash in REPORTDATA (cert verification) | **Bypassed** | **Bypassed** | `ratls/server_client.rs` cert-verify callbacks (`cfg!(AzCVMEmu)` / `cfg!(use-mock-quote)`) | EMU: REPORTDATA not bound. Mock-quote: cert path uses quote-derived data which is mocked |

---

## What Remains Enforced

### Under `AzCVMEmu`
- Full SPDM / TLS handshake (key exchange, cipher negotiation)
- RTMR2 policyData integrity and event-log replay
- Inner JSON mapping or signed-CoRIM verification, bound to the RTMR1
  root/Subject DN/EKU anchor; SAN is excluded
- Optional JSON TD Identity signature verification; its content and separate
  issuer chain remain bound to RTMR2
- Init/current SVN ordering through authenticated source/local mappings;
  conflicts and double misses fail closed
- Policy evaluation (`evaluate_policy_common` / `evaluate_policy_backward`)
- **SERVTD_ATTR checks** (`init_attr == 0` and `cur_servtd_attr == 0`)
- Rebind token creation/exchange and `tdcall_servtd_rebind_approve` (emulated)

### Under `use-mock-quote` (real HW)
All of the above, **plus**:
- **Rebind REPORTDATA TH1 binding** (real `tdcall_report`)

`use-mock-quote` bypasses quote-derived migration REPORTDATA checks. It does
not bypass mapped init/current SVN ordering.

The migration fault-injection features do not weaken policy or attestation
verification. They short-circuit only `StartMigration` handling and are
compile-time blocked from release-profile builds.
