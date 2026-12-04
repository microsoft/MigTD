---
okf_version: "0.1"
---

# .agents — MigTD institutional knowledge

* [Agent guide](../AGENTS.md) - **Read first.** Core rules, session ritual, and links into everything below.
* [Knowledge index](knowledge/index.md) - All topical reference/playbook files (workflow, domain facts, build/release/test).
* [MigTD Architecture Overview (Azure Build)](knowledge/architecture-overview.md) - Layered/component diagrams, kernel-free boot, dispatcher/migration/SPDM/rebind sequences, an alternate RA-TLS view, policy-v2 trust, and IGVM image build.
* [Static SymCrypt integration (PoC)](knowledge/symcrypt-poc.md) - Where MigTD selects its crypto providers and what the native bridge needs from firmware.
* [Azure WaitForRequest Error and ReportStatus Map](knowledge/azure-waitforrequest-errors.md) - Azure IGVM vmcall-raw/SPDM error logging and ReportStatus behavior.

# Skills

* [migtd-review](skills/migtd-review/SKILL.md) - Security and correctness review playbook, triage scripts, and CI gauntlet.
* [migtd-port](skills/migtd-port/SKILL.md) - Playbook for forward-porting Microsoft-fork changes onto an intel/main-based branch.
