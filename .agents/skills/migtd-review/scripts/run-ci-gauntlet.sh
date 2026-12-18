#!/usr/bin/env bash
#
# run-ci-gauntlet.sh — exercise the five MigTD workflows below locally and
# stop at the first failure so an agent can fix it before continuing.
#
# Mirrors:
#   .github/workflows/format.yml
#   .github/workflows/deny.yml
#   .github/workflows/library.yml
#   .github/workflows/main.yml
#   .github/workflows/integration-emu.yml
#
# Logs are written to target/ci-gauntlet/. On failure the script prints
# the path of the failing log and exits non-zero so the caller (or a
# review agent) can read it and propose a fix.
#
# Usage:
#   ./run-ci-gauntlet.sh                   # full run
#   ./run-ci-gauntlet.sh --list            # list stages without running
#   ./run-ci-gauntlet.sh --from STAGE      # resume from STAGE (skip earlier)
#   ./run-ci-gauntlet.sh --only STAGE      # run a single stage only
#   ./run-ci-gauntlet.sh -h | --help
#
# STAGE ∈ { prep | format | deny | library | main | emu }
#
set -u
set -o pipefail

# ------------------------------------------------------------ paths / setup
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$REPO_ROOT"

STAGES=(prep format deny library main emu)
FROM_STAGE="prep"
ONLY_STAGE=""

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            sed -n '2,25p' "$0"
            exit 0
            ;;
        --list)
            printf '%s\n' "${STAGES[@]}"
            exit 0
            ;;
        --from|--only)
            if [[ $# != 2 || $2 == *[[:space:]]* || " ${STAGES[*]} " != *" $2 "* ]]; then
                echo "expected $1 followed by one of: ${STAGES[*]}" >&2
                exit 2
            fi
            if [[ $1 == --from ]]; then FROM_STAGE=$2; else ONLY_STAGE=$2; fi
            shift 2 ;;
        *)
            echo "unknown arg: $1" >&2
            exit 2
            ;;
    esac
done

LOG_DIR="$REPO_ROOT/target/ci-gauntlet"
mkdir -p "$LOG_DIR" || exit 1
SUMMARY="$LOG_DIR/summary.txt"
: > "$SUMMARY" || exit 1

# stage-runner state
CURRENT_STAGE=""
STARTED=0

stage_should_run() {
    local name="$1"
    if [ -n "$ONLY_STAGE" ]; then
        [ "$name" = "$ONLY_STAGE" ] && return 0 || return 1
    fi
    if [ "$STARTED" -eq 1 ]; then return 0; fi
    if [ "$name" = "$FROM_STAGE" ]; then STARTED=1; return 0; fi
    return 1
}

# log + run a sub-step; on failure print path and bail.
# usage: step "<label>" <cmd...>
step() {
    local label="$1"; shift
    local log="$LOG_DIR/${CURRENT_STAGE}__${label}.log"
    printf '  [%s] %-50s ' "$CURRENT_STAGE" "$label" | tee -a "$SUMMARY"
    local start=$(date +%s)
    if "$@" >"$log" 2>&1; then
        local dur=$(( $(date +%s) - start ))
        printf '✓ PASS (%ds)\n' "$dur" | tee -a "$SUMMARY"
        return 0
    else
        local rc=$?
        local dur=$(( $(date +%s) - start ))
        printf '✗ FAIL (%ds rc=%d)\n' "$dur" "$rc" | tee -a "$SUMMARY"
        echo "" | tee -a "$SUMMARY"
        echo "==== gauntlet FAILED ====" | tee -a "$SUMMARY"
        echo "stage:   $CURRENT_STAGE"   | tee -a "$SUMMARY"
        echo "label:   $label"           | tee -a "$SUMMARY"
        echo "command: $*"               | tee -a "$SUMMARY"
        echo "log:     $log"             | tee -a "$SUMMARY"
        echo "resume:  $(realpath "$0") --from $CURRENT_STAGE" | tee -a "$SUMMARY"
        echo "" | tee -a "$SUMMARY"
        echo "----- last 80 lines of $log -----" | tee -a "$SUMMARY"
        tail -n 80 "$log" | tee -a "$SUMMARY"
        exit "$rc"
    fi
}

# Run a negative test that must fail and emit a specific diagnostic.
# usage: step_expect_failure_pattern "<label>" "<pattern>" <cmd...>
step_expect_failure_pattern() {
    local label="$1"; shift
    local pattern="$1"; shift
    local log="$LOG_DIR/${CURRENT_STAGE}__${label}.log"
    printf '  [%s] %-50s ' "$CURRENT_STAGE" "$label" | tee -a "$SUMMARY"
    local start=$(date +%s)
    "$@" >"$log" 2>&1
    local rc=$?
    local dur=$(( $(date +%s) - start ))
    if [ "$rc" -ne 0 ] && grep -aq "$pattern" "$log"; then
        printf '✓ PASS (%ds expected rc=%d)\n' "$dur" "$rc" | tee -a "$SUMMARY"
        return 0
    fi

    printf '✗ FAIL (%ds rc=%d)\n' "$dur" "$rc" | tee -a "$SUMMARY"
    echo "" | tee -a "$SUMMARY"
    echo "==== gauntlet FAILED ====" | tee -a "$SUMMARY"
    echo "stage:   $CURRENT_STAGE"   | tee -a "$SUMMARY"
    echo "label:   $label"           | tee -a "$SUMMARY"
    echo "expected: non-zero exit and log pattern '$pattern'" | tee -a "$SUMMARY"
    echo "command: $*"               | tee -a "$SUMMARY"
    echo "log:     $log"             | tee -a "$SUMMARY"
    echo "resume:  $(realpath "$0") --from $CURRENT_STAGE" | tee -a "$SUMMARY"
    echo "" | tee -a "$SUMMARY"
    echo "----- last 80 lines of $log -----" | tee -a "$SUMMARY"
    tail -n 80 "$log" | tee -a "$SUMMARY"
    exit 1
}

banner() {
    CURRENT_STAGE="$1"
    echo "" | tee -a "$SUMMARY"
    echo "============== stage: $CURRENT_STAGE ==============" | tee -a "$SUMMARY"
}

prepare_self_policy() {
    # Keep the signed TD Identity compact, as in integration-emu.yml.
    jq -ce '.policyData.policy[0].global.tcb.tcbDate.reference = "self"' \
        config/AzCVMEmu/policy_v2_signed.json > target/emu-policy-v2-self.json
}

verify_migration_quotes() {
    local log count
    for log in migtd_migration_source.log migtd_migration_destination.log; do
        count=$(grep -ac "Quote generated successfully" "$log")
        if [[ $count != 1 ]]; then
            echo "Expected one local quote in $log, got ${count:-no log}"
            return 1
        fi
    done
}

step_policy_migration() {
    step "$@"
    step "${1}__quote-reuse" verify_migration_quotes
}

verify_corim_runtime() {
    local operation="$1"
    local policy_file="$2"
    local anchor_file="$3"

    jq -e '.policyData |
        (has("servtdTcbMappingIssuerChain") | not) and
        ((.servtdCollateral // {}) | has("servtdTcbMapping") | not)
    ' "$policy_file" >/dev/null &&
        [ "$(wc -c < "$anchor_file")" -eq 48 ] || return 1

    local role log
    for role in source destination; do
        log="migtd_${operation}_${role}.log"
        [ -f "$log" ] &&
            grep -aq "Loaded signed ServTD CoRIM endorsement" "$log" || return 1
    done
}

verify_asymmetric_corim() {
    jq -e '
        (.policyData | has("servtdCollateral") | not) and
        ([.policyData.policy[] | select(has("servtd"))] | length == 1)
    ' \
        config/AzCVMEmu/policy_v2_corim_asymmetric.json >/dev/null &&
        [ "$(wc -c < config/AzCVMEmu/servtd_signer_anchor_asymmetric.bin)" -eq 48 ] &&
        ! cmp -s config/AzCVMEmu/tcb_mapping_corim_asymmetric_src.cose \
            config/AzCVMEmu/tcb_mapping_corim_asymmetric_dst.cose || return 1

    local role log
    for role in source destination; do
        log="migtd_migration_${role}.log"
        [ -f "$log" ] || return 1
        if grep -aq "UnqualifiedMigTdInfo\|Policy v2 check failed" "$log"; then
            return 1
        fi
    done
}

# ============================================================ STAGE: prep
if stage_should_run prep; then
    banner prep
    step preparation bash sh_script/preparation.sh
fi

# ============================================================ STAGE: format
# Mirrors .github/workflows/format.yml. The CI clippy step does NOT
# escalate warnings to errors; we match that.
if stage_should_run format; then
    banner format
    step fmt-check cargo fmt -- --check
    step cargo-check cargo check
    step clippy cargo clippy \
        --features stack-guard,virtio-vsock,virtio-serial,vmcall-interrupt
fi

# ============================================================ STAGE: deny
# Mirrors .github/workflows/deny.yml. CI marks `sources` as
# continue-on-error; we do the same.
if stage_should_run deny; then
    banner deny
    if ! command -v cargo-deny >/dev/null 2>&1; then
        echo "  [deny] cargo-deny not installed — install with: cargo install cargo-deny" | tee -a "$SUMMARY"
        exit 2
    fi
    step advisories cargo deny check advisories
    # sources is continue-on-error in CI
    CURRENT_STAGE_LOG="$LOG_DIR/deny__sources.log"
    printf '  [deny] %-50s ' "sources (continue-on-error)" | tee -a "$SUMMARY"
    if cargo deny check sources >"$CURRENT_STAGE_LOG" 2>&1; then
        echo "✓ PASS" | tee -a "$SUMMARY"
    else
        echo "⚠  fail (ignored per CI policy, log: $CURRENT_STAGE_LOG)" | tee -a "$SUMMARY"
    fi
    step bans cargo deny check bans
fi

# ============================================================ STAGE: library
# Mirrors .github/workflows/library.yml.
if stage_should_run library; then
    banner library
    step lib-build cargo xtask lib-build
    step lib-test cargo xtask lib-test
fi

# ============================================================ STAGE: main
# Mirrors .github/workflows/main.yml: 32 cargo image builds.
# device × policy_version × protocol × build_type
if stage_should_run main; then
    banner main
    for device in virtio-vsock virtio-serial vmcall-vsock vmcall-raw; do
        for policy_version in v1 v2; do
            for protocol in tls spdm; do
                for build_type in release debug; do
                    label="${device}-${policy_version}-${protocol}-${build_type}"
                    cmd=(cargo image)
                    if [ "$device" != "virtio-vsock" ]; then
                        features="stack-guard,${device}"
                        if [ "$protocol" = "spdm" ]; then
                            features="${features},spdm_attestation"
                        fi
                        cmd+=(--no-default-features --features "$features")
                    elif [ "$protocol" = "spdm" ]; then
                        cmd+=(--features spdm_attestation)
                    fi
                    if [ "$policy_version" = "v2" ]; then
                        cmd+=(--policy-v2
                              --policy config/templates/policy_v2_signed.json
                              --policy-issuer-chain config/templates/policy_issuer_chain.pem
                              --servtd-tcb-mapping config/templates/tcb_mapping_signed.json)
                    fi
                    if [ "$build_type" = "debug" ]; then
                        cmd+=(--debug)
                    fi
                    step "$label" "${cmd[@]}"
                done
            done
        done
    done
fi

# ============================================================ STAGE: emu
# Mirrors .github/workflows/integration-emu.yml. Some scenarios run an
# explicit `cargo build` *before* migtdemu.sh; others let migtdemu.sh
# build internally. CoRIM rebinding is also covered.
if stage_should_run emu; then
    banner emu

    # CI generates all default, rotation, revocation, and CoRIM policy variants
    # before the corresponding scenarios. A single generation covers this
    # local serial run.
    step policy-generation ./sh_script/build_AzCVMEmu_policy_and_test.sh \
        --mock-report --skip-test
    step corim-policy__prepare python3 sh_script/prepare_AzCVMEmu_corim_policy.py \
        --base config/AzCVMEmu/policy_v2_signed.json \
        --output target/emu-corim-policy.json
    step tls-local-evidence cargo test --locked -p crypto -p migtd --lib \
        --features migtd/main,migtd/policy_v2
    step emu-artifacts python3 sh_script/test_migtdemu_artifacts.py
    step servtd-artifact-loading cargo test --locked -p migtd -p td-shim-interface-emu \
        --no-default-features \
        --features migtd/AzCVMEmu,migtd/policy_v2,migtd/test_disable_ra_and_accept_all \
        --lib servtd_files_are_loaded_by_guid
    step policy-and-migtd-tests cargo test --locked -p policy -p migtd \
        --features policy_v2,servtd_corim --lib
    step policy-verifier-tests cargo test --locked -p migtd-policy-verifier
    step rebinding-request-sequence cargo test --locked -p migtd -p tdx-tdcall-emu \
        --lib --no-default-features \
        --features migtd/AzCVMEmu,migtd/policy_v2,migtd/test_disable_ra_and_accept_all,migtd/test_mock_report \
        test_rebinding_requests_use_td_report

    # CoRIM policy contract job.
    step corim-policy__build env SPDM_CONFIG="$REPO_ROOT/config/spdm_config.json" \
        cargo build --no-default-features \
        --features AzCVMEmu,policy_v2,test_mock_report,spdm_attestation,servtd_corim
    step corim-policy__policy-tests cargo test -p policy \
        --features policy_v2,servtd_corim
    step corim-policy__hash-tests cargo test -p migtd-hash
    step corim-policy__azure-script-syntax bash -n sh_script/Azure/build_azure_mock_test.sh
    step corim-policy__helper-script-syntax bash -n \
        sh_script/corim_cli_helpers.sh \
        sh_script/gen_asymmetric_servtd_corim_fixture.sh

    step skip-ra__build cargo build \
        --features AzCVMEmu,test_disable_ra_and_accept_all --no-default-features
    step skip-ra ./migtdemu.sh --skip-ra --debug --both --no-sudo --log-level info

    step_policy_migration policy-v2 ./migtdemu.sh --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --mock-report --both --no-sudo --log-level info

    step_policy_migration policy-v2-igvm ./migtdemu.sh --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --mock-report --features igvm-attest --both --no-sudo --log-level info

    step policy-v2-self__prepare prepare_self_policy
    step_policy_migration policy-v2-self ./migtdemu.sh --policy-v2 \
        --policy-file ./target/emu-policy-v2-self.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --mock-report --both --no-sudo --log-level info

    step rebind-skip-ra__build cargo build \
        --features AzCVMEmu,policy_v2,test_disable_ra_and_accept_all --no-default-features
    step rebind-skip-ra ./migtdemu.sh --operation rebind --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --skip-ra --debug --both --no-sudo --log-level info

    step rebind-mock ./migtdemu.sh --operation rebind --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --mock-report --both --no-sudo --log-level info

    step rebind-v1-skip-ra__build cargo build \
        --features AzCVMEmu,test_disable_ra_and_accept_all --no-default-features
    step rebind-v1-skip-ra ./migtdemu.sh --operation rebind \
        --skip-ra --debug --both --no-sudo --log-level info
    step rebind-v1-mock ./migtdemu.sh --operation rebind \
        --mock-report --both --no-sudo --log-level info

    export SPDM_CONFIG="$REPO_ROOT/config/spdm_config.json"
    step spdm-skip-ra__build cargo build \
        --features AzCVMEmu,test_disable_ra_and_accept_all,spdm_attestation --no-default-features
    step spdm-skip-ra ./migtdemu.sh --skip-ra --debug --features spdm_attestation \
        --both --no-sudo --log-level info

    step_policy_migration spdm-policy-v2 ./migtdemu.sh --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --mock-report --features spdm_attestation --both --no-sudo --log-level info

    step_policy_migration corim-migration ./migtdemu.sh --policy-v2 \
        --policy-file ./target/emu-corim-policy.json \
        --signer-anchor-file ./src/policy/test/policy_v2/corim/signer_anchor.bin \
        --src-servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping_shared.corim \
        --dst-servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping_san_mismatch.corim \
        --mock-report --both --no-sudo --log-level info
    step corim-migration__verify verify_corim_runtime migration \
        target/emu-corim-policy.json \
        src/policy/test/policy_v2/corim/signer_anchor.bin
    step native-artifact-startup env MIGTD_EMU_BINARY="$REPO_ROOT/target/release/migtd" \
        python3 sh_script/test_migtdemu_artifacts.py

    step corim-identity__prepare python3 sh_script/prepare_AzCVMEmu_corim_policy.py \
        --base config/AzCVMEmu/policy_v2_signed.json \
        --output target/emu-corim-identity-policy.json --with-identity
    step_policy_migration spdm-corim-identity ./migtdemu.sh --policy-v2 \
        --policy-file ./target/emu-corim-identity-policy.json \
        --signer-anchor-file ./src/policy/test/policy_v2/corim/signer_anchor.bin \
        --src-servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping_shared.corim \
        --dst-servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping_no_san.corim \
        --mock-report --features spdm_attestation --both --no-sudo --log-level info
    step spdm-corim-identity__verify verify_corim_runtime migration \
        target/emu-corim-identity-policy.json \
        src/policy/test/policy_v2/corim/signer_anchor.bin

    # Additional local regression outside the workflow matrix.
    step corim-rebind ./migtdemu.sh --operation rebind --policy-v2 \
        --policy-file ./target/emu-corim-policy.json \
        --signer-anchor-file ./src/policy/test/policy_v2/corim/signer_anchor.bin \
        --src-servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping.corim \
        --dst-servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping_no_san.corim \
        --mock-report --features spdm_attestation --both --no-sudo --log-level info
    step corim-rebind__verify verify_corim_runtime rebind \
        target/emu-corim-policy.json \
        src/policy/test/policy_v2/corim/signer_anchor.bin

    step corim-asymmetric__generate ./sh_script/gen_asymmetric_servtd_corim_fixture.sh
    step corim-asymmetric-migration ./migtdemu.sh --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_corim_asymmetric.json \
        --signer-anchor-file ./config/AzCVMEmu/servtd_signer_anchor_asymmetric.bin \
        --src-servtd-corim-file ./config/AzCVMEmu/tcb_mapping_corim_asymmetric_src.cose \
        --dst-servtd-corim-file ./config/AzCVMEmu/tcb_mapping_corim_asymmetric_dst.cose \
        --mock-report --features spdm_attestation --both --no-sudo --log-level info
    step corim-asymmetric-migration__verify verify_asymmetric_corim

    step spdm-rebind-skip-ra__build cargo build \
        --features AzCVMEmu,policy_v2,test_disable_ra_and_accept_all,spdm_attestation --no-default-features
    step spdm-rebind-skip-ra ./migtdemu.sh --operation rebind --policy-v2 \
        --policy-file ./config/AzCVMEmu/policy_v2_signed.json \
        --policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain.pem \
        --servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed.json \
        --skip-ra --debug --features spdm_attestation --both --no-sudo --log-level info

    step mock-quote-retry ./migtdemu.sh --mock-report --mock-quote-retry \
        --features igvm-attest --both --no-sudo --log-level info

    step_policy_migration policy-v2-key-rotation ./migtdemu.sh --policy-v2 \
        --src-policy-file ./config/AzCVMEmu/policy_v2_signed_a.json \
        --src-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_a.pem \
        --src-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_a.json \
        --dst-policy-file ./config/AzCVMEmu/policy_v2_signed_b.json \
        --dst-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_b.pem \
        --dst-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_b.json \
        --mock-report --both --no-sudo --log-level info

    step_policy_migration policy-v2-key-rotation-igvm ./migtdemu.sh --policy-v2 \
        --src-policy-file ./config/AzCVMEmu/policy_v2_signed_a.json \
        --src-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_a.pem \
        --src-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_a.json \
        --dst-policy-file ./config/AzCVMEmu/policy_v2_signed_b.json \
        --dst-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_b.pem \
        --dst-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_b.json \
        --mock-report --features igvm-attest --both --no-sudo --log-level info

    step_policy_migration spdm-policy-v2-key-rotation ./migtdemu.sh --policy-v2 \
        --src-policy-file ./config/AzCVMEmu/policy_v2_signed_a.json \
        --src-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_a.pem \
        --src-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_a.json \
        --dst-policy-file ./config/AzCVMEmu/policy_v2_signed_b.json \
        --dst-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_b.pem \
        --dst-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_b.json \
        --mock-report --features spdm_attestation --both --no-sudo --log-level info

    step_policy_migration policy-v2-policy-mapping-rotation ./migtdemu.sh --policy-v2 \
        --src-policy-file ./config/AzCVMEmu/policy_v2_signed_a.json \
        --src-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_a.pem \
        --src-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_a.json \
        --dst-policy-file ./config/AzCVMEmu/policy_v2_signed_pm_b.json \
        --dst-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_b.pem \
        --dst-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_pm_b.json \
        --mock-report --both --no-sudo --log-level info

    step_policy_migration policy-v2-all-chains-rotation ./migtdemu.sh --policy-v2 \
        --src-policy-file ./config/AzCVMEmu/policy_v2_signed_a.json \
        --src-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_a.pem \
        --src-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_a.json \
        --dst-policy-file ./config/AzCVMEmu/policy_v2_signed_pmi_b.json \
        --dst-policy-issuer-chain-file ./config/AzCVMEmu/policy_issuer_chain_b.pem \
        --dst-servtd-tcb-mapping-file ./config/AzCVMEmu/tcb_mapping_signed_pmi_b.json \
        --mock-report --both --no-sudo --log-level info

    step policy-v2-revoked__build cargo build --release \
        --features AzCVMEmu,policy_v2,test_mock_report,servtd_corim --no-default-features
    step policy-v2-revoked__prepare python3 sh_script/prepare_AzCVMEmu_corim_policy.py \
        --base config/AzCVMEmu/policy_v2_signed.json \
        --output target/emu-corim-revoked-policy.json \
        --revoked
    step_expect_failure_pattern policy-v2-revoked SignerRevoked \
        ./migtdemu.sh --policy-v2 \
        --policy-file ./target/emu-corim-revoked-policy.json \
        --signer-anchor-file ./src/policy/test/policy_v2/corim/signer_anchor.bin \
        --servtd-corim-file ./src/policy/test/policy_v2/corim/tcb_mapping.corim \
        --mock-report --both --no-sudo --log-level info
fi

# ============================================================ SUMMARY
{
    echo ""
    echo "============== gauntlet PASSED =============="
    echo "logs:  $LOG_DIR"
    echo ""
} | tee -a "$SUMMARY"
