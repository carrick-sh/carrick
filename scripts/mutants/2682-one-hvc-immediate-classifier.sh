#!/usr/bin/env bash
# #2682 mutants of the single canonical AArch64 HVC immediate classifier.
#   H1: classify_hvc_immediate (carrick-el1-abi) drops Kick (imm #4) into Unknown.
#   H2: classify_hvc_syndrome (carrick-hal) omits the is_aarch64_hvc_exception check.
#   H3: is_aarch64_syscall_exception (carrick-hal) accepts Unknown HVC immediates.
#   H4: HostExitClass::from_hvf (carrick-el1-abi) diverges from classify_hvc_immediate on Kick.
#   H5: carrick-vmm-hvf/src/trap.rs reverts vtimer kick check to is_aarch64_hvc_kick(.
set -uo pipefail
repo=$(git rev-parse --show-toplevel) || exit 2
base_sha=$(git -C "$repo" rev-parse HEAD) || exit 2
abi=$repo/crates/carrick-el1-abi/src/lib.rs
hal=$repo/crates/carrick-hal/src/aarch64.rs
hvf=$repo/crates/carrick-vmm-hvf/src/trap.rs
out=${MUTANT_OUT:-$repo/target/mutants-2682}
mkdir -p "$out"
dirty=$(git -C "$repo" status --porcelain -- "$abi" "$hal" "$hvf") || exit 2
if [ -n "$dirty" ]; then
    echo "refusing: uncommitted edits in mutated files; commit them first" >&2
    exit 2
fi
restore() { git -C "$repo" checkout "$base_sha" -- "$abi" "$hal" "$hvf"; }
cleanup() {
    local rc=$?
    if ! restore; then
        echo "error: failed to restore mutated files to $base_sha" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT

replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    H1) replace '        AARCH64_HVC_KICK_IMM_U16 => HvcImmediateKind::Kick,'         '        AARCH64_HVC_KICK_IMM_U16 => HvcImmediateKind::Unknown(AARCH64_HVC_KICK_IMM_U16),' "$abi" ;;
    H2) replace '    is_aarch64_hvc_exception(syndrome).then(|| classify_hvc_immediate((syndrome & 0xffff) as u16))'         '    Some(classify_hvc_immediate((syndrome & 0xffff) as u16))' "$hal" ;;
    H3) replace '    is_aarch64_svc_exception(syndrome)
        || classify_hvc_syndrome(syndrome) == Some(HvcImmediateKind::SyscallOrFault)'         '    is_aarch64_svc_exception(syndrome)
        || matches!(classify_hvc_syndrome(syndrome), Some(HvcImmediateKind::SyscallOrFault | HvcImmediateKind::Unknown(_)))' "$hal" ;;
    H4) replace '                HvcImmediateKind::Kick => Self::Kick,'         '                HvcImmediateKind::Kick => Self::Fault,' "$abi" ;;
    H5) replace '                        && carrick_aarch64::mailbox::classify_hvc_syndrome(exit.exception.syndrome)
                            == Some(carrick_aarch64::mailbox::HvcImmediateKind::Kick))'         '                        && is_aarch64_hvc_kick(exit.exception.syndrome))' "$hvf" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$abi" "$hal" "$hvf"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(H1 H2 H3 H4 H5); fi
for m in "${mutants[@]}"; do
    if ! restore; then
        echo "error: restore before $m failed" >&2
        status=1
        break
    fi
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    case $m in
    H1 | H2 | H4) (cd "$repo" && cargo test --locked -p carrick-aarch64 --lib -- classify_hvc_syndrome_matches_canonical_immediates_and_exit_class hvc_immediates_classify_canonically) > "$log" 2>&1 ;;
    H3) (cd "$repo" && cargo test --locked -p carrick-hal --lib aarch64::tests) > "$log" 2>&1 ;;
    H5) (cd "$repo" && cargo test --locked -p carrick-aarch64 --lib hvf_trap_dispatch_has_no_independent_hvc_immediate_classifier) > "$log" 2>&1 ;;
    esac
    rc=$?
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ $rc != 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit $status
