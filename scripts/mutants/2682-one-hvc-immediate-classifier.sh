#!/usr/bin/env bash
# #2682 mutants of the single canonical AArch64 HVC immediate classifier.
#   H1: classify_hvc_immediate drops Kick (imm #4) into Unknown.
#   H2: classify_hvc_syndrome omits the is_aarch64_hvc_exception class check.
set -uo pipefail
repo=$(git rev-parse --show-toplevel) || exit 2
base_sha=$(git -C "$repo" rev-parse HEAD) || exit 2
mailbox=$repo/crates/carrick-aarch64/src/mailbox.rs
out=${MUTANT_OUT:-$repo/target/mutants-2682}
mkdir -p "$out"
dirty=$(git -C "$repo" status --porcelain -- "$mailbox") || exit 2
if [ -n "$dirty" ]; then
    echo "refusing: uncommitted edits in $mailbox; commit them first" >&2
    exit 2
fi
restore() { git -C "$repo" checkout "$base_sha" -- "$mailbox"; }
cleanup() {
    local rc=$?
    if ! restore; then
        echo "error: failed to restore $mailbox to $base_sha" >&2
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
    H1) replace '        AARCH64_HVC_KICK_IMM_U16 => HvcImmediateKind::Kick,'         '        AARCH64_HVC_KICK_IMM_U16 => HvcImmediateKind::Unknown(AARCH64_HVC_KICK_IMM_U16),' "$mailbox" ;;
    H2) replace '    carrick_hal::is_aarch64_hvc_exception(syndrome)
        .then(|| classify_hvc_immediate((syndrome & 0xffff) as u16))'         '    Some(classify_hvc_immediate((syndrome & 0xffff) as u16))' "$mailbox" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$mailbox"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(H1 H2); fi
for m in "${mutants[@]}"; do
    if ! restore; then
        echo "error: restore before $m failed" >&2
        status=1
        break
    fi
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    (cd "$repo" && cargo test --locked -p carrick-aarch64 --lib -- classify_hvc_syndrome_matches_canonical_immediates_and_exit_class hvc_immediates_classify_canonically) > "$log" 2>&1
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
