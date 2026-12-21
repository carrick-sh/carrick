#!/usr/bin/env bash
# Mutants for the batched stopped-vCPU register read (#3113, #4250). Each one
# must turn the witness red by assertion; a build failure never counts.
# Run in a clean checkout on Linux x86_64 with /dev/kvm. Exits 0 only if the
# unmodified tree is green and every mutant is killed.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
export CARRICK_REQUIRE_KVM=1
snapshot=crates/carrick-x86/src/bringup_fns.rs
kvm=crates/carrick-vmm-kvm/src/kvm_x86_engine.rs
witness=snapshot_reads_the_register_file_once
test_cmd=(cargo --locked test -p carrick-vmm-kvm --lib "$witness")
active=
restore() {
    [[ -z $active ]] || git restore --source=HEAD -- "$active"
    active=
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# mutant <id> <file> <sed edit> <expected text>
mutant() {
    local id=$1 file=$2 edit=$3 text=$4 rc=0
    git diff --quiet HEAD -- "$file" || { echo "$file is not clean"; exit 2; }
    active=$file
    sed -i "$edit" "$file"
    git diff -- "$file" > "$logs/$id.diff"
    [[ -s $logs/$id.diff ]] || { echo "$id changed nothing"; exit 2; }
    "${test_cmd[@]}" > "$logs/$id.log" 2>&1 || rc=$?
    restore
    if [[ $rc != 101 ]] || ! grep -Fq "$witness ... FAILED" "$logs/$id.log" \
        || ! grep -Fq -- "$text" "$logs/$id.log"; then
        echo "$id SURVIVED or did not build (exit $rc): $logs/$id.log"
        exit 1
    fi
    echo "$id killed: $(grep -F -m1 -- "$text" "$logs/$id.log")"
}

"${test_cmd[@]}" > "$logs/before.log" 2>&1
# R1: main's shape, one ioctl per register.
mutant R1 "$snapshot" \
    's/    c.get_gprs(&FRAME, &mut frame)?;/    for (slot, reg) in frame.iter_mut().zip(FRAME) { *slot = c.get_gpr(reg)?; }/' \
    '(KVM_GET_REGS, KVM_GET_SREGS) for one snapshot'
# R2: two registers of the batch swapped.
mutant R2 "$snapshot" 's/let \[gprs @ \.\., rip, rflags,/let [gprs @ .., rflags, rip,/' \
    'assertion `left == right` failed'
# R3: the last exit's mirror instead of the registers as they are now.
mutant R3 "$kvm" 's/None => gprs.insert(self.read_regs()?),/None => gprs.insert(self.run_map().synced_regs().regs),/' \
    'assertion `left == right` failed'
"${test_cmd[@]}" > "$logs/after.log" 2>&1
echo "Green on the restored tree, 3 mutants killed. Logs in $logs"
