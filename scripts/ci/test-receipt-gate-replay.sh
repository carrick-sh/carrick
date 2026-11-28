#!/usr/bin/env bash
# Known answer for the carried-failure gate steps (#2818): replay the kvm and
# el1-native gate jobs' workflow steps on real main pushes, with main's xtask
# and with the head's, through scripts/ci/replay-receipt-gate.py.
#
# usage: scripts/ci/test-receipt-gate-replay.sh MAIN_XTASK HEAD_XTASK WORK_DIR
#
# MAIN_XTASK is a release carrick-xtask built from a main that predates
# carrying; HEAD_XTASK one built from this branch. Needs a `gh` login that
# can read Actions artifacts; the pushes below replay only while their
# receipts are within the repository's artifact retention. Prints one REPLAY line per leg and a final
# `REPLAY-SUMMARY pass=<n> fail=<n>`; exits 0 only when every leg passes.
set -uo pipefail
main_xtask=${1:?main xtask}
head_xtask=${2:?head xtask}
work=${3:?work dir}
root=$(git rev-parse --show-toplevel)
workflow=${REPLAY_WORKFLOW:-.github/workflows/kernel-runtime.yml}
pass=0 fail=0

leg() {
  local name=$1
  shift
  if [[ -n ${REPLAY_LEGS:-} && " $REPLAY_LEGS " != *" $name "* ]]; then
    return
  fi
  echo "LEG $name"
  if python3 "$root/scripts/ci/replay-receipt-gate.py" --source "$root" --workflow "$workflow" --work "$work/$name" "$@"; then
    ((pass += 1))
  else
    ((fail += 1))
  fi
}

# A green ten-commit push: 14edb7738 on 692ec387a.
green=(--tip 14edb7738415c0c19c36abbfd39f30f8c0cd5e86 --before 692ec387a84a949445f203c1645a8fa21e859376)
green_before=692ec387a84a949445f203c1645a8fa21e859376
for lane in kvm el1-native; do
  # The landing push: event.before (the selector) and the baseline predate
  # carrying. The old selector picks the newest receipt, the old gate passes,
  # and the step writes a `predates` record naming the candidate's receipt.
  leg "$lane-landing" --lane "$lane" "${green[@]}" \
    --selector-xtask "$main_xtask" --baseline-xtask "$main_xtask" \
    --expect-baseline "$green_before" --expect-record-origin predates --expect-unresolved empty
  # A later push: the selector requires a gate record and the gate carries.
  # The base's record (served as its own gate's upload) makes it a judged
  # base; the gate writes its own `gate` record.
  leg "$lane-carrying" --lane "$lane" "${green[@]}" \
    --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record "$green_before" \
    --expect-baseline "$green_before" --expect-record-origin gate --expect-unresolved empty
  # No judged base in reach (no record anywhere, as after a red landing
  # push): the selector walks past every unjudged receipt to its 50-commit
  # bound and no comparison is made; the owner seeds main.
  leg "$lane-unseeded" --lane "$lane" "${green[@]}" \
    --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
    --expect-select-exit 1 --expect-select-output "refusing to search farther"
done

kvm=test:kvm-tests:x86_kvm_run::
leader=test:kvm-tests:cpl0_entry::production_leader_queued_behind_a_polling_worker_runs_when_its_slice_ends

# A red push behind the old gate (3d67a87f9 on b4ca9740e, 3 NEW): no record,
# so its receipt never becomes a judged base.
leg kvm-red-landing --lane kvm \
  --tip 3d67a87f9686f51a8eca53c16cad89ca88810b11 --before b4ca9740e39f8350ccfba439f849dc58910539be \
  --selector-xtask "$main_xtask" --baseline-xtask "$main_xtask" \
  --expect-gate-exit 1 --expect-record-origin none
# The same push carrying: red, and its record keeps the 3 keys against b4ca9740e.
leg kvm-red-carrying --lane kvm \
  --tip 3d67a87f9686f51a8eca53c16cad89ca88810b11 --before b4ca9740e39f8350ccfba439f849dc58910539be \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record b4ca9740e39f8350ccfba439f849dc58910539be \
  --expect-gate-exit 1 --expect-record-origin gate --expect-unresolved nonempty \
  --expect-key "${kvm}mounted_static_x86_two_live_mms_have_private_anonymous_leaves=b4ca9740e39f8350ccfba439f849dc58910539be"
# The next push (96b384dfe) passes all three again: RESOLVED, green, empty record.
leg kvm-red-resolved --lane kvm \
  --tip 96b384dfeaf5da656518dff949c6d7722e89c1a1 --before 3d67a87f9686f51a8eca53c16cad89ca88810b11 \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "3d67a87f9686f51a8eca53c16cad89ca88810b11=$work/kvm-red-carrying/workspace/gate-record/gate-record.json" \
  --expect-baseline 3d67a87f9686f51a8eca53c16cad89ca88810b11 --expect-record-origin gate --expect-unresolved empty

# A red push past a cancelled one (b69a2754a on 3708f5f04, which has no
# receipt, so the base is 1ff485f4c): 2 NEW, both carried in the record. The
# baseline is not event.before, so it is a depth-1 checkout (reuse=false).
leg kvm-carry-1 --lane kvm \
  --tip b69a2754a0dff66a0dc9225ab7f17444de347c14 --before 3708f5f04968a3f8bc9c4a64e127f062c7e5e4be \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record 1ff485f4c533e4732c47be2ceb78d74eae1ad909 \
  --expect-baseline 1ff485f4c533e4732c47be2ceb78d74eae1ad909 --expect-gate-exit 1 --expect-record-origin gate \
  --expect-key "$leader=1ff485f4c533e4732c47be2ceb78d74eae1ad909" \
  --expect-key "${kvm}mounted_static_x86_thread_vfork_exec_matches_native=1ff485f4c533e4732c47be2ceb78d74eae1ad909"
# The next push (459f666fe): the old gate saw 1 NEW and missed that the
# leader test still failed. Carrying keeps it red against 1ff485f4c (CARRIED),
# resolves the vfork test, and adds the fresh key against b69a2754a.
leg kvm-carry-2 --lane kvm \
  --tip 459f666fe8a8c8512fb34554a0c5e4541b7bc57e --before b69a2754a0dff66a0dc9225ab7f17444de347c14 \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "b69a2754a0dff66a0dc9225ab7f17444de347c14=$work/kvm-carry-1/workspace/gate-record/gate-record.json" \
  --expect-baseline b69a2754a0dff66a0dc9225ab7f17444de347c14 --expect-gate-exit 1 --expect-record-origin gate \
  --expect-key "$leader=1ff485f4c533e4732c47be2ceb78d74eae1ad909" \
  --expect-key "${kvm}mounted_static_x86_fault_death_leaves_the_cpu_to_faulting_siblings=b69a2754a0dff66a0dc9225ab7f17444de347c14" \
  --expect-no-key "${kvm}mounted_static_x86_thread_vfork_exec_matches_native"

# The head selector consumes the actual predates record written by kvm-landing.
leg kvm-predates-chain --lane kvm \
  --tip 20a21a3e4c962206b22d1b21bb51dc48ba1158f7 --before 14edb7738415c0c19c36abbfd39f30f8c0cd5e86 \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "14edb7738415c0c19c36abbfd39f30f8c0cd5e86=$work/kvm-landing/workspace/gate-record/gate-record.json" \
  --expect-baseline 14edb7738415c0c19c36abbfd39f30f8c0cd5e86 --expect-record-origin gate --expect-unresolved empty

# The push at event.before has a receipt, but its gate did not judge it.
leg kvm-walk-past-unjudged --lane kvm \
  --tip 96b384dfeaf5da656518dff949c6d7722e89c1a1 --before 3d67a87f9686f51a8eca53c16cad89ca88810b11 \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record b4ca9740e39f8350ccfba439f849dc58910539be \
  --expect-baseline b4ca9740e39f8350ccfba439f849dc58910539be --expect-record-origin gate --expect-unresolved empty

for lane in kvm el1-native; do
  leg "$lane-seed-explicit" --lane "$lane" --seed-dispatch explicit "${green[@]}" \
    --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
    --expect-record-origin seed --expect-unresolved empty
done

red_tip=3d67a87f9686f51a8eca53c16cad89ca88810b11
red_base=b4ca9740e39f8350ccfba439f849dc58910539be
leg kvm-seed-routine --lane kvm --seed-dispatch routine --tip "$red_tip" --before "$red_base" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --expect-record-origin none
# Only the red push has a record. The root-select failure reappears at c5f987037.
leg kvm-after-routine-dispatch --lane kvm \
  --tip c5f987037974d463379000e52a6b53a8d40835a6 --before 96b384dfeaf5da656518dff949c6d7722e89c1a1 \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$red_tip=$work/kvm-red-carrying/workspace/gate-record/gate-record.json" \
  --expect-baseline "$red_tip" --expect-gate-exit 1 --expect-record-origin gate \
  --expect-key "${kvm}mounted_static_x86_root_select_host_descriptors_match_native=$red_base" \
  --expect-gate-output "CARRIED  ${kvm}mounted_static_x86_root_select_host_descriptors_match_native"

echo "REPLAY-SUMMARY pass=$pass fail=$fail"
((pass > 0 && fail == 0))
