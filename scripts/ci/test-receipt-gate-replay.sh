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

# Recent post-5ec712d8f, pre-#4143 main pushes (no legacy
# .github/retired-tests.toml, no PR #4143 retired-test mismatch, and no
# gate-kvm-* record in the first 50 commits since the 12-13 deadlock, #4257).
resched_key="test:kvm-tests:cpl0_exit_drain_wake::failed_resched_msi_is_a_carrier_error_not_a_hang"
vfork_key="test:kvm-tests:x86_kvm_run::mounted_static_x86_parallel_vfork_exec_graph_waiters_acknowledge_shootdowns"

green_before=03e32dcf38285655793a1cb098f3df28a586ae93
green_tip=b5c7788ef5eb02d558e6b3213310b6f1cb465675
green_red=3b268347fa09217a33a5d19b7e02893eac4e884c
green_follow=004fcf2ba6fc0da0ee950b63ecc052e1188f5518
green=(--tip "$green_tip" --before "$green_before")

# Nov 28 pushes for pre-carry `main_xtask` (adee8238ae): pre-carry predates
# soft-x86/soft-a64 lanes, so `*-landing` legs run against these commits.
# No post-5ec712d8f el1-native push lacks a gate-el1-native-* record, so
# el1-native-bootstrap also uses nov_green (exits at select-baseline before
# loading retired-tests).
nov_green=(--tip 14edb7738415c0c19c36abbfd39f30f8c0cd5e86 --before 692ec387a84a949445f203c1645a8fa21e859376)
nov_green_before=692ec387a84a949445f203c1645a8fa21e859376
nov_red_tip=3d67a87f9686f51a8eca53c16cad89ca88810b11
nov_red_before=b4ca9740e39f8350ccfba439f849dc58910539be

for lane in kvm el1-native; do
  # The landing push: event.before (the selector) and the baseline predate
  # carrying. The old selector picks the newest receipt, the old gate passes,
  # and the step writes a `predates` record naming the candidate's receipt.
  leg "$lane-landing" --lane "$lane" "${nov_green[@]}" \
    --selector-xtask "$main_xtask" --baseline-xtask "$main_xtask" \
    --expect-baseline "$nov_green_before" --expect-record-origin predates --expect-unresolved empty
  # A later push: the selector requires a gate record and the gate carries.
  # The base's record (served as its own gate's upload with origin `predates`
  # for kvm; already present on GitHub for el1-native) makes it a judged base;
  # the gate writes its own `gate` record.
  if [[ $lane == kvm ]]; then
    leg "$lane-carrying" --lane "$lane" "${green[@]}" \
      --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record "$green_before" \
      --expect-baseline "$green_before" --expect-record-origin gate --expect-unresolved empty
  else
    leg "$lane-carrying" --lane "$lane" "${green[@]}" \
      --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
      --expect-baseline "$green_before" --expect-record-origin gate --expect-unresolved empty
  fi
  # No judged base in reach (no record anywhere, as after a gap past 50
  # commits): the selector still fails with BaselineWalkLimit and writes a
  # `bootstrap` record carrying every failure key in this push's own receipt
  # keyed to its own SHA (#4257).
  if [[ $lane == kvm ]]; then
    leg "$lane-bootstrap" --lane "$lane" "${green[@]}" \
      --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
      --expect-select-exit 1 --expect-select-output "refusing to search farther" \
      --expect-select-output "population changes inside the gap cannot be checked" \
      --expect-record-origin bootstrap --expect-unresolved empty
  else
    leg "$lane-bootstrap" --lane "$lane" "${nov_green[@]}" \
      --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
      --expect-select-exit 1 --expect-select-output "refusing to search farther" \
      --expect-select-output "population changes inside the gap cannot be checked" \
      --expect-record-origin bootstrap --expect-unresolved empty
  fi
done
# The next green KVM push (004fcf2ba6, walking past unjudged 3b268347fa)
# selects the clean bootstrap record (reuse=false) and passes with origin `gate`.
leg kvm-bootstrap-follow --lane kvm \
  --tip "$green_follow" --before "$green_red" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$green_tip=$work/kvm-bootstrap/workspace/gate-record/gate-record.json" \
  --expect-baseline "$green_tip" --expect-gate-exit 0 --expect-record-origin gate --expect-unresolved empty

# A red push behind the old gate (3d67a87f9 on b4ca9740e, 3 NEW): no record,
# so its receipt never becomes a judged base.
leg kvm-red-landing --lane kvm \
  --tip "$nov_red_tip" --before "$nov_red_before" \
  --selector-xtask "$main_xtask" --baseline-xtask "$main_xtask" \
  --expect-gate-exit 1 --expect-gate-output "3 NEW" --expect-record-origin none
# The same push carrying: red, and its record keeps the key against b5c7788ef5.
leg kvm-red-carrying --lane kvm \
  --tip "$green_red" --before "$green_tip" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record "$green_tip" \
  --expect-gate-exit 1 --expect-record-origin gate --expect-unresolved nonempty \
  --expect-key "$resched_key=$green_tip"
# The next push (004fcf2ba6) passes again: RESOLVED, green, empty record.
leg kvm-red-resolved --lane kvm \
  --tip "$green_follow" --before "$green_red" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$green_red=$work/kvm-red-carrying/workspace/gate-record/gate-record.json" \
  --expect-baseline "$green_red" --expect-record-origin gate --expect-unresolved empty \
  --expect-gate-output "RESOLVED $resched_key"

# A red push past an unjudged one (a32a1c4dc4 on 258ae117eb, which has no
# record, so the base is 04619d6a0b): resched_key is carried in the record.
# The baseline is not event.before, so it is a depth-1 checkout (reuse=false).
carry_base=04619d6a0b13d62f2cdaa825ab0515bbacbed5e1
carry_1=258ae117ebfe88a4dc6c66395bf8b333d5ce364a
carry_2=a32a1c4dc46f910dd0e6bc44f02d403482e4d092
carry_3=77a9435866fd36bd1a77914f6de7bc05c715acf6
carry_4=459c1bc6a5e0b25a47c695ce19b5872069932708
leg kvm-carry-1 --lane kvm \
  --tip "$carry_2" --before "$carry_1" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record "$carry_base" \
  --expect-baseline "$carry_base" --expect-gate-exit 1 --expect-record-origin gate \
  --expect-key "$resched_key=$carry_base"
# The next push (77a9435866) passes resched_key (resolved) and fails vfork_key
# (fresh against a32a1c4dc4).
leg kvm-carry-2 --lane kvm \
  --tip "$carry_3" --before "$carry_2" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$carry_2=$work/kvm-carry-1/workspace/gate-record/gate-record.json" \
  --expect-baseline "$carry_2" --expect-gate-exit 1 --expect-record-origin gate \
  --expect-key "$vfork_key=$carry_2" \
  --expect-no-key "$resched_key"

# The push at event.before has a receipt, but its gate did not judge it.
# (kvm-predates-chain is retired because pre-carry adee8238ae rejects post-Dec
# soft-x86/soft-a64 test-lanes while head rejects pre-5ec712d8f legacy
# .github/retired-tests.toml; kvm-landing proves the predates write shape and
# kvm-carrying consumes an origin=predates record on head.)
leg kvm-walk-past-unjudged --lane kvm \
  --tip "$green_follow" --before "$green_red" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record "$green_tip" \
  --expect-baseline "$green_tip" --expect-record-origin gate --expect-unresolved empty

for lane in kvm el1-native; do
  leg "$lane-seed-explicit" --lane "$lane" --seed-dispatch explicit "${green[@]}" \
    --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
    --expect-record-origin seed --expect-unresolved empty
done

# Red push with no judged base in reach (258ae117eb on 04619d6a0b): still fails
# selection, writes a `bootstrap` record carrying its failure key keyed to its own SHA.
leg kvm-red-bootstrap --lane kvm --tip "$carry_1" --before "$carry_base" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --expect-select-exit 1 --expect-select-output "refusing to search farther" \
  --expect-select-output "population changes inside the gap cannot be checked" \
  --expect-record-origin bootstrap --expect-unresolved nonempty \
  --expect-key "$resched_key=$carry_1"
# Follow-on push (a32a1c4dc4) still fails the same key: it stays CARRIED
# against the bootstrap SHA (origin `gate`, exit 1).
leg kvm-red-bootstrap-carry --lane kvm \
  --tip "$carry_2" --before "$carry_1" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$carry_1=$work/kvm-red-bootstrap/workspace/gate-record/gate-record.json" \
  --expect-baseline "$carry_1" --expect-gate-exit 1 --expect-record-origin gate --expect-unresolved nonempty \
  --expect-key "$resched_key=$carry_1" \
  --expect-gate-output "CARRIED  $resched_key"
# Follow-on push (459c1bc6a5, walking past unjudged 77a9435866 and a32a1c4dc4)
# selects the red bootstrap record, resolves resched_key on positive evidence,
# and passes with origin `gate`.
leg kvm-red-bootstrap-follow --lane kvm \
  --tip "$carry_4" --before "$carry_3" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$carry_1=$work/kvm-red-bootstrap/workspace/gate-record/gate-record.json" \
  --expect-baseline "$carry_1" --expect-gate-exit 0 --expect-record-origin gate --expect-unresolved empty \
  --expect-no-key "$resched_key" \
  --expect-gate-output "RESOLVED $resched_key"

leg kvm-seed-routine --lane kvm --seed-dispatch routine --tip "$green_red" --before "$green_tip" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --expect-record-origin none
# Only the red push has a record; resched_key passes at a3a99c50e3 and reappears
# at 2b92e13b68.
reap_base=749fdfa05d7cb6fa1c23055328dfed52154b18fa
reap_red=b3d8007328dd94e9e862ad975ccff6774d3633a1
reap_mid=a3a99c50e343e0d179fcd6a7f3241a3933772c25
reap_tip=2b92e13b686294d5acb005106e053270946176f2
leg kvm-reap-carrying-setup --lane kvm \
  --tip "$reap_red" --before "$reap_base" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" --record "$reap_base" \
  --expect-gate-exit 1 --expect-record-origin gate --expect-unresolved nonempty \
  --expect-key "$resched_key=$reap_base"
leg kvm-after-routine-dispatch --lane kvm \
  --tip "$reap_tip" --before "$reap_mid" \
  --selector-xtask "$head_xtask" --baseline-xtask "$head_xtask" \
  --record-file "$reap_red=$work/kvm-reap-carrying-setup/workspace/gate-record/gate-record.json" \
  --expect-baseline "$reap_red" --expect-gate-exit 1 --expect-record-origin gate \
  --expect-key "$resched_key=$reap_base" \
  --expect-gate-output "CARRIED  $resched_key"

echo "REPLAY-SUMMARY pass=$pass fail=$fail"
((pass > 0 && fail == 0))
