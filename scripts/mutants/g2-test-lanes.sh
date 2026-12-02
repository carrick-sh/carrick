#!/usr/bin/env bash
# #3338 / #3383 mutants for test_lanes unit-test coverage enforcement.
# Each mutant is applied in place in this checkout and restored on exit.
#   M1: in unit_test_errors, make cover (a) always true (`|| true`);
#       unit_tests_outside_every_lane_fail must fail.
#   M2: remove the unit_test_errors call from run();
#       check_run_rejects_uncovered_unit_package (which runs `run(Check)` on a
#       minimal workspace with an uncovered unit-test crate) must fail.
#   M3: in resolve(), accept a `lib-lane` table without validating it;
#       lib_exemption_needs_manual_and_a_reason must fail.
#   M4: in resolve(), skip a `lib` key inside `test-lanes`;
#       lib_exemption_needs_manual_and_a_reason must fail.
#   M5: single-sided workflow mutant removing only the `carrick-x86-cpl0 --lib`
#       line from .github/workflows/ci.yml; `just xtask test-lanes check` must
#       exit non-zero and name `carrick-x86-cpl0: has lib/bin unit tests`.
#   M6: single-sided comment mutant turning `carrick-x86-cpl0 --lib` into a
#       shell comment in .github/workflows/ci.yml; `just xtask test-lanes check`
#       must exit non-zero and name `carrick-x86-cpl0: has lib/bin unit tests`.
set -uo pipefail

repo=$(git rev-parse --show-toplevel)
file=$repo/crates/carrick-xtask/src/test_lanes.rs
ci=$repo/.github/workflows/ci.yml
out=${MUTANT_OUT:-$repo/target/mutants-g2}
mkdir -p "$out"
unset CARRICK_XTASK_BIN
trap 'git -C "$repo" checkout -- "$file" "$ci"' EXIT

# Unmutated control: ensure the witness suite passes before any mutant runs so
# environment failures (e.g. missing `just`) never read as mutant kills (#3383).
if ! (cd "$repo" && cargo test --locked -p carrick-xtask --lib test_lanes) > "$out/control.log" 2>&1; then
    echo "CONTROL FAILED: unmutated test_lanes suite did not pass (see $out/control.log)" >&2
    exit 1
fi

replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "${3:-$file}"
}

mutate() {
    case $1 in
    M1)
        replace \
            '        let in_closure = platform_closure.contains(package);' \
            '        let in_closure = platform_closure.contains(package) || true;'
        ;;
    M2)
        replace \
            '            errors.extend(unit_test_errors(
                root,
                &text,
                &workflow,
                &unit_packages,
                &platform_closure,
                &exempt_names,
            ));
' \
            ''
        ;;
    M3)
        replace \
            '            let valid = lib.as_object().is_some_and(|table| {' \
            '            let valid = lib.as_object().is_some() || lib.as_object().is_some_and(|table| {'
        ;;
    M4)
        replace \
            '            for (key, value) in declared {
                let parsed' \
            '            for (key, value) in declared {
                if key == "lib" { continue; }
                let parsed'
        ;;
    M5)
        replace \
            '          cargo test --locked --offline -p carrick-x86-cpl0 --lib
' \
            '' \
            "$ci"
        ;;
    M6)
        replace \
            '          cargo test --locked --offline -p carrick-x86-cpl0 --lib' \
            '          # cargo test --locked --offline -p carrick-x86-cpl0 --lib' \
            "$ci"
        ;;
    *)
        echo "unknown mutant $1" >&2
        return 2
        ;;
    esac
    if [ "$1" = M5 ] || [ "$1" = M6 ]; then
        if git -C "$repo" diff --quiet -- "$ci"; then
            echo "mutant $1 did not apply to $ci" >&2
            return 2
        fi
    elif git -C "$repo" diff --quiet -- "$file"; then
        echo "mutant $1 did not apply to $file" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3 M4 M5 M6); fi
for m in "${mutants[@]}"; do
    git -C "$repo" checkout -- "$file" "$ci"
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    if [ "$m" = M5 ] || [ "$m" = M6 ]; then
        (cd "$repo" && just xtask test-lanes check) > "$log" 2>&1
        rc=$?
        if [ "$rc" -ne 0 ] && grep -q 'carrick-x86-cpl0: has lib/bin unit tests' "$log"; then
            echo "$m KILLED (test-lanes check rejected uncovered carrick-x86-cpl0, rc=$rc)"
        elif [ "$rc" -ne 0 ]; then
            echo "$m NOT RUN (exited $rc without expected carrick-x86-cpl0 error; see $log)"; status=1
        else
            echo "$m SURVIVED (test-lanes check exited 0)"; status=1
        fi
        continue
    fi

    case $m in
    M1) test_name=unit_tests_outside_every_lane_fail ;;
    M2) test_name=check_run_rejects_uncovered_unit_package ;;
    M3|M4) test_name=lib_exemption_needs_manual_and_a_reason ;;
    esac
    (cd "$repo" && cargo test --locked -p carrick-xtask --lib "$test_name") > "$log" 2>&1
    rc=$?
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ "$rc" -ne 0 ]; then
        echo "$m NOT RUN (rc=$rc; see $log)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit "$status"
