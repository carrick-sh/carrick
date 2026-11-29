#!/usr/bin/env bash
# #3338 mutants for test_lanes unit-test coverage enforcement.
# Each mutant is applied in place in this checkout and restored on exit.
#   M1: in unit_test_errors, make cover (a) always true (`|| true`);
#       unit_tests_outside_every_lane_fail must fail.
#   M2: remove the unit_test_errors call from run() and delete the
#       carrick-x86-cpl0 line from .github/workflows/ci.yml;
#       `just xtask test-lanes check` (which must exit non-zero without that
#       line) silently exits 0 instead.
#   M3: in resolve(), accept `lib` without validating its value;
#       lib_exemption_needs_manual_and_a_reason must fail.
set -uo pipefail

repo=$(git rev-parse --show-toplevel)
file=$repo/crates/carrick-xtask/src/test_lanes.rs
ci=$repo/.github/workflows/ci.yml
out=${MUTANT_OUT:-$repo/target/mutants-g2}
mkdir -p "$out"
trap 'git -C "$repo" checkout -- "$file" "$ci"' EXIT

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
        replace \
            '          cargo test --locked --offline -p carrick-x86-cpl0 --lib
' \
            '' \
            "$ci"
        ;;
    M3)
        replace \
            '                if key == "lib" {
                    let valid = value.as_object().is_some_and(|table| {
                        table.get("lane").and_then(Value::as_str) == Some("manual")
                            && table
                                .get("reason")
                                .and_then(Value::as_str)
                                .is_some_and(|r| !r.trim().is_empty())
                    });
                    if !valid {
                        errors.push(format!(
                            "{name}: test-lanes.lib must be {{ lane = \"manual\", reason }} with a non-empty reason"
                        ));
                    }
                    continue;
                }' \
            '                if key == "lib" { continue; }'
        ;;
    *)
        echo "unknown mutant $1" >&2
        return 2
        ;;
    esac
    if git -C "$repo" diff --quiet -- "$file"; then
        echo "mutant $1 did not apply to $file" >&2
        return 2
    fi
    if [ "$1" = M2 ] && git -C "$repo" diff --quiet -- "$ci"; then
        echo "mutant M2 did not apply to $ci" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3); fi
for m in "${mutants[@]}"; do
    git -C "$repo" checkout -- "$file" "$ci"
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    if [ "$m" = M2 ]; then
        (cd "$repo" && just xtask test-lanes check) > "$log" 2>&1
        rc=$?
        if [ "$rc" -eq 0 ]; then
            echo "$m KILLED (test-lanes check falsely exited 0 with carrick-x86-cpl0 uncovered)"
        else
            echo "$m SURVIVED (test-lanes check exited $rc)"; status=1
        fi
        continue
    fi

    if [ "$m" = M1 ]; then
        test_name=unit_tests_outside_every_lane_fail
    else
        test_name=lib_exemption_needs_manual_and_a_reason
    fi
    (cd "$repo" && cargo test --locked -p carrick-xtask --lib "$test_name") > "$log" 2>&1
    rc=$?
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ "$rc" -ne 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit "$status"
