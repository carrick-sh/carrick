#!/usr/bin/env bash
# #3312 mutants: each edit of the owed-return supply rule must fail the
# neutral witness `fault_supply_never_covers_an_owed_return`.
# Usage: scripts/mutants/3312-owed-supply.sh  (from the checkout root)
set -u
cd "$(git rev-parse --show-toplevel)"
root=crates/carrick-core/src/mm/reservation/root.rs
fault=crates/carrick-core/src/mm/fault.rs
witness=fault_supply_never_covers_an_owed_return
status=0
run() {
    cargo test -q -p carrick-core --lib -- --exact "mm::reservation::root::tests::$witness" > /tmp/3312-mutant.log 2>&1
}
mutant() {
    local name=$1 file=$2 from=$3 to=$4
    cp "$file" "$file.orig"
    python3 - "$file" "$from" "$to" <<'EOF'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
assert text.count(old) == 1, f"{old!r} not unique in {path}"
open(path, "w").write(text.replace(old, new, 1))
EOF
    if run; then
        echo "$name SURVIVED"
        status=1
    else
        echo "$name killed by $(grep -m1 -oE 'panicked at [^ ]+' /tmp/3312-mutant.log || echo 'a compile error')"
    fi
    mv "$file.orig" "$file"
}
run || { echo "baseline FAILED"; exit 1; }
echo "baseline ok"
# OS1: the fault window never asks whether its page is owed.
mutant OS1 "$fault" "    if root.owed_return_at(va.raw() & !4095) {" "    if false && root.owed_return_at(va.raw() & !4095) {"
# OS2: the window is not clipped below the page.
mutant OS2 "$root" "                start = start.max(owed.range.end());" "                let _ = owed;"
# OS3: the window is not clipped above the page.
mutant OS3 "$root" "                end = end.min(owed.range.start());" "                let _ = owed;"
# OS4: the owed page itself is planned (no refusal in the root).
mutant OS4 "$root" "            } else {
                return Err(Refusal::Busy);
            }" "            }"
# OS5: owed_return_at answers by the start only.
mutant OS5 "$root" "        self.deferred().any(|owed| owed.range.contains(page))" "        self.deferred().any(|owed| owed.range.start() == page)"
exit $status
