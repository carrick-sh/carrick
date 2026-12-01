#!/usr/bin/env bash
# #3312 publication mutants: the production grant witness must reject both
# an owed-overlap authentication bypass and an application-layer bypass.
# Usage: scripts/mutants/3312-owed-publication.sh  (from the checkout root)
set -u
cd "$(git rev-parse --show-toplevel)"
root=crates/carrick-core/src/mm/reservation/root.rs
frames=crates/carrick-core/src/mm/frames.rs
witness=owed_window_publication_is_refused_on_both_isas
log=/tmp/3312-owed-publication-mutant.log
status=0

run() {
    cargo test -j4 -q -p carrick-core --lib -- "$witness" >"$log" 2>&1
}

mutant() {
    local name=$1 file=$2 from=$3 to=$4
    cp "$file" "$file.orig"
    python3 - "$file" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
assert text.count(old) == 1, f"{old!r} not unique in {path}"
open(path, "w").write(text.replace(old, new, 1))
PY
    if run; then
        echo "$name SURVIVED"
        status=1
    elif grep -qE '^test result: FAILED\. 0 passed; 1 failed;' "$log" &&
        grep -qF "$witness" "$log"; then
        echo "$name killed"
    else
        echo "$name did not reach the witness ($log)"
        status=1
    fi
    mv "$file.orig" "$file"
}

run || { echo "baseline FAILED"; exit 1; }
echo "baseline ok"
mutant PB1 "$root" \
    'self.deferred().all(|owed| {' \
    'self.deferred().all(|_| true) && self.deferred().all(|owed| true || {'
mutant PB2 "$frames" \
    '        if !authenticated {' \
    '        if false && !authenticated {'
exit "$status"
