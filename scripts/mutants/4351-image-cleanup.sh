#!/usr/bin/env bash
# #4351: image cleanup must never delete layers of an image it cannot read.
# Break the fix one line at a time; each named witness must fail.
# Usage: scripts/mutants/4351-image-cleanup.sh  (Linux, from a clean checkout)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
entries=crates/carrick-image/src/entries.rs
commands=crates/carrick-cli/src/commands.rs
logs=${LOG_DIR:-$(mktemp -d)}
git diff --quiet HEAD -- "$entries" "$commands" || { echo "commit first"; exit 2; }
trap 'git restore --worktree -- "$entries" "$commands"' EXIT
status=0
image=(cargo test --locked -q -p carrick-image --lib --)
cli=(cargo test --locked -q -p carrick-cli --no-default-features
    --features syscall-shim,platform-linux --test cli --)

mutant() { # name, file, old text, new text, witness, command...
    local name=$1 file=$2 old=$3 new=$4 witness=$5 rc=0
    shift 5
    OLD=$old NEW=$new python3 - "$file" <<'PY'
import os, sys
path = sys.argv[1]
text = open(path).read()
assert text.count(os.environ["OLD"]) == 1, f"{os.environ['OLD']!r} not unique in {path}"
open(path, "w").write(text.replace(os.environ["OLD"], os.environ["NEW"]))
PY
    "$@" "$witness" >"$logs/$name.log" 2>&1 || rc=$?
    if [[ $rc != 0 ]] && grep -q "0 passed; 1 failed" "$logs/$name.log"; then
        echo "$name killed by $witness"
    else
        echo "$name NOT killed by $witness (rc=$rc, $logs/$name.log)"
        status=1
    fi
    git restore --worktree -- "$file"
}

"${image[@]}" >"$logs/base-image.log" 2>&1 || { echo "baseline fails"; exit 1; }
stops=a_damaged_image_stops_layer_cleanup_until_it_is_removed
"${cli[@]}" "$stops" >"$logs/base-cli.log" 2>&1 || { echo "baseline fails"; exit 1; }
echo "baseline ok"

unread=gc_deletes_nothing_when_an_entry_cannot_be_read
platforms=gc_keeps_every_blob_that_any_platform_names
broken=broken_entries_are_listed_and_removed_by_id
mutant M1 "$entries" 'if unreadable.is_empty() {' 'if true {' "$unread" "${image[@]}"
mutant M2 "$entries" '| ScannedEntry::Unnamed { blobs, .. } => {' \
    '=> { used.extend(blobs); } ScannedEntry::Unnamed { mut blobs, .. } => { blobs.clear();' \
    gc_keeps_the_layers_of_an_image_whose_name_does_not_parse "${image[@]}"
mutant M3 "$entries" '[SUMMARY, MANIFEST, CONFIG]' '[SUMMARY]' "$unread" "${image[@]}"
mutant M4 "$entries" ' && !root.is_symlink()' '' "$unread" "${image[@]}"
mutant M5 "$entries" 'std::iter::once(&manifest.config).chain(&manifest.layers)' \
    '&manifest.layers' "$platforms" "${image[@]}"
mutant M6 "$entries" '.chain(summary.layers.iter()' '.take(0).chain(summary.layers.iter()' \
    "$platforms" "${image[@]}"
mutant M7 "$entries" 'std::fs::remove_dir(&entry.dir)' 'std::fs::remove_dir_all(&entry.dir)' \
    "$broken" "${image[@]}"
mutant M8 "$entries" 'listing.broken.push(entry);' 'drop(entry);' "$broken" "${image[@]}"
mutant M9 "$commands" '            cleanup?;' '            drop(cleanup);' "$stops" "${cli[@]}"
exit "$status"
