#!/usr/bin/env bash
# #4351: image cleanup must never delete layers of an image it cannot read, and
# removing a damaged entry must never delete a link, nor anything through one.
# Break the fix one line at a time; each named witness must fail.
# Usage: scripts/mutants/4351-image-cleanup.sh  (Linux, from a clean checkout)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
entries=crates/carrick-image/src/entries.rs
held=crates/carrick-image/src/held_dir.rs
commands=crates/carrick-cli/src/commands.rs
lifecycle=crates/carrick-cli/src/lifecycle.rs
handlers=crates/carrick-cli/src/serve/handlers.rs
files=("$entries" "$held" "$commands" "$lifecycle" "$handlers")
logs=${LOG_DIR:-$(mktemp -d)}
git diff --quiet HEAD -- "${files[@]}" || { echo "commit first"; exit 2; }
trap 'git restore --worktree -- "${files[@]}"' EXIT
status=0
image=(cargo test --locked -q -p carrick-image --lib --)
cli=(cargo test --locked -q -p carrick-cli --no-default-features
    --features syscall-shim,platform-linux --test cli --)
api=(cargo test --locked -q -p carrick-cli --no-default-features
    --features syscall-shim,platform-linux --bin carrick --)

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
mutant M5 "$entries" 'blobs.extend(optional_blob_name(&manifest_path, &manifest.config.digest)?);' '' \
    "$platforms" "${image[@]}"
mutant M6 "$entries" 'blobs.extend(optional_blob_name(&summary_path, digest)?);' 'let _ = digest;' \
    "$platforms" "${image[@]}"
mutant M7 "$entries" 'RemovableEntry::find(self.root(), &entry.dir)?.remove()?;' \
    'RemovableEntry::find(self.root(), &entry.dir)?; std::fs::remove_dir_all(&entry.dir)?;' \
    "$broken" "${image[@]}"
mutant M8 "$entries" 'listing.broken.push(entry);' 'drop(entry);' "$broken" "${image[@]}"
mutant M9 "$commands" 'Err(skipped @ carrick_image::CleanupError::Unreadable(_)) => {' \
    'Err(skipped @ carrick_image::CleanupError::Unreadable(_)) if false => {' "$stops" "${cli[@]}"
mutant M10 "$commands" 'eprintln!("Warning: {:#}", crate::lifecycle::explain_cleanup(skipped));' \
    'drop(skipped);' "$stops" "${cli[@]}"
links=a_broken_entry_at_or_behind_a_link_is_not_removed
nested=removing_a_broken_entry_keeps_what_is_nested_in_it
mutant M11 "$held" 'name.0, OFlags::NOFOLLOW)' 'name.0, OFlags::empty())' "$links" "${image[@]}"
mutant M12 "$entries" 'Some(FileType::Symlink) => return Err(NotRemovable::Link(dir.join(file))),' \
    'Some(FileType::Symlink) => files.push(name),' "$nested" "${image[@]}"
mutant M13 "$entries" 'layer_blob_name(&summary_path, &layer.digest)?);' \
    'optional_blob_name(&summary_path, &layer.digest)?.unwrap_or(BlobName::new("")));' \
    "$unread" "${image[@]}"
mutant M14 "$entries" 'let pool = self.pool_blobs()?;
        let used = UsedBlobs::from_scan(self.scan());' \
    'let used = UsedBlobs::from_scan(self.scan());
        let pool = self.pool_blobs()?;' \
    gc_keeps_a_blob_stored_while_it_reads_the_entries "${image[@]}"
mutant M15 "$entries" 'None | Some(FileType::Directory) => {}' \
    'None => {} Some(FileType::Directory) => files.push(name),' "$nested" "${image[@]}"
mutant M16 "$commands" 'stopped = true;' '' a_refused_removal_runs_no_cleanup "${cli[@]}"
mutant M17 "$lifecycle" 'Some(refusal) => refusal.to_string(),' \
    'Some(_) => "remove it with `carrick rmi <id>`.".into(),' \
    rmi_refuses_a_link_to_an_unmounted_disk "${cli[@]}"
mutant M18 "$handlers" 'Err(refusal) => (409,' 'Err(refusal) => (500,' \
    deleting_a_link_to_an_unmounted_disk_is_a_conflict "${api[@]}"
inside=removing_an_image_keeps_the_damaged_entries_inside_it
mutant M19 "$entries" 'if let Some(reason) = entry.not_removable {' \
    'if let Some(reason) = entry.not_removable.filter(|_| false) {' "$inside" "${image[@]}"
mutant M20 "$entries" 'if !names.next().is_none_or(is_platform) || names.next().is_some() {' \
    'if false {' "$inside" "${image[@]}"
exit "$status"
