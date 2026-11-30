#!/usr/bin/env bash
# Each mutant must fail its named test assertion. A build failure does not count.
# Build the temporary edited sources once and select one mutation per test run.
set -euo pipefail
unset CARGO_TARGET_DIR
export JOBS=4 CARGO_BUILD_JOBS=4

repo=$(git rev-parse --show-toplevel)
log_dir=${CARRICK_MUTANT_LOG_DIR:-$(mktemp -d)}
mkdir -p "$log_dir"
log_dir=$(cd "$log_dir" && pwd)
tree=$(mktemp -d)
git -C "$repo" worktree add --quiet --detach "$tree" HEAD
trap 'git -C "$repo" worktree remove --force "$tree"' EXIT

root=dispatch::mem::delegated_tests::proc_maps_run_root_shows_exact_guest_rows
child=dispatch::mem::delegated_tests::proc_maps_fork_child_shows_exact_owner_rows
fallback=vfs::proc::tests::proc_maps_without_a_snapshot_does_not_fabricate_rows

mutate() {
    python3 - "$1" "$tree" <<'PY'
import sys
from pathlib import Path

name, tree = sys.argv[1:]
kernel = Path(tree) / "crates/carrick-kernel/src"
renderer = kernel / "vfs/proc.rs"
match name:
    case "carrier":
        path = kernel / "dispatch/mem/anonymous.rs"
        old = """    fn proc_regions_from(&self, root: Option<&[Mapping]>) -> Option<Vec<GuestVma>> {
        let mut rows = Vec::new();"""
        new = old + """
        if std::env::var("CARRICK_PROC_MAPS_MUTANT").as_deref() == Ok("carrier") {
        rows.push(GuestVma {
            range: ProcMapsEntry {
                start: crate::memory::LINUX_EL0_TRAMPOLINE_BASE,
                end: crate::memory::LINUX_EL0_TRAMPOLINE_BASE + crate::memory::LINUX_EL0_TRAMPOLINE_SIZE,
                read: true, write: false, execute: true, sharing: ProcMapSharing::Private,
                path: String::new(),
            },
            kind: GuestVmaKind::Anonymous, file_offset: 0, file_identity: None,
        });
        }
"""
    case "address":
        path = renderer
        old = "        let r = if region.read { 'r' } else { '-' };"
        new = """        let label = if region.start == crate::memory::LINUX_MMAP_BASE
            && std::env::var("CARRICK_PROC_MAPS_MUTANT").as_deref() == Ok("address") {
            "[carrick-mmap]"
        } else { label };
""" + old
    case "child":
        path = kernel / "dispatch/mem/anonymous.rs"
        old = """    fn proc_regions_from(&self, root: Option<&[Mapping]>) -> Option<Vec<GuestVma>> {
        let mut rows = Vec::new();"""
        new = old + """
        if self.owner_rows_exclusive
            && std::env::var("CARRICK_PROC_MAPS_MUTANT").as_deref() == Ok("child") {
            return None;
        }
"""
    case "fallback":
        path = renderer
        old = "fn synthetic_proc_maps(ctx: &OpenContext<'_>) -> String {"
        new = old + """
    if ctx.address_space_regions().is_none()
        && std::env::var("CARRICK_PROC_MAPS_MUTANT").as_deref() == Ok("fallback") {
        return format!("00400000-00410000 r-xp 00000000 00:00 0 {}\\n",
            ctx.executable_path().unwrap_or(""));
    }
"""
    case "named-bss":
        path = kernel / "dispatch/mem/vma.rs"
        old = """                !is_stack && !is_heap && !is_special && fm.start <= start && fm.end >= end
            });
            let file_page_offset"""
        new = old.replace("            });", """            }).or_else(|| {
                if std::env::var("CARRICK_PROC_MAPS_MUTANT").as_deref() != Ok("named-bss") {
                    return None;
                }
                file_mappings.last().filter(|fm| fm.end == start)
            });""")
    case _:
        raise SystemExit(f"unknown mutant: {name}")

source = path.read_text()
if source.count(old) != 1:
    raise SystemExit(f"{name}: expected one mutation site in {path}")
path.write_text(source.replace(old, new))
PY
}

for mutant in child carrier address fallback named-bss; do
    mutate "$mutant"
done

status=0
for mutant in carrier address child fallback named-bss; do
    case "$mutant" in
        child) witness=$child ;;
        fallback) witness=$fallback ;;
        *) witness=$root ;;
    esac
    log=$log_dir/3410-mutant-$mutant.log
    if (cd "$tree" && CARRICK_PROC_MAPS_MUTANT="$mutant" cargo test -j4 -p carrick-kernel --lib -- "$witness" --exact) >"$log" 2>&1; then
        printf '%s survived %s (%s)\n' "$mutant" "$witness" "$log"
        status=1
    elif grep -Fq "test $witness ... FAILED" "$log" && grep -Fq 'assertion `left == right` failed' "$log"; then
        printf '%s killed by %s (%s)\n' "$mutant" "$witness" "$log"
    else
        printf '%s did not reach the named assertion (%s)\n' "$mutant" "$log"
        status=1
    fi
done
exit "$status"
