//! MAP_SHARED file-mapping conformance: a plain store works, but an ATOMIC
//! read-modify-write (LDADD/LDXR) on a file-backed MAP_SHARED page is what Go's
//! telemetry counter does, and it faults under carrick `--fs host` while docker
//! handles it. Each step prints a deterministic line; the harness diffs carrick
//! vs Linux line-for-line, so the first missing line pinpoints the failing op.
//!
//! run-elf's rootfs is empty, so /tmp is created first; the file lives there so
//! the MAP_SHARED mapping is backed by a real host file under `--fs host`.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

fn main() {
    let path = at("mmapfile_probe");
    let file = new(&path);
    let len = page();
    cut(file, len);
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, len, both, libc::MAP_SHARED);
    let [first, other] = [0, 64].map(|at| unsafe { &*there.add(at).cast::<AtomicU64>() });
    // Each kind of access, on a page of the file: a store, an addition and an exchange, all in one piece.
    first.store(0x1122_3344_5566_7788, SeqCst);
    println!("store={:#x}", first.load(SeqCst));
    first.store(0, SeqCst);
    println!(
        "add={} then {}",
        first.fetch_add(1, SeqCst),
        first.load(SeqCst)
    );
    println!(
        "add_at_64={} then {}",
        other.fetch_add(7, SeqCst),
        other.load(SeqCst)
    );
    println!(
        "exchange={:?}",
        first.compare_exchange(1, 42, SeqCst, SeqCst)
    );
    println!(
        "no_exchange={:?}",
        first.compare_exchange(1, 43, SeqCst, SeqCst)
    );
    unsafe { must(libc::msync(there.cast(), len, libc::MS_SYNC)) };
    println!("file_has={:?}", [0, 64].map(|at| read_at(file, 8, at)[0]));
    unmap(there, len);
    close(file);
    remove(&path);
}
