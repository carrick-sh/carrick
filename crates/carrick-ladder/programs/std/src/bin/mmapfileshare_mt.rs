//! MULTI-THREADED MAP_SHARED file coherence — the missing discriminator for the
//! `go build` telemetry-counter crash.
//!
//! The single-threaded `mmapfile` probe passes under carrick `--fs host`, yet
//! `go build` crashes reading 0x0 out of a MAP_SHARED counter file. The fresh
//! trace shows the mapping is `forked=0` (a fresh exec'd VM), distinct IPA,
//! rc=0 — so the stale "post-fork stage-2 coherence" story does NOT apply. The
//! one uncontrolled difference left is THREADS: Go's telemetry counter is mmap'd
//! on one OS thread (vCPU) and read by a goroutine that can run on ANOTHER
//! thread (another vCPU). carrick uses a per-thread HVF vCPU, so a sibling vCPU
//! reading a freshly `hv_vm_map`'d alias window may not see it coherently.
//!
//! This probe reproduces that ordering deterministically:
//!   1. spawn K worker threads (→ K sibling vCPUs) and PARK them on a flag,
//!      BEFORE any alias mapping exists — exactly like Go's runtime threads,
//!   2. the MAIN thread creates a file, writes a known header via the fd, and
//!      `mmap(MAP_SHARED)`s it (establishing the alias window on the main vCPU),
//!   3. release the workers; each reads the header THROUGH the mapping on its
//!      OWN vCPU and reports whether it saw the header or stale zeros.
//!
//! Output is deterministic (booleans + an invariant count), so the harness can
//! diff carrick vs docker line-for-line. On a coherent VM every reader sees the
//! header (`readers_match=K/K`); a sibling-vCPU coherence gap shows `<K`.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::{Barrier, OnceLock};

const HEADER: u64 = 0x4361_7272_6963_6b21;
const READERS: usize = 4;
const LEN: usize = 16384;

fn main() {
    let path = at("mmapfileshare_mt");
    let file = new(&path);
    // It gets its length from a byte at its end.
    write_at(file, &[0], LEN - 1);
    let (here, mapped) = (Barrier::new(READERS + 1), OnceLock::<usize>::new());
    let matches = std::thread::scope(|threads| {
        let readers = [(); READERS].map(|()| {
            threads.spawn(|| {
                // All of them are there before anything is mapped.
                here.wait();
                let at = *mapped.wait() as *const u64;
                unsafe { at.read_volatile() == HEADER }
            })
        });
        here.wait();
        write_at(file, &HEADER.to_ne_bytes(), 0);
        let both = libc::PROT_READ | libc::PROT_WRITE;
        let at = map(file, 0, LEN, both, libc::MAP_SHARED);
        mapped.set(at as usize).expect("nobody else maps it");
        readers.map(|reader| reader.join().expect("a reader"))
    });
    println!("readers_match={matches:?}");
    unmap(*mapped.wait() as *mut u8, LEN);
    close(file);
    remove(&path);
}
