//! Faithful replica of Go's `x/telemetry/internal/counter` mappedFile layout —
//! the precise sequence that crashes `go build` under carrick `--fs host`
//! (SIGSEGV at file.go:340 inside `mappedFile.lookup`).
//!
//! The earlier `mmapfile` / `mmapfileshare_mt` probes only ever read offset 0
//! (the header page) and passed. The telemetry counter additionally:
//!   * writes a SHORT header via the fd (`WriteAt(hdr,0)`), leaving the rest of
//!     page 0 (the hash table region, offsets ~36..2084) UNWRITTEN — relied on
//!     to read back as zero through the MAP_SHARED mapping,
//!   * sparse-extends to 16 KiB via a 4-byte `WriteAt` at offset 16380 (holes in
//!     between),
//!   * reads the hash table through the mapping (`load32` at hdrLen+hashOff+h*4),
//!   * writes counter RECORDS through the mapping (`writeEntryAt`: atomic stores
//!     into `mapping.Data[off..]`) and reads them back (`entryAt`).
//!
//! This probe performs exactly those steps and prints deterministic booleans.
//! It pre-spawns worker threads (like the Go runtime) so a sibling vCPU performs
//! the lookup, matching Go's goroutine scheduling. The first divergent `false`
//! pinpoints which mapped access carrick serves incoherently.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::{
    Barrier,
    atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

const LEN: usize = 16 * 1024;
const PREFIX: &[u8] = b"# telemetry/counter file v1\n";
const NAME: &[u8] = b"go/build";
/// Where the table has the place of the record, and where that is.
const SLOT: usize = 36 + 4 * 77;
const RECORD: usize = 2112;
const THREADS: usize = 4;

fn main() {
    let path = at("telemetrymap_probe");
    let file = new(&path);
    // A short head, and a length from four bytes at the end. Nobody writes what is between them.
    write_at(file, PREFIX, 0);
    write_at(file, &[0; 4], LEN - 4);
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    must(unsafe { libc::fstat(file, &mut stat) });
    println!("len={}", stat.st_size);

    let (here, written) = (Barrier::new(THREADS + 1), Barrier::new(THREADS + 1));
    let base = AtomicU64::new(0);
    let sees = || {
        let base = base.load(SeqCst) as *const u8;
        unsafe {
            let is = |at: usize, bytes: &[u8]| {
                (bytes.iter().enumerate())
                    .all(|(i, byte)| base.add(at + i).read_volatile() == *byte)
            };
            let slot = (*base.add(SLOT).cast::<AtomicU32>()).load(SeqCst);
            let value = (*base.add(RECORD).cast::<AtomicU64>()).load(SeqCst);
            let names = [is(0, PREFIX), is(RECORD + 16, NAME)];
            format!("{names:?} slot {slot} value {value}")
        }
    };
    let seen = std::thread::scope(|threads| {
        let all = [(); THREADS].map(|()| {
            threads.spawn(|| {
                here.wait();
                written.wait();
                sees()
            })
        });
        // The threads are there before it is mapped.
        here.wait();
        let both = libc::PROT_READ | libc::PROT_WRITE;
        let there = map(file, 0, LEN, both, libc::MAP_SHARED);
        base.store(there as u64, SeqCst);
        println!("before={}", sees());
        unsafe {
            there
                .add(RECORD + 16)
                .copy_from_nonoverlapping(NAME.as_ptr(), NAME.len());
            (*there.add(RECORD).cast::<AtomicU64>()).fetch_add(1, SeqCst);
            (*there.add(SLOT).cast::<AtomicU32>()).store(RECORD as u32, SeqCst);
        }
        println!("after={}", sees());
        written.wait();
        all.map(|thread| thread.join().expect("a thread"))
    });
    for one in seen {
        println!("thread={one}");
    }
    println!("in_the_file={:?}", read_at(file, 8, RECORD));
    unmap(base.load(SeqCst) as *mut u8, LEN);
    close(file);
    remove(&path);
}
