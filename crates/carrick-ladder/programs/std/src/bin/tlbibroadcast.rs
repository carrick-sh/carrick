//! When one thread takes a page away with `mprotect` or `munmap`, another one that is just reading it notices, on
//! whichever CPU it runs, and without making a call of its own. When a page comes back, a thread that saw it without
//! rights can use it at once.
//!
//! The reader has no limit. If it never notices, this program doesn't end.

use conformance_probes::errno;
use core::ptr::null_mut;
use faults::{note_faults, read};

#[path = "../slice5/faults.rs"]
mod faults;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

#[path = "../slice5/mod.rs"]
mod slice5;

const PAGE: usize = 4096;
/// The page to read, for the reader.
static GIVEN: AtomicU64 = AtomicU64::new(0);
/// The page that it has read once.
static READING: AtomicU64 = AtomicU64::new(0);

unsafe fn page(rights: i32) -> *mut libc::c_void {
    let page = libc::mmap(
        null_mut(),
        PAGE,
        rights,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    assert_ne!(page, libc::MAP_FAILED, "mmap: {}", errno());
    page
}

/// Waits for another page than `last`, and makes no call.
fn next(from: &AtomicU64, last: u64) -> u64 {
    loop {
        let page = from.load(SeqCst);
        if page != last {
            return page;
        }
        core::hint::spin_loop();
    }
}

/// Reads one page until it can't any more, and says why.
unsafe fn read_until_it_faults(page: u64) -> (i32, i32) {
    loop {
        let fault = read(page);
        if fault != (0, 0) {
            return fault;
        }
        READING.store(page, SeqCst);
    }
}

fn main() {
    unsafe {
        note_faults();
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        // All of them exist from the start, so no two have the same address.
        let [protected, unmapped, comes_back] = [page(rw), page(rw), page(libc::PROT_NONE)];
        let third = comes_back as u64;
        let reader = std::thread::spawn(move || {
            let first = next(&GIVEN, 0);
            let after_mprotect = read_until_it_faults(first);
            let second = next(&GIVEN, first);
            let after_munmap = read_until_it_faults(second);
            let without_rights = read(third);
            READING.store(third, SeqCst);
            next(&GIVEN, second);
            let with_rights = read(third);
            [after_mprotect, after_munmap, without_rights, with_rights]
        });

        GIVEN.store(protected as u64, SeqCst);
        while READING.load(SeqCst) != protected as u64 {
            std::thread::yield_now();
        }
        assert_eq!(libc::mprotect(protected, PAGE, libc::PROT_NONE), 0);

        GIVEN.store(unmapped as u64, SeqCst);
        while READING.load(SeqCst) != unmapped as u64 {
            std::thread::yield_now();
        }
        assert_eq!(libc::munmap(unmapped, PAGE), 0);
        while READING.load(SeqCst) != comes_back as u64 {
            std::thread::yield_now();
        }
        assert_eq!(libc::mprotect(comes_back, PAGE, rw), 0);
        GIVEN.store(comes_back as u64, SeqCst);

        let results = reader.join().unwrap();
        for (what, (signal, code)) in [
            "after_mprotect",
            "after_munmap",
            "without_rights",
            "with_rights_again",
        ]
        .iter()
        .zip(results)
        {
            println!("{what} signal={signal} code={code}");
        }
    }
}
