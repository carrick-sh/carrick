//! Host-read source isolation under a concurrent unmap.
//!
//! `write(2)`/`pwritev(2)` read the caller's buffer while the syscall runs. If
//! a sibling thread unmaps (or `MAP_FIXED`-replaces) that buffer meanwhile,
//! Linux keeps every page it is copying referenced until the copy ends: the
//! write either completes with the old bytes, comes up short, or fails with
//! `EFAULT`, and any freshly mapped replacement page reads zero (or the
//! sibling's own refill). It can never read a page that another process owns
//! by then.
//!
//! Process P writes a 1 MiB `'A'`-filled anonymous buffer to a regular file
//! from one thread while a sibling thread loops `munmap` + `MAP_FIXED` remap +
//! refill of the same buffer. Process Q (a forked child, so a different
//! address space) keeps first-touching fresh anonymous pages with `'B'`,
//! taking whatever physical pages were released most recently. After every
//! write P reads the file back: only `'A'` and `'\0'` bytes may appear. A
//! `'B'` byte means P's host write read a page that Q owned at the time.
//!
//! Every value printed is deterministic on Linux (booleans and zero-valued
//! violation counters; the number of race rounds reached is never printed),
//! and every wait is bounded.

#[path = "../slice6/children.rs"]
mod children;
#[path = "../slice6/mod.rs"]
mod slice6;

use children::beside;
use slice6::*;
use std::sync::{
    Barrier,
    atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
};

const LEN: usize = 1 << 20;
const ROUNDS: usize = 50;
const BOTH: i32 = libc::PROT_READ | libc::PROT_WRITE;
const OURS: i32 = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

/// The bytes that may be in the file: those of the buffer, and the zeros of a new page that nobody has written to.
fn are_ours(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| [b'A', 0].contains(byte))
}
fn main() {
    let path = at("hostreadunmap.out");
    let file = new(&path);
    let over = map(-1, 0, page(), BOTH, libc::MAP_SHARED | libc::MAP_ANONYMOUS);
    let over = unsafe { &*over.cast::<AtomicBool>() };
    let parent = unsafe { libc::getpid() };
    assert!(parent > 0, "getpid");
    // A neighbour takes whatever pages have just become free, and writes B into them. It goes when its parent has gone.
    let (_, neighbour) = beside(|| {
        while !over.load(SeqCst) && unsafe { libc::getppid() } == parent {
            let pages = map(-1, 0, LEN, BOTH, OURS);
            unsafe { pages.write_bytes(b'B', LEN) };
            unmap(pages, LEN);
        }
        // Its parent has gone, or it was to stop.
        i32::from(!over.load(SeqCst))
    });
    let buffer = map(-1, 0, LEN, BOTH, OURS);
    unsafe { buffer.write_bytes(b'A', LEN) };
    let place = buffer as usize;
    let mut read = vec![0; LEN];
    let (begins, written) = (Barrier::new(2), AtomicBool::new(false));
    let turns = AtomicU32::new(0);
    let (mut ours, mut errors) = (true, true);
    std::thread::scope(|threads| {
        // It takes the buffer away and puts a new one there, as long as the other one writes, and at least once. Nobody else maps
        // anything meanwhile, so the place stays free.
        threads.spawn(|| {
            for _ in 0..ROUNDS {
                begins.wait();
                loop {
                    unmap(place as *mut u8, LEN);
                    let at = place as *mut libc::c_void;
                    let flags = OURS | libc::MAP_FIXED_NOREPLACE;
                    let now = unsafe { libc::mmap(at, LEN, BOTH, flags, -1, 0) };
                    assert_eq!(now, at, "mmap: errno {}", errno());
                    unsafe { now.cast::<u8>().write_bytes(b'A', LEN) };
                    turns.fetch_add(1, SeqCst);
                    if written.load(SeqCst) {
                        break;
                    }
                }
                begins.wait();
            }
        });
        for _ in 0..ROUNDS {
            written.store(false, SeqCst);
            let before = turns.load(SeqCst);
            begins.wait();
            while turns.load(SeqCst) == before {
                std::hint::spin_loop();
            }
            // All of it, a part, or EFAULT: each of them is right.
            let halves = [0, LEN / 2].map(|from| libc::iovec {
                iov_base: unsafe { (place as *mut u8).add(from) }.cast(),
                iov_len: LEN / 2,
            });
            for twice in [false, true] {
                let done = unsafe {
                    match twice {
                        false => libc::pwrite(file, place as *const libc::c_void, LEN, 0),
                        true => libc::pwritev(file, halves.as_ptr(), 2, 0),
                    }
                };
                if done == -1 {
                    errors &= errno() == libc::EFAULT;
                    continue;
                }
                let len = done as usize;
                let back = unsafe { must(libc::pread(file, read.as_mut_ptr().cast(), len, 0)) };
                assert_eq!(back, done, "it wrote less than it said");
                ours &= are_ours(&read[..len]);
            }
            written.store(true, SeqCst);
            begins.wait();
        }
    });
    over.store(true, SeqCst);
    println!("all_bytes_are_ours={ours}");
    println!("no_other_error={errors}");
    println!("neighbour={}", how(unsafe { neighbour.ended() }));
    unmap(buffer, LEN);
    close(file);
    remove(&path);
}
