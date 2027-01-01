//! Reduction of the LTP `tst_checkpoint` framework setup, which TBROKs
//! ~10 of the SIGNALS-area LTP tests under carrick (pause01, sigwaitinfo01,
//! sigtimedwait01, sighold02, sigrelse01, rt_sigtimedwait01, kill05 …) at the
//! test-framework level — the per-syscall assertions are never reached.
//!
//! LTP's `setup_ipc` (lib/tst_test.c) does, in order, the steps below; the
//! checkpoint then uses a shared-anon word with FUTEX_WAIT/FUTEX_WAKE. Carrick's
//! existing `forkshared`/`futexshare` probes cover the MAP_SHARED + cross-
//! process futex path, so the broken step is somewhere in the SHM-file
//! prep. This probe enumerates each step as its own boolean so the diff
//! against Docker names the precise failing call.
//!
//! Invariants encoded (booleans only — paths and timestamps NEVER printed):
//!
//!   1. `access("/dev/shm", F_OK) == 0`.
//!   2. `open("/dev/shm/ltpprobe_<pid>", O_CREAT|O_EXCL|O_RDWR, 0600)` succeeds.
//!   3. `chmod(path, 0666)` succeeds.
//!   4. `ftruncate(fd, 4096)` succeeds.
//!   5. `mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)` returns
//!      a non-NULL address.
//!   6. `close(fd)` succeeds (LTP closes before forking, relying on
//!      MAP_SHARED to keep the mapping alive past the close).
//!   7. The mapping is writable from the parent after close.
//!   8. `fork()` succeeds; child sees the parent's writes (MAP_SHARED
//!      fork-coherence).
//!   9. FUTEX_WAIT on the shared word from a forked child returns when
//!      the parent FUTEX_WAKEs (the actual `tst_checkpoint_wait/wake`
//!      shape — fail this and every LTP test using checkpoints TBROKs).
//!
//! Deterministic only: each step prints a single boolean.

#[path = "../slice6/children.rs"]
mod children;
#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice5/sleeps.rs"]
mod sleeps;
#[path = "../slice6/mod.rs"]
mod slice6;

use children::beside;
use futex::{wait_while, wake};
use sleeps::until_it_sleeps;
use slice6::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

const SAID: u32 = 0xC0DE;

fn main() {
    let (folder, path) = (at(""), at("ltpchk"));
    must(unsafe { libc::access(folder.as_ptr(), libc::F_OK) });
    let file = new(&path);
    must(unsafe { libc::chmod(path.as_ptr(), 0o666) });
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    // It is mapped longer than it is open.
    close(file);
    let word = unsafe { &*there.cast::<AtomicU32>() };
    word.store(0xABCD_1234, SeqCst);
    println!("word_after_close={:#x}", word.load(SeqCst));

    // The child sleeps, and its parent wakes it.
    word.store(1, SeqCst);
    let (number, child) = beside(|| {
        while word.load(SeqCst) == 1 {
            wait_while(word, 1);
        }
        if word.load(SeqCst) == SAID { 0 } else { 1 }
    });
    until_it_sleeps(number, number);
    word.store(SAID, SeqCst);
    println!("parent_wakes={}", wake(word, i32::MAX));
    println!("child={}", how(unsafe { child.ended() }));

    // And the other way.
    word.store(0, SeqCst);
    let parent = unsafe { libc::getpid() };
    assert!(parent > 0, "getpid");
    let (_, child) = beside(|| {
        until_it_sleeps(parent, parent);
        word.store(SAID, SeqCst);
        wake(word, i32::MAX) as i32
    });
    while word.load(SeqCst) == 0 {
        wait_while(word, 0);
    }
    println!("child_wakes={}", how(unsafe { child.ended() }));
    unmap(there, page());
    remove(&path);
}
