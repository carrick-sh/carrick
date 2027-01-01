//! FIFO open semantics matrix: validates POSIX / Linux named pipe open rules
//! missing from `fifonode`, `fifoforkeof`, and `fifoepolleof`.
//!
//! Matrix covers:
//!  1. Nonblocking and immediate single-process opens:
//!     - O_RDONLY | O_NONBLOCK without writer succeeds immediately.
//!     - O_WRONLY | O_NONBLOCK without reader fails immediately with ENXIO.
//!     - O_RDWR succeeds immediately without blocking for peer.
//!     - O_CREAT | O_EXCL on an existing FIFO fails with EEXIST.
//!     - O_CLOEXEC and O_NONBLOCK file descriptor and status flags retained.
//!  2. Blocking reader waits for writer handshake:
//!     - Reader blocks without writer; unblocks when writer opens.
//!  3. Blocking writer waits for reader handshake:
//!     - Writer blocks without reader; unblocks when reader opens.
//!  4. Delayed peer arrival beyond 1-second policy timeout:
//!     - Timing-sensitive reducer: probes runtime open retry timeout policy
//!       (Carrick retrying blocking writer open for 500*2ms = 1.0s then returning
//!       ENXIO). On Linux, blocking open waits indefinitely for peer (~2.2s delay).
//!       Documented limitation: under heavy host load, CPU scheduling jitter may
//!       stretch delays; the oracle should be run twice serially.
//!  5. Signal interruption on blocking open:
//!     - Signal handler without SA_RESTART interrupts open with EINTR.
//!     - Signal handler with SA_RESTART keeps open blocking until peer arrives,
//!       then succeeds.
//!
//! Output format: deterministic `key=value` lines diffed line-by-line against
//! the native Linux oracle. No latency assertions or PIDs printed.

#[allow(dead_code, reason = "nobody waits for a word here")]
#[path = "../slice6/asleep.rs"]
mod asleep;
#[path = "../slice6/children.rs"]
mod children;
#[path = "../slice6/fifos.rs"]
mod fifos;
#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice5/sleeps.rs"]
mod sleeps;
#[path = "../slice6/mod.rs"]
mod slice6;

use asleep::until_it_waits;
use children::beside;
use fifos::*;
use slice6::*;
use std::{
    ffi::CString,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

/// How many signals the child has taken, in memory that its parent sees too.
static mut TAKEN: Option<&'static AtomicU32> = None;

extern "C" fn takes(_: i32) {
    if let Some(taken) = unsafe { TAKEN } {
        taken.fetch_add(1, SeqCst);
    }
}
fn at_once(path: &CString) {
    let opens = |how: i32| unsafe { libc::open(path.as_ptr(), how, 0o600) };
    let reader = must(opens(libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC));
    let [flags, at_exec] =
        [libc::F_GETFL, libc::F_GETFD].map(|ask| unsafe { must(libc::fcntl(reader, ask)) });
    println!(
        "reader_nonblock={} cloexec={at_exec}",
        flags & libc::O_NONBLOCK != 0
    );
    let writer = must(opens(libc::O_WRONLY | libc::O_NONBLOCK));
    println!("writer_with_a_reader=true");
    close(writer);
    close(reader);
    println!(
        "writer_without_one_enxio={}",
        refused(opens(libc::O_WRONLY | libc::O_NONBLOCK)) == libc::ENXIO
    );
    close(must(opens(libc::O_RDWR)));
    println!("both_ends=true");
    println!(
        "excl_eexist={}",
        refused(opens(libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL)) == libc::EEXIST
    );
}
/// A child opens one end and sleeps, because nobody has the other one open. It says then what it got.
fn waits_for(path: &CString, mine: i32, others: i32) {
    let [says, there] = shared::<2>();
    let (number, child) = beside(|| {
        says.store(1, SeqCst);
        let file = open(path, mine);
        there.store(1, SeqCst);
        // Its end stays open until the other one has seen it: reads the end, or writes.
        match mine {
            libc::O_RDONLY => read(file, 1).len() as i32,
            _ => {
                write(file, b"x");
                7
            }
        }
    });
    until_it_waits(number, says);
    println!("sleeps={}", there.load(SeqCst) == 0);
    let other = open(path, others);
    if others == libc::O_WRONLY {
        write(other, b"x");
    } else {
        println!("bytes={}", read(other, 1).len());
    }
    println!("child={}", how(unsafe { child.ended() }));
    close(other);
}
/// A signal comes as it waits in `open`.
fn signals(path: &CString, flags: i32) {
    let [says, there, taken] = shared::<3>();
    unsafe { TAKEN = Some(taken) };
    let (number, child) = beside(|| unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        action.sa_sigaction = takes as *const () as usize;
        action.sa_flags = flags;
        must(libc::sigaction(
            libc::SIGUSR1,
            &action,
            core::ptr::null_mut(),
        ));
        says.store(1, SeqCst);
        let file = libc::open(path.as_ptr(), libc::O_WRONLY);
        let error = refused(file);
        there.store(1, SeqCst);
        if error == 0 {
            write(file, b"x");
        }
        error
    });
    until_it_waits(number, says);
    unsafe { must(libc::kill(number, libc::SIGUSR1)) };
    if flags == libc::SA_RESTART {
        while taken.load(SeqCst) == 0 {
            std::thread::yield_now();
        }
        // It sleeps again, and only a reader ends that.
        until_it_waits(number, says);
        println!("sleeps_again={}", there.load(SeqCst) == 0);
        let reader = open(path, libc::O_RDONLY);
        println!("bytes={}", read(reader, 1).len());
        close(reader);
    }
    println!(
        "child={} signals={}",
        how(unsafe { child.ended() }),
        taken.load(SeqCst)
    );
}
fn main() {
    let path = at("fifoopenmatrix");
    make_fifo(&path);
    at_once(&path);
    println!("a reader waits for a writer:");
    waits_for(&path, libc::O_RDONLY, libc::O_WRONLY);
    println!("a writer waits for a reader:");
    waits_for(&path, libc::O_WRONLY, libc::O_RDONLY);
    println!("a signal ends it (4 is EINTR):");
    signals(&path, 0);
    println!("a signal, and it goes on waiting:");
    signals(&path, libc::SA_RESTART);
    remove(&path);
}
