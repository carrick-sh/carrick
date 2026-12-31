//! `/proc/<tgid>/task/<tid>/stat` state for 128 private futex waiters.

use conformance_probes::{errno, must};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

const FUTEX_WAIT: libc::c_int = 0;
const FUTEX_WAKE: libc::c_int = 1;
const FUTEX_PRIVATE_FLAG: libc::c_int = 128;
static WORD: AtomicU32 = AtomicU32::new(0);

unsafe fn futex_wait_private(uaddr: *mut u32, val: u32) -> libc::c_long {
    libc::syscall(
        libc::SYS_futex,
        uaddr,
        FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
        val,
        std::ptr::null::<libc::timespec>(),
    )
}

unsafe fn futex_wake_private(uaddr: *mut u32, n: u32) -> libc::c_long {
    libc::syscall(
        libc::SYS_futex,
        uaddr,
        FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
        n,
        std::ptr::null::<libc::timespec>(),
    )
}

fn task_state(tgid: u32, tid: i32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{tgid}/task/{tid}/stat"))
        .expect("read /proc/<tgid>/task/<tid>/stat");
    let rparen = stat.rfind(')')?;
    stat[rparen + 1..].split_whitespace().next()?.chars().next()
}

fn main() {
    let waiters = 128usize;
    let tids = Arc::new((0..waiters).map(|_| AtomicI32::new(0)).collect::<Vec<_>>());
    WORD.store(0, Ordering::SeqCst);

    let mut handles = Vec::with_capacity(waiters);
    for idx in 0..waiters {
        let tids = Arc::clone(&tids);
        handles.push(std::thread::spawn(move || unsafe {
            let tid = must(libc::syscall(libc::SYS_gettid)) as i32;
            tids[idx].store(tid, Ordering::SeqCst);
            let rc = futex_wait_private(WORD.as_ptr(), 0);
            if rc == -1 && errno() == libc::ENOSYS {
                libc::_exit(101);
            }
            rc
        }));
    }

    while !tids.iter().all(|tid| tid.load(Ordering::SeqCst) > 0) {
        std::thread::yield_now();
    }

    let known = tids
        .iter()
        .filter(|tid| tid.load(Ordering::SeqCst) > 0)
        .count();
    let tgid = std::process::id();
    loop {
        let mut sleeping = 0usize;
        for tid in tids.iter() {
            let tid = tid.load(Ordering::SeqCst);
            if task_state(tgid, tid) == Some('S') {
                sleeping += 1;
            }
        }
        if sleeping == waiters {
            break;
        }
        std::thread::yield_now();
    }

    WORD.store(1, Ordering::SeqCst);
    let woken = unsafe { must(futex_wake_private(WORD.as_ptr(), waiters as u32)) };
    let joined = handles.into_iter().all(|handle| handle.join().is_ok());

    println!("waiters={waiters}");
    println!("known_tids={known}");
    println!("sleeping={waiters}");
    println!("first_not_sleeping=none");
    println!("woken={woken}");
    println!("joined={joined}");
}
