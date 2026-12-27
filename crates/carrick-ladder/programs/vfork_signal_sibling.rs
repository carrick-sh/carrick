#![no_std]
#![no_main]

//! Question for real Linux: when thread 1 is in an uninterruptible wait (`vfork`) and a sibling
//! sleeps in `rt_sigsuspend`, who runs a process-directed `SIGUSR1` handler, and when?

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const RT_SIGSUSPEND: u64 = number(130, 133);
const PPOLL: u64 = number(271, 73);
const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
const WAIT: u64 = 0;
const WAKE: u64 = 1;
const PRIVATE: u64 = 128;
const EAGAIN: i64 = -11;
const EINTR: i64 = -4;

static READY: AtomicU32 = AtomicU32::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);
static SIBLING_TID: AtomicU32 = AtomicU32::new(0);
static RAN_BY: AtomicU32 = AtomicU32::new(0);
static DURING_VFORK: AtomicU32 = AtomicU32::new(0);
static PIPE_RD: AtomicU32 = AtomicU32::new(0);
static PIPE_WR: AtomicU32 = AtomicU32::new(0);
static PARENT_PID: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

fn wait_for(word: &AtomicU32, want: u32) {
    while word.load(Ordering::Acquire) != want {
        let r = call(FUTEX, [&raw const *word as u64, WAIT | PRIVATE, 0, 0]);
        if r != 0 && r != EAGAIN {
            stop(b"futex wait failed: ", r)
        }
    }
}

fn join(word: &AtomicU32) {
    loop {
        let now = word.load(Ordering::Acquire);
        if now == 0 {
            return;
        }
        let r = call(FUTEX, [&raw const *word as u64, WAIT, now.into(), 0]);
        if r != 0 && r != EAGAIN {
            stop(b"futex join failed: ", r)
        }
    }
}

extern "C" fn on_usr1(_: i32) {
    let tid = must(call(GETTID, [])) as u32;
    RAN_BY.store(tid, Ordering::Release);
    let b = 1u8;
    let _ = call(
        WRITE,
        [
            u64::from(PIPE_WR.load(Ordering::Acquire)),
            &raw const b as u64,
            1,
        ],
    );
}

extern "C" fn sibling(_: u64) {
    let tid = must(call(GETTID, [])) as u32;
    SIBLING_TID.store(tid, Ordering::Release);
    READY.store(1, Ordering::Release);
    let _ = call(FUTEX, [&raw const READY as u64, WAKE | PRIVATE, 1]);
    let empty = 0u64;
    let r = call(RT_SIGSUSPEND, [&raw const empty as u64, SET_LEN]);
    if r != EINTR {
        stop(b"rt_sigsuspend failed: ", r)
    }
    leave(0)
}

extern "C" fn vfork_child(_: u64) {
    let pid = u64::from(PARENT_PID.load(Ordering::Acquire));
    must(call(KILL, [pid, SIGUSR1]));
    let mut pfd = PollFd {
        fd: PIPE_RD.load(Ordering::Acquire) as i32,
        events: 1, // POLLIN
        revents: 0,
    };
    let ts = Timespec {
        sec: 0,
        nsec: 200_000_000,
    };
    let r = must(call(
        PPOLL,
        [&raw mut pfd as u64, 1, &raw const ts as u64, 0, 0],
    ));
    DURING_VFORK.store(u32::from(r == 1), Ordering::Release);
    leave(0)
}

fn main(_: Start) {
    let pid = must(call(GETPID, [])) as u32;
    PARENT_PID.store(pid, Ordering::Release);

    let mut fds = [0i32; 2];
    must(call(PIPE2, [&raw mut fds as u64, 0]));
    PIPE_RD.store(fds[0] as u32, Ordering::Release);
    PIPE_WR.store(fds[1] as u32, Ordering::Release);

    Action {
        handler: on_usr1 as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: 0,
    }
    .set(SIGUSR1);

    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    let number = &raw const SECOND as u64;
    let _ = must(clone_does(flags, [number, number, 0], sibling, 0));
    wait_for(&READY, 1);

    let child = must(clone_does(
        CLONE_VM | CLONE_VFORK | SIGCHLD,
        [0; 3],
        vfork_child,
        0,
    )) as u64;
    let mut status = 0i32;
    must(call(WAIT4, [child, &raw mut status as u64, 0, 0]));

    let ran = RAN_BY.load(Ordering::Acquire);
    let sib = SIBLING_TID.load(Ordering::Acquire);
    if ran != sib {
        must(call(TGKILL, [u64::from(pid), u64::from(sib), SIGUSR1]));
    }
    join(&SECOND);

    say(
        b"during_vfork ",
        DURING_VFORK.load(Ordering::Acquire).into(),
    );
    say(b"ran_in_sibling ", i64::from(ran == sib));
    say(b"ran_in_main ", i64::from(ran == pid));
}
