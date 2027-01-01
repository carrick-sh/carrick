#![no_std]
#![no_main]

//! Question for real Linux: a parent is in `vfork`, where no handler runs, and a signal with a handler comes for its process. Another thread sleeps in
//! `rt_sigsuspend` and lets the signal through. Who runs the handler, and when?
//!
//! - Without a part, the other thread sleeps already.
//! - `late`: it begins its sleep only after the signal. What it holds back stays as it was: nothing.
//! - `late-changes`: the same, and it has held back another signal until its sleep.
//! - `late-opens`: the same, and it has held back this very signal until its sleep.
//!
//! No clock decides anything. The child of the `vfork` sends the signal. It ends, and with it the `vfork`, when the other thread has run the handler
//! or sleeps. A thread that a signal has woken doesn't sleep any more, so one that sleeps after the signal won't run the handler now.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

const RT_SIGSUSPEND: u64 = number(130, 133);
const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
const WAIT: u64 = 0;
const EAGAIN: i64 = -11;
const EINTR: i64 = -4;
/// It holds nothing back.
static NOTHING: u64 = 0;

/// The other thread's number, as soon as it has one. 0 when it has ended.
static OTHER: AtomicU32 = AtomicU32::new(0);
/// What the other thread holds back before its sleep.
static HELD_BACK: AtomicU32 = AtomicU32::new(0);
/// 1 as soon as the other thread may begin its sleep.
static MAY_SLEEP: AtomicU32 = AtomicU32::new(0);
/// 1 as soon as it has nothing left to do before that.
static IS_READY: AtomicU32 = AtomicU32::new(0);
/// Who has run the handler last.
static RAN_IN: AtomicU32 = AtomicU32::new(0);
/// The same, as the `vfork` ended.
static RAN_DURING_VFORK: AtomicU32 = AtomicU32::new(0);
static ME: AtomicU32 = AtomicU32::new(0);

fn is_set(word: &AtomicU32) {
    while word.load(SeqCst) == 0 {
        spin_loop()
    }
}
extern "C" fn on_usr1(_: i32) {
    RAN_IN.store(must(call(GETTID, [])) as u32, SeqCst)
}
/// Until it may sleep it spins. So whoever sees that it sleeps knows that it's in its last call.
extern "C" fn other(_: u64) {
    block_only(HELD_BACK.load(SeqCst).into());
    IS_READY.store(1, SeqCst);
    is_set(&MAY_SLEEP);
    let r = call(RT_SIGSUSPEND, [&raw const NOTHING as u64, SET_LEN]);
    if r != EINTR {
        stop(b"rt_sigsuspend failed: ", r)
    }
    leave(0)
}
/// Whether the other thread is in its last call and sleeps there. None of the files says it alone. While somebody listens to its calls it also sleeps at the
/// door of each, seccomp_unotify(2), and then the place where it sleeps has `seccomp` in its name: proc_pid_wchan(5). 0 is a thread that doesn't
/// sleep any more. Where nobody can listen there may be no such file.
fn sleeps(me: u64, other: u64) -> Result<bool, i64> {
    if state_of(me, other)? != b'S' {
        return Ok(false);
    }
    // It's written from its end, as the digits of a number come. A 0 is behind it.
    let mut path = [0u8; 64];
    let mut at = path.len() - 1;
    let mut before = |words: &[u8]| {
        at -= words.len();
        path[at..][..words.len()].copy_from_slice(words)
    };
    before(b"/wchan");
    for (mut number, words) in [(other, &b"/task/"[..]), (me, b"/proc/")] {
        while number != 0 {
            before(&[b'0' + (number % 10) as u8]);
            number /= 10
        }
        before(words)
    }
    let file = call(OPENAT, [0, path[at..].as_ptr() as u64, 0]);
    if file < 0 {
        return Ok(true);
    }
    let mut place = [0u8; 64];
    let args = [file as u64, place.as_mut_ptr() as u64, place.len() as u64];
    let len = call(READ, args);
    call(CLOSE, [file as u64]);
    let place = place.get(..len as usize).ok_or(len)?;
    let is_awake = matches!(place, b"" | b"0");
    Ok(!is_awake && !place.windows(7).any(|part| part == b"seccomp"))
}
/// Until it sleeps in its last call, or has run the handler.
fn is_done(me: u64, other: u64) {
    loop {
        let asleep = sleeps(me, other);
        // It may have ended by now, and then it has run the handler.
        if RAN_IN.load(SeqCst) != 0 || asleep == Ok(true) {
            return;
        }
        if let Err(why) = asleep {
            stop(b"nobody says where the other thread is: ", why)
        }
    }
}
extern "C" fn child(other: u64) {
    let me = ME.load(SeqCst).into();
    must(call(KILL, [me, SIGUSR1]));
    MAY_SLEEP.store(1, SeqCst);
    is_done(me, other);
    RAN_DURING_VFORK.store(RAN_IN.load(SeqCst), SeqCst);
    leave(0)
}

fn main(start: Start) {
    let (is_late, held_back) = match start.part {
        b"" => (false, 0),
        b"late" => (true, 0),
        b"late-changes" => (true, only(SIGUSR2)),
        b"late-opens" => (true, only(SIGUSR1)),
        _ => no_such_part(),
    };
    let me = must(call(GETPID, [])) as u64;
    ME.store(me as u32, SeqCst);
    HELD_BACK.store(held_back as u32, SeqCst);
    Action {
        handler: on_usr1 as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: 0,
    }
    .set(SIGUSR1);

    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    let place = &raw const OTHER as u64;
    let its = must(clone_does(flags, [place, place, 0], other, 0)) as u64;
    is_set(&IS_READY);
    if !is_late {
        MAY_SLEEP.store(1, SeqCst);
        is_done(me, its)
    }
    let flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
    let number = must(clone_does(flags, [0; 3], child, its)) as u64;
    let mut status = 0i32;
    must(call(WAIT4, [number, &raw mut status as u64, 0, 0]));
    if status != 0 {
        stop(b"the child has ended with ", status.into())
    }

    let during = u64::from(RAN_DURING_VFORK.load(SeqCst));
    let ran = u64::from(RAN_IN.load(SeqCst));
    if ran != its {
        // So that it ends too.
        must(call(TGKILL, [me, its, SIGUSR1]));
    }
    loop {
        let now = OTHER.load(SeqCst);
        if now == 0 {
            break;
        }
        let r = call(FUTEX, [place, WAIT, now.into(), 0]);
        if r != 0 && r != EAGAIN {
            stop(b"futex failed: ", r)
        }
    }
    say(b"during_vfork ", (during != 0).into());
    say(b"ran_in_sibling ", (ran == its).into());
    say(b"ran_in_main ", (ran == me).into())
}
