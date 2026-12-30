//! What `rt_sigtimedwait`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` and the calls about the mask answer, right and wrong.
//!
//! Each answer has a line of its own, as it came: what the call gave, or its error below zero. So a wrong kernel can't hide one
//! mistake behind another. What rt_sigqueueinfo(2) says about it:
//! - The null signal only asks whether the process is there.
//! - The kernel sets `si_signo` itself, whatever the caller had there.
//! - Nobody can pretend to another process that a signal is from `kill` or `tgkill`. To itself, a process can.
//!
//! Every signal is there before somebody asks for it, so nothing here waits.

use conformance_probes::{errno, report};
use slice5::{block_signal, install_handler, is_blocked, is_pending, must, unblock_signal};
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

#[path = "../slice5/mod.rs"]
mod slice5;

/// How long a set of signals is for the kernel.
const SET: usize = 8;
/// No process and no thread of a container has it.
const NOBODY: i32 = 999_999;

static HANDLED: AtomicU32 = AtomicU32::new(0);
extern "C" fn on_signal(_: i32) {
    HANDLED.fetch_add(1, SeqCst);
}

/// What a call gave, or its error below zero.
fn said(answer: libc::c_long) -> i64 {
    if answer == -1 {
        -i64::from(errno())
    } else {
        answer as i64
    }
}
unsafe fn set_of(signals: &[i32]) -> libc::sigset_t {
    let mut set = zeroed();
    libc::sigemptyset(&mut set);
    for &signal in signals {
        libc::sigaddset(&mut set, signal);
    }
    set
}
/// Takes what is pending of these signals.
unsafe fn take(signals: &[i32], info: &mut libc::siginfo_t) -> i64 {
    let (set, time) = (set_of(signals), time(0));
    take_with(&set, info, &time, SET)
}
unsafe fn take_with(
    set: *const libc::sigset_t,
    info: &mut libc::siginfo_t,
    time: &libc::timespec,
    len: usize,
) -> i64 {
    said(libc::syscall(
        libc::SYS_rt_sigtimedwait,
        set,
        info as *mut libc::siginfo_t,
        time as *const libc::timespec,
        len,
    ))
}
fn time(tv_nsec: libc::c_long) -> libc::timespec {
    libc::timespec { tv_sec: 0, tv_nsec }
}
/// To a process.
unsafe fn queue(pid: i32, signal: i32, info: &libc::siginfo_t) -> i64 {
    let info: *const libc::siginfo_t = info;
    said(libc::syscall(libc::SYS_rt_sigqueueinfo, pid, signal, info))
}
/// To one thread.
unsafe fn queue_to(pid: i32, thread: i32, signal: i32, info: &libc::siginfo_t) -> i64 {
    let info: *const libc::siginfo_t = info;
    let call = libc::SYS_rt_tgsigqueueinfo;
    said(libc::syscall(call, pid, thread, signal, info))
}
unsafe fn info(si_signo: i32, si_code: i32) -> libc::siginfo_t {
    let mut info: libc::siginfo_t = zeroed();
    (info.si_signo, info.si_code) = (si_signo, si_code);
    info
}

unsafe fn wrong_waits() {
    let set = set_of(&[libc::SIGUSR1]);
    let mut info = zeroed();
    let mut ask = |ns, len| take_with(&set, &mut info, &time(ns), len);
    report!(
        wait_less_than_no_nanoseconds = ask(-1, SET),
        wait_a_second_of_nanoseconds = ask(1_000_000_000, SET),
        wait_set_of_4 = ask(0, 4),
        wait_set_of_16 = ask(0, 16),
        wait_set_of_0 = ask(0, 0),
        wait_nothing_is_there = ask(0, SET),
        wait_no_set = take_with(null(), &mut info, &time(0), SET),
    );
}

unsafe fn waits() {
    let mut info: libc::siginfo_t = zeroed();
    block_signal(libc::SIGUSR1);
    // Not `raise`: that's `tkill` in one C library, and `tgkill` in another.
    must(libc::kill(libc::getpid(), libc::SIGUSR1));
    report!(
        one_is_pending = is_pending(libc::SIGUSR1),
        one_is_taken = take(&[libc::SIGUSR1], &mut info),
        one_has_the_number = info.si_signo,
        one_has_the_code = info.si_code,
        one_is_from_here = info.si_pid() == libc::getpid(),
        one_is_still_pending = is_pending(libc::SIGUSR1),
        one_is_still_blocked = is_blocked(libc::SIGUSR1),
    );

    // The one with the lower number is sent last.
    let both = [libc::SIGUSR1, libc::SIGUSR2];
    block_signal(libc::SIGUSR2);
    must(libc::raise(libc::SIGUSR2));
    must(libc::raise(libc::SIGUSR1));
    report!(
        two_first = take(&both, &mut info),
        two_second = take(&both, &mut info),
        two_third = take(&both, &mut info),
    );
    unblock_signal(libc::SIGUSR2);

    install_handler(libc::SIGUSR1, on_signal, 0);
    must(libc::raise(libc::SIGUSR1));
    let taken = take(&[libc::SIGUSR1], &mut info);
    unblock_signal(libc::SIGUSR1);
    report!(
        handler_signal_is_taken = taken,
        handler_ran = HANDLED.load(SeqCst),
    );
}

unsafe fn wrong_queues() {
    let (pid, tid) = (libc::getpid(), libc::gettid());
    let good = info(libc::SIGUSR1, libc::SI_QUEUE);
    report!(
        queue_signal_below_0 = queue(pid, -1, &good),
        queue_signal_65 = queue(pid, 65, &good),
        queue_signal_0 = queue(pid, 0, &good),
        queue_to_nobody = queue(NOBODY, libc::SIGUSR1, &good),
        queue_0_to_nobody = queue(NOBODY, 0, &good),
        thread_signal_below_0 = queue_to(pid, tid, -1, &good),
        thread_signal_65 = queue_to(pid, tid, 65, &good),
        thread_signal_0 = queue_to(pid, tid, 0, &good),
        thread_nobody = queue_to(pid, NOBODY, libc::SIGUSR1, &good),
        thread_of_nobody = queue_to(NOBODY, tid, libc::SIGUSR1, &good),
        queue_handler_ran = HANDLED.load(SeqCst),
    );
}

/// Whose signal it says it is, to itself and to a child.
unsafe fn pretends() {
    let (pid, tid) = (libc::getpid(), libc::gettid());
    let child = must(libc::fork());
    if child == 0 {
        loop {
            libc::pause();
        }
    }
    block_signal(libc::SIGUSR1);
    let mut got = zeroed();
    for (whose, code) in [("kill", libc::SI_USER), ("tgkill", libc::SI_TKILL)] {
        let false_one = info(libc::SIGUSR1, code);
        println!(
            "as_{whose}_to_itself={}",
            queue(pid, libc::SIGUSR1, &false_one)
        );
        println!("as_{whose}_is_taken={}", take(&[libc::SIGUSR1], &mut got));
        println!("as_{whose}_has_the_code={}", got.si_code);
        let answer = queue_to(pid, tid, libc::SIGUSR1, &false_one);
        println!("as_{whose}_to_its_thread={answer}");
        println!(
            "as_{whose}_is_taken_too={}",
            take(&[libc::SIGUSR1], &mut got)
        );
        println!(
            "as_{whose}_to_a_child={}",
            queue(child, libc::SIGUSR1, &false_one)
        );
        let answer = queue_to(child, child, libc::SIGUSR1, &false_one);
        println!("as_{whose}_to_a_childs_thread={answer}");
    }
    must(libc::kill(child, libc::SIGKILL));
    let mut status = 0;
    must(libc::waitpid(child, &mut status, 0));
    report!(child_ended_by = libc::WTERMSIG(status));

    // Another number in it than the signal has.
    let other = info(libc::SIGUSR2, libc::SI_QUEUE);
    report!(
        other_number = queue(pid, libc::SIGUSR1, &other),
        other_number_is_taken = take(&[libc::SIGUSR1], &mut got),
        other_number_becomes = got.si_signo,
        other_number_to_a_thread = queue_to(pid, tid, libc::SIGUSR1, &other),
        other_number_is_taken_too = take(&[libc::SIGUSR1], &mut got),
        other_number_becomes_too = got.si_signo,
    );
    unblock_signal(libc::SIGUSR1);
}

unsafe fn a_value_comes_along() {
    /// Behind the number, the code, the process and the user.
    const VALUE: usize = 0x18;
    let signal = libc::SIGRTMIN();
    block_signal(signal);
    let mut sent = info(signal, libc::SI_QUEUE);
    (&raw mut sent)
        .byte_add(VALUE)
        .cast::<i32>()
        .write(0x1234_5678);
    let mut got: libc::siginfo_t = zeroed();
    report!(
        value_is_sent = queue(libc::getpid(), signal, &sent),
        value_is_taken = take(&[signal], &mut got) == i64::from(signal),
        value_has_the_number = got.si_signo == signal,
        value_has_the_code = got.si_code,
        value = (&raw const got).byte_add(VALUE).cast::<i32>().read(),
    );
    unblock_signal(signal);
}

unsafe fn masks() {
    let never = set_of(&[libc::SIGKILL, libc::SIGSTOP]);
    let answer = |of: i32| said(of.into());
    report!(
        mask_kill_and_stop = answer(libc::sigprocmask(libc::SIG_BLOCK, &never, null_mut())),
        mask_has_kill = is_blocked(libc::SIGKILL),
        mask_has_stop = is_blocked(libc::SIGSTOP),
        // The C library would refuse this itself, and never ask.
        mask_in_an_unknown_way = said(libc::syscall(
            libc::SYS_rt_sigprocmask,
            99_999,
            &never,
            null_mut::<libc::sigset_t>(),
            SET
        )),
        pending_to_nowhere = answer(libc::sigpending(null_mut())),
        suspend_without_a_set = said(libc::syscall(
            libc::SYS_rt_sigsuspend,
            null::<libc::sigset_t>(),
            SET
        )),
    );
}

fn main() {
    unsafe {
        wrong_waits();
        waits();
        wrong_queues();
        pretends();
        a_value_comes_along();
        masks();
    }
}
