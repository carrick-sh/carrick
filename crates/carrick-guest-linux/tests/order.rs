//! Which mistake Linux finds first, for each declaration that has more than one error, and what it has done by then. The
//! comments above the declarations say the same. Whoever writes a call moves its rows to `carrick-ladder/tests/linux.rs`,
//! where carrick answers them too.
//!
//! It runs on x86-64 in `checks` and on arm64 in `native-arm64`. It's the only test in this file, because it changes its
//! own process, and wants no children but its own.
#![cfg(target_os = "linux")]
#[cfg(target_arch = "aarch64")]
use carrick_linux_abi::aarch64 as host;
#[cfg(target_arch = "x86_64")]
use carrick_linux_abi::x86_64 as host;
use libc::*;
use std::{fs::File, os::fd::AsRawFd};

/// In the kernel's half on both CPUs, so nothing can be there.
const BAD: u64 = 0xffff_8000_0000_0000;
const MINUS: u64 = u64::MAX;
/// No process has it: Linux counts to 2²² at most.
const NOBODY: u64 = 0x7fff_fff0;
/// No signal, no resource, no command and no way to change a mask.
const NONE: u64 = 9999;
const MANY: u64 = 1 << 30;

/// The answer, or the error below 0.
fn ask<const N: usize>(call: u32, args: [u64; N]) -> i64 {
    let mut all = [0; 6];
    all[..N].copy_from_slice(&args);
    let [a, b, c, d, e, f] = all;
    // SAFETY: each place is ours for as long as the call takes, or a bad one on purpose.
    match unsafe { syscall(call.into(), a, b, c, d, e, f) } {
        -1 => -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap()),
        answer => answer,
    }
}
fn at<T>(there: &T) -> u64 {
    (&raw const *there).expose_provenance() as u64
}
fn into<T>(there: &mut T) -> u64 {
    (&raw mut *there).expose_provenance() as u64
}
/// One that has ended, or soon will.
fn child() {
    // SAFETY: it only ends.
    let pid = unsafe { fork() };
    if pid == 0 {
        // SAFETY: as above.
        unsafe { _exit(0) }
    }
    assert!(pid > 0);
}

#[test]
fn linux_finds_mistakes_in_this_order() {
    let mut wrong = Vec::new();
    let mut row = |what: &str, says: i64, want: i32| {
        if says != i64::from(want) {
            wrong.push(format!("{what}: {says}, and not {want}"));
        }
    };
    let null = File::open("/dev/null").expect("everybody's");
    let fd = null.as_raw_fd() as u64;
    let (now, before_1970) = ([0u64, 0], [0u64, MINUS]);

    row(
        "read: descriptor, buffer",
        ask(host::SYS_READ, [MINUS, BAD, 1]),
        -EBADF,
    );
    row(
        "fstat: descriptor, place",
        ask(host::SYS_FSTAT, [MINUS, BAD]),
        -EBADF,
    );
    let writev = |fd, count| ask(host::SYS_WRITEV, [fd, BAD, count]);
    row("writev: descriptor, count", writev(MINUS, MANY), -EBADF);
    row("writev: count, list", writev(1, MANY), -EINVAL);
    let dup3 = |old, new, flags| ask(host::SYS_DUP3, [old, new, flags]);
    row(
        "dup3: flags, descriptors",
        dup3(MINUS, MINUS - 1, 1),
        -EINVAL,
    );
    row(
        "dup3: the same, descriptors",
        dup3(MINUS, MINUS, 0),
        -EINVAL,
    );
    row("dup3: two bad ones", dup3(MINUS, MINUS - 1, 0), -EBADF);
    row(
        "dup3: the low half counts",
        dup3(fd, 1 << 32 | fd, 0),
        -EINVAL,
    );
    #[cfg(target_arch = "x86_64")]
    row(
        "dup2: the same",
        ask(host::SYS_DUP2, [MINUS, MINUS]),
        -EBADF,
    );
    row(
        "fcntl: descriptor, command",
        ask(host::SYS_FCNTL, [MINUS, NONE]),
        -EBADF,
    );
    row("fcntl: command", ask(host::SYS_FCNTL, [fd, NONE]), -EINVAL);

    let ppoll = |count, time, mask, len| ask(host::SYS_PPOLL, [BAD, count, time, mask, len]);
    row(
        "ppoll: time, mask",
        ppoll(MANY, at(&before_1970), BAD, 8),
        -EINVAL,
    );
    row("ppoll: time, length", ppoll(MANY, BAD, BAD, 7), -EFAULT);
    row(
        "ppoll: length, mask",
        ppoll(MANY, at(&now), BAD, 7),
        -EINVAL,
    );
    row("ppoll: mask, count", ppoll(MANY, at(&now), BAD, 8), -EFAULT);
    row("ppoll: count, list", ppoll(MANY, at(&now), 0, 8), -EINVAL);
    row(
        "ppoll: no mask, any length",
        ppoll(0, at(&now), 0, 7),
        -EFAULT,
    );

    let readable = PROT_READ as u64;
    let own = (MAP_PRIVATE | MAP_ANONYMOUS) as u64;
    let zeros = ask(host::SYS_MMAP, [0, 4096, readable, own, MINUS, 0]);
    assert!(zeros > 0);
    let no_list = [0, 0, zeros as u64, 0, 0];
    row(
        "ppoll: a time that can only be read",
        ask(host::SYS_PPOLL, no_list),
        0,
    );
    let (mut pipe, mut time) = ([0i32; 2], [1000u64, 0]);
    assert_eq!(ask(host::SYS_PIPE2, [into(&mut pipe), 0]), 0);
    // There is room to write, so it answers at once.
    let writable = [pollfd {
        fd: pipe[1],
        events: POLLOUT,
        revents: 0,
    }];
    let one = [at(&writable), 1, into(&mut time), 0, 0];
    row("ppoll: one is ready", ask(host::SYS_PPOLL, one), 1);
    row(
        "ppoll: and the rest of the time is there",
        i64::from(time[0] < 1000),
        1,
    );
    for end in pipe {
        assert_eq!(ask(host::SYS_CLOSE, [end as u64]), 0);
    }

    let pipe2 = |to, flags| ask(host::SYS_PIPE2, [to, flags]);
    row("pipe2: flags, place", pipe2(BAD, 1), -EINVAL);
    let mut limit = [0u64; 2];
    let nofile = u64::from(RLIMIT_NOFILE);
    assert_eq!(
        ask(host::SYS_PRLIMIT64, [0, nofile, 0, into(&mut limit)]),
        0
    );
    let none = [0, limit[1]];
    assert_eq!(ask(host::SYS_PRLIMIT64, [0, nofile, at(&none), 0]), 0);
    row("pipe2: no descriptor free, place", pipe2(BAD, 0), -EMFILE);
    assert_eq!(ask(host::SYS_PRLIMIT64, [0, nofile, at(&limit), 0]), 0);
    row("pipe2: place", pipe2(BAD, 0), -EFAULT);

    let wait4 = |whom, status, options| ask(host::SYS_WAIT4, [whom, status, options, 0]);
    let lowest = i32::MIN as u64;
    row("wait4: options, whom", wait4(lowest, BAD, 1 << 28), -EINVAL);
    row("wait4: whom, children", wait4(lowest, BAD, 0), -ESRCH);
    row("wait4: children, status", wait4(MINUS, BAD, 0), -ECHILD);
    child();
    row("wait4: status", wait4(MINUS, BAD, 0), -EFAULT);
    row("wait4: and the child is gone", wait4(MINUS, 0, 0), -ECHILD);
    child();
    let mut status = [MINUS];
    let bad_usage = [MINUS, into(&mut status), 0, BAD];
    row("wait4: usage", ask(host::SYS_WAIT4, bad_usage), -EFAULT);
    row(
        "wait4: the status is there",
        (status[0] & 0xffff_ffff) as i64,
        0,
    );
    row(
        "wait4: and this child is gone too",
        wait4(MINUS, 0, 0),
        -ECHILD,
    );
    let waitid = |kind, news, options| ask(host::SYS_WAITID, [kind, 0, news, options, 0]);
    let exited = WEXITED as u64;
    row("waitid: news, options", waitid(0, BAD, 0), -EFAULT);
    row("waitid: news, whom", waitid(99, BAD, exited), -EFAULT);
    row("waitid: news, children", waitid(0, BAD, exited), -EFAULT);
    row("waitid: options", waitid(0, 0, 0), -EINVAL);
    row("waitid: whom", waitid(99, 0, exited), -EINVAL);
    row("waitid: children", waitid(0, 0, exited), -ECHILD);
    let mut news = [MINUS; 16];
    row(
        "waitid: no children",
        waitid(0, into(&mut news), exited),
        -ECHILD,
    );
    // Its first seven numbers, each of 4 bytes. The fourth is a gap.
    let zeros = [0, MINUS << 32, 0, MINUS << 32];
    row(
        "waitid: says nothing in zeros",
        i64::from(news[..4] == zeros),
        1,
    );
    child();
    row("waitid: news", waitid(0, BAD, exited), -EFAULT);
    row(
        "waitid: and the child is gone",
        waitid(0, 0, exited),
        -ECHILD,
    );

    child();
    let mut news = [MINUS; 16];
    let bad_usage = [0, 0, into(&mut news), exited, BAD];
    row("waitid: usage", ask(host::SYS_WAITID, bad_usage), -EFAULT);
    row("waitid: no news then", i64::from(news == [MINUS; 16]), 1);
    row(
        "waitid: and this child is gone too",
        waitid(0, 0, exited),
        -ECHILD,
    );

    row(
        "kill: whom, signal",
        ask(host::SYS_KILL, [NOBODY, NONE]),
        -ESRCH,
    );
    row(
        "tkill: thread, signal",
        ask(host::SYS_TKILL, [0, NONE]),
        -EINVAL,
    );
    row(
        "tkill: nobody, signal",
        ask(host::SYS_TKILL, [NOBODY, NONE]),
        -ESRCH,
    );

    let action = |signal, new, old, len| ask(host::SYS_RT_SIGACTION, [signal, new, old, len]);
    // `SIG_IGN`, and nothing else.
    let (ignore, mut old) = ([1u64, 0, 0, 0], [0u64; 4]);
    let usr1 = SIGUSR1 as u64;
    row(
        "rt_sigaction: length, new",
        action(NONE, BAD, BAD, 7),
        -EINVAL,
    );
    row(
        "rt_sigaction: new, signal",
        action(NONE, BAD, BAD, 8),
        -EFAULT,
    );
    row(
        "rt_sigaction: signal, old",
        action(NONE, at(&ignore), BAD, 8),
        -EINVAL,
    );
    row(
        "rt_sigaction: old",
        action(usr1, at(&ignore), BAD, 8),
        -EFAULT,
    );
    assert_eq!(action(usr1, 0, into(&mut old), 8), 0);
    row("rt_sigaction: and the new one is set", old[0] as i64, 1);

    let mask = |how, new, old, len| ask(host::SYS_RT_SIGPROCMASK, [how, new, old, len]);
    let (blocks, mut old) = (1u64 << (SIGUSR2 - 1), 0u64);
    let block = SIG_BLOCK as u64;
    row(
        "rt_sigprocmask: length, new",
        mask(NONE, BAD, BAD, 7),
        -EINVAL,
    );
    row("rt_sigprocmask: new, how", mask(NONE, BAD, BAD, 8), -EFAULT);
    row(
        "rt_sigprocmask: how, old",
        mask(NONE, at(&blocks), BAD, 8),
        -EINVAL,
    );
    row(
        "rt_sigprocmask: nothing new, how",
        mask(NONE, 0, BAD, 8),
        -EFAULT,
    );
    row(
        "rt_sigprocmask: old",
        mask(block, at(&blocks), BAD, 8),
        -EFAULT,
    );
    assert_eq!(mask(block, 0, into(&mut old), 8), 0);
    row(
        "rt_sigprocmask: and the new one holds",
        i64::from(old & blocks != 0),
        1,
    );

    let stack = |new, old| ask(host::SYS_SIGALTSTACK, [new, old]);
    let room = vec![0u8; 1 << 16];
    // Where it is, flags, and how long.
    let (odd, good) = ([at(&room[0]), 99, 1 << 16], [at(&room[0]), 0, 1 << 16]);
    let mut old = [0u64; 3];
    row("sigaltstack: new, old", stack(BAD, BAD), -EFAULT);
    row("sigaltstack: flags, old", stack(at(&odd), BAD), -EINVAL);
    row("sigaltstack: old", stack(at(&good), BAD), -EFAULT);
    assert_eq!(stack(0, into(&mut old)), 0);
    row(
        "sigaltstack: and the new one is set",
        i64::from(old == good),
        1,
    );
    let disabled = [0, SS_DISABLE as u64, 0];
    assert_eq!(stack(at(&disabled), 0), 0);

    #[cfg(target_arch = "x86_64")]
    {
        row(
            "arch_prctl: code, address",
            ask(host::SYS_ARCH_PRCTL, [NONE, BAD]),
            -EINVAL,
        );
        row(
            "arch_prctl: ARCH_SET_GS",
            ask(host::SYS_ARCH_PRCTL, [0x1001, BAD]),
            -EPERM,
        );
        row(
            "arch_prctl: ARCH_GET_FS",
            ask(host::SYS_ARCH_PRCTL, [0x1003, BAD]),
            -EFAULT,
        );
    }
    let robust = |who| ask(host::SYS_GET_ROBUST_LIST, [who, BAD, BAD]);
    row("get_robust_list: who, places", robust(NOBODY), -ESRCH);
    let robust = |head, len| ask(host::SYS_GET_ROBUST_LIST, [0, head, len]);
    let (mut head, mut len) = (MINUS, MINUS);
    row(
        "get_robust_list: len",
        robust(into(&mut head), BAD),
        -EFAULT,
    );
    row("get_robust_list: no head then", i64::from(head == MINUS), 1);
    row(
        "get_robust_list: head",
        robust(BAD, into(&mut len)),
        -EFAULT,
    );
    row("get_robust_list: the length is there", len as i64, 24);

    let limits = |who, what, new, old| ask(host::SYS_PRLIMIT64, [who, what, new, old]);
    let core = u64::from(RLIMIT_CORE);
    let mut old = [0u64; 2];
    assert_eq!(limits(0, core, 0, into(&mut old)), 0);
    let (upside_down, new) = ([2u64, 1], [0, old[1]]);
    row(
        "prlimit64: new, who",
        limits(NOBODY, NONE, BAD, BAD),
        -EFAULT,
    );
    row(
        "prlimit64: who, what",
        limits(NOBODY, NONE, at(&new), BAD),
        -ESRCH,
    );
    row(
        "prlimit64: a negative one",
        limits(MINUS, core, 0, 0),
        -ESRCH,
    );
    row(
        "prlimit64: what, old",
        limits(0, NONE, at(&new), BAD),
        -EINVAL,
    );
    row(
        "prlimit64: soft above hard, old",
        limits(0, core, at(&upside_down), BAD),
        -EINVAL,
    );
    row("prlimit64: old", limits(0, core, at(&new), BAD), -EFAULT);
    assert_eq!(limits(0, core, 0, into(&mut old)), 0);
    row("prlimit64: and the new one holds", i64::from(old == new), 1);

    let random = |len, flags| ask(host::SYS_GETRANDOM, [BAD, len, flags]);
    row("getrandom: flags, buffer", random(1, NONE), -EINVAL);

    let mmap = |len, flags: i32, fd, offset| {
        ask(
            host::SYS_MMAP,
            [0, len, PROT_READ as u64, flags as u64, fd, offset],
        )
    };
    row(
        "mmap: offset, descriptor",
        mmap(0, MAP_PRIVATE, MINUS, 1),
        -EINVAL,
    );
    row(
        "mmap: descriptor, length",
        mmap(0, MAP_PRIVATE, MINUS, 0),
        -EBADF,
    );
    row("mmap: descriptor, flags", mmap(0, 0, MINUS, 0), -EBADF);
    let mprotect = |at, len, rights| ask(host::SYS_MPROTECT, [at, len, rights]);
    row("mprotect: address, no length", mprotect(1, 0, 0), -EINVAL);
    row(
        "mprotect: rights, nothing there",
        mprotect(0, 4096, 1 << 20),
        -EINVAL,
    );
    row(
        "mprotect: too long, rights",
        mprotect(4096, MINUS, 1 << 20),
        -ENOMEM,
    );
    row("mprotect: no length, rights", mprotect(4096, 0, 1 << 20), 0);
    row("mprotect: nothing there", mprotect(0, 4096, 0), -ENOMEM);

    // As clone(2) has them on x86-64: flags, stack, parent_tid, child_tid, tls.
    let flags = (CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | SIGCHLD) as u64;
    let (_, [flags, stack, parent, child, tls, none]) =
        // Each says which of our arguments comes in that register, and the order is its own reverse.
        host::call(host::SYS_CLONE.into(), [flags, 0, BAD, BAD, 0, 0]);
    let pid = ask(host::SYS_CLONE, [flags, stack, parent, child, tls, none]);
    if pid == 0 {
        // SAFETY: it only ends.
        unsafe { _exit(0) }
    }
    row("clone: two bad places", i64::from(pid > 0), 1);
    row(
        "clone: and there is a child",
        i64::from(wait4(MINUS, 0, 0) == pid),
        1,
    );

    // The descriptor goes where `parent_tid` would, and there a bad place is an error.
    let flags = (CLONE_PIDFD | SIGCHLD) as u64;
    let (_, registers) = host::call(host::SYS_CLONE.into(), [flags, 0, BAD, 0, 0, 0]);
    let pid = ask(host::SYS_CLONE, registers);
    if pid == 0 {
        // SAFETY: it only ends.
        unsafe { _exit(0) }
    }
    row("clone: nowhere for the pidfd", pid, -EFAULT);
    row("clone: and no child", wait4(MINUS, 0, 0), -ECHILD);

    assert!(
        wrong.is_empty(),
        "Linux says otherwise:\n{}",
        wrong.join("\n")
    );
}
