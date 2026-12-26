#![no_std]
#![no_main]

//! Whom `kill` reaches once there are groups and sessions: a group with and without its leader, one in which everybody has ended,
//! the caller's own, and everybody in every session. And a group whose processes fork all the time as the signal comes.

use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {main}",
    main = sym main,
);

/// The number of each call on x86-64 and on arm64: syscalls(2).
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const WRITE: u64 = number(1, 64);
const READ: u64 = number(0, 63);
const PIPE2: u64 = number(293, 59);
const CLOSE: u64 = number(3, 57);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const KILL: u64 = number(62, 129);
const SETPGID: u64 = number(109, 154);
const SETSID: u64 = number(112, 157);
const PRCTL: u64 = number(157, 167);
const EXIT_GROUP: u64 = number(231, 94);
const WAITID: u64 = number(247, 95);

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), in("r9") arg(5), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4), in("x5") arg(5))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// Its answer, or this program ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        exit(1)
    }
    answer as u64
}
/// The words, a number and a newline, all in one `write`.
fn say(words: &[u8], number: i64) {
    let mut line = [0; 128];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number.unsigned_abs();
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if number < 0 {
        at -= 1;
        line[at] = b'-';
    }
    for &byte in words.iter().rev() {
        at -= 1;
        line[at] = byte;
    }
    let line = &line[at..];
    if call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}
const SIGHUP: u64 = 1;
const SIGINT: u64 = 2;
const SIGQUIT: u64 = 3;
const SIGKILL: u64 = 9;
const SIGTERM: u64 = 15;
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
const EVERYBODY: i64 = -1;
const OWN_GROUP: i64 = 0;

/// 0 in the child, and the child's number in its parent.
fn fork() -> i64 {
    must(call(CLONE, [SIGCHLD])) as i64
}
fn kill(whom: i64, signal: u64) -> i64 {
    call(KILL, [whom as u64, signal])
}
/// 0 for the child itself, or for a group with its number.
fn setpgid(child: i64, group: i64) {
    must(call(SETPGID, [child as u64, group as u64]));
}

/// A pipe that nobody ever writes to. Everybody has both its ends, so a `read` sleeps until a signal comes.
struct Quiet(u32);
impl Quiet {
    fn new() -> Quiet {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64, 0]));
        Quiet(ends[0])
    }
    fn sleeps(&self) -> ! {
        let mut byte = 0u8;
        call(READ, [self.0.into(), &raw mut byte as u64, 1]);
        exit(97)
    }
    /// A child that sleeps, in this group, or in a new one that has its number.
    fn child(&self, group: i64) -> i64 {
        let child = fork();
        if child == 0 {
            self.sleeps()
        }
        setpgid(child, group);
        child
    }
    /// So many in a new group.
    fn group<const N: usize>(&self) -> [i64; N] {
        let mut all = [0; N];
        for n in 0..N {
            all[n] = self.child(all[0])
        }
        all
    }
}
/// Waits until this child has ended, and leaves it for `wait4`.
fn looks_at(child: i64) {
    const PID: u64 = 1;
    const WEXITED_WNOWAIT: u64 = 4 | 0x0100_0000;
    must(call(WAITID, [PID, child as u64, 0, WEXITED_WNOWAIT]));
}
/// Waits for it, and says how it ended.
fn told(child: i64) {
    let mut status = 0u32;
    must(call(WAIT4, [child as u64, &raw mut status as u64]));
    match status & 0x7f {
        0 => say(b"  it ended with ", (status >> 8).into()),
        by => say(b"  it was ended by signal ", by.into()),
    }
}
/// Has none of them ended? wait4(2), `WNOHANG`.
fn all_live(all: &[i64]) {
    const WNOHANG: u64 = 1;
    let lives = |child: &&i64| call(WAIT4, [**child as u64, 0, WNOHANG]) == 0;
    let so_many = all.iter().filter(lives).count();
    say(b"  still there ", so_many as i64);
}

fn two_groups(quiet: &Quiet) {
    let [one, other] = [quiet.group::<3>(), quiet.group::<3>()];
    say(b"a group, signal 0 ", kill(-one[0], 0));
    say(b"  signal 65 ", kill(-one[0], 65));
    say(b"  a number in it that leads nobody ", kill(-one[1], 0));
    all_live(&one);
    say(b"  signal 15 ", kill(-one[0], SIGTERM));
    for it in one {
        told(it)
    }
    say(b"  it's gone ", kill(-one[0], 0));
    say(b"  signal 65 ", kill(-one[0], 65));
    all_live(&other);
    say(b"the other group, signal 9 ", kill(-other[0], SIGKILL));
    for it in other {
        told(it)
    }
}
fn without_its_leader(quiet: &Quiet) {
    let all = quiet.group::<3>();
    say(b"a group's leader ", kill(all[0], SIGINT));
    told(all[0]);
    say(b"  the leader is gone ", kill(all[0], 0));
    say(b"  its group isn't ", kill(-all[0], 0));
    all_live(&all[1..]);
    say(b"  signal 1 ", kill(-all[0], SIGHUP));
    told(all[1]);
    told(all[2]);
    say(b"  now it is ", kill(-all[0], 0));
}
fn only_the_dead(quiet: &Quiet) {
    let all = quiet.group::<2>();
    must(kill(-all[0], SIGTERM));
    for it in all {
        looks_at(it)
    }
    say(b"everybody in a group has ended ", kill(-all[0], 0));
    say(b"  signal 9 ", kill(-all[0], SIGKILL));
    for it in all {
        told(it)
    }
    say(b"  nobody is in it ", kill(-all[0], SIGKILL));
}
fn somebody_moves(quiet: &Quiet) {
    let [one] = quiet.group();
    let [other] = quiet.group();
    setpgid(one, other);
    say(b"nobody is left in a group ", kill(-one, SIGTERM));
    all_live(&[one, other]);
    say(b"  they are in the other one ", kill(-other, SIGTERM));
    told(one);
    told(other);
}
/// Whoever calls is in it too. Process 1 isn't in the group, and it gets the child's child.
fn its_own(quiet: &Quiet) {
    let bystander = quiet.child(0);
    let leader = fork();
    if leader == 0 {
        setpgid(0, 0);
        if fork() == 0 {
            quiet.sleeps()
        }
        say(b"its own group, signal 0 ", kill(OWN_GROUP, 0));
        kill(OWN_GROUP, SIGTERM);
        exit(96)
    }
    told(leader);
    told(EVERYBODY);
    all_live(&[bystander]);
    must(kill(bystander, SIGKILL));
    told(bystander);
}
fn sessions(quiet: &Quiet) {
    say(b"everybody, from another session ", 1);
    let quiet_one = quiet.child(0);
    let leader = fork();
    if leader == 0 {
        must(call(SETSID, []));
        let child = fork();
        if child == 0 {
            setpgid(0, 0);
            exit(5)
        }
        told(child);
        // Process 1 says what has come of it, and it does so at any moment from now on.
        must(kill(EVERYBODY, SIGHUP));
        quiet.sleeps()
    }
    told(quiet_one);
    say(b"another session ", kill(-leader, 0));
    say(b"  everybody ", kill(EVERYBODY, SIGINT));
    told(leader);
    say(b"  nobody is left ", kill(EVERYBODY, 0));
}

/// So many of a group fork at the same time.
const FORKERS: usize = 4;
/// Each of them has so many children at most.
const AT_ONCE: usize = 4;
/// A pipe with a byte for each new child. Its parent writes that, so nobody has to wait until the child runs.
struct Births([u32; 2]);
impl Births {
    fn new() -> Births {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64, 0]));
        Births(ends)
    }
    fn one_more(&self) {
        must(call(WRITE, [self.0[1].into(), b".".as_ptr() as u64, 1]));
    }
    fn waits_for(&self, mut so_many: u64) {
        let mut bytes = [0u8; 64];
        while so_many > 0 {
            let most = so_many.min(64);
            so_many -= must(call(READ, [self.0[0].into(), bytes.as_mut_ptr() as u64, most]))
        }
    }
    fn close(self) {
        for end in self.0 {
            must(call(CLOSE, [end.into()]));
        }
    }
}
/// It forks for as long as it lives. Before each new child it kills its oldest, so a group never becomes large.
fn forks_for_ever(quiet: &Quiet, births: &Births) -> ! {
    let mut all = [0; AT_ONCE];
    loop {
        for child in &mut all {
            if *child != 0 {
                must(kill(*child, SIGKILL));
                must(call(WAIT4, [*child as u64]));
            }
            *child = fork();
            if *child == 0 {
                quiet.sleeps()
            }
            births.one_more()
        }
    }
}
/// A signal comes to a whole group while several in it fork. They never stop with that. So it always comes in the middle, however fast
/// this machine is, and each time after another number of children. Nobody there ends by itself: a child sleeps until its parent
/// kills it, or until the signal comes.
///
/// In every other round it's SIGHUP, and then a second one comes. Whoever has got the first one is ended by it. So the second one ends
/// only those that the first one has missed.
///
/// In between it's SIGQUIT, which may leave a core file. So a process has to take it itself, and until then another one may end it:
/// signal(7). If that one misses somebody, this program waits for ever.
///
/// In the end it says how many were missed, and whether each group had children when its signal came, because otherwise nothing has
/// been shown.
fn as_they_fork(quiet: &Quiet) {
    let (mut missed, mut in_the_middle) = (0, true);
    for n in 0..200 {
        let births = Births::new();
        let leader = fork();
        if leader == 0 {
            setpgid(0, 0);
            for _ in 1..FORKERS {
                if fork() == 0 {
                    break;
                }
            }
            forks_for_ever(quiet, &births)
        }
        births.waits_for(1 + n / 2 % 20);
        let first = if n % 2 == 0 { SIGHUP } else { SIGQUIT };
        must(kill(-leader, first));
        if first == SIGHUP {
            must(kill(-leader, SIGTERM));
        }
        let mut all = 0;
        loop {
            let mut status = 0u32;
            if call(WAIT4, [EVERYBODY as u64, &raw mut status as u64]) < 0 {
                break;
            }
            all += 1;
            // Whoever forked it may have killed it just before the signal came.
            missed += ![first, SIGKILL].contains(&status.into()) as i64
        }
        in_the_middle &= all > 1;
        births.close()
    }
    say(b"missed as they forked ", missed);
    say(b"  some were in the middle ", in_the_middle.into());
}

/// Nobody writes a core file for this program or for its children: prctl(2). Some machines start another program for each,
/// also with a limit of 0, and then a run takes minutes: core(5).
fn leaves_no_core() {
    const PR_SET_DUMPABLE: u64 = 4;
    // It's all the same to this program whether the kernel knows that. Only the time depends on it.
    call(PRCTL, [PR_SET_DUMPABLE, 0]);
}

/// The others here are found from process 1, and it is the only one that no signal of ours reaches. A child of it would wait for ever.
fn has_to_be_process_1() {
    if call(GETPID, []) != 1 {
        say(b"this has to be process ", 1);
        exit(2)
    }
}

/// Without one of these calls somebody here would never end, and process 1 would wait for ever. So it asks before anybody is there.
fn tries_its_calls() {
    const ENOSYS: i64 = -38;
    // Process 1 leads a group, so it can't begin a session: setsid(2).
    let answers = [(KILL, kill(1, 0)), (SETSID, call(SETSID, []))];
    for (number, answer) in answers {
        if answer == ENOSYS {
            say(b"nobody here ends without call ", number as i64);
            exit(1)
        }
    }
}

extern "C" fn main(_: *const u64) -> ! {
    has_to_be_process_1();
    tries_its_calls();
    leaves_no_core();
    let quiet = &Quiet::new();
    two_groups(quiet);
    without_its_leader(quiet);
    only_the_dead(quiet);
    somebody_moves(quiet);
    its_own(quiet);
    sessions(quiet);
    as_they_fork(quiet);
    exit(0)
}
