#![no_std]
#![no_main]

//! A process sleeps in a wait for its group, and meanwhile its children go to other groups and come back. wait(2) doesn't say what it
//! hears if the last one goes. Real Linux lets it sleep: it looks again only when somebody ends that it means.
//!
//! What ends each wait is what the next line says. So every line has one answer, whoever is faster.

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
const READ: u64 = number(0, 63);
const WRITE: u64 = number(1, 64);
const CLOSE: u64 = number(3, 57);
const RT_SIGACTION: u64 = number(13, 134);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const SETPGID: u64 = number(109, 154);
const SETSID: u64 = number(112, 157);
const GETPGID: u64 = number(121, 155);
const EXIT_GROUP: u64 = number(231, 94);
const WAITID: u64 = number(247, 95);
const OPENAT: u64 = number(257, 56);
const PIPE2: u64 = number(293, 59);
const PRCTL: u64 = number(157, 167);

const PR_SET_PTRACER: u64 = 0x5961_6d61;
const ANY_PROCESS: u64 = u64::MAX;

/// Whom `wait4` waits for: its own group, or anybody.
const OWN_GROUP: u64 = 0;
const ANYBODY: u64 = u64::MAX;
/// What `waitid` waits for.
const PGID: u64 = 2;
const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const WALL: u64 = 1 << 30;
const WCLONE: u64 = 1 << 31;
/// All that `fork` asks of `clone`: a signal when the child ends. Without one, wait(2) calls it a "clone" child.
const SIGCHLD: u64 = 17;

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
/// Only the words.
fn title(words: &[u8]) {
    if call(WRITE, [1, words.as_ptr() as u64, words.len() as u64]) != words.len() as i64 {
        exit(1)
    }
}

/// The end to read from, and the one to write to.
#[derive(Clone, Copy)]
struct Pipe(u64, u64);
fn pipe() -> Pipe {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    Pipe(ends[0].into(), ends[1].into())
}
impl Pipe {
    fn close(self) {
        must(call(CLOSE, [self.0]));
        must(call(CLOSE, [self.1]));
    }
    fn put(self, byte: u8) {
        if call(WRITE, [self.1, (&raw const byte) as u64, 1]) != 1 {
            exit(1)
        }
    }
    fn take(self) -> u8 {
        let mut byte = 0u8;
        if call(READ, [self.0, (&raw mut byte) as u64, 1]) != 1 {
            exit(1)
        }
        byte
    }
}

const DEFAULT: u64 = 0;
const IGNORED: u64 = 1;
/// What this process wants done with SIGCHLD.
fn sigchld(handler: u64) {
    let action = [handler, 0, 0, 0];
    must(call(RT_SIGACTION, [SIGCHLD, action.as_ptr() as u64, 0, 8]));
}

/// What `/proc` says of this process in a file, or the error.
fn look<'a>(process: u64, file: &[u8], into: &'a mut [u8]) -> Result<&'a [u8], i64> {
    let mut path = [0; 32];
    let mut len = 0;
    let mut put = |byte| {
        path[len] = byte;
        len += 1
    };
    b"/proc/".iter().for_each(|&byte| put(byte));
    let mut unit = 1_000_000_000;
    while unit > 0 {
        if process >= unit {
            put(b'0' + (process / unit % 10) as u8)
        }
        unit /= 10
    }
    file.iter().for_each(|&byte| put(byte));
    let file = call(OPENAT, [0, path.as_ptr() as u64]);
    if file < 0 {
        return Err(file);
    }
    let said = call(
        READ,
        [file as u64, into.as_mut_ptr() as u64, into.len() as u64],
    );
    must(call(CLOSE, [file as u64]));
    if said < 0 {
        return Err(said);
    }
    Ok(&into[..said as usize])
}

/// Its letter in proc_pid_stat(5): `S` for one that sleeps, `Z` for one that has ended. `None` if it has gone, or if there is no `/proc`.
///
/// Carrick has no `/proc` yet, and with one CPU it doesn't need any here: a process runs until it sleeps or ends, and then the next one
/// does, in the order in which they were woken. So process 1 sleeps in its wait as soon as anybody else runs.
fn letter(process: u64) -> Option<u8> {
    let mut stat = [0u8; 512];
    let stat = match look(process, b"/stat", &mut stat) {
        Ok(stat) => stat,
        Err(ENOENT | ESRCH) => return None,
        Err(_) => exit(1),
    };
    // Behind the name, which is in brackets.
    let name = stat.iter().rposition(|&byte| byte == b')')?;
    stat.get(name + 2).copied()
}
fn until_it_has_ended(process: u64) {
    while letter(process).is_some_and(|letter| letter != b'Z') {}
}
/// Has it stopped in a wait? proc_pid_syscall(5) names the call, or says "running". Nobody can tell without `/proc`, so then it has.
fn is_in_a_wait(process: u64) -> bool {
    let mut said = [0u8; 256];
    let said = match look(process, b"/syscall", &mut said) {
        Ok(said) => said,
        Err(ENOENT) => return true,
        Err(_) => exit(1),
    };
    let digits = said.iter().take_while(|byte| byte.is_ascii_digit());
    let number = digits.fold(0, |number, digit| number * 10 + u64::from(digit - b'0'));
    matches!(number, WAIT4 | WAITID)
}

/// Until process 1 sleeps in the wait that it makes next, and has seen what there is to see before.
///
/// The letter alone doesn't say that, and neither does field 35 of the same file: a process has both already while it still looks at its
/// children. If it loses its CPU just then, it can have them for long. So this program once told A to go before process 1 had seen it
/// (#5129). But its call has a name only once it has stopped in there.
///
/// On a Linux where somebody listens to our calls it stops more than once, and has the same name each time. First its call hasn't been let
/// through yet. Whoever listens answers them in the order in which they came, and each look makes calls of its own. So by the second look
/// that one has been let through. On its way from there it can stop again for a moment, but never with an `S`. So from an `S` on it's in the
/// wait itself, and has stopped there once its call has the name again.
fn until_it_sleeps(process: u64) {
    while !is_in_a_wait(process) {}
    while letter(process).is_some_and(|letter| letter != b'S') {}
    while !is_in_a_wait(process) {}
}
/// Lets its children see that. Where Linux has Yama, only a parent may, or whoever it has named: prctl(2). It is EINVAL elsewhere.
///
/// Process 1 looks at itself first. If it can't, no child could either, and then everybody would wait for ever.
fn its_children_may_look() {
    match look(1, b"/syscall", &mut [0u8; 256]) {
        Ok(_) => {}
        Err(ENOENT) => return,
        Err(_) => exit(1),
    }
    if !matches!(call(PRCTL, [PR_SET_PTRACER, ANY_PROCESS]), 0 | EINVAL) {
        exit(1)
    }
}

/// What a process is told to do, by a letter. After each step but the last it answers.
const ENDS: u8 = b'e';
/// It goes to a group of its own.
const GOES: u8 = b'g';
/// It comes to the group of process 1.
const COMES: u8 = b'c';
/// It begins a session.
const BEGINS: u8 = b's';

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const ECHILD: i64 = -10;
const EINVAL: i64 = -22;
/// What only the others do later, process 1 has done before there are any. If one of them ended for want of it, everybody else would
/// wait for that one.
fn try_what_the_others_need() {
    let pipe = pipe();
    pipe.put(b'.');
    pipe.take();
    pipe.close();
    // It leads its session: setsid(2).
    if call(SETSID, []) != EPERM {
        exit(1)
    }
    let newest = must(call(CLONE, [SIGCHLD]));
    if newest == 0 {
        exit(0)
    }
    waits_for(newest);
    // Nobody else is there, or `refuses` listens to our calls. That one is a "clone" child in this group, and never ends. So a wait
    // for the group would go on where it should find nobody. It came before `newest`. But its number needn't be 2, for whoever has
    // made the container may have used some.
    for number in 2..newest {
        if !matches!(call(SETPGID, [number, number]), 0 | ESRCH) {
            exit(1)
        }
    }
}

/// Until this one has ended. Maybe process 1 has waited for it already, or nothing is left of it.
fn waits_for(child: u64) {
    let said = call(WAIT4, [child, 0, WALL]);
    if said != child as i64 && said != ECHILD {
        exit(1)
    }
}

/// Up to four processes below process 1, called A to D, each with a letter for what it is:
///
/// - `i` is a child in process 1's group.
/// - `o` is a child outside of it, in a group of its own.
/// - `I` and `O` are the same, but as "clone" children: wait(2).
/// - `p` is outside too, and has a child of its own, which is the next one, `q`. That one is in process 1's group.
///
/// They end with 10, 11, 12 and 13.
struct Row {
    numbers: [u64; 4],
    orders: [Pipe; 4],
    answers: Pipe,
    group: u64,
    ignored: bool,
}
impl Row {
    fn new(kinds: &[u8], ignored: bool) -> Row {
        let mut row = Row {
            numbers: [0; 4],
            orders: [(); 4].map(|()| pipe()),
            answers: pipe(),
            group: must(call(GETPGID, [])),
            ignored,
        };
        for (which, &kind) in kinds.iter().enumerate() {
            row.numbers[which] = match kind {
                b'I' | b'O' => row.has_a_child(0, which, false),
                // The one before it has it, and it's the next number.
                b'q' => row.numbers[which - 1] + 1,
                _ => row.has_a_child(SIGCHLD, which, kind == b'p'),
            };
            if matches!(kind, b'o' | b'O' | b'p') {
                let number = row.numbers[which];
                must(call(SETPGID, [number, number]));
            }
        }
        row
    }
    fn has_a_child(&self, at_its_end: u64, which: usize, with_the_next: bool) -> u64 {
        let number = must(call(CLONE, [at_its_end]));
        if number == 0 {
            if self.ignored {
                // It has that from process 1. If its own child ended before it has changed that, nothing would be left of that one, and
                // process 1 wouldn't hear of it.
                sigchld(DEFAULT)
            }
            if with_the_next {
                self.has_a_child(SIGCHLD, which + 1, false);
                self.answers.put(b'.')
            }
            self.obeys(which)
        }
        if with_the_next {
            self.answers.take();
        }
        number
    }
    fn obeys(&self, which: usize) -> ! {
        loop {
            must(match self.orders[which].take() {
                ENDS => exit(10 + which as u64),
                GOES => call(SETPGID, []),
                COMES => call(SETPGID, [0, self.group]),
                BEGINS => call(SETSID, []),
                _ => exit(1),
            });
            self.answers.put(b'.')
        }
    }
    fn tells(&self, which: usize, step: u8) {
        self.orders[which].put(step);
        if step == ENDS {
            until_it_has_ended(self.numbers[which]);
        } else {
            self.answers.take();
        }
    }
    /// `Ag Be` means that A goes, and then B ends.
    fn plays(&self, script: &[u8]) {
        for step in script.split(|&byte| byte == b' ') {
            if let &[who, step] = step {
                self.tells(usize::from(who - b'A'), step)
            }
        }
    }
    /// Whoever is still there ends, and nobody is left.
    fn is_over(self, kinds: &[u8], script: &[u8]) {
        for which in 0..kinds.len() {
            let ends = [b'A' + which as u8, ENDS];
            if !script.windows(2).any(|step| step == ends) {
                self.tells(which, ENDS)
            }
        }
        // Each by its number, for whoever has started this program may have left it a "clone" child. `p` comes before `q`, which is
        // process 1's child only once `p` has ended.
        self.numbers
            .into_iter()
            .take(kinds.len())
            .for_each(waits_for);
        if call(WAIT4, [ANYBODY, 0, WNOHANG]) != ECHILD {
            exit(1)
        }
        self.orders
            .into_iter()
            .chain([self.answers])
            .for_each(Pipe::close)
    }
}

/// How process 1 waits for its group.
#[derive(Clone, Copy)]
enum Wait {
    Wait4(u64),
    Waitid,
}
/// What the child has ended with, or else what the call says.
///
/// It makes no other wait before that one: `until_it_sleeps` can't tell them apart.
fn waits(wait: Wait, group: u64) -> i64 {
    let mut news = [0u32; 32];
    let at = news.as_mut_ptr() as u64;
    let (said, how) = match wait {
        Wait::Wait4(options) => (call(WAIT4, [OWN_GROUP, at, options]), news[0] >> 8),
        Wait::Waitid => (call(WAITID, [PGID, group, at, WEXITED]), news[6]),
    };
    if how > 0 && said >= 0 {
        how.into()
    } else {
        said
    }
}

fn says(words: &[u8], heard: i64) {
    say(words, heard);
    if heard < 0 && heard != ECHILD {
        // It hasn't waited, so the others aren't where it takes them to be.
        exit(1)
    }
}

/// Process 1 sleeps in a wait for its group. Then somebody who isn't its child in there says to the others what to do, and says no more
/// until that wait is over. So whatever has ended the wait was a step in `script`.
fn asleep(words: &[u8], kinds: &[u8], script: &[u8], wait: Wait, ignored: bool) {
    let row = Row::new(kinds, ignored);
    let news = pipe();
    let me = must(call(GETPID, []));
    let teller = must(call(CLONE, [SIGCHLD]));
    if teller == 0 {
        news.take();
        until_it_sleeps(me);
        row.plays(script);
        exit(0)
    }
    must(call(SETPGID, [teller, teller]));
    news.put(b'.');
    says(words, waits(wait, row.group));
    // From here on process 1 says what to do, so the teller has to be done.
    waits_for(teller);
    row.is_over(kinds, script);
    news.close()
}
/// Process 1 says all of that itself, and then it waits.
fn awake(words: &[u8], kinds: &[u8], script: &[u8], wait: Wait) {
    let row = Row::new(kinds, false);
    row.plays(script);
    says(words, waits(wait, row.group));
    row.is_over(kinds, script)
}

/// All of this is about process 1. In a child the numbers would change from run to run, and nobody would do its part.
fn has_to_be_process_1() {
    if call(GETPID, []) != 1 {
        say(b"this has to be process ", 1);
        exit(2)
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    has_to_be_process_1();
    its_children_may_look();
    try_what_the_others_need();
    // SAFETY: how many arguments there are is the first word on the stack: execve(2).
    let arguments = unsafe { *stack };
    if arguments > 1 {
        children_that_leave_nothing()
    } else {
        children()
    }
    exit(0)
}
fn children() {
    const PLAIN: Wait = Wait::Wait4(0);
    title(b"process 1 sleeps in a wait for its group, and A is its child in there\n");
    let row =
        |words: &[u8], kinds: &[u8], script: &[u8], wait| asleep(words, kinds, script, wait, false);
    row(b"  A ends ", b"i", b"Ae", PLAIN);
    row(b"  A goes, comes back and ends ", b"i", b"Ag Ac Ae", PLAIN);
    row(
        b"  A goes, and B, which is still there, ends ",
        b"ii",
        b"Ag Be",
        PLAIN,
    );
    row(
        b"  A goes, and B comes and ends ",
        b"io",
        b"Ag Bc Be",
        PLAIN,
    );
    row(b"  the same with waitid ", b"io", b"Ag Bc Be", Wait::Waitid);
    row(
        b"  A begins a session, and B comes and ends ",
        b"io",
        b"As Bc Be",
        PLAIN,
    );
    row(
        b"  A goes and ends, B ends outside, and C comes and ends ",
        b"ioo",
        b"Ag Ae Be Cc Ce",
        PLAIN,
    );
    title(b"the same with a \"clone\" child in there, which the wait doesn't see\n");
    row(b"  A goes, and the other one ends ", b"iI", b"Ag Be", PLAIN);
    row(
        b"  A goes, the other one goes too and ends, and C comes and ends ",
        b"iIo",
        b"Ag Bg Be Cc Ce",
        PLAIN,
    );
    row(
        b"  the wait sees only that one, which goes, and A ends ",
        b"Ii",
        b"Ag Be",
        Wait::Wait4(WCLONE),
    );
    title(b"B is a child of its as well, outside, and C is B's child, inside\n");
    row(b"  A goes, C ends, and B ends ", b"ipq", b"Ag Ce Be", PLAIN);
    row(b"  A goes, B ends, and C ends ", b"ipq", b"Ag Be Ce", PLAIN);
    row(
        b"  A goes, C goes and ends, B ends, and A comes back and ends ",
        b"ipq",
        b"Ag Cg Ce Be Ac Ae",
        PLAIN,
    );
    row(
        b"  the wait sees only \"clone\" children, A was one and goes, C ends, and B ends ",
        b"Ipq",
        b"Ag Ce Be",
        Wait::Wait4(WCLONE),
    );
    title(b"a wait that begins later\n");
    awake(b"  A has gone ", b"i", b"Ag", PLAIN);
    awake(b"  A has gone, and has ended ", b"i", b"Ag Ae", PLAIN);
    awake(
        b"  A has gone, and has come back and ended ",
        b"i",
        b"Ag Ac Ae",
        PLAIN,
    );
    const AT_ONCE: Wait = Wait::Wait4(WNOHANG);
    awake(b"  A is there, with WNOHANG ", b"i", b"", AT_ONCE);
    awake(b"  A has gone, with WNOHANG ", b"i", b"Ag", AT_ONCE);
    awake(
        b"  A has gone, and has come back, with WNOHANG ",
        b"i",
        b"Ag Ac",
        AT_ONCE,
    );
}
/// Process 1 ignores SIGCHLD. So nothing is left of an ordinary child that ends, but it can end a wait all the same.
fn children_that_leave_nothing() {
    sigchld(IGNORED);
    const PLAIN: Wait = Wait::Wait4(0);
    const ALL: Wait = Wait::Wait4(WALL);
    title(b"process 1 ignores SIGCHLD, and sleeps in a wait for its group, and A is its child in there\n");
    let row =
        |words: &[u8], kinds: &[u8], script: &[u8], wait| asleep(words, kinds, script, wait, true);
    row(b"  A ends ", b"i", b"Ae", PLAIN);
    row(
        b"  A goes, and B, which is still there, ends ",
        b"ii",
        b"Ag Be",
        PLAIN,
    );
    row(
        b"  A goes and ends, and a \"clone\" child comes and ends ",
        b"iO",
        b"Ag Ae Bc Be",
        ALL,
    );
    row(
        b"  A ends, and then a \"clone\" child, which was there ",
        b"iI",
        b"Ae Be",
        ALL,
    );
    title(b"B is a child of its as well, outside, and C is B's child, inside\n");
    row(b"  A goes, C ends, and B ends ", b"ipq", b"Ag Ce Be", PLAIN);
    row(b"  A goes, B ends, and C ends ", b"ipq", b"Ag Be Ce", PLAIN);
    row(
        b"  A goes, C goes and ends, B ends, and a \"clone\" child comes and ends ",
        b"ipqO",
        b"Ag Cg Ce Be Dc De",
        ALL,
    );
}
