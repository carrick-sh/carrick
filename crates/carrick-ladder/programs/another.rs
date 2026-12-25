#![no_std]
#![no_main]

//! A child becomes another program, and that changes two things for its parent. It can't be moved to another group any more:
//! setpgid(2). And it sends SIGCHLD when it ends, whatever `clone` asked for: execve(2). So a plain wait sees it from then on.
//!
//! The manuals don't say which of two mistakes wins, what becomes of that when the child gets another parent, or what a wait hears that
//! sleeps already. Nor do they say what the parent's own `execve` changes for the children that it has already.

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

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
const RT_SIGPROCMASK: u64 = number(14, 135);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const EXECVE: u64 = number(59, 221);
const WAIT4: u64 = number(61, 260);
const SETPGID: u64 = number(109, 154);
const SETSID: u64 = number(112, 157);
const RT_SIGPENDING: u64 = number(127, 136);
const GETPGID: u64 = number(121, 155);
const EXIT_GROUP: u64 = number(231, 94);
const WAITID: u64 = number(247, 95);
const OPENAT: u64 = number(257, 56);
const PIPE2: u64 = number(293, 59);
const DUP3: u64 = number(292, 24);

/// Whom `wait4` waits for: its own group, or anybody.
const OWN_GROUP: u64 = 0;
const ANYBODY: u64 = u64::MAX;
const WNOHANG: u64 = 1;
const WALL: u64 = 1 << 30;
const WCLONE: u64 = 1 << 31;
/// `waitid` waits for anybody's end, and leaves the child for the next wait: wait(2).
const P_ALL: u64 = 0;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;
/// All that `fork` asks of `clone`: a signal when the child ends. Without one, wait(2) calls it a "clone" child.
const SIGCHLD: u64 = 17;
/// A set of signals: sigprocmask(2).
static JUST_SIGCHLD: u64 = 1 << (SIGCHLD - 1);
const SIG_BLOCK: u64 = 0;
const SIG_IGN: u64 = 1;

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

/// Until this process is in this state, or has gone. proc_pid_stat(5) has the letters.
///
/// Carrick has no `/proc` yet, and with one CPU it doesn't need any here: a process runs until it sleeps or ends, and then the next one
/// does, in the order in which they were woken. So process 1 sleeps in its wait as soon as anybody else runs. But a parent whose next
/// step needs its child's end may run before the child does. So it waits for that end itself: [`CHILD_ENDS`].
///
/// `false` if there is no `/proc`.
fn until(process: u64, is: impl Fn(u8, &[u8]) -> bool) -> bool {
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
    b"/stat".iter().for_each(|&byte| put(byte));
    loop {
        let file = call(OPENAT, [0, path.as_ptr() as u64]);
        if file < 0 {
            return false;
        }
        let mut stat = [0u8; 512];
        call(READ, [file as u64, stat.as_mut_ptr() as u64, 512]);
        must(call(CLOSE, [file as u64]));
        // Behind the name, which is in brackets.
        let name = stat.iter().rposition(|&byte| byte == b')');
        let mut its = stat[name.map_or(0, |name| name + 2)..].split(|&byte| byte == b' ');
        let state = its.next().and_then(|state| state.first());
        // The state is field 3, and this one field 35.
        let place = its.nth(31).unwrap_or(b"");
        if name.is_none() || state.is_none_or(|&state| is(state, place)) {
            return true;
        }
    }
}

/// Until process 1 sleeps in the call that it makes next, and has seen what there is to see before.
///
/// The state alone doesn't say that. A process can have it a moment before it stops, while it still looks at its children. But field
/// 35 is 0 until it has really stopped.
///
/// And on a Linux where somebody listens to our calls, process 1 may have stopped because its call hasn't been let through yet.
/// Whoever listens answers them in the order in which they came, and each look makes calls of its own. So by the second look that
/// one has been let through. If process 1 has stopped again, it is in there.
fn until_it_sleeps(process: u64) {
    let sleeps = |state, place: &[u8]| state == b'S' && place != b"0";
    if until(process, sleeps) {
        until(process, sleeps);
    }
}

/// What a process is told to do, by a letter. After each step but the last it answers with an error, or 0, or what it was asked for.
const ENDS: u8 = b'e';
/// It becomes this program, from its beginning.
const RUNS: u8 = b'x';
/// It tries to become a program that isn't there.
const FAILS: u8 = b'f';
/// It goes to a group of its own.
const GOES: u8 = b'g';
/// It comes to the group of process 1.
const COMES: u8 = b'c';
/// It begins a session.
const BEGINS: u8 = b's';
/// It has a child, which gets orders of its own.
const FORKS: u8 = b'h';
/// It has a "clone" child, which gets orders of its own.
const CLONES: u8 = b'k';
/// It moves its child to a group of that one's own.
const MOVES: u8 = b'm';
/// SIGCHLD stays with it, so that it can say whether one has come. An `execve` changes nothing there.
const BLOCKS: u8 = b'b';
/// It ignores SIGCHLD, and nor does an `execve` change that.
const IGNORES: u8 = b'i';
/// It waits for anybody, at once, and says what it hears: a plain wait, or one for all children.
const WAITS: u8 = b'w';
const WAITS_FOR_ALL: u8 = b'a';
/// It says 1 if SIGCHLD has come, or 0.
const HAS_COME: u8 = b'?';
/// It waits until its child has ended, and leaves it as it is.
const CHILD_ENDS: u8 = b'z';

/// The answer of a child that can't take orders.
const FAILED: u8 = 1;

/// Where a process has its orders and its answers, and then the same for the child that it may have. An `execve` changes nothing there.
const MINE: Pipe = Pipe(60, 61);
const ITS_CHILDS: Pipe = Pipe(62, 63);

/// A child of process 1, or a child of that one.
#[derive(Clone, Copy)]
struct Child {
    number: u64,
    orders: Pipe,
    answers: Pipe,
}
impl Child {
    /// An ordinary child of process 1 with `SIGCHLD`, and with 0 a "clone" child: wait(2). It ends with `code`. The second one is there
    /// once the first has done [`FORKS`], and ends with one more.
    fn new(code: u8, at_its_end: u64) -> [Child; 2] {
        let pipes = [(); 4].map(|()| pipe());
        let number = must(call(CLONE, [at_its_end]));
        let [orders, answers, its_orders, its_answers] = pipes;
        if number == 0 {
            let copies = [
                (orders.0, MINE.0),
                (answers.1, MINE.1),
                (its_orders.0, ITS_CHILDS.0),
                (its_answers.1, ITS_CHILDS.1),
            ];
            for (end, place) in copies {
                if call(DUP3, [end, place]) < 0 {
                    // Nobody would hear it if this only ended, because process 1 has both ends of each pipe.
                    answers.put(FAILED);
                    exit(1)
                }
            }
            pipes.into_iter().for_each(Pipe::close);
            obeys(code)
        }
        let child = Child {
            number,
            orders,
            answers,
        };
        // Nobody else forks meanwhile, so it gets the next number.
        let its_child = Child {
            number: number + 1,
            orders: its_orders,
            answers: its_answers,
        };
        [child, its_child]
    }
    /// What it answers: 0 if it went well, and an error is below 0.
    fn does(self, step: u8) -> i64 {
        self.orders.put(step);
        if step == ENDS {
            until(self.number, |state, _| state == b'Z');
            0
        } else {
            i64::from(self.answers.take() as i8)
        }
    }
    /// All of them go well.
    fn can(self, steps: &[u8]) {
        if !steps.iter().all(|&step| self.does(step) == 0) {
            exit(2)
        }
    }
    /// Its parent, process 1, moves it to a group of its own.
    fn is_moved(self) -> i64 {
        moves(self.number, self.number)
    }
}
fn moves(who: u64, group: u64) -> i64 {
    call(SETPGID, [who, group])
}
/// Until its last order. A step that fails is answered too, or whoever gave the order would wait for ever.
fn obeys(code: u8) -> ! {
    let mut its_child = 0;
    loop {
        let said = match MINE.take() {
            ENDS => exit(code.into()),
            // It answers once it's there: `main`.
            RUNS => becomes(c"/another", code),
            FAILS => match becomes(c"/no_such_program", code) {
                ENOENT => 0,
                other => other,
            },
            GOES => moves(0, 0),
            COMES => match call(GETPGID, [1]) {
                group if group > 0 => moves(0, group as u64),
                other => other,
            },
            BEGINS => call(SETSID, []).min(0),
            step @ (FORKS | CLONES) => {
                its_child = must(call(CLONE, [if step == FORKS { SIGCHLD } else { 0 }]));
                if its_child == 0 {
                    must(call(DUP3, [ITS_CHILDS.0, MINE.0]));
                    must(call(DUP3, [ITS_CHILDS.1, MINE.1]));
                    obeys(code + 1)
                }
                0
            }
            MOVES => moves(its_child, its_child),
            BLOCKS => call(
                RT_SIGPROCMASK,
                [SIG_BLOCK, (&raw const JUST_SIGCHLD) as u64, 0, 8],
            ),
            IGNORES => {
                // Its handler comes first, and all the rest is 0 on both CPUs.
                let ignores = [SIG_IGN, 0, 0, 0];
                call(RT_SIGACTION, [SIGCHLD, ignores.as_ptr() as u64, 0, 8])
            }
            WAITS => waits(ANYBODY, WNOHANG),
            WAITS_FOR_ALL => waits(ANYBODY, WNOHANG | WALL),
            HAS_COME => {
                let mut come = 0u64;
                match call(RT_SIGPENDING, [(&raw mut come) as u64, 8]) {
                    0 => (come & JUST_SIGCHLD != 0).into(),
                    other => other,
                }
            }
            CHILD_ENDS => match call(WAITID, [P_ALL, 0, 0, WEXITED | WNOWAIT | WALL]) {
                // If SIGCHLD is ignored, nothing may be left of it.
                0 | ECHILD => 0,
                other => other,
            },
            _ => exit(1),
        };
        // All of these are small.
        MINE.put(said as i8 as u8)
    }
}
const ENOENT: i64 = -2;
const ECHILD: i64 = -10;
/// It returns only if it failed. The new program ends with the same code.
fn becomes(path: &CStr, code: u8) -> i64 {
    let code = [code, 0];
    let args = [path.as_ptr() as u64, code.as_ptr() as u64, 0];
    let env = [0u64];
    call(
        EXECVE,
        [
            path.as_ptr() as u64,
            args.as_ptr() as u64,
            env.as_ptr() as u64,
        ],
    )
}

/// What a child has ended with, or else what the call says.
fn waits(whom: u64, options: u64) -> i64 {
    let mut status = 0u32;
    match call(WAIT4, [whom, (&raw mut status) as u64, options]) {
        said if said > 0 => (status >> 8).into(),
        said => said,
    }
}
/// Everybody has had their last order, and nobody is left.
fn is_over(all: &[[Child; 2]]) {
    while call(WAIT4, [ANYBODY, 0, WALL]) > 0 {}
    for one in all.iter().flatten() {
        one.orders.close();
        one.answers.close()
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: how many arguments there are is the first word on the stack, and then comes a pointer to each: execve(2).
    let (arguments, second) = unsafe { (*stack, *stack.add(2).cast::<*const u8>()) };
    if arguments > 1 {
        // The new program of a child. Nothing but its numbers and its descriptors is still there.
        MINE.put(0);
        // SAFETY: `becomes` has put a byte there.
        obeys(unsafe { *second })
    }
    // It moves orphans, and its group is the one that everybody comes to.
    if call(GETPID, []) != 1 {
        say(b"this has to be process ", 1);
        exit(2)
    }
    who_can_be_moved();
    what_it_sends_at_its_end();
    what_a_sleeper_hears();
    what_its_own_execve_changes();
    exit(0)
}

fn who_can_be_moved() {
    title(b"a parent moves its child to a group of that one's own\n");
    // The steps come first, and then the child is told to end.
    let after = |words: &[u8], steps: &[u8], moved: &dyn Fn(Child) -> i64| {
        let row = Child::new(10, SIGCHLD);
        row[0].can(steps);
        say(words, moved(row[0]));
        row[0].can(&[ENDS]);
        is_over(&[row])
    };
    let nobodys = |child: Child| moves(child.number, 4_000_000);
    after(b"  that has done nothing ", b"", &Child::is_moved);
    after(
        b"  that has tried to become another program ",
        b"f",
        &Child::is_moved,
    );
    after(b"  that has become one ", b"x", &Child::is_moved);
    after(
        b"  that has become one, and has ended ",
        b"xe",
        &Child::is_moved,
    );
    after(
        b"  that has gone there itself, and then become one ",
        b"gx",
        &Child::is_moved,
    );
    after(
        b"  that has become one, and then gone there itself ",
        b"xg",
        &Child::is_moved,
    );
    title(b"to a group that nobody has\n");
    after(b"  that has done nothing ", b"", &nobodys);
    after(b"  that has become another program ", b"x", &nobodys);
    title(b"to a group below 0\n");
    after(b"  that has become another program ", b"x", &|child| {
        moves(child.number, u64::MAX)
    });
    title(b"and it has a session of its own\n");
    after(b"  that has done nothing else ", b"s", &Child::is_moved);
    after(
        b"  that has become another program ",
        b"sx",
        &Child::is_moved,
    );

    title(b"a child moves its own child\n");
    let with_its_child = |words: &[u8], before: &[u8], its: &[u8], then: &[u8]| {
        let row = Child::new(10, SIGCHLD);
        let [child, its_child] = row;
        child.can(before);
        child.can(&[FORKS]);
        its_child.can(its);
        child.can(then);
        say(words, child.does(MOVES));
        its_child.can(&[ENDS]);
        child.can(&[ENDS]);
        is_over(&[row])
    };
    with_its_child(b"  which has become another program ", b"", b"x", b"");
    with_its_child(
        b"  and has been another program since before that fork ",
        b"x",
        b"",
        b"",
    );

    title(b"process 1 moves its child's child\n");
    let of_its_child = |words: &[u8], steps: &[u8], ends: bool, then: &[u8]| {
        let row = Child::new(10, SIGCHLD);
        let [child, its_child] = row;
        child.can(&[FORKS]);
        its_child.can(steps);
        if ends {
            child.can(&[ENDS]);
            if waits(child.number, 0) != 10 {
                exit(3)
            }
        }
        its_child.can(then);
        say(words, its_child.is_moved());
        its_child.can(&[ENDS]);
        if !ends {
            child.can(&[ENDS])
        }
        is_over(&[row])
    };
    of_its_child(b"  which has become another program ", b"x", false, b"");
    of_its_child(b"  whose parent has ended ", b"", true, b"");
    of_its_child(
        b"  which has become another program, and whose parent has ended ",
        b"x",
        true,
        b"",
    );
    of_its_child(
        b"  whose parent has ended, and which has become another program ",
        b"",
        true,
        b"x",
    );
}

fn what_it_sends_at_its_end() {
    title(b"a \"clone\" child of process 1, and nobody else\n");
    for (steps, words) in [
        (
            &b""[..],
            [
                &b"  a plain wait, at once "[..],
                b"  a wait for \"clone\" children, at once ",
                b"  a plain wait after its end ",
            ],
        ),
        (
            b"f",
            [
                b"  it has tried to become another program, and a plain wait, at once ",
                b"  a wait for \"clone\" children, at once ",
                b"  a plain wait after its end ",
            ],
        ),
        (
            b"x",
            [
                b"  it has become another program, and a plain wait, at once ",
                b"  a wait for \"clone\" children, at once ",
                b"  a plain wait after its end ",
            ],
        ),
    ] {
        let row = Child::new(10, 0);
        row[0].can(steps);
        say(words[0], waits(ANYBODY, WNOHANG));
        say(words[1], waits(ANYBODY, WNOHANG | WCLONE));
        row[0].can(&[ENDS]);
        say(words[2], waits(ANYBODY, 0));
        is_over(&[row])
    }
}

fn what_a_sleeper_hears() {
    title(b"process 1 sleeps in a wait for its group, and A and B are its children\n");
    // Whoever is the second letter's child does its step. `outside` has a group of its own at first.
    //
    // Linux may wake a process that sleeps in a wait for no reason that a program can see. Then that one looks at its children again,
    // and if there is none of the right kind just then, it says so, and rightly. So where B comes only after A isn't of that kind any
    // more, there is a third one. It stays in the group and does nothing until the wait is over.
    let asleep = |words: &[u8], kinds: &[u64], outside: bool, options: u64, script: &[u8]| {
        let two = [Child::new(10, kinds[0]), Child::new(11, kinds[1])];
        let third = kinds.get(2).map(|&kind| Child::new(12, kind));
        let all = [two[0], two[1], third.unwrap_or(two[1])];
        let row = &all[..kinds.len()];
        if outside {
            row[1][0].can(&[GOES])
        }
        let me = must(call(GETPID, []));
        let news = pipe();
        let teller = must(call(CLONE, [SIGCHLD]));
        if teller == 0 {
            news.take();
            until_it_sleeps(me);
            let goes_well = |step: &[u8]| matches!(step, &[who, step] if row[usize::from(who - b'A')][0].does(step) == 0);
            if !script.split(|&byte| byte == b' ').all(goes_well) {
                // All of them end, or process 1 would sleep for ever.
                row.iter().for_each(|[one, _]| one.orders.put(ENDS))
            }
            exit(0)
        }
        must(moves(teller, teller));
        news.put(b'.');
        say(words, waits(OWN_GROUP, options));
        for (which, [one, _]) in row.iter().enumerate() {
            let ends = [b'A' + which as u8, ENDS];
            if !script.windows(2).any(|step| step == ends) {
                one.can(&[ENDS])
            }
        }
        news.close();
        is_over(row)
    };
    let (ordinary, clone) = (SIGCHLD, 0);
    asleep(
        b"  B, a \"clone\" child, tries to become another program, and ends, and A ends ",
        &[ordinary, clone],
        false,
        0,
        b"Bf Be Ae",
    );
    asleep(
        b"  B, a \"clone\" child, becomes another program, and ends ",
        &[ordinary, clone],
        false,
        0,
        b"Bx Be",
    );
    title(b"the same with a wait for \"clone\" children, and both are\n");
    asleep(
        b"  A becomes another program, B comes, and ends ",
        &[clone, clone, clone],
        true,
        WCLONE,
        b"Ax Bc Be",
    );
    asleep(
        b"  A becomes another program, and ends ",
        &[clone, clone],
        true,
        WCLONE,
        b"Ax Ae",
    );
}

/// The parent is a child of process 1 here, because that one can't become another program and go on with its list.
fn what_its_own_execve_changes() {
    let row = |words: &[u8], steps: &[u8], its: &[u8], then: &[u8]| {
        let row = Child::new(10, SIGCHLD);
        let [child, its_child] = row;
        title(words);
        child.can(&[BLOCKS]);
        child.can(steps);
        its_child.can(its);
        if its.contains(&ENDS) {
            child.can(&[CHILD_ENDS])
        }
        child.can(then);
        if !its.contains(&ENDS) {
            say(b"    a plain wait, at once ", child.does(WAITS));
            its_child.can(&[ENDS]);
            child.can(&[CHILD_ENDS])
        }
        // This wait comes first: once it has looked, whoever ends has sent its signal too.
        say(b"    a plain wait after its end ", child.does(WAITS));
        say(b"    SIGCHLD has come ", child.does(HAS_COME));
        say(b"    a wait for all children ", child.does(WAITS_FOR_ALL));
        child.can(&[ENDS]);
        is_over(&[row])
    };
    title(b"a process has a \"clone\" child, which ends\n");
    row(b"  nobody becomes another program\n", b"k", b"", b"");
    row(b"  the parent tries to\n", b"k", b"", b"f");
    row(b"  the parent does\n", b"k", b"", b"x");
    row(
        b"  the parent has done so before it had the child\n",
        b"xk",
        b"",
        b"",
    );
    row(
        b"  the parent does so after the child has ended\n",
        b"k",
        b"e",
        b"x",
    );
    row(
        b"  the parent does, and then the child does too\n",
        b"kx",
        b"x",
        b"",
    );
    title(b"the same, and the parent ignores SIGCHLD\n");
    row(b"  nobody becomes another program\n", b"ik", b"", b"");
    row(b"  the parent does\n", b"ik", b"", b"x");
    row(
        b"  the parent has done so before it had the child\n",
        b"ixk",
        b"",
        b"",
    );
    row(
        b"  the parent does so after the child has ended\n",
        b"ik",
        b"e",
        b"x",
    );
}
