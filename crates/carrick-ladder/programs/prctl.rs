#![no_std]
#![no_main]

//! prctl(2): a process asks about itself, and sets that. Each operation has a page of its own, which stands above its questions here.
//! The page doesn't say which operations look at the arguments that they don't use. Real Linux has answered that.
//!
//! Not here is what depends on who runs this program or on its machine, such as which capabilities there are, a filter for its calls,
//! or how it was built. Where the answer depends on whoever started it, it sets a value first, or asks in a child.
//!
//! Without an argument, it asks about its name and the like. With `family`, about parents that die. With `capabilities`, about what
//! goes with these. With `memory`, about what its memory may be.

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
const MMAP: u64 = number(9, 222);
const MPROTECT: u64 = number(10, 226);
const GETPID: u64 = number(39, 172);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const GETPPID: u64 = number(110, 173);
const PRCTL: u64 = number(157, 167);
const EXIT_GROUP: u64 = number(231, 94);
const PIPE2: u64 = number(293, 59);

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
/// The words and a newline, for the lines below it.
fn title(words: &[u8]) {
    let mut line = [b'\n'; 64];
    line[..words.len()].copy_from_slice(words);
    let len = words.len() as u64 + 1;
    if call(WRITE, [1, line.as_ptr() as u64, len]) != len as i64 {
        exit(1)
    }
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
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}

/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits.
const KERNELS: u64 = 0xffff_ffff_fff0_0000;
const PAGE: usize = 4096;
const SET_PDEATHSIG: u64 = 1;
const GET_PDEATHSIG: u64 = 2;
const GET_DUMPABLE: u64 = 3;
const SET_DUMPABLE: u64 = 4;
const GET_KEEPCAPS: u64 = 7;
const SET_KEEPCAPS: u64 = 8;
const GET_TIMING: u64 = 13;
const SET_TIMING: u64 = 14;
const SET_NAME: u64 = 15;
const GET_NAME: u64 = 16;
const CAPBSET_READ: u64 = 23;
const GET_SECUREBITS: u64 = 27;
const SET_TIMERSLACK: u64 = 29;
const GET_TIMERSLACK: u64 = 30;
const MCE_KILL: u64 = 33;
const MCE_KILL_GET: u64 = 34;
const SET_CHILD_SUBREAPER: u64 = 36;
const GET_CHILD_SUBREAPER: u64 = 37;
const SET_NO_NEW_PRIVS: u64 = 38;
const GET_NO_NEW_PRIVS: u64 = 39;
const SET_THP_DISABLE: u64 = 41;
const GET_THP_DISABLE: u64 = 42;
const CAP_AMBIENT: u64 = 47;
const SET_MDWE: u64 = 65;
const GET_MDWE: u64 = 66;

/// What a byte is before the kernel writes to it.
const OLD: u8 = 0xa5;
/// The same as a number.
const OLD_NUMBER: i32 = i32::from_ne_bytes([OLD; 4]);
/// It can be a name, but nothing can be written there.
static READ_ONLY: [u8; 32] = *b"read only\0......................";
/// All that this program has. It ends with a page, and behind that there is a hole.
#[repr(C, align(4096))]
struct Memory([u8; PAGE]);
static mut MEMORY: Memory = Memory([0; PAGE]);
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
/// What isn't given is 0.
fn prctl<const N: usize>(args: [u64; N]) -> i64 {
    call(PRCTL, args)
}
/// What a child finds. It has a copy of all that its parent has said.
fn in_a_child(ask: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        ask();
        exit(0)
    }
    if end_of(child) != 0 {
        exit(1)
    }
}
/// Waits for this child, and says how it ended: wait(2) has the bits.
fn end_of(child: u64) -> u32 {
    let mut status = 0u32;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child {
        exit(1)
    }
    status
}

/// Whether a name of 16 bytes is this one, with zeros up to its end.
fn is_called(name: &[u8]) -> i64 {
    let mut place = [OLD; 24];
    must(prctl([GET_NAME, place.as_mut_ptr() as u64]));
    let (its, behind) = place.split_at(16);
    let zeros = its[name.len()..].iter().all(|byte| *byte == 0);
    let same = its.starts_with(name) && zeros && behind.iter().all(|byte| *byte == OLD);
    same.into()
}
/// PR_SET_NAME(2const): at most 16 bytes with the zero, and the rest is cut off.
fn names() {
    let set = |name: &[u8]| prctl([SET_NAME, name.as_ptr() as u64]);
    title(b"names");
    say(b"  a short one ", set(b"short\0"));
    say(b"    is there, with zeros behind it ", is_called(b"short"));
    say(b"  15 bytes ", set(b"fifteen letters\0"));
    say(b"    are there ", is_called(b"fifteen letters"));
    say(b"  16 bytes ", set(b"sixteen letters!\0"));
    say(
        b"    the last one is cut off ",
        is_called(b"sixteen letters"),
    );
    say(b"  many more ", set(b"more than sixteen letters, by far\0"));
    say(b"    are cut off too ", is_called(b"more than sixte"));
    say(b"  a shorter one after that ", set(b"x\0"));
    say(b"    leaves nothing of the old one ", is_called(b"x"));
    say(b"  not only letters ", set(b" \n\x01\xff/\0"));
    say(b"    is there ", is_called(b" \n\x01\xff/"));
    say(b"  none ", set(b"\0"));
    say(b"    is one too ", is_called(b""));
    say(b"  from where one may only read ", set(&READ_ONLY));
    say(b"    is there ", is_called(b"read only"));
    let hole = memory().as_ptr_range().end as u64;
    for (words, place) in [
        (&b"  from address 0 "[..], 0),
        (b"  from nowhere ", NOWHERE),
        (b"  from the kernel's memory ", KERNELS),
    ] {
        say(words, prctl([SET_NAME, place]));
    }
    say(b"    it still has the old one ", is_called(b"read only"));
    memory()[PAGE - 20..].copy_from_slice(b"it goes to the hole!");
    say(
        b"  15 bytes, and then a hole ",
        prctl([SET_NAME, hole - 15]),
    );
    say(
        b"  14 bytes, and then a hole ",
        prctl([SET_NAME, hole - 14]),
    );
    must(set(b"parent\0"));
    in_a_child(|| {
        say(b"  a child has its parent's ", is_called(b"parent"));
        must(prctl([SET_NAME, b"child\0".as_ptr() as u64]));
        say(b"    and gets one of its own ", is_called(b"child"));
    });
    say(b"    its parent keeps the old one ", is_called(b"parent"));
    title(b"  a place for the name");
    say(b"    right before a hole ", prctl([GET_NAME, hole - 16]));
    say(b"    a byte too far ", prctl([GET_NAME, hole - 15]));
    for (words, place) in [
        (&b"    address 0 "[..], 0),
        (b"    nowhere ", NOWHERE),
        (b"    in the kernel's memory ", KERNELS),
        (b"    where one may only read ", READ_ONLY.as_ptr() as u64),
    ] {
        say(words, prctl([GET_NAME, place]));
    }
}
/// Sets each value, and says what is there then.
fn set_each(set: u64, get: u64, values: &[(&[u8], u64)]) {
    for (words, value) in values {
        say(words, prctl([set, *value]));
        say(b"    now ", prctl([get]));
    }
}
/// PR_SET_DUMPABLE(2const): 0 or 1. Its history has a 2.
fn dumpable() {
    title(b"whether there may be a core dump");
    say(b"  at the start ", prctl([GET_DUMPABLE]));
    let values: [(&[u8], u64); 6] = [
        (b"  0 ", 0),
        (b"  1 ", 1),
        (b"  2 ", 2),
        (b"  3 ", 3),
        (b"  the largest number ", u64::MAX),
        (b"  1 in the low half, and more above it ", 1 << 32 | 1),
    ];
    set_each(SET_DUMPABLE, GET_DUMPABLE, &values);
    must(prctl([SET_DUMPABLE, 0]));
    in_a_child(|| {
        say(b"  a child of one that may not ", prctl([GET_DUMPABLE]));
        must(prctl([SET_DUMPABLE, 1]));
    });
    say(
        b"  the parent, after its child has changed that ",
        prctl([GET_DUMPABLE]),
    );
    must(prctl([SET_DUMPABLE, 1]));
}
/// PR_SET_TIMERSLACK(2const): the largest number is allowed, and 0 is the way back to what the thread began with. That is what its
/// creator had then.
fn timer_slack() {
    title(b"how late a timer may be, in nanoseconds");
    must(prctl([SET_TIMERSLACK, 12_345]));
    in_a_child(|| {
        say(
            b"  a child begins with its parent's ",
            prctl([GET_TIMERSLACK]),
        );
        let values: [(&[u8], u64); 5] = [
            (b"  1 ", 1),
            (b"  2^32 ", 1 << 32),
            (b"  2^63 - 1 ", i64::MAX as u64),
            (b"  2^64 - 1 ", u64::MAX),
            (b"  0 ", 0),
        ];
        set_each(SET_TIMERSLACK, GET_TIMERSLACK, &values);
    });
    say(b"  the parent's is as before ", prctl([GET_TIMERSLACK]));
}
/// PR_SET_TIMING(2const): 0, statistical. 1 would be by timestamps, which Linux hasn't got.
fn timing() {
    title(b"how its time is measured");
    say(b"  at the start ", prctl([GET_TIMING]));
    let values: [(&[u8], u64); 4] = [
        (b"  0 ", 0),
        (b"  1 ", 1),
        (b"  2 ", 2),
        (b"  the largest number ", u64::MAX),
    ];
    set_each(SET_TIMING, GET_TIMING, &values);
}
/// prctl(2): what is no operation is EINVAL, and so may be an argument that nobody needs.
fn no_operation() {
    title(b"no such operation");
    for (words, operation) in [
        (&b"  0 "[..], 0),
        (b"  1000 ", 1000),
        (b"  the largest number ", i32::MAX as u64),
        (b"  -1 ", u64::MAX),
    ] {
        say(words, prctl([operation]));
    }
    say(
        b"PR_GET_TIMING by its low half ",
        prctl([1 << 32 | GET_TIMING]),
    );
    title(b"something in an argument that nobody needs");
    let mut name = [0u8; 16];
    let name = name.as_mut_ptr() as u64;
    for (words, args) in [
        (&b"  PR_GET_DUMPABLE "[..], [GET_DUMPABLE, 1, 1, 1, 1]),
        (b"  PR_SET_DUMPABLE ", [SET_DUMPABLE, 1, 1, 1, 1]),
        (b"  PR_GET_TIMING ", [GET_TIMING, 1, 1, 1, 1]),
        (b"  PR_SET_TIMING ", [SET_TIMING, 0, 1, 1, 1]),
        (b"  PR_SET_KEEPCAPS ", [SET_KEEPCAPS, 0, 1, 1, 1]),
        (b"  PR_GET_KEEPCAPS ", [GET_KEEPCAPS, 1, 1, 1, 1]),
        (b"  PR_GET_NAME ", [GET_NAME, name, 1, 1, 1]),
        (b"  PR_SET_NAME ", [SET_NAME, name, 1, 1, 1]),
        (b"  PR_SET_PDEATHSIG ", [SET_PDEATHSIG, 0, 1, 1, 1]),
        (
            b"  PR_SET_CHILD_SUBREAPER ",
            [SET_CHILD_SUBREAPER, 0, 1, 1, 1],
        ),
        (
            b"  PR_GET_NO_NEW_PRIVS, the first ",
            [GET_NO_NEW_PRIVS, 1, 0, 0, 0],
        ),
        (
            b"  PR_GET_NO_NEW_PRIVS, the last ",
            [GET_NO_NEW_PRIVS, 0, 0, 0, 1],
        ),
        (
            b"  PR_SET_NO_NEW_PRIVS, the second ",
            [SET_NO_NEW_PRIVS, 1, 1, 0, 0],
        ),
        (
            b"  PR_SET_NO_NEW_PRIVS, the last ",
            [SET_NO_NEW_PRIVS, 1, 0, 0, 1],
        ),
        (
            b"  PR_GET_THP_DISABLE, the first ",
            [GET_THP_DISABLE, 1, 0, 0, 0],
        ),
        (
            b"  PR_GET_THP_DISABLE, the last ",
            [GET_THP_DISABLE, 0, 0, 0, 1],
        ),
        (
            b"  PR_SET_THP_DISABLE, the last ",
            [SET_THP_DISABLE, 0, 0, 0, 1],
        ),
        (b"  PR_MCE_KILL_GET, the first ", [MCE_KILL_GET, 1, 0, 0, 0]),
        (b"  PR_MCE_KILL_GET, the last ", [MCE_KILL_GET, 0, 0, 0, 1]),
        (b"  PR_GET_MDWE, the first ", [GET_MDWE, 1, 0, 0, 0]),
        (b"  PR_GET_MDWE, the last ", [GET_MDWE, 0, 0, 0, 1]),
        (b"  PR_SET_MDWE, the last ", [SET_MDWE, 0, 0, 0, 1]),
    ] {
        say(words, prctl(args));
    }
}

/// Carries one number at a time.
struct Pipe {
    out: u64,
    into: u64,
}
impl Pipe {
    fn new() -> Pipe {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [out, into] = ends.map(u64::from);
        Pipe { out, into }
    }
    fn give(&self, number: u64) {
        if call(WRITE, [self.into, &raw const number as u64, 8]) != 8 {
            exit(1)
        }
    }
    /// Waits until there is one.
    fn take(&self) -> u64 {
        let mut number = 0;
        if call(READ, [self.out, &raw mut number as u64, 8]) != 8 {
            exit(1)
        }
        number
    }
}
/// What an operation puts into a place for a number of 32 bits. It says if something beside that has changed.
fn placed(operation: u64) -> i64 {
    let mut place = [OLD_NUMBER; 3];
    must(prctl([operation, &raw mut place[1] as u64]));
    if place[0] != OLD_NUMBER || place[2] != OLD_NUMBER {
        exit(1)
    }
    place[1].into()
}
fn wrong_places(operation: u64) {
    let hole = memory().as_ptr_range().end as u64;
    for (words, place) in [
        (&b"    address 0 "[..], 0),
        (b"    nowhere ", NOWHERE),
        (b"    before a hole, with room for 3 bytes ", hole - 3),
        (b"    in the kernel's memory ", KERNELS),
        (b"    where one may only read ", READ_ONLY.as_ptr() as u64),
    ] {
        say(words, prctl([operation, place]));
    }
}
const SIGKILL: u64 = 9;
/// PR_SET_PDEATHSIG(2const): a signal number, or 0 for none. A child of a fork has none.
fn death_signal() {
    title(b"the signal at a parent's death");
    for (words, signal) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  64 ", 64),
        (b"  65 ", 65),
        (b"  the largest number ", u64::MAX),
        (b"  1 in the low half, and more above it ", 1 << 32 | 1),
    ] {
        say(words, prctl([SET_PDEATHSIG, signal]));
        say(b"    now ", placed(GET_PDEATHSIG));
    }
    must(prctl([SET_PDEATHSIG, SIGKILL]));
    in_a_child(|| say(b"  a child's ", placed(GET_PDEATHSIG)));
    say(b"  its parent's ", placed(GET_PDEATHSIG));
    must(prctl([SET_PDEATHSIG, 0]));
    title(b"  a place for it");
    wrong_places(GET_PDEATHSIG);
}
/// PR_SET_CHILD_SUBREAPER(2const): any number but 0 is a yes. A child doesn't get it.
fn subreaper() {
    title(b"whether orphans come to this process");
    for (words, set) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  0 again ", 0),
        (b"  5 ", 5),
        (b"  0 in the low half, and more above it ", 1 << 32),
        (b"  the largest number ", u64::MAX),
    ] {
        say(words, prctl([SET_CHILD_SUBREAPER, set]));
        say(b"    now ", placed(GET_CHILD_SUBREAPER));
    }
    in_a_child(|| {
        say(
            b"  a child of one that says yes ",
            placed(GET_CHILD_SUBREAPER),
        )
    });
    title(b"  a place for it");
    wrong_places(GET_CHILD_SUBREAPER);
}
/// A child of this process ends, and leaves one of its own behind. That one has done `first` by then. Its number.
fn orphan(first: impl FnOnce(), then: impl FnOnce()) -> u64 {
    let numbers = Pipe::new();
    let child = fork();
    if child == 0 {
        let orphan = fork();
        if orphan == 0 {
            first();
            numbers.give(0);
            then();
            exit(3)
        }
        // Only when the orphan is ready does its parent end.
        numbers.take();
        numbers.give(orphan);
        exit(0)
    }
    if end_of(child) != 0 {
        exit(1)
    }
    numbers.take()
}
/// This process gets the orphans, so it can wait for them, and hears what has become of them.
fn orphans() {
    must(prctl([SET_CHILD_SUBREAPER, 1]));
    let never = Pipe::new();
    let sleeps = || _ = never.take();
    let signal = || _ = must(prctl([SET_PDEATHSIG, SIGKILL]));
    let killed = orphan(signal, sleeps);
    title(b"a parent dies");
    say(
        b"  a child that wants SIGKILL then, its status ",
        end_of(killed).into(),
    );
    let go = Pipe::new();
    let one = orphan(
        || (),
        || {
            go.take();
        },
    );
    go.give(0);
    say(
        b"  one that wants nothing, and ends with 3 ",
        end_of(one).into(),
    );
    let taken_back = || {
        signal();
        must(prctl([SET_PDEATHSIG, 0]));
    };
    let one = orphan(taken_back, || {
        go.take();
    });
    go.give(0);
    say(b"  one that has taken it back ", end_of(one).into());
    // Orphans come to the nearest one that wants them. If that dies too, they go on to the next.
    let (numbers, me) = (Pipe::new(), must(call(GETPID, [])));
    let nearest = fork();
    if nearest == 0 {
        must(prctl([SET_CHILD_SUBREAPER, 1]));
        let me = must(call(GETPID, []));
        let one = orphan(
            || (),
            || {
                for _ in 0..2 {
                    go.take();
                    // Also if that is refused, because somebody waits for it.
                    numbers.give(call(GETPPID, []) as u64);
                }
            },
        );
        go.give(0);
        say(
            b"an orphan comes to the nearest process that wants it ",
            (numbers.take() == me).into(),
        );
        numbers.give(one);
        exit(0)
    }
    if end_of(nearest) != 0 {
        exit(1)
    }
    let one = numbers.take();
    go.give(0);
    say(
        b"  and when that dies, to the next one ",
        (numbers.take() == me).into(),
    );
    say(b"  which can wait for it ", end_of(one).into());
}

/// PR_SET_KEEPCAPS(2const): 0 or 1. capabilities(7) has the same as a bit, SECBIT_KEEP_CAPS.
fn keep_capabilities() {
    const SECBIT_KEEP_CAPS: i64 = 1 << 4;
    title(b"whether it keeps its capabilities as another user");
    for (words, state) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  2 ", 2),
        (b"  the largest number ", u64::MAX),
        (b"  0 in the low half, and more above it ", 1 << 32),
    ] {
        say(words, prctl([SET_KEEPCAPS, state]));
        say(b"    now ", prctl([GET_KEEPCAPS]));
        say(
            b"    its bit of the securebits ",
            prctl([GET_SECUREBITS]) & SECBIT_KEEP_CAPS,
        );
    }
    in_a_child(|| {
        say(b"  a child of one that does ", prctl([GET_KEEPCAPS]));
        must(prctl([SET_KEEPCAPS, 0]));
    });
    say(
        b"  its parent, after the child has changed that ",
        prctl([GET_KEEPCAPS]),
    );
    must(prctl([SET_KEEPCAPS, 0]));
}
/// PR_SET_NO_NEW_PRIVS(2const): 1, and there is no way back. So a child does it.
fn no_new_privileges() {
    title(b"no new privileges");
    let before = prctl([GET_NO_NEW_PRIVS]);
    in_a_child(|| {
        for (words, value) in [
            (&b"  1 "[..], 1),
            (b"  1 again ", 1),
            (b"  0 ", 0),
            (b"  2 ", 2),
            (b"  the largest number ", u64::MAX),
        ] {
            say(words, prctl([SET_NO_NEW_PRIVS, value]));
            say(b"    now ", prctl([GET_NO_NEW_PRIVS]));
        }
        in_a_child(|| say(b"  a child of this one ", prctl([GET_NO_NEW_PRIVS])));
    });
    let same = prctl([GET_NO_NEW_PRIVS]) == before;
    say(b"  its parent's is as before ", same.into());
}
/// PR_CAPBSET_READ(2const) and PR_CAP_AMBIENT(2const). Which capabilities there are in a set is for whoever starts this to say.
fn capabilities() {
    const IS_SET: u64 = 1;
    const RAISE: u64 = 2;
    const LOWER: u64 = 3;
    const CLEAR_ALL: u64 = 4;
    // The last one that capabilities(7) has is CAP_CHECKPOINT_RESTORE.
    const LAST: u64 = 40;
    let known =
        |ask: &dyn Fn(u64) -> i64| (0..=LAST).filter(|cap| matches!(ask(*cap), 0 | 1)).count();
    title(b"capabilities, and there are 41");
    let bounding = known(&|cap| prctl([CAPBSET_READ, cap]));
    say(b"  the bounding set says yes or no to ", bounding as i64);
    let ambient = known(&|cap| prctl([CAP_AMBIENT, IS_SET, cap]));
    say(b"  the ambient set says yes or no to ", ambient as i64);
    for (words, cap) in [
        (&b"  no such capability, 64 "[..], 64),
        (b"  the largest number ", u64::MAX),
    ] {
        say(words, 0);
        say(b"    PR_CAPBSET_READ ", prctl([CAPBSET_READ, cap]));
        for (words, operation) in [
            (&b"    PR_CAP_AMBIENT_IS_SET "[..], IS_SET),
            (b"    PR_CAP_AMBIENT_RAISE ", RAISE),
            (b"    PR_CAP_AMBIENT_LOWER ", LOWER),
            (b"    PR_CAP_AMBIENT_CLEAR_ALL ", CLEAR_ALL),
        ] {
            say(words, prctl([CAP_AMBIENT, operation, cap]));
        }
    }
    say(
        b"  PR_CAP_AMBIENT_CLEAR_ALL ",
        prctl([CAP_AMBIENT, CLEAR_ALL]),
    );
    let left = (0..=LAST).filter(|cap| prctl([CAP_AMBIENT, IS_SET, *cap]) != 0);
    say(b"    what is left ", left.count() as i64);
    say(
        b"  PR_CAP_AMBIENT_LOWER, and it isn't there ",
        prctl([CAP_AMBIENT, LOWER, 0]),
    );
    for (words, args) in [
        (&b"  no such operation, 0 "[..], [CAP_AMBIENT, 0, 0, 0, 0]),
        (b"  no such operation, 5 ", [CAP_AMBIENT, 5, 0, 0, 0]),
        (
            b"  something in the last argument ",
            [CAP_AMBIENT, IS_SET, 0, 0, 1],
        ),
        (b"  in the one before it ", [CAP_AMBIENT, LOWER, 0, 1, 0]),
    ] {
        say(words, prctl(args));
    }
}

const PRIVATE_ANONYMOUS: u64 = 0x22;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
/// 0 if there is a page with these rights, or why not.
fn map(rights: u64) -> i64 {
    let args = [0, PAGE as u64, rights, PRIVATE_ANONYMOUS, u64::MAX, 0];
    call(MMAP, args).min(0)
}
/// PR_SET_MDWE(2const): nothing is both writable and code. There is no way back, so a child does it.
fn deny_write_execute() {
    const REFUSE_EXEC_GAIN: u64 = 1;
    const NO_INHERIT: u64 = 2;
    title(b"memory that is writable, or code, but not both");
    say(b"  at the start ", prctl([GET_MDWE]));
    in_a_child(|| {
        for (words, mask) in [
            (&b"  0 "[..], 0),
            (b"  PR_MDWE_NO_INHERIT alone ", NO_INHERIT),
            (b"  4 ", 4),
            (b"  the largest number ", u64::MAX),
            (b"  PR_MDWE_REFUSE_EXEC_GAIN ", REFUSE_EXEC_GAIN),
            (b"  the same again ", REFUSE_EXEC_GAIN),
            (b"  0, once it is set ", 0),
            (b"  one bit more ", REFUSE_EXEC_GAIN | NO_INHERIT),
        ] {
            say(words, prctl([SET_MDWE, mask]));
            say(b"    now ", prctl([GET_MDWE]));
        }
        say(b"  a page to read and write ", map(PROT_READ | PROT_WRITE));
        say(b"  a page to read and run ", map(PROT_READ | PROT_EXEC));
        say(
            b"  a page for all three ",
            map(PROT_READ | PROT_WRITE | PROT_EXEC),
        );
        let page = memory().as_ptr() as u64;
        let protect = |rights| call(MPROTECT, [page, PAGE as u64, rights]);
        say(
            b"  a page of its own becomes code ",
            protect(PROT_READ | PROT_EXEC),
        );
        say(b"  or only readable ", protect(PROT_READ));
        in_a_child(|| {
            say(b"  a child of this one ", prctl([GET_MDWE]));
        });
    });
    in_a_child(|| {
        let both = REFUSE_EXEC_GAIN | NO_INHERIT;
        say(b"  another child, both bits ", prctl([SET_MDWE, both]));
        say(b"    now ", prctl([GET_MDWE]));
        in_a_child(|| say(b"    its child ", prctl([GET_MDWE])));
    });
    say(b"  their parent ", prctl([GET_MDWE]));
    say(
        b"    a page for all three ",
        map(PROT_READ | PROT_WRITE | PROT_EXEC),
    );
}
/// PR_SET_THP_DISABLE(2const): any number but 0 is a yes. It has flags since Linux 6.18, so nobody asks for one here.
fn huge_pages() {
    title(b"no huge pages");
    let values: [(&[u8], u64); 4] = [(b"  0 ", 0), (b"  1 ", 1), (b"  0 again ", 0), (b"  5 ", 5)];
    set_each(SET_THP_DISABLE, GET_THP_DISABLE, &values);
    in_a_child(|| say(b"  a child ", prctl([GET_THP_DISABLE])));
    must(prctl([SET_THP_DISABLE, 0]));
}
/// PR_MCE_KILL(2const), PR_MCE_KILL_SET(2const): when a thread hears of broken memory. Early is 1, late is 0, and 2 is as the machine
/// has it.
fn broken_memory() {
    const CLEAR: u64 = 0;
    const SET: u64 = 1;
    title(b"when it hears of broken memory");
    for (words, args) in [
        (&b"  cleared "[..], [MCE_KILL, CLEAR, 0, 0, 0]),
        (b"  early ", [MCE_KILL, SET, 1, 0, 0]),
        (b"  late ", [MCE_KILL, SET, 0, 0, 0]),
        (b"  as the machine has it ", [MCE_KILL, SET, 2, 0, 0]),
        (b"  early again ", [MCE_KILL, SET, 1, 0, 0]),
        (b"  3 ", [MCE_KILL, SET, 3, 0, 0]),
        (b"  no such operation ", [MCE_KILL, 2, 0, 0, 0]),
        (b"  cleared, with a policy ", [MCE_KILL, CLEAR, 1, 0, 0]),
        (
            b"  late, with something in the last argument ",
            [MCE_KILL, SET, 0, 0, 1],
        ),
    ] {
        say(words, prctl(args));
        say(b"    now ", prctl([MCE_KILL_GET]));
    }
    in_a_child(|| say(b"  a child ", prctl([MCE_KILL_GET])));
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: how many arguments there are, and then their addresses, the first one's before them. None is empty.
    let first = unsafe { (*stack == 2).then(|| *(*stack.add(2) as *const u8)) };
    match first {
        None => {
            names();
            dumpable();
            timer_slack();
            timing();
            no_operation();
        }
        Some(b'f') => {
            death_signal();
            subreaper();
            orphans();
        }
        Some(b'c') => {
            keep_capabilities();
            no_new_privileges();
            capabilities();
        }
        Some(_) => {
            deny_write_execute();
            huge_pages();
            broken_memory();
        }
    }
    exit(0)
}
