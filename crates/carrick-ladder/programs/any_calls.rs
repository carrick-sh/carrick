//! Makes the calls of a list that it reads from its input, with whatever arguments the list has (#5575). `any_calls.rs` in carrick-ladder
//! makes the lists, and has the same records under the same names.
//!
//! **It never runs on real Linux.** Its calls may do anything to the machine that they are made on.
//!
//! It is process 1 of its container, and makes none of these calls itself. A child of its own makes the calls of each group, so whatever they
//! destroy is the child's. A call may wait for ever. So process 1 sends the child a signal now and then, which ends most waits, and after
//! a while it ends everybody else in the container.
//!
//! What each call has answered goes to memory that all of them share, and so does the word that a call has begun. If the kernel stops, whoever
//! reads the machine's memory finds there which calls were on their way.
#![no_std]
#![no_main]

mod shared;
mod shared_signals;
use core::{cell::UnsafeCell, ffi::CStr};
use shared::{
    GETPID, MMAP, MPROTECT, MUNMAP, Memory, PAGE, READ, SIGCHLD, Start, WAIT4, WRITE, call, exit,
    fork, must, no_core_dumps, number, stop,
};
use shared_signals::{Action, KILL, SA_RESTORER, SIGKILL, SIGURG, back};

const DUP3: u64 = number(292, 24);
const NANOSLEEP: u64 = number(35, 101);
/// For `wait4`: it answers 0 if nobody has ended.
const NO_HANG: u64 = 1;
/// EINTR and ECHILD.
const INTERRUPTED: i64 = -4;
const NO_CHILD: i64 = -10;
/// The handler interrupts a sleep, and no `wait4`.
const SA_RESTART: u64 = 0x1000_0000;

const GROUP: usize = 16;
const GROUPS: usize = 64;
/// So many arguments a call can have.
const ARGS: usize = 6;

/// What an argument is counted from. The first one is 0: it's a plain number.
const RECORDS: usize = 1;
const EDGE: usize = 2;
const READ_ONLY: usize = 3;
const UNTOUCHED: usize = 4;
const CODE: usize = 5;
const STACK: usize = 6;
const ITSELF: usize = 7;
const PATHS: usize = 8;
const WORDS: usize = 9;

#[repr(C)]
#[derive(Clone, Copy)]
struct Step {
    number: u64,
    from: [u8; ARGS],
    gap: [u8; 2],
    plus: [u64; ARGS],
}
/// One word of the good records.
#[repr(C)]
#[derive(Clone, Copy)]
struct WordOf {
    plus: u64,
    from: u64,
}
const RECORD_WORDS: usize = 256;
#[repr(C)]
struct List {
    magic: [u8; 8],
    seed: u64,
    words: [WordOf; RECORD_WORDS],
    steps: [[Step; GROUP]; GROUPS],
}

const TOLD: usize = 509;
const TOLD_PAGES: usize = (GROUP * GROUPS).div_ceil(TOLD);
/// A page of what everybody tells. Each says by itself what it is, because nobody knows where the kernel puts it.
#[repr(C)]
struct Told {
    magic: [u8; 8],
    seed: u64,
    first: u64,
    /// By the number of the step.
    answers: [i64; TOLD],
}
const NOT_YET: i64 = i64::MIN;
const BEGUN: i64 = i64::MIN + 1;

struct Input(UnsafeCell<List>);
// SAFETY: process 1 fills it before there is anybody else.
unsafe impl Sync for Input {}
static LIST: Input = Input(UnsafeCell::new(List {
    magic: [0; 8],
    seed: 0,
    words: [WordOf { plus: 0, from: 0 }; RECORD_WORDS],
    steps: [[Step {
        number: 0,
        from: [0; ARGS],
        gap: [0; 2],
        plus: [0; ARGS],
    }; GROUP]; GROUPS],
}));

/// So that it begins and ends with a page.
static READABLE: Memory<PAGE> = Memory([0xa5; PAGE]);
const ITS_PATH: &CStr = c"/any_calls";
/// One every 64 bytes, for a call that wants a path.
/// One of them is in a folder that it may write: nobody has that name at first, and some calls make it, change it or remove it.
const SOME_PATHS: [&CStr; 8] = [
    ITS_PATH,
    c"/",
    c".",
    c"..",
    c"any_calls",
    c"/dev/shm/one",
    c"/any_calls/",
    c"",
];
/// How often process 1 sends a signal before it ends the group, and how long it waits each time.
const PUSHES: u32 = 20;
const A_PUSH: [u64; 2] = [0, 2_000_000];

/// Where a child has what its arguments are counted from.
struct Places {
    /// By the numbers above.
    all: [u64; 10],
}
impl Places {
    fn at(&self, from: u8, plus: u64) -> u64 {
        let from = self.all.get(from as usize).copied().unwrap_or(0);
        from.wrapping_add(plus)
    }
}

fn main(start: Start) {
    // A call of the list has made it a new program. That has worked, and there's nothing else to do. The same if one of the children started it
    // without a word.
    if !start.part.is_empty() || call(GETPID, []) != 1 {
        exit(0)
    }
    // SAFETY: nobody else is there yet, and any bytes are a list.
    let list = unsafe { &mut *LIST.0.get() };
    let (at, len) = (&raw mut *list as u64, size_of::<List>() as u64);
    let mut there = 0;
    while there < len {
        let got = must(call(READ, [0, at + there, len - there]));
        if got == 0 {
            exit(2)
        }
        there += got
    }
    if list.magic != *b"ANYCALLS" {
        exit(2)
    }
    no_core_dumps();
    hears(SIGCHLD);
    let told = told(list.seed);
    for (group, steps) in list.steps.iter().enumerate() {
        one_group(list, steps, told, group * GROUP)
    }
    // Nobody else writes to the output: the children have only the null device.
    let (at, len) = (told as u64, (TOLD_PAGES * PAGE) as u64);
    let mut done = 0;
    while done < len {
        done += must(call(WRITE, [1, at + done, len - done]))
    }
}
/// Memory that all children share with process 1. It says of each step that it hasn't begun.
fn told(seed: u64) -> *mut Told {
    const { assert!(size_of::<Told>() == PAGE) };
    // Readable and writable, shared, and of no file.
    let len = (TOLD_PAGES * PAGE) as u64;
    let told = must(call(MMAP, [0, len, 3, 0x21, !0, 0])) as *mut Told;
    for page in 0..TOLD_PAGES {
        // SAFETY: it's mapped, and nobody else knows it yet.
        unsafe {
            told.add(page).write(Told {
                magic: *b"TOLD5575",
                seed,
                first: (page * TOLD) as u64,
                answers: [NOT_YET; TOLD],
            })
        }
    }
    told
}
fn tell(told: *mut Told, step: usize, what: i64) {
    // SAFETY: it's in one of its pages. A child may have unmapped it, and then it ends here.
    unsafe {
        let page = told.add(step / TOLD);
        (&raw mut (*page).answers[step % TOLD]).write_volatile(what)
    }
}

/// A child makes these calls. When this returns, nobody but process 1 is there.
fn one_group(list: &List, steps: &[Step; GROUP], told: *mut Told, first: usize) {
    // A child that has pushed a limit of process 1 too far down may be the reason why there's no other one. Then the list ends here.
    let child = fork();
    if child == 0 {
        call(DUP3, [2, 1, 0]);
        makes(list, steps, told, first);
        exit(0)
    }
    // All of them are process 1's own by the time they end, or their parents' who end too.
    let mut pushes = 0;
    while pushes < PUSHES {
        match call(WAIT4, [!0, 0, NO_HANG, 0]) {
            NO_CHILD => return,
            // Somebody is there, and nobody has ended.
            0 => {}
            answer => {
                must(answer);
                continue;
            }
        }
        // The end of a child cuts it short: that has a handler. If one ends just before this, it takes its whole time, and that's all.
        match call(NANOSLEEP, [A_PUSH.as_ptr() as u64, 0]) {
            0 | INTERRUPTED => {}
            // Without a time to sleep, every group would end before its calls are made, and nobody would see that.
            answer => stop(b"  it can't sleep: ", answer),
        }
        // Whoever has a handler goes on after it, with an answer. For anybody else this signal is nothing.
        call(KILL, [child, SIGURG]);
        pushes += 1
    }
    // To everybody but itself. If there is nobody left, that's right too.
    call(KILL, [!0, SIGKILL]);
    loop {
        match call(WAIT4, [!0, 0, 0, 0]) {
            NO_CHILD => return,
            answer => must(answer),
        };
    }
}

extern "C" fn nothing(_: u32) {}
fn hears(signal: u64) {
    Action {
        flags: SA_RESTORER | SA_RESTART,
        restorer: back as *const () as u64,
        ..Action::plain(nothing as *const () as u64)
    }
    .set(signal)
}

/// In the child: prepares its places, and makes the calls. It never gets far if one of them takes its code away.
fn makes(list: &List, steps: &[Step; GROUP], told: *mut Told, first: usize) {
    let on_the_stack = 0u64;
    let page = PAGE as u64;
    // Records, a hole behind them, and memory that nobody touches.
    let records = must(call(MMAP, [0, 64 * page, 3, 0x22, !0, 0]));
    must(call(MUNMAP, [records + 4 * page, page]));
    // A gap as wide, so that a call can also grow what is there.
    let untouched = records + 16 * page;
    must(call(MUNMAP, [records + 48 * page, 16 * page]));
    must(call(MPROTECT, [untouched + 16 * page, 4 * page, 1]));
    let (paths, words) = (records + page, records + 2 * page);
    let mut places = Places { all: [0; 10] };
    let mut has = |from: usize, place: u64| places.all[from] = place;
    has(RECORDS, records);
    has(EDGE, records + 4 * page);
    has(READ_ONLY, (&raw const READABLE) as u64);
    has(UNTOUCHED, untouched);
    has(CODE, main as *const () as u64);
    has(STACK, (&raw const on_the_stack) as u64);
    has(ITSELF, must(call(GETPID, [])));
    has(PATHS, paths);
    has(WORDS, words);
    // SAFETY: these pages are mapped, and nobody else has them.
    unsafe {
        for (nth, word) in list.words.iter().enumerate() {
            let value = places.at(word.from as u8, word.plus);
            (records as *mut u64).add(nth).write(value)
        }
        for (nth, path) in SOME_PATHS.iter().enumerate() {
            let to = (paths as *mut u8).add(64 * nth);
            path.as_ptr()
                .cast::<u8>()
                .copy_to(to, path.to_bytes_with_nul().len())
        }
        // The arguments for a new program: a path, and a word that ends it at once.
        let words = words as *mut u64;
        words.write(paths);
        words.add(1).write(ITS_PATH.as_ptr() as u64);
        words.add(2).write(0)
    }
    Action {
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        ..Action::plain(nothing as *const () as u64)
    }
    .set(SIGURG);
    for (nth, step) in steps.iter().enumerate() {
        let mut args = [0; ARGS];
        for (which, arg) in args.iter_mut().enumerate() {
            *arg = places.at(step.from[which], step.plus[which])
        }
        tell(told, first + nth, BEGUN);
        let answer = call(step.number, args);
        tell(told, first + nth, answer)
    }
}
