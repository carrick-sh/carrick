#![no_std]
#![no_main]

//! rseq(2): "restartable sequences". A thread tells the kernel where it wants to read on which CPU it runs, and which few instructions
//! have to be done in one go. If the thread loses its CPU in the middle of them, it begins again somewhere else. glibc registers this for
//! every thread, and allocators count for each CPU with it.
//!
//! The Linux man-pages have no page for this call. What is asked here comes from the page rseq(2) that its author's library `librseq`
//! has, and from nothing else of that library. The page leaves open what a child, a thread and a new program have of it, and what becomes
//! of whoever describes a sequence that is none. Real Linux has answered that.
//!
//! - `rseq` asks what may be registered, and what the kernel writes there.
//! - `rseq sequence` asks when a sequence is left. It's an endless loop, so nothing else ends it.
//! - `rseq signal` asks what a handler makes of a sequence.
//!
//! The first two need two CPUs.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const RSEQ: u64 = number(334, 293);
const GETCPU: u64 = number(309, 168);
const SETAFFINITY: u64 = number(203, 122);
const GETAFFINITY: u64 = number(204, 123);
/// The only flag that the call has.
const UNREGISTER: u64 = 1;
/// "This structure size needs to be at least 32 bytes."
const LEN: u64 = 32;
/// It stands before the place where a thread goes on that has left its sequence. Any number will do.
const SIGNATURE: u32 = 0x5ca1_ab1e;

/// `struct rseq`
#[repr(C, align(32))]
struct Area {
    cpu_at_first: AtomicU32,
    cpu: AtomicU32,
    sequence: AtomicU64,
    flags: AtomicU32,
    node: AtomicU32,
    concurrency: AtomicU32,
    _nothing: u32,
}
impl Area {
    /// As the page says that a program should leave it. What only the kernel writes begins with a number that it never says.
    const fn new() -> Area {
        Area {
            cpu_at_first: AtomicU32::new(0),
            cpu: AtomicU32::new(u32::MAX),
            sequence: AtomicU64::new(0),
            flags: AtomicU32::new(0),
            node: AtomicU32::new(u32::MAX),
            concurrency: AtomicU32::new(u32::MAX),
            _nothing: 0,
        }
    }
    fn at(&self) -> u64 {
        &raw const *self as u64
    }
    fn registers(&self) -> i64 {
        rseq(self.at(), LEN, 0, SIGNATURE)
    }
    fn unregisters(&self) -> i64 {
        rseq(self.at(), LEN, UNREGISTER, SIGNATURE)
    }
    fn say(&self, words: &[u8], cpu: u32) {
        title(words);
        say(
            b"    cpu_id is that CPU ",
            (self.cpu.load(Ordering::Relaxed) == cpu).into(),
        );
        say(
            b"    cpu_id_start is too ",
            (self.cpu_at_first.load(Ordering::Relaxed) == cpu).into(),
        );
    }
}
fn rseq(at: u64, len: u64, flags: u64, signature: u32) -> i64 {
    call(RSEQ, [at, len, flags, signature.into()])
}
static AREA: Area = Area::new();
static ANOTHER: Area = Area::new();

/// Room for the numbers of 8,192 CPUs.
type Cpus = [u64; 128];
/// The two lowest CPUs that this thread may use, and how many there are.
#[track_caller]
fn two_cpus() -> ([u32; 2], u32) {
    let mut set: Cpus = [0; 128];
    let args = [0, size_of::<Cpus>() as u64, set.as_mut_ptr() as u64];
    must(call(GETAFFINITY, args));
    let mut all = (0..8192).filter(|cpu| set[cpu / 64] & 1 << (cpu % 64) != 0);
    match (all.next(), all.next()) {
        (Some(one), Some(other)) => ([one as u32, other as u32], 2 + all.count() as u32),
        _ => stop(b"  it needs two CPUs ", -1),
    }
}
/// This thread may only use that CPU from now on: 0 is the one that calls.
#[track_caller]
fn goes_to(thread: u64, cpu: u32) {
    let mut set: Cpus = [0; 128];
    set[cpu as usize / 64] = 1 << (cpu % 64);
    let args = [thread, size_of::<Cpus>() as u64, set.as_ptr() as u64];
    must(call(SETAFFINITY, args));
}
/// getcpu(2)
#[track_caller]
fn runs_on() -> [u32; 2] {
    let mut is = [0u32; 2];
    must(call(GETCPU, [&raw mut is[0] as u64, &raw mut is[1] as u64]));
    is
}

fn registered() {
    let (cpus, count) = two_cpus();
    goes_to(0, cpus[0]);
    let at = AREA.at();
    title(b"what can't be registered");
    for (words, at, len, flags) in [
        (&b"  nowhere "[..], 4 * LEN, LEN, 0),
        (b"  at 0 ", 0, LEN, 0),
        (b"  8 bytes further ", at + 8, LEN, 0),
        (b"  with 0 bytes ", at, 0, 0),
        (b"  with 31 ", at, 31, 0),
        (b"  with a flag that nobody has ", at, LEN, 1 << 30),
    ] {
        say(words, rseq(at, len, flags, SIGNATURE))
    }
    say(b"  nothing is registered, and it goes ", AREA.unregisters());

    title(b"registered");
    say_must(b"  it says ", AREA.registers());
    AREA.say(b"  on the first CPU", cpus[0]);
    let node = AREA.node.load(Ordering::Relaxed);
    say(
        b"    node_id is what getcpu says ",
        (node == runs_on()[1]).into(),
    );
    // Nobody else runs in this memory. "The concurrency IDs will be values close to 0."
    say(
        b"    mm_cid is below the number of CPUs ",
        (AREA.concurrency.load(Ordering::Relaxed) < count).into(),
    );
    goes_to(0, cpus[1]);
    AREA.say(b"  on the second one", cpus[1]);
    goes_to(0, cpus[0]);
    AREA.say(b"  back on the first one", cpus[0]);

    title(b"once more");
    for (words, at, len, signature) in [
        (&b"  the same "[..], at, LEN, SIGNATURE),
        (b"  another place ", ANOTHER.at(), LEN, SIGNATURE),
        (b"  another signature ", at, LEN, !SIGNATURE),
    ] {
        say(words, rseq(at, len, 0, signature))
    }
    title(b"it goes");
    for (words, at, len, signature) in [
        (&b"  with another signature "[..], at, LEN, !SIGNATURE),
        (b"  from another place ", ANOTHER.at(), LEN, SIGNATURE),
        (b"  with another size ", at, 2 * LEN, SIGNATURE),
    ] {
        say(words, rseq(at, len, UNREGISTER, signature))
    }

    title(b"who has it");
    let child = fork();
    if child == 0 {
        say(
            b"  a child, after a fork: the same once more says ",
            AREA.registers(),
        );
        goes_to(0, cpus[1]);
        AREA.say(b"  the child is on the second CPU", cpus[1]);
        exit(0)
    }
    ended(child, 0);
    extern "C" fn registers(_: u64) {
        say(
            b"  a new thread. It registers another place ",
            ANOTHER.registers(),
        );
        say(b"    and it goes ", ANOTHER.unregisters());
    }
    Thread::new(registers, 0).join();
    say(b"  the first thread still has it ", AREA.registers());

    // The first CPU may be number 0, and then its number is no answer.
    goes_to(0, cpus[1]);
    title(b"it goes at last");
    say(b"  it says ", AREA.unregisters());
    say(
        b"    cpu_id ",
        i64::from(AREA.cpu.load(Ordering::Relaxed) as i32),
    );
    say(
        b"    cpu_id_start ",
        i64::from(AREA.cpu_at_first.load(Ordering::Relaxed) as i32),
    );
    say(b"  once more ", AREA.unregisters());
    say(b"  another place can come now ", ANOTHER.registers());
    must(ANOTHER.unregisters());
}
/// A new program has nothing of it.
fn a_new_program(start: &Start) -> ! {
    say_must(
        b"a program registers a place, and runs another program ",
        AREA.registers(),
    );
    again(start.path, c"after")
}

// The sequence: it adds one to a number, for ever, or as good as. x86-64 has the arguments in rdi and rsi, arm64 in x0 and x1. In it
// is a place behind a signature too, for whoever goes on there.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl goes_round",
    "goes_round:",
    "mov [rsi], rdx",
    ".globl goes_round_from",
    "goes_round_from:",
    "jmp goes_on_within",
    ".long 0x5ca1ab1e",
    ".globl goes_on_within",
    "goes_on_within:",
    "inc qword ptr [rdi]",
    "cmp [rdi], rcx",
    "jb goes_round_from",
    ".globl goes_round_to",
    "goes_round_to:",
    "xor eax, eax",
    "ret",
    ".long 0x5ca1ab1e",
    ".globl goes_on_here",
    "goes_on_here:",
    "mov eax, 1",
    "ret",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl goes_round",
    "goes_round:",
    "str x2, [x1]",
    ".globl goes_round_from",
    "goes_round_from:",
    "b goes_on_within",
    ".long 0x5ca1ab1e",
    ".globl goes_on_within",
    "goes_on_within:",
    "ldr x4, [x0]",
    "add x4, x4, #1",
    "str x4, [x0]",
    "cmp x4, x3",
    "b.lo goes_round_from",
    ".globl goes_round_to",
    "goes_round_to:",
    "mov x0, #0",
    "ret",
    ".long 0x5ca1ab1e",
    ".globl goes_on_here",
    "goes_on_here:",
    "mov x0, #1",
    "ret",
);
unsafe extern "C" {
    /// Says at `place` which sequence begins now, adds one to the number, again and again, and says 0 if it has done that `most` times.
    /// If the kernel ends the sequence, this comes back with 1.
    fn goes_round(number: *const AtomicU64, place: *const AtomicU64, which: u64, most: u64) -> u64;
    fn goes_round_from();
    fn goes_on_within();
    fn goes_round_to();
    fn goes_on_here();
}
/// `struct rseq_cs`
#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct Sequence {
    version: u32,
    flags: u32,
    from: u64,
    len: u64,
    goes_on: u64,
}
impl Sequence {
    fn new() -> Sequence {
        let from = goes_round_from as *const () as u64;
        Sequence {
            version: 0,
            flags: 0,
            from,
            len: goes_round_to as *const () as u64 - from,
            goes_on: goes_on_here as *const () as u64,
        }
    }
}
static ROUNDS: AtomicU64 = AtomicU64::new(0);
/// Some seconds of adding. If the kernel hasn't done anything by then, it never does.
const MOST: u64 = 2_000_000_000;
/// Goes round until the kernel ends this, and says whether it has.
fn is_ended(area: &Area, which: u64) -> bool {
    ROUNDS.store(0, Ordering::SeqCst);
    // SAFETY: both places are there, and the sequence uses only registers that a call may use.
    unsafe { goes_round(&raw const ROUNDS, &raw const area.sequence, which, MOST) == 1 }
}
fn at(sequence: &Sequence) -> u64 {
    &raw const *sequence as u64
}
/// The same until this has happened too. Somebody else on this machine may want this CPU before that: then the sequence is ended as well,
/// and begins again. What hasn't happened after a minute never does.
#[track_caller]
fn is_ended_by(what: &[u8], has_happened: impl Fn() -> bool, sequence: &Sequence) -> bool {
    let end = time_by(MONOTONIC) + 60_000_000_000;
    let mut is_so = is_ended(&AREA, at(sequence));
    while is_so && !has_happened() {
        if time_by(MONOTONIC) > end {
            stop(what, -1)
        }
        is_so = is_ended(&AREA, at(sequence))
    }
    is_so
}

extern "C" fn computes(_: u64) {
    loop {
        core::hint::spin_loop()
    }
}
fn say_ended(is_ended: bool, area: &Area) {
    say(b"  it was ended ", is_ended.into());
    say(
        b"    rseq_cs is 0 then ",
        (area.sequence.load(Ordering::SeqCst) == 0).into(),
    );
}
/// A child registers a place and begins this sequence, on a CPU where a thread of it computes too. How does it end? With 0 if the
/// sequence is ended and it goes on where it should.
fn a_child(words: &[u8], sequence: u64) {
    let child = fork();
    if child == 0 {
        must(AREA.registers());
        Thread::new(computes, 0);
        exit((!is_ended(&AREA, sequence)).into())
    }
    say(words, end_of(child).into())
}
fn sequences() {
    no_core_dumps();
    let (cpus, _) = two_cpus();
    goes_to(0, cpus[0]);
    let sequence = Sequence::new();

    title(b"another thread moves this one to another CPU");
    static WHO: AtomicU64 = AtomicU64::new(0);
    static WHERE: AtomicU32 = AtomicU32::new(0);
    static IS_THERE: AtomicU32 = AtomicU32::new(0);
    extern "C" fn moves(_: u64) {
        goes_to(0, WHERE.load(Ordering::SeqCst));
        IS_THERE.store(1, Ordering::SeqCst);
        until(|| ROUNDS.load(Ordering::SeqCst) > 1000);
        goes_to(WHO.load(Ordering::SeqCst), WHERE.load(Ordering::SeqCst))
    }
    must(AREA.registers());
    WHO.store(must(call(GETTID, [])), Ordering::SeqCst);
    WHERE.store(cpus[1], Ordering::SeqCst);
    let thread = Thread::new(moves, 0);
    until(|| IS_THERE.load(Ordering::SeqCst) == 1);
    let is_there = || AREA.cpu.load(Ordering::Relaxed) == cpus[1];
    let is_so = is_ended_by(b"  nobody has moved it ", is_there, &sequence);
    say_ended(is_so, &AREA);
    AREA.say(b"  it runs on the second one now", cpus[1]);
    thread.join();

    title(b"another thread wants the same CPU");
    // It never ends, and is on the CPU where this thread is now.
    Thread::new(computes, 0);
    say_ended(is_ended(&AREA, at(&sequence)), &AREA);
    // It makes no call meanwhile: only whoever loses the CPU in the middle of its own code has to be in no sequence.
    AREA.sequence.store(at(&sequence), Ordering::SeqCst);
    let is_so = (0..MOST).any(|_| AREA.sequence.load(Ordering::Relaxed) == 0);
    say(
        b"  it says that it's in a sequence, and isn't. Then rseq_cs is 0 later ",
        is_so.into(),
    );
    must(AREA.unregisters());

    title(b"a sequence that is none. The end of a child that");
    a_child(b"  has a right one ", at(&sequence));
    // Another version, a flag that nobody has or a length that goes round the end isn't asked: Linux 6.12 ends such a program, and
    // Linux 7.0 takes the sequence like any other.
    let wrong: [(&[u8], fn(&mut Sequence)); 3] = [
        // Whoever goes on there all the same ends with 1.
        (b"  goes on where no signature is ", |one| {
            one.goes_on = goes_round_to as *const () as u64
        }),
        (b"  goes on in the sequence ", |one| {
            one.goes_on = goes_on_within as *const () as u64
        }),
        (b"  goes on nowhere ", |one| one.goes_on = NOWHERE),
    ];
    for (words, makes_wrong) in wrong {
        let mut sequence = sequence;
        makes_wrong(&mut sequence);
        a_child(words, at(&sequence));
    }
    a_child(b"  has it nowhere ", NOWHERE);
}

static IN_HANDLER: AtomicI64 = AtomicI64::new(-1);
fn signals() {
    let sequence = Sequence::new();
    extern "C" fn handles(_: u64) {
        IN_HANDLER.store(
            AREA.sequence.load(Ordering::SeqCst) as i64,
            Ordering::SeqCst,
        )
    }
    static WHO: AtomicU64 = AtomicU64::new(0);
    extern "C" fn sends(_: u64) {
        until(|| ROUNDS.load(Ordering::SeqCst) > 1000);
        must(call(TKILL, [WHO.load(Ordering::SeqCst), SIGUSR1]));
    }
    let action = Action {
        handler: handles as *const () as u64,
        ..Action::heard(0)
    };
    action.set(SIGUSR1);
    WHO.store(must(call(GETTID, [])), Ordering::SeqCst);
    must(AREA.registers());
    title(b"a signal comes in the middle of a sequence, and has a handler");
    let thread = Thread::new(sends, 0);
    let has_come = || IN_HANDLER.load(Ordering::SeqCst) != -1;
    let is_so = is_ended_by(b"  no signal has come ", has_come, &sequence);
    say_ended(is_so, &AREA);
    say(
        b"    it was 0 in the handler ",
        (IN_HANDLER.load(Ordering::SeqCst) == 0).into(),
    );
    thread.join();
}

fn main(start: Start) {
    match start.part {
        b"" => {
            registered();
            let child = fork();
            if child == 0 {
                a_new_program(&start)
            }
            ended(child, 0);
        }
        b"after" => say(b"  that one can register a place ", AREA.registers()),
        b"sequence" => sequences(),
        b"signal" => signals(),
        _ => no_such_part(),
    }
}
