#![no_std]
#![no_main]

//! rseq(2): "restartable sequences". A thread tells the kernel where it wants to read on which CPU it runs, and which few instructions
//! have to be done in one go. If the thread loses its CPU in the middle of them, it begins again somewhere else. glibc registers this for
//! every thread, and allocators count for each CPU with it.
//!
//! The Linux man-pages have no page for this call. What is asked here comes from the page rseq(2) that its author's library `librseq`
//! has, and from nothing else of that library. Its licence is the one of the Linux man-pages (`Linux-man-pages-copyleft`). The page leaves
//! open what a child, a thread and a new program have of it, and what becomes of whoever describes a sequence that is none. Real Linux has
//! answered that.
//!
//! - `rseq` asks what may be registered, and what the kernel writes there.
//! - `rseq sequence` asks when a sequence is left. It's an endless loop, so nothing else ends it. In `rseq moved` another thread moves this
//!   one to another CPU meanwhile.
//! - `rseq signal` asks what a handler makes of a sequence.
//! - `rseq vfork` and `rseq vm` ask what a child has of it that shares its parent's memory. `vm` also asks about one that its parent waits
//!   for, with a copy of the memory.
//! - `rseq wrong` asks how a program ends that has broken its record or its sequence.
//! - `rseq otherwise` asks what carrick does in another way on purpose, and what nobody can ask who listens to the calls: whether the
//!   kernel writes its numbers again on the same CPU, and what a program's handlers hear of a broken sequence. It also asks about a page
//!   that somebody has to fetch in the middle of a sequence, with userfaultfd(2), which carrick hasn't got.
//!
//! All but `signal` need two CPUs.
//!
//! **Two versions of Linux differ** in what they think of a sequence that is odd and could be used all the same. The program says what
//! 7.0 does. If `uname` says that this is an older one, and it does what 6.12 does, the program says the same. Whatever else it does is said
//! as it is. carrick has to do as 7.0 does, so there the answer of 6.12 is wrong.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_futex;
mod shared_rseq;
mod shared_signals;
use shared::*;
use shared_futex::*;
use shared_rseq::*;
use shared_signals::*;

const GETCPU: u64 = number(309, 168);
const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const ENOMEM: i64 = -12;
const SA_RESTART: u64 = 0x1000_0000;
/// The only flag that the call has.
const UNREGISTER: u64 = 1;
/// What only this program does with a record.
trait Asks {
    fn clear(&self);
    fn registers(&self) -> i64;
    fn unregisters(&self) -> i64;
    fn say(&self, words: &[u8], cpu: u32);
}
impl Asks for Area {
    /// Whatever anybody has written there is gone.
    fn clear(&self) {
        let new = Area::new();
        for (place, new) in [
            (&self.cpu_at_first, new.cpu_at_first),
            (&self.cpu, new.cpu),
            (&self.flags, new.flags),
            (&self.node, new.node),
            (&self.concurrency, new.concurrency),
        ] {
            place.store(new.into_inner(), Ordering::SeqCst)
        }
        self.sequence.store(0, Ordering::SeqCst)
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
static AREA: Area = Area::new();
static ANOTHER: Area = Area::new();

/// getcpu(2)
#[track_caller]
fn runs_on() -> [u32; 2] {
    let mut is = [0u32; 2];
    must(call(GETCPU, [&raw mut is[0] as u64, &raw mut is[1] as u64]));
    is
}

/// Says the first of these lengths, and each one that has another answer than the one before it.
fn lengths(at: u64) {
    let mut before = None;
    for len in 0..=160 {
        let answer = rseq(at, len, 0, SIGNATURE);
        if answer == 0 {
            must(rseq(at, len, UNREGISTER, SIGNATURE));
        }
        if before != Some(answer) {
            say(b"    from this one on ", len as i64);
            say(b"      it says ", answer);
        }
        before = Some(answer)
    }
}
/// Room for records at places that are a multiple of 64.
#[repr(C, align(64))]
struct Room([Area; 8]);
static ROOM: Room = Room([const { Area::new() }; 8]);
/// The first errors that two mistakes at once have.
fn two_mistakes() {
    let at = AREA.at();
    const FLAG: u64 = 1 << 30;
    title(b"two mistakes at once, and nothing is registered");
    let nowhere = 4 * LEN;
    for (words, at, len, flags) in [
        (&b"  nowhere, and a flag "[..], nowhere, LEN, FLAG),
        (b"  nowhere, and too short ", nowhere, 31, 0),
        (b"  nowhere, and 8 bytes further ", nowhere + 8, LEN, 0),
        (b"  it goes from nowhere ", nowhere, LEN, UNREGISTER),
        (b"  it goes with a flag ", at, LEN, UNREGISTER | FLAG),
    ] {
        say(words, rseq(at, len, flags, SIGNATURE))
    }
    say(
        b"  a place of the kernel ",
        rseq(KERNELS, LEN, 0, SIGNATURE),
    );
    let read_only = (&raw const READ_ONLY as u64).next_multiple_of(LEN);
    say(
        b"  a place where one may only read ",
        rseq(read_only, LEN, 0, SIGNATURE),
    );
    say(b"    and nothing is registered then ", AREA.unregisters());

    must(AREA.registers());
    title(b"and one is registered");
    let other = ANOTHER.at();
    for (words, at, len, flags, signature) in [
        (&b"  the same, and a flag "[..], at, LEN, FLAG, SIGNATURE),
        (b"  another place, and a flag ", other, LEN, FLAG, SIGNATURE),
        (b"  another place and signature ", other, LEN, 0, !SIGNATURE),
        (b"  another size and signature ", at, 2 * LEN, 0, !SIGNATURE),
        (b"  nowhere ", nowhere, LEN, 0, SIGNATURE),
        (b"  too short ", at, 31, 0, SIGNATURE),
        (
            b"  it goes from another place, with another signature ",
            other,
            LEN,
            UNREGISTER,
            !SIGNATURE,
        ),
        (
            b"  it goes with another size and signature ",
            at,
            2 * LEN,
            UNREGISTER,
            !SIGNATURE,
        ),
        (
            b"  it goes with a flag ",
            at,
            LEN,
            UNREGISTER | FLAG,
            SIGNATURE,
        ),
    ] {
        say(words, rseq(at, len, flags, signature))
    }
    must(AREA.unregisters());
}
/// Asks until it's so, but not for ever: somebody else may want this CPU in the middle, and then it isn't.
fn is_so_at_last(ask: impl Fn() -> bool) -> i64 {
    (0..100).any(|_| ask()).into()
}
/// What was in `rseq_cs` before, wherever it leads.
fn forgets() {
    title(b"rseq_cs is 0 once a place is registered");
    let sequence = Sequence::new();
    for (words, was) in [
        (&b"  if a sequence was there "[..], at(&sequence)),
        (b"  if it led nowhere ", NOWHERE),
    ] {
        AREA.sequence.store(was, Ordering::SeqCst);
        must(AREA.registers());
        let is_zero = AREA.sequence.load(Ordering::SeqCst) == 0;
        say(words, is_zero.into());
        must(AREA.unregisters());
    }
}
/// What the kernel leaves alone if the thread keeps its CPU. **Whoever listens to a program's calls makes it wait in each of them,** so
/// nobody may listen while this asks about one.
fn stays() {
    let sequence = Sequence::new();
    let its = at(&sequence);
    must(AREA.registers());
    let calls = || {
        AREA.sequence.store(its, Ordering::SeqCst);
        must(call(GETPID, []));
        AREA.sequence.load(Ordering::SeqCst) == its
    };
    say(
        b"rseq_cs stays as it is in a call that keeps the CPU ",
        is_so_at_last(calls),
    );
    must(AREA.unregisters());
}
/// The same for a fault, which nobody hears.
fn touches() {
    let sequence = Sequence::new();
    let its = at(&sequence);
    must(AREA.registers());
    let faults = || {
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let args = [0, PAGE as u64, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        let page = must(call(MMAP, args));
        AREA.sequence.store(its, Ordering::SeqCst);
        // SAFETY: the page is new.
        unsafe { (page as *mut u8).write_volatile(1) };
        let is_so = AREA.sequence.load(Ordering::SeqCst) == its;
        must(call(MUNMAP, [page, PAGE as u64]));
        is_so
    };
    say(
        b"rseq_cs stays as it is if the program touches a new page ",
        is_so_at_last(faults),
    );
    must(AREA.unregisters());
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

    title(b"every length up to 160, at a multiple of 64");
    lengths(ROOM.0[0].at());
    title(b"at a multiple of 32 that is none of 64");
    let takes = |len| {
        let area = &ROOM.0[1];
        let answer = rseq(area.at(), len, 0, SIGNATURE);
        if answer == 0 {
            must(rseq(area.at(), len, UNREGISTER, SIGNATURE));
        }
        answer
    };
    say(b"  with 32 bytes ", takes(LEN));
    let refused = (LEN + 1..=160).filter(|len| takes(*len) == EINVAL).count();
    let all = 160 - LEN as u32;
    as_seven(
        b"  of the 128 lengths up to 160 beyond that, so many are EINVAL ",
        refused as u32,
        all,
        0,
    );
    two_mistakes();
    title(b"the upper halves of the size, the flags and the signature");
    const UPPER: u64 = 1 << 40;
    let args = [at, UPPER | LEN, UPPER, UPPER | u64::from(SIGNATURE)];
    say(b"  don't count ", call(RSEQ, args));
    must(AREA.unregisters());
    forgets();
    AREA.clear();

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
    extern "C" fn ends_with_it(_: u64) {
        must(ANOTHER.registers());
    }
    Thread::new(ends_with_it, 0).join();
    // It ran on the CPU of the first thread, because it may use no other.
    ANOTHER.say(b"  a thread has ended with one", cpus[0]);
    ANOTHER.clear();
    say(
        b"  this program can't become one that isn't there ",
        call(EXECVE, [c"/absent".as_ptr() as u64]),
    );
    say(b"    and has it still ", AREA.registers());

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
    say(
        b"    node_id ",
        i64::from(AREA.node.load(Ordering::Relaxed) as i32),
    );
    say(
        b"    mm_cid ",
        i64::from(AREA.concurrency.load(Ordering::Relaxed) as i32),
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

// The sequence: it adds one to a number, for ever, or as good as. x86-64 has the arguments in rdi and rsi, arm64 in x0 and x1.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl goes_round",
    "goes_round:",
    "mov [rsi], rdx",
    ".globl goes_round_from",
    "goes_round_from:",
    "inc qword ptr [rdi]",
    "mov rax, [rcx]",
    "cmp [rdi], rax",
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
    ".globl sends_itself",
    "sends_itself:",
    "mov [rdi], rsi",
    "mov rdi, rdx",
    "mov rsi, rcx",
    "mov eax, 62",
    ".globl sends_itself_from",
    "sends_itself_from:",
    "syscall",
    "nop",
    ".globl sends_itself_to",
    "sends_itself_to:",
    "xor eax, eax",
    "ret",
    ".globl moves_itself",
    "moves_itself:",
    "mov [rdi], rsi",
    "xor edi, edi",
    "mov rsi, rdx",
    "mov rdx, rcx",
    "mov eax, 203",
    ".globl moves_itself_from",
    "moves_itself_from:",
    "syscall",
    "nop",
    ".globl moves_itself_to",
    "moves_itself_to:",
    "xor eax, eax",
    "ret",
    ".globl reads_there",
    "reads_there:",
    "mov [rdi], rsi",
    ".globl reads_there_from",
    "reads_there_from:",
    "mov rax, [rdx]",
    "nop",
    ".globl reads_there_to",
    "reads_there_to:",
    "xor eax, eax",
    "ret",
    // This CPU's instructions may begin anywhere.
    ".p2align 2",
    "nop",
    ".long 0x5ca1ab1e",
    ".globl goes_on_at_an_odd_place",
    "goes_on_at_an_odd_place:",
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
    "ldr x4, [x0]",
    "add x4, x4, #1",
    "str x4, [x0]",
    "ldr x5, [x3]",
    "cmp x4, x5",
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
    ".globl sends_itself",
    "sends_itself:",
    "str x1, [x0]",
    "mov x0, x2",
    "mov x1, x3",
    "mov x8, #129",
    ".globl sends_itself_from",
    "sends_itself_from:",
    "svc #0",
    "nop",
    ".globl sends_itself_to",
    "sends_itself_to:",
    "mov x0, #0",
    "ret",
    ".globl moves_itself",
    "moves_itself:",
    "str x1, [x0]",
    "mov x0, #0",
    "mov x1, x2",
    "mov x2, x3",
    "mov x8, #122",
    ".globl moves_itself_from",
    "moves_itself_from:",
    "svc #0",
    "nop",
    ".globl moves_itself_to",
    "moves_itself_to:",
    "mov x0, #0",
    "ret",
    ".globl reads_there",
    "reads_there:",
    "str x1, [x0]",
    ".globl reads_there_from",
    "reads_there_from:",
    "ldr x3, [x2]",
    "nop",
    ".globl reads_there_to",
    "reads_there_to:",
    "mov x0, #0",
    "ret",
    // And this one's may not.
    ".byte 0",
    ".long 0x5ca1ab1e",
    ".globl goes_on_at_an_odd_place",
    "goes_on_at_an_odd_place:",
    ".p2align 2",
);
unsafe extern "C" {
    /// Says at `place` which sequence begins now, adds one to the number, again and again, and says 0 if that is as much as `most` has.
    /// If the kernel ends the sequence, this comes back with 1.
    fn goes_round(
        number: *const AtomicU64,
        place: *const AtomicU64,
        which: u64,
        most: *const AtomicU64,
    ) -> u64;
    fn goes_round_from();
    fn goes_round_to();
    /// A sequence of one kill(2), so that the signal comes in the middle of it and nobody else has to be quick. Otherwise it's the same.
    fn sends_itself(place: *const AtomicU64, which: u64, who: u64, signal: u64) -> u64;
    fn sends_itself_from();
    fn sends_itself_to();
    /// The same with one sched_setaffinity(2) for itself, so that it loses its CPU in a call and never in its own code.
    fn moves_itself(place: *const AtomicU64, which: u64, len: u64, mask: *const u64) -> u64;
    fn moves_itself_from();
    fn moves_itself_to();
    /// The same with one look at this address, and no call.
    fn reads_there(place: *const AtomicU64, which: u64, address: u64) -> u64;
    fn reads_there_from();
    fn reads_there_to();
    fn goes_on_here();
    fn goes_on_at_an_odd_place();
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
        Sequence::of(goes_round_from, goes_round_to)
    }
    fn of(from: unsafe extern "C" fn(), to: unsafe extern "C" fn()) -> Sequence {
        let from = from as *const () as u64;
        Sequence {
            version: 0,
            flags: 0,
            from,
            len: to as *const () as u64 - from,
            goes_on: goes_on_here as *const () as u64,
        }
    }
}
static ROUNDS: AtomicU64 = AtomicU64::new(0);
/// A second of adding, or less. If the kernel hasn't done anything by then, it never does.
const MOST: u64 = 300_000_000;
/// A handler makes it less, so that nobody goes round for so long.
static LIMIT: AtomicU64 = AtomicU64::new(MOST);
/// Goes round until the kernel ends this, and says whether it has.
fn is_ended(area: &Area, which: u64) -> bool {
    ROUNDS.store(0, Ordering::SeqCst);
    // SAFETY: both places are there, and the sequence uses only registers that a call may use.
    unsafe {
        goes_round(
            &raw const ROUNDS,
            &raw const area.sequence,
            which,
            &raw const LIMIT,
        ) == 1
    }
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
fn end_with(sequence: u64) -> u32 {
    let child = fork();
    if child == 0 {
        must(AREA.registers());
        Thread::new(computes, 0);
        exit((!is_ended(&AREA, sequence)).into())
    }
    end_of(child)
}
fn a_child(words: &[u8], sequence: u64) {
    say(words, end_with(sequence).into())
}
/// Is this a Linux before 7.0? carrick says that it's 6.12, and does as 7.0 does.
fn is_older() -> bool {
    const UNAME: u64 = number(63, 160);
    /// `struct utsname` has six texts. The third is the release.
    const TEXT: usize = 65;
    let mut name = [0u8; 6 * TEXT];
    must(call(UNAME, [name.as_mut_ptr() as u64]));
    let release = &name[2 * TEXT..3 * TEXT];
    let digits = release.iter().take_while(|c| c.is_ascii_digit());
    let first = digits.fold(0, |all, c| all * 10 + u64::from(c - b'0'));
    first < 7 && !release.windows(7).any(|part| part == b"carrick")
}
/// Says what it is. If an older Linux does what 6.12 does, this says what 7.0 does.
fn as_seven(words: &[u8], is: u32, seven: u32, six: u32) {
    let is = if is == six && is_older() { seven } else { is };
    say(words, is.into())
}
/// Somebody else moves the thread in the middle of a sequence.
fn is_moved() {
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
    must(AREA.unregisters());
}
fn sequences() {
    no_core_dumps();
    let (cpus, _) = two_cpus();
    goes_to(0, cpus[0]);
    let sequence = Sequence::new();

    must(AREA.registers());
    is_moved_in_a_call(cpus);
    goes_to(0, cpus[0]);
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
    let wrong: [(&[u8], fn(&mut Sequence)); 2] = [
        // Whoever goes on there all the same ends with 1.
        (b"  goes on where no signature is ", |one| {
            one.goes_on = goes_round_to as *const () as u64
        }),
        (b"  goes on nowhere ", |one| one.goes_on = NOWHERE),
    ];
    for (words, makes_wrong) in wrong {
        let mut sequence = sequence;
        makes_wrong(&mut sequence);
        a_child(words, at(&sequence));
    }
    a_child(b"  has it nowhere ", NOWHERE);

    title(b"an odd one. The end is 0 if the kernel takes it like any other, as 7.0 does");
    let odd: [(&[u8], fn(&mut Sequence)); 9] = [
        (b"  of version 1 ", |one| one.version = 1),
        (b"  with the lowest flag ", |one| one.flags = 1),
        (b"  with the second ", |one| one.flags = 2),
        (b"  with the third ", |one| one.flags = 4),
        (b"  with the highest ", |one| one.flags = 1 << 31),
        (b"  that goes over the end ", |one| one.len = u64::MAX),
        (b"  that is longer than a program can be ", |one| {
            one.len = KERNELS - one.from
        }),
        (
            b"  that begins at the kernel and goes over the end ",
            |one| {
                one.len = one.from.wrapping_add(one.len).wrapping_sub(KERNELS);
                one.from = KERNELS
            },
        ),
        (b"  that goes on in itself ", |one| {
            one.len = one.goes_on - one.from + 1
        }),
    ];
    for (words, makes_odd) in odd {
        let mut sequence = sequence;
        makes_odd(&mut sequence);
        as_seven(words, end_with(at(&sequence)), 0, SIGSEGV as u32)
    }
}

/// What a child leaves behind, however it ends. It may end between any two steps of a handler, so each child begins with an
/// [empty one](Left::forgets).
#[repr(C)]
struct Left {
    /// How often it has added one.
    rounds: AtomicU64,
    /// How often it had been off its CPU before it began, and as its first handler began.
    switches: [AtomicU64; 2],
    /// The first signal that a handler has heard. It is there before `count` says that there was one.
    first: AtomicI64,
    count: AtomicU64,
    /// 1 once a handler has come back, and 2 once the sequence has been left.
    far: AtomicU64,
    /// Each signal that a handler has heard: which one, its code, whether `rseq_cs` was 0 then, whether another SIGSEGV waited, and
    /// whether that one would have a handler.
    heard: [[AtomicI64; 5]; 8],
}
impl Left {
    /// No child has left anything yet, or the next one's silence would look like what the last one has said.
    fn forgets(&self) {
        // Each has all of `MOST` for itself. Together they could reach it on a fast CPU, and the last one would end before the kernel looks.
        self.rounds.store(0, Ordering::SeqCst);
        for switches in &self.switches {
            switches.store(NOBODY_KNOWS, Ordering::SeqCst)
        }
        self.first.store(0, Ordering::SeqCst);
        self.count.store(0, Ordering::SeqCst);
        self.far.store(0, Ordering::SeqCst);
        for place in self.heard.as_flattened() {
            place.store(0, Ordering::SeqCst)
        }
    }
}
/// No process is off its CPU so often.
const NOBODY_KNOWS: u64 = u64::MAX;
const READ_WRITE: u64 = 3;
const GETRUSAGE: u64 = number(98, 165);
/// Memory that a child has together with its parent.
#[track_caller]
fn shared(len: usize) -> u64 {
    const SHARED_ANONYMOUS: u64 = 0x21;
    must(call(
        MMAP,
        [0, len as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ))
}
/// How often this process has been off its CPU, as getrusage(2) says it: `ru_nvcsw` and `ru_nivcsw`.
fn switches() -> u64 {
    let mut usage = [0u64; 18];
    must(call(GETRUSAGE, [0, usage.as_mut_ptr() as u64]));
    usage[16] + usage[17]
}
#[derive(Clone, Copy, PartialEq)]
enum Wrong {
    NoSignature,
    GoesOnNowhere,
    GoesOnInTheKernel,
    GoesOnBehindTheLastPage,
    GoesOnAtAnOddPlace,
    SequenceNowhere,
    SequenceInTheKernel,
    RecordGone,
    RecordReadOnly,
}
impl Wrong {
    /// In 7.0 the program ends before any handler has begun. In 6.12 the one for SIGSEGV begins.
    fn is_unheard(self, by: By) -> bool {
        match self {
            Wrong::RecordGone | Wrong::RecordReadOnly => true,
            // If a signal makes the kernel look, the handler for SIGSEGV runs in both, and then the program ends.
            Wrong::SequenceNowhere | Wrong::SequenceInTheKernel => by == By::ALostCpu,
            _ => false,
        }
    }
}
/// What becomes of SIGSEGV in the child.
#[derive(Clone, Copy, PartialEq)]
enum Segv {
    Default,
    Handled,
    /// It has a handler too, and is blocked.
    HeldBack,
}
/// What makes the kernel look at the record.
#[derive(Clone, Copy, PartialEq)]
enum By {
    /// Another thread computes on the same CPU.
    ALostCpu,
    /// It sends itself a signal that has a handler, and keeps its CPU.
    ASignal,
    /// The same, but whoever listens to its calls may take its CPU meanwhile.
    ASignalOrThat,
}
static LEFT: AtomicU64 = AtomicU64::new(0);
/// The place of `rseq_cs` that can always be read.
static SEEN_AT: AtomicU64 = AtomicU64::new(0);
extern "C" fn keeps(signal: i32, info: *const Info, _: u64) {
    // SAFETY: the page is there before any handler is.
    let left = unsafe { &*(LEFT.load(Ordering::SeqCst) as *const Left) };
    // SAFETY: the same.
    let sequence = unsafe { &*(SEEN_AT.load(Ordering::SeqCst) as *const AtomicU64) };
    // If the sequence can't be read, the kernel ends this child once it loses its CPU, and that may be behind any line here. So which signal
    // it was comes before the count. Whoever finds a count then knows the first signal too.
    let _ = (left.first).compare_exchange(0, signal.into(), Ordering::SeqCst, Ordering::SeqCst);
    let which = left.count.fetch_add(1, Ordering::SeqCst) as usize;
    if which == 0 {
        left.switches[1].store(switches(), Ordering::SeqCst)
    }
    let Some(places) = left.heard.get(which) else {
        // It goes round.
        exit(9)
    };
    let mut action = Action::UNKNOWN;
    let at = &raw mut action as u64;
    must(call(RT_SIGACTION, [SIGSEGV, 0, at, SET_LEN]));
    let all: [i64; 5] = [
        signal.into(),
        // SAFETY: the kernel has given a whole one.
        unsafe { (*info).code }.into(),
        (sequence.load(Ordering::SeqCst) == 0).into(),
        (waiting() & only(SIGSEGV) != 0).into(),
        (action.handler == keeps as *const () as u64).into(),
    ];
    for (place, is) in places.iter().zip(all) {
        place.store(is, Ordering::SeqCst)
    }
    left.far.store(1, Ordering::SeqCst);
    LIMIT.store(0, Ordering::SeqCst);
}
/// The last page that a program can have, with a signature at its end. The answer is the address behind it.
///
/// Where that is depends on the CPU. With a fifth level of page tables on x86-64, and with addresses of 52 bits on arm64, a program can have
/// more than usual if it asks for a place up there. Then the address behind the usual last page is one like any other. On carrick it's the
/// same place on every CPU: docs/linux.md.
///
/// The program's own stack can end there, as on carrick. It must stay, or the child would end for lack of a stack, and not for its sequence.
/// Nobody needs the last bytes of a stack any more: they are behind the name of the program.
fn behind_the_last_page() -> u64 {
    const PRIVATE_ANONYMOUS_HERE_IF_NOTHING_IS: u64 = 0x10_0022;
    const EEXIST: i64 = -17;
    const ENDS: &[u64] = if cfg!(target_arch = "x86_64") {
        &[(1 << 56) - 0x1000, (1 << 47) - 0x1000]
    } else {
        &[1 << 52, 1 << 48, (1 << 47) - 0x1000]
    };
    let page = PAGE as u64;
    let has = |end: u64| {
        let args = [
            end - page,
            page,
            READ_WRITE,
            PRIVATE_ANONYMOUS_HERE_IF_NOTHING_IS,
            u64::MAX,
            0,
        ];
        call(MMAP, args)
    };
    let end = ENDS.iter().find(|end| match has(**end) {
        ENOMEM => false,
        EEXIST => true,
        other => must(other) != 0,
    });
    let Some(&end) = end else {
        stop(b"  nobody knows where its memory ends ", ENOMEM)
    };
    // SAFETY: the page is new, or the top of the stack, where nobody looks any more.
    unsafe { ((end - 4) as *mut u32).write_volatile(SIGNATURE) };
    end
}
fn is_a_victim(wrong: Wrong, segv: Segv, by: By, left: &Left) -> ! {
    // The record has two places. The kernel hears of the first, and the program can always use the second.
    const MREMAP: u64 = number(25, 216);
    const MAY_MOVE: u64 = 1;
    let page = PAGE as u64;
    let first = shared(PAGE);
    let second = must(call(MREMAP, [first, 0, page, MAY_MOVE]));
    // SAFETY: both pages are there, and all of a record is atomic.
    let [first, second] = [first, second].map(|at| unsafe { &*(at as *const Area) });
    LEFT.store(&raw const *left as u64, Ordering::SeqCst);
    SEEN_AT.store(&raw const second.sequence as u64, Ordering::SeqCst);
    let heard = Action {
        handler: keeps as *const () as u64,
        mask: NONE_AT_ALL,
        ..Action::heard(0)
    };
    heard.set(SIGUSR1);
    if segv != Segv::Default {
        heard.set(SIGSEGV)
    }
    if segv == Segv::HeldBack {
        block_only(only(SIGSEGV))
    }

    let mut sequence = match by {
        By::ALostCpu => Sequence::new(),
        By::ASignal | By::ASignalOrThat => Sequence::of(sends_itself_from, sends_itself_to),
    };
    let mut which = at(&sequence);
    match wrong {
        Wrong::NoSignature => sequence.goes_on = goes_round_to as *const () as u64,
        Wrong::GoesOnNowhere => sequence.goes_on = NOWHERE,
        Wrong::GoesOnInTheKernel => sequence.goes_on = KERNELS,
        Wrong::GoesOnBehindTheLastPage => sequence.goes_on = behind_the_last_page(),
        Wrong::GoesOnAtAnOddPlace => sequence.goes_on = goes_on_at_an_odd_place as *const () as u64,
        Wrong::SequenceNowhere => which = NOWHERE,
        Wrong::SequenceInTheKernel => which = KERNELS,
        Wrong::RecordGone | Wrong::RecordReadOnly => {}
    }
    let sequence = core::hint::black_box(&sequence);
    if which != NOWHERE && which != KERNELS {
        which = at(sequence)
    }
    must(first.registers());
    if by == By::ALostCpu {
        Thread::new(computes, 0);
    }
    // If it loses its CPU between this and the sequence, it's ended a bit sooner, and in the same way.
    match wrong {
        Wrong::RecordGone => must(call(MUNMAP, [first.at(), page])),
        Wrong::RecordReadOnly => must(call(MPROTECT, [first.at(), page, 1])),
        _ => 0,
    };
    let place = &raw const second.sequence;
    // SAFETY: all of these places are there, and the sequences use only registers that a call may use.
    let how = unsafe {
        match by {
            By::ALostCpu => goes_round(&raw const left.rounds, place, which, &raw const LIMIT),
            By::ASignal | By::ASignalOrThat => {
                let who = must(call(GETPID, []));
                if by == By::ASignal {
                    // From here on it mustn't lose its CPU, until a handler begins.
                    left.switches[0].store(switches(), Ordering::SeqCst);
                }
                sends_itself(place, which, who, SIGUSR1 as u64)
            }
        }
    };
    left.far.store(2, Ordering::SeqCst);
    exit(how)
}
/// A child breaks something. How does it end? `left` says what its handlers have heard before that.
#[track_caller]
fn a_victim(cpus: [u32; 2], wrong: Wrong, segv: Segv, by: By, left: &Left) -> u32 {
    let end = time_by(MONOTONIC) + 60_000_000_000;
    loop {
        goes_to(0, cpus[0]);
        left.forgets();
        let child = fork();
        if child == 0 {
            is_a_victim(wrong, segv, by, left)
        }
        goes_to(0, cpus[1]);
        let status = end_of(child);
        // Somebody else on this machine may have wanted its CPU in the middle of its sequence. Then nobody knows whether that or the signal
        // has made the kernel look. If nobody hears of it, it's all the same.
        let [before, then] = left
            .switches
            .each_ref()
            .map(|one| one.load(Ordering::SeqCst));
        let is_known = before != NOBODY_KNOWS && then != NOBODY_KNOWS;
        let is_sure = left.count.load(Ordering::SeqCst) != 0 && is_known && before == then;
        if by != By::ASignal || wrong.is_unheard(by) || is_sure {
            break status;
        }
        if time_by(MONOTONIC) > end {
            stop(
                b"  a child always loses its CPU before the signal comes ",
                -1,
            )
        }
    }
}
/// Room for what a child leaves behind.
fn left_there() -> &'static Left {
    // SAFETY: the page is there for good, and all of it is atomic.
    unsafe { &*(shared(PAGE) as *const Left) }
}
/// It loses its CPU, and the kernel looks at the record. How it ends is the same with a handler for SIGSEGV and without.
fn wrong_ones(cpus: [u32; 2]) {
    let left = left_there();
    for &(words, wrong) in WRONG_ONES {
        title(words);
        for (words, segv) in [
            (&b"    SIGSEGV has no handler. The end "[..], Segv::Default),
            (b"    it has one ", Segv::Handled),
            (b"    it has one, and is blocked ", Segv::HeldBack),
        ] {
            say(
                words,
                a_victim(cpus, wrong, segv, By::ALostCpu, left).into(),
            )
        }
    }
}
/// A program that has a handler for SIGSEGV hears of its broken sequence. What it hears isn't the same in all versions, so of an older one
/// this only says that it's what 6.12 does.
fn last_words(cpus: [u32; 2], by: By) {
    let left = left_there();
    for &(words, wrong) in WRONG_ONES {
        title(words);
        let may_hear =
            by == By::ALostCpu && !wrong.is_unheard(by) && wrong != Wrong::GoesOnAtAnOddPlace;
        let is_unreadable = matches!(wrong, Wrong::SequenceNowhere | Wrong::SequenceInTheKernel);
        let mut end = a_victim(cpus, wrong, Segv::Handled, by, left);
        // Nobody promises it that. On 6.12 (x86-64) some of them end before their handler has begun, or in the middle of it. So this asks
        // until one has come back.
        for _ in 0..100 {
            if !may_hear || left.far.load(Ordering::SeqCst) != 0 {
                break;
            }
            end = a_victim(cpus, wrong, Segv::Handled, by, left)
        }
        let count = left.count.load(Ordering::SeqCst) as usize;
        if by == By::ASignal
            && !wrong.is_unheard(by)
            && !is_unreadable
            && wrong != Wrong::GoesOnAtAnOddPlace
        {
            // In 6.12 only the handler for SIGSEGV runs, and then the program ends.
            let lives = end == 0 && count == 2;
            as_seven(
                b"    both handlers run and the program goes on ",
                lives.into(),
                1,
                0,
            );
            continue;
        }
        say(b"    the end ", end.into());
        if wrong.is_unheard(by) {
            as_seven(b"    so many handlers have run ", count as u32, 0, 1);
            continue;
        }
        if is_unreadable {
            say(b"    so many handlers have run ", count as i64);
            say(
                b"      the first one for signal ",
                left.first.load(Ordering::SeqCst),
            );
            continue;
        }
        for [signal, code, _, waits, is_kept] in &left.heard[..count.min(8)] {
            say(
                b"    a handler hears signal ",
                signal.load(Ordering::SeqCst),
            );
            say(b"      with the code ", code.load(Ordering::SeqCst));
            say(
                b"      another SIGSEGV waits ",
                waits.load(Ordering::SeqCst),
            );
            say(
                b"      and would have the handler ",
                is_kept.load(Ordering::SeqCst),
            );
        }
        if count != 0 {
            let far = left.far.load(Ordering::SeqCst);
            say(
                b"    1 a handler has come back, 2 the sequence is over ",
                far as i64,
            );
        }
    }
}
/// It can't give up a record that it can't write to any more. 6.12 says EFAULT, and it still has it. In 7.0 that ends the program.
fn gives_up_what_it_cant_write_to() {
    let child = fork();
    if child == 0 {
        let page = shared(PAGE);
        let ours = |rights| must(call(MPROTECT, [page, PAGE as u64, rights]));
        must(rseq(page, LEN, 0, SIGNATURE));
        ours(1);
        let answer = rseq(page, LEN, UNREGISTER, SIGNATURE);
        ours(READ_WRITE);
        let still_has_it = rseq(page, LEN, UNREGISTER, SIGNATURE) == 0;
        exit((answer != EFAULT || !still_has_it).into())
    }
    let end = end_of(child);
    as_seven(
        b"the end of a program that gives up a record, and may only read it ",
        end,
        SIGSEGV as u32,
        0,
    );
}
const WRONG_ONES: &[(&[u8], Wrong)] = &[
    (
        b"  the sequence goes on where no signature is",
        Wrong::NoSignature,
    ),
    (b"  it goes on nowhere", Wrong::GoesOnNowhere),
    (b"  it goes on in the kernel", Wrong::GoesOnInTheKernel),
    (
        b"  it goes on behind the last page, and a signature is there",
        Wrong::GoesOnBehindTheLastPage,
    ),
    (
        b"  it goes on at an odd address, behind a signature",
        Wrong::GoesOnAtAnOddPlace,
    ),
    (b"  the sequence is nowhere", Wrong::SequenceNowhere),
    (b"  it is in the kernel", Wrong::SequenceInTheKernel),
    (b"  the record has gone", Wrong::RecordGone),
    (b"  one may only read the record", Wrong::RecordReadOnly),
];

/// What a child has that `clone` has made.
extern "C" fn has_what(other_cpu: u64) {
    // Only a parent that sleeps leaves the record alone.
    if IS_THERE.load(Ordering::SeqCst) == 1 {
        until(|| must(sleep_at(&raw const IS_THERE as u64, 0)) == 1)
    }
    say(b"  it goes from the child ", AREA.unregisters());
    goes_to(0, other_cpu as u32);
    AREA.say(
        b"  the child is on another CPU, and the record says",
        other_cpu as u32,
    );
    say(b"  the child registers another place ", ANOTHER.registers());
    ANOTHER.say(b"    and that says", other_cpu as u32);
    must(ANOTHER.unregisters());
    say(b"  the child registers the same ", AREA.registers());
    AREA.say(b"    and that says", other_cpu as u32);
    exit(0)
}
/// 1 while a child is there whose parent has to sleep by itself.
static IS_THERE: AtomicU32 = AtomicU32::new(0);
fn a_child_of(flags: u64, cpus: [u32; 2]) {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    // The child's end wakes its parent, and then the number is another one, so futex(2) doesn't sleep again.
    extern "C" fn has_gone(_: u64) {
        IS_THERE.store(0, Ordering::SeqCst)
    }
    goes_to(0, cpus[0]);
    must(AREA.registers());
    if flags & CLONE_VFORK == 0 {
        let hears = Action {
            handler: has_gone as *const () as u64,
            ..Action::heard(SA_RESTART)
        };
        hears.set(SIGCHLD);
        IS_THERE.store(1, Ordering::SeqCst)
    }
    let child = must(clone_does(
        flags | SIGCHLD,
        [0; 3],
        has_what,
        cpus[1].into(),
    ));
    while IS_THERE.load(Ordering::SeqCst) == 1 {
        let answer = call(FUTEX, [&raw const IS_THERE as u64, WAIT, 1]);
        if answer != 0 && answer != EAGAIN {
            stop(b"  the parent can't wait for its child: ", answer)
        }
    }
    ended(child, 0);
    title(b"  the child has ended");
    if flags & CLONE_VFORK != 0 {
        // Its child may have written its own CPU there, in the same memory.
        AREA.say(b"  the record of the parent says at once", cpus[0]);
    }
    say(b"  the parent still has it ", AREA.registers());
    goes_to(0, cpus[1]);
    goes_to(0, cpus[0]);
    AREA.say(b"  the parent has been on another CPU", cpus[0]);
}
/// Somebody has overwritten the numbers. Are they right again once the thread has slept?
fn again_on_the_same_cpu(cpus: [u32; 2]) {
    goes_to(0, cpus[0]);
    must(AREA.registers());
    AREA.cpu.store(4321, Ordering::SeqCst);
    AREA.cpu_at_first.store(4321, Ordering::SeqCst);
    let millisecond = [0u64, 1_000_000];
    must(call(NANOSLEEP, [millisecond.as_ptr() as u64]));
    AREA.say(b"  after a sleep", cpus[0]);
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
        // Whoever listens to the calls makes each of them one that a signal cuts short.
        ..Action::heard(SA_RESTART)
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

/// A call in the middle of a sequence puts this thread on another CPU, so it hasn't lost one in its own code. Somebody else on this machine
/// may want its CPU just before the call or behind it, but not in most of these rounds.
fn is_moved_in_a_call(cpus: [u32; 2]) {
    const ROUNDS: usize = 100;
    let mut mask = [0u64; 16];
    mask[cpus[1] as usize / 64] = 1 << (cpus[1] % 64);
    let sequence = Sequence::of(moves_itself_from, moves_itself_to);
    let is_ended = || {
        goes_to(0, cpus[0]);
        // SAFETY: both places are there, and the sequence uses only registers that a call may use.
        let how = unsafe {
            moves_itself(
                &raw const AREA.sequence,
                at(&sequence),
                size_of_val(&mask) as u64,
                mask.as_ptr(),
            )
        };
        how == 1
    };
    let (mut goes_on, mut is_named) = (0, 0);
    for _ in 0..ROUNDS {
        if !is_ended() {
            goes_on += 1;
            is_named += usize::from(AREA.sequence.load(Ordering::SeqCst) == at(&sequence))
        }
    }
    title(b"a call in the middle of a sequence moves this thread to another CPU");
    as_seven(
        b"  1 if the sequence goes on all the same, as in 7.0 ",
        (goes_on > ROUNDS / 2).into(),
        1,
        0,
    );
    as_seven(
        b"  1 if rseq_cs still names it behind the call, as in 7.0 ",
        (is_named > ROUNDS / 2).into(),
        1,
        0,
    );
    AREA.say(b"  it runs on the second one now", cpus[1]);
}
/// The sequence looks at a page that somebody has to fetch, and the thread sleeps until then. userfaultfd(2) makes that sure: another thread
/// hears of the fault, and brings the page. Both have the same CPU, so whoever hears of it has taken it from the one that sleeps.
///
/// Somebody else on this machine may want the CPU just before the page is asked for. Then nobody has slept, and this begins again.
fn waits_for_a_page(cpus: [u32; 2]) {
    const USERFAULTFD: u64 = number(323, 282);
    const IOCTL: u64 = number(16, 29);
    /// UFFD_USER_MODE_ONLY: only the program's own faults count. For that nobody needs a right.
    const OWN_CODE_ONLY: u64 = 1;
    const UFFD_API: u64 = 0xaa;
    // The numbers of ioctl(2) hold how long a structure is: UFFDIO_API, UFFDIO_REGISTER and UFFDIO_ZEROPAGE.
    const API: u64 = 0xc018_aa3f;
    const REGISTER: u64 = 0xc020_aa00;
    const ZEROPAGE: u64 = 0xc020_aa04;
    /// UFFDIO_REGISTER_MODE_MISSING
    const MISSING: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const ROUNDS: usize = 20;
    static HEARS: AtomicU64 = AtomicU64::new(0);
    static PLACE: AtomicU64 = AtomicU64::new(0);
    /// The thread that sleeps, and the CPU where it goes on.
    static WHO: AtomicU64 = AtomicU64::new(0);
    static WHERE: AtomicU32 = AtomicU32::new(0);
    static HAS_SLEPT: AtomicU32 = AtomicU32::new(0);
    extern "C" fn brings(times: u64) {
        for _ in 0..times {
            // `struct uffd_msg`. Nothing but a missing page is ever told.
            let mut heard = [0u64; 4];
            let hears = HEARS.load(Ordering::SeqCst);
            must(call(READ, [hears, heard.as_mut_ptr() as u64, 32]));
            goes_to(WHO.load(Ordering::SeqCst), WHERE.load(Ordering::SeqCst));
            HAS_SLEPT.store(1, Ordering::SeqCst);
            let mut zeros = [PLACE.load(Ordering::SeqCst), PAGE as u64, 0, 0];
            must(call(IOCTL, [hears, ZEROPAGE, zeros.as_mut_ptr() as u64]));
        }
    }
    title(b"a page has to be fetched in the middle of a sequence");
    goes_to(0, cpus[0]);
    let hears = must(call(USERFAULTFD, [OWN_CODE_ONLY]));
    let mut api = [UFFD_API, 0, 0];
    must(call(IOCTL, [hears, API, api.as_mut_ptr() as u64]));
    HEARS.store(hears, Ordering::SeqCst);
    WHO.store(must(call(GETTID, [])), Ordering::SeqCst);
    must(AREA.registers());
    let thread = Thread::new(brings, 2 * ROUNDS as u64);
    let sequence = Sequence::of(reads_there_from, reads_there_to);
    let end = time_by(MONOTONIC) + 60_000_000_000;
    let is_ended = |cpu: u32| {
        goes_to(0, cpus[0]);
        let args = [0, PAGE as u64, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        let page = must(call(MMAP, args));
        let mut register = [page, PAGE as u64, MISSING, 0];
        must(call(IOCTL, [hears, REGISTER, register.as_mut_ptr() as u64]));
        PLACE.store(page, Ordering::SeqCst);
        WHERE.store(cpu, Ordering::SeqCst);
        HAS_SLEPT.store(0, Ordering::SeqCst);
        let is_ended = loop {
            // SAFETY: the page is there, and the sequence uses only registers that a call may use.
            let how = unsafe { reads_there(&raw const AREA.sequence, at(&sequence), page) };
            if HAS_SLEPT.load(Ordering::SeqCst) == 1 {
                break how == 1;
            }
            if time_by(MONOTONIC) > end {
                stop(b"  nobody has asked for the page ", -1)
            }
        };
        must(call(MUNMAP, [page, PAGE as u64]));
        is_ended
    };
    for (words, cpu) in [
        (&b"  of 20 on the same CPU, so many are ended "[..], cpus[0]),
        (b"  of 20 that go on on another one ", cpus[1]),
    ] {
        let ended = (0..ROUNDS).filter(|_| is_ended(cpu)).count();
        say(words, ended as i64);
    }
    say(
        b"    rseq_cs is 0 then ",
        (AREA.sequence.load(Ordering::SeqCst) == 0).into(),
    );
    AREA.say(b"  it runs on the second one now", cpus[1]);
    thread.join();
    must(AREA.unregisters());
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
        b"moved" => is_moved(),
        b"signal" => signals(),
        b"vfork" => {
            title(b"a child in the same memory, and its parent waits for it");
            a_child_of(CLONE_VM | CLONE_VFORK, two_cpus().0)
        }
        b"vm" => {
            title(b"a child in the same memory, beside its parent");
            let (cpus, _) = two_cpus();
            a_child_of(CLONE_VM, cpus);
            must(AREA.unregisters());
            title(b"a child with a copy of the memory, and its parent waits for it");
            a_child_of(CLONE_VFORK, cpus)
        }
        b"wrong" => {
            no_core_dumps();
            let (cpus, _) = two_cpus();
            gives_up_what_it_cant_write_to();
            title(b"it loses its CPU, and the kernel looks at the record");
            wrong_ones(cpus);
            title(b"a signal with a handler comes, and SIGSEGV has none");
            let left = left_there();
            let end = a_victim(
                cpus,
                Wrong::NoSignature,
                Segv::Default,
                By::ASignalOrThat,
                left,
            );
            say(b"  the end ", end.into());
            say(
                b"  the handler has run so often ",
                left.count.load(Ordering::SeqCst) as i64,
            );
        }
        b"otherwise" => {
            title(b"numbers that somebody has overwritten are right again on the same CPU");
            let (cpus, _) = two_cpus();
            again_on_the_same_cpu(cpus);
            must(AREA.unregisters());
            AREA.clear();
            stays();
            touches();
            waits_for_a_page(cpus);
            no_core_dumps();
            // Since 7.0 it also asks for a little more time in the middle of something, and that flag switches this on at once.
            const MORE_TIME: u64 = 2;
            let answer = rseq(AREA.at(), LEN, MORE_TIME, SIGNATURE);
            as_seven(
                b"1 if there is a flag for more time, as 7.0 has it ",
                (answer == 0).into(),
                1,
                0,
            );
            if answer == 0 {
                must(AREA.unregisters());
            }
            title(b"it loses its CPU, and its handler hears of a broken sequence");
            last_words(cpus, By::ALostCpu);
            title(b"the same, but a signal comes that has a handler too");
            last_words(cpus, By::ASignal)
        }
        _ => no_such_part(),
    }
}
