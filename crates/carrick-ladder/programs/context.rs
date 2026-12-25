#![no_std]
#![no_main]

//! sigaction(2), SA_SIGINFO: a handler gets a third argument, which is the context of what the signal has interrupted: getcontext(3). When
//! it returns, the program goes on with what is in there then: sigreturn(2).
//!
//! - `context` asks what is in it, and what a handler changes with it.
//! - `context calls` asks what is in it if a call was interrupted.
//! - `context rights` asks what a program can't give itself that way. That is about the CPU, so the answers differ.
//!
//! The registers are where the crate `libc` has them. What an arm64 has behind them isn't asked, because no page says how to read it.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGILL: u64 = 4;
const SIGTRAP: u64 = 5;
const SIGBUS: u64 = 7;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;

/// `stack_t`: sigaltstack(2).
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Stack {
    at: u64,
    flags: u32,
    gap: u32,
    size: u64,
}
const SS_DISABLE: u32 = 2;
impl Stack {
    const NONE: Stack = Stack {
        at: 0,
        flags: SS_DISABLE,
        gap: 0,
        size: 0,
    };
    #[track_caller]
    fn new() -> Stack {
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let size = 16 * PAGE as u64;
        let at = must(call(MMAP, [0, size, 3, PRIVATE_ANONYMOUS, u64::MAX, 0]));
        Stack {
            at,
            flags: 0,
            gap: 0,
            size,
        }
    }
    #[track_caller]
    fn set(&self) {
        must(call(SIGALTSTACK, [&raw const *self as u64, 0]));
    }
    #[track_caller]
    fn now() -> Stack {
        let mut now = Stack::NONE;
        must(call(SIGALTSTACK, [0, &raw mut now as u64]));
        now
    }
}

/// `ucontext_t`, as far as it is asked about here.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    stack: Stack,
    /// Fifteen of a program, in the order of `REG_R8` and so on.
    general: [u64; GENERAL],
    stack_pointer: u64,
    program_counter: u64,
    status: u64,
    segments: [u16; 4],
    fault: [u64; 4],
    floats: *mut Floats,
    reserved: [u64; 8],
    mask: u64,
}
#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    stack: Stack,
    mask: u64,
    reserved: [u64; 16],
    fault: u64,
    general: [u64; GENERAL],
    stack_pointer: u64,
    program_counter: u64,
    status: u64,
}
// Where `libc` 0.2 has them.
const _: () = {
    use core::mem::offset_of;
    let [mask, general, stack_pointer] = [
        offset_of!(Context, mask),
        offset_of!(Context, general),
        offset_of!(Context, stack_pointer),
    ];
    if cfg!(target_arch = "x86_64") {
        assert!(mask == 296 && general == 40 && stack_pointer == 160)
    } else {
        assert!(mask == 40 && general == 184 && stack_pointer == 432)
    }
};
/// The registers that a program computes with, without its stack pointer.
#[cfg(target_arch = "x86_64")]
const GENERAL: usize = 15;
#[cfg(target_arch = "aarch64")]
const GENERAL: usize = 31;
/// The one with a call's answer, and the one with a function's first argument.
const ANSWER: usize = if cfg!(target_arch = "x86_64") { 13 } else { 0 };
const FIRST: usize = if cfg!(target_arch = "x86_64") { 8 } else { 0 };
/// How long the instruction is that makes the fault below.
const FAULT_LEN: u64 = if cfg!(target_arch = "x86_64") { 2 } else { 4 };

type Handler = extern "C" fn(i32, &Info, &mut Context);
fn hears(signal: u64, handler: Handler, flags: u64, mask: u64) {
    Action {
        handler: handler as *const () as u64,
        mask,
        ..Action::heard(flags)
    }
    .set(signal)
}

unsafe extern "C" {
    /// It gives the registers these values, makes a fault, and writes down what they are when it goes on.
    fn faults_with(registers: *mut [u64; GENERAL]);
    /// The same with the registers for floating point.
    fn faults_with_floats(registers: *mut [[u64; 2]; FLOATS]);
    /// Where the two make their faults.
    static FAULT: u8;
    static FAULT_WITH_FLOATS: u8;
}
#[cfg(target_arch = "x86_64")]
const FLOATS: usize = 16;
#[cfg(target_arch = "aarch64")]
const FLOATS: usize = 32;
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl faults_with",
    "faults_with:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rdi",
    "mov r8, [rdi]",
    "mov r9, [rdi + 8]",
    "mov r10, [rdi + 16]",
    "mov r11, [rdi + 24]",
    "mov r12, [rdi + 32]",
    "mov r13, [rdi + 40]",
    "mov r14, [rdi + 48]",
    "mov r15, [rdi + 56]",
    "mov rsi, [rdi + 72]",
    "mov rbp, [rdi + 80]",
    "mov rbx, [rdi + 88]",
    "mov rdx, [rdi + 96]",
    "mov rax, [rdi + 104]",
    "mov rcx, [rdi + 112]",
    "mov rdi, [rdi + 64]",
    ".globl FAULT",
    "FAULT:",
    "ud2",
    "xchg rdi, [rsp]",
    "mov [rdi], r8",
    "mov [rdi + 8], r9",
    "mov [rdi + 16], r10",
    "mov [rdi + 24], r11",
    "mov [rdi + 32], r12",
    "mov [rdi + 40], r13",
    "mov [rdi + 48], r14",
    "mov [rdi + 56], r15",
    "mov [rdi + 72], rsi",
    "mov [rdi + 80], rbp",
    "mov [rdi + 88], rbx",
    "mov [rdi + 96], rdx",
    "mov [rdi + 104], rax",
    "mov [rdi + 112], rcx",
    "pop rax",
    "mov [rdi + 64], rax",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    ".globl faults_with_floats",
    "faults_with_floats:",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "movups xmm\\n, [rdi + 16 * \\n]",
    ".endr",
    ".globl FAULT_WITH_FLOATS",
    "FAULT_WITH_FLOATS:",
    "ud2",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "movups [rdi + 16 * \\n], xmm\\n",
    ".endr",
    "ret",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".arch_extension fp",
    ".globl faults_with",
    "faults_with:",
    "stp x29, x30, [sp, #-112]!",
    "stp x19, x20, [sp, #16]",
    "stp x21, x22, [sp, #32]",
    "stp x23, x24, [sp, #48]",
    "stp x25, x26, [sp, #64]",
    "stp x27, x28, [sp, #80]",
    "str x0, [sp, #96]",
    ".irp n, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28",
    "ldr x\\n, [x0, #8 * \\n]",
    ".endr",
    ".irp n, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 30",
    "ldr x\\n, [x0, #8 * \\n]",
    ".endr",
    "ldr x0, [x0]",
    ".globl FAULT",
    "FAULT:",
    "udf #0",
    "str x0, [sp, #104]",
    "ldr x0, [sp, #96]",
    ".irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30",
    "str x\\n, [x0, #8 * \\n]",
    ".endr",
    "ldr x1, [sp, #104]",
    "str x1, [x0]",
    "ldp x27, x28, [sp, #80]",
    "ldp x25, x26, [sp, #64]",
    "ldp x23, x24, [sp, #48]",
    "ldp x21, x22, [sp, #32]",
    "ldp x19, x20, [sp, #16]",
    "ldp x29, x30, [sp], #112",
    "ret",
    ".globl faults_with_floats",
    "faults_with_floats:",
    // Of these, the lower halves of eight belong to the caller.
    "stp d8, d9, [sp, #-64]!",
    "stp d10, d11, [sp, #16]",
    "stp d12, d13, [sp, #32]",
    "stp d14, d15, [sp, #48]",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31",
    "ldr q\\n, [x0, #16 * \\n]",
    ".endr",
    ".globl FAULT_WITH_FLOATS",
    "FAULT_WITH_FLOATS:",
    "udf #0",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31",
    "str q\\n, [x0, #16 * \\n]",
    ".endr",
    "ldp d14, d15, [sp, #48]",
    "ldp d12, d13, [sp, #32]",
    "ldp d10, d11, [sp, #16]",
    "ldp d8, d9, [sp], #64",
    "ret",
);
/// What a handler writes to the floating point registers, with its own instructions.
fn clears_floats() {
    // SAFETY: the compiler hears of each.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
            "xorps xmm\\n, xmm\\n",
            ".endr",
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            ".arch_extension simd",
            ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31",
            "movi v\\n\\().16b, #0",
            ".endr",
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _, out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _, out("v28") _, out("v29") _, out("v30") _, out("v31") _,
        );
    }
}

/// A number for each register. No two are the same, and each byte of it says something.
const fn before(which: usize) -> u64 {
    0x0123_4567_89ab_cdef ^ (which as u64 + 1) * 0x0101_0101_0101_0101
}
/// What a handler makes of it.
const fn after(which: usize) -> u64 {
    !before(which)
}
fn say_wrong(words: &[u8], values: &[u64], right: fn(usize) -> u64) {
    let wrong = |(which, value): &(usize, &u64)| **value != right(*which);
    say(
        words,
        values.iter().enumerate().filter(wrong).count() as i64,
    );
    for (which, _) in values.iter().enumerate().filter(wrong) {
        say(b"      number ", which as i64)
    }
}

fn every_register() {
    title(b"a fault. Each register has another value");
    extern "C" fn changes(_: i32, info: &Info, context: &mut Context) {
        let fault = &raw const FAULT as u64;
        say(b"  the handler hears signal ", info.signal.into());
        say(
            b"    the program counter is there ",
            (context.program_counter == fault).into(),
        );
        say_wrong(
            b"    registers with another value ",
            &context.general,
            before,
        );
        for (which, value) in context.general.iter_mut().enumerate() {
            *value = after(which)
        }
        context.program_counter += FAULT_LEN;
    }
    hears(SIGILL, changes, 0, 0);
    let mut registers = core::array::from_fn(before);
    // SAFETY: it keeps what belongs to its caller, and the handler lets it go on after the fault.
    unsafe { faults_with(&raw mut registers) };
    title(b"  the handler has changed all of them, and gone on behind the fault");
    say_wrong(
        b"    registers that have something else ",
        &registers,
        after,
    );

    title(b"the same with floating point");
    extern "C" fn uses_them(_: i32, _: &Info, context: &mut Context) {
        clears_floats();
        let fault = &raw const FAULT_WITH_FLOATS as u64;
        say(
            b"  the program counter is there ",
            (context.program_counter == fault).into(),
        );
        context.program_counter += FAULT_LEN;
    }
    hears(SIGILL, uses_them, 0, 0);
    let mut registers = core::array::from_fn(|which| [before(2 * which), before(2 * which + 1)]);
    // SAFETY: the same.
    unsafe { faults_with_floats(&raw mut registers) };
    title(b"  the handler has used them for itself");
    say_wrong(
        b"    halves of registers that have something else ",
        registers.as_flattened(),
        before,
    );
}

/// What a handler has seen, or what it should do.
static MASK: AtomicU64 = AtomicU64::new(0);
fn signals_and_its_set() {
    title(b"SIGUSR2 is blocked. SIGUSR1's handler blocks SIGCHLD too");
    extern "C" fn looks(_: i32, _: &Info, context: &mut Context) {
        say_set(b"  the set in the context ", context.mask);
        say_set(b"    blocked ", blocked());
        say(b"  another context after this ", (context.link != 0).into());
        context.mask = MASK.load(Ordering::SeqCst);
    }
    extern "C" fn says_so(signal: i32, _: &Info, context: &mut Context) {
        say(b"  a handler for the signal ", signal.into());
        say_set(b"    the set in the context ", context.mask);
    }
    hears(SIGUSR1, looks, 0, only(SIGCHLD));
    hears(SIGUSR2, says_so, 0, 0);
    let runs = |words: &[u8], mask: u64| {
        title(words);
        block_only(only(SIGUSR2));
        MASK.store(mask, Ordering::SeqCst);
        send(SIGUSR1);
        say_set(b"  after that, blocked ", blocked());
    };
    runs(b" it leaves the set as it is", only(SIGUSR2));
    runs(
        b" it puts others there, and SIGKILL and SIGSTOP",
        only(SIGCHLD) | only(SIGCONT) | only(SIGKILL) | only(SIGSTOP),
    );
    block_only(only(SIGUSR2));
    send(SIGUSR2);
    runs(b" it puts none there, and SIGUSR2 has come", NONE_AT_ALL);
    block_only(NONE_AT_ALL);
}

fn the_stack_for_handlers() {
    title(b"the stack for handlers");
    /// Where the first one is, where the other one, and the size of that.
    static STACKS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    fn say_it(stack: Stack) {
        let [first, other, _] = STACKS.each_ref().map(|one| one.load(Ordering::SeqCst));
        say(b"    it is the first one ", (stack.at == first).into());
        say(b"    the other one ", (stack.at == other).into());
        say(b"    flags ", stack.flags.into());
        say(b"    size ", stack.size as i64);
    }
    /// It puts the other one there.
    extern "C" fn changes(_: i32, _: &Info, context: &mut Context) {
        title(b"  in the context");
        say_it(context.stack);
        let [_, at, size] = STACKS.each_ref().map(|one| one.load(Ordering::SeqCst));
        let flags = 0;
        context.stack = Stack {
            at,
            flags,
            gap: 0,
            size,
        }
    }
    let [own, mut other] = [(); 2].map(|()| Stack::new());
    let runs = |words: &[u8], first: Stack, other: Stack, flags: u64| {
        title(words);
        first.set();
        for (place, value) in STACKS.iter().zip([first.at, other.at, other.size]) {
            place.store(value, Ordering::SeqCst)
        }
        hears(SIGUSR1, changes, flags, 0);
        send(SIGUSR1);
        title(b"  after that");
        say_it(Stack::now());
        Stack::NONE.set()
    };
    runs(
        b" none is set. A handler puts one there",
        Stack::NONE,
        other,
        0,
    );
    runs(
        b" one is set. A handler puts another one there",
        own,
        other,
        0,
    );
    runs(
        b" the same, and the handler is on the first one",
        own,
        other,
        SA_ONSTACK,
    );
    other.size = 100;
    runs(
        b" a handler puts one there that is too small",
        own,
        other,
        0,
    );
}

fn somewhere_else() {
    title(b"a handler makes the program go on somewhere else, on another stack");
    static OTHER: AtomicU64 = AtomicU64::new(0);
    extern "C" fn goes(_: i32, _: &Info, context: &mut Context) {
        // On x86-64, a function begins as if somebody had put there where to return to.
        let calls = if cfg!(target_arch = "x86_64") { 8 } else { 0 };
        context.stack_pointer = OTHER.load(Ordering::SeqCst) + 8 * PAGE as u64 - calls;
        context.program_counter = is_there as *const () as u64;
        context.general[FIRST] = 1234;
    }
    extern "C" fn is_there(number: u64) -> ! {
        let here = 0u8;
        let far = (&raw const here as u64).wrapping_sub(OTHER.load(Ordering::SeqCst));
        say(b"  it is there, and has the number ", number as i64);
        say(b"    on the other stack ", (far < 8 * PAGE as u64).into());
        exit(3)
    }
    let child = fork();
    if child == 0 {
        OTHER.store(Stack::new().at, Ordering::SeqCst);
        hears(SIGUSR1, goes, 0, 0);
        send(SIGUSR1);
        exit(1)
    }
    ended(child, 3)
}

unsafe extern "C" {
    /// A call with three arguments, whose places are known.
    fn asks(nr: u64, args: u64, more: u64, last: u64) -> i64;
    static BEFORE_THE_CALL: u8;
    static BEHIND_THE_CALL: u8;
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl asks",
    "asks:",
    "mov rax, rdi",
    "mov rdi, rsi",
    "mov rsi, rdx",
    "mov rdx, rcx",
    ".globl BEFORE_THE_CALL",
    "BEFORE_THE_CALL:",
    "syscall",
    ".globl BEHIND_THE_CALL",
    "BEHIND_THE_CALL:",
    "ret",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl asks",
    "asks:",
    "mov x8, x0",
    "mov x0, x1",
    "mov x1, x2",
    "mov x2, x3",
    ".globl BEFORE_THE_CALL",
    "BEFORE_THE_CALL:",
    "svc #0",
    ".globl BEHIND_THE_CALL",
    "BEHIND_THE_CALL:",
    "ret",
);
/// The register with the number of a call.
const NUMBER: usize = if cfg!(target_arch = "x86_64") {
    ANSWER
} else {
    8
};
/// A program can tell from its context whether a signal came before a call or after it. Some do, to end a thread only where nothing is lost.
fn calls() {
    /// What the handler has seen: nothing, behind the call, or before it.
    static WHERE: AtomicU64 = AtomicU64::new(0);
    static SEEN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    static MAY_BE_BEFORE: AtomicU64 = AtomicU64::new(0);
    const WITHOUT_AN_ANSWER: i64 = 77;
    extern "C" fn answers(_: i32, _: &Info, context: &mut Context) {
        // The next one may come before the call's answer has been read, and would find this one's.
        if WHERE.load(Ordering::SeqCst) != 0 {
            return;
        }
        let [before, behind] =
            [&raw const BEFORE_THE_CALL, &raw const BEHIND_THE_CALL].map(|at| at as u64);
        let place = match context.program_counter {
            at if at == behind => 1,
            // Without SA_RESTART it is there only if the signal has come before the call. Then the next one tells.
            at if at == before && MAY_BE_BEFORE.load(Ordering::SeqCst) == 1 => 2,
            _ => return,
        };
        SEEN[0].store(context.general[ANSWER], Ordering::SeqCst);
        SEEN[1].store(context.general[NUMBER], Ordering::SeqCst);
        SEEN[2].store(context.general[FIRST], Ordering::SeqCst);
        WHERE.store(place, Ordering::SeqCst);
        context.program_counter = behind;
        context.general[ANSWER] = WITHOUT_AN_ANSWER as u64;
    }
    let say_place = |number: u64, first: u64| {
        let [answer, its, its_first] = SEEN.each_ref().map(|one| one.load(Ordering::SeqCst));
        match WHERE.swap(0, Ordering::SeqCst) {
            1 => say(
                b"    the program counter is behind it, and the answer is ",
                answer as i64,
            ),
            2 => {
                title(b"    the program counter is before it");
                say(
                    b"      the number of the call is there ",
                    (its == number).into(),
                );
                say(
                    b"      its first argument too ",
                    (its_first == first).into(),
                );
            }
            _ => title(b"    it hasn't seen the call"),
        }
    };
    title(b"a program sends itself a signal");
    hears(SIGUSR1, answers, 0, 0);
    let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
    // SAFETY: that is the call.
    let answer = unsafe { asks(TGKILL, process, thread, SIGUSR1) };
    say_place(TGKILL, process);
    say(
        b"    the handler has put 77 there, and the call says ",
        answer,
    );

    let (reader, _writer) = Pipe::ends();
    let mut number = 0u64;
    let long = [1_000u64, 0];
    for (words, nr, args, flags) in [
        (
            &b"it waits in read"[..],
            READ,
            [reader.descriptor(), &raw mut number as u64, 8],
            0,
        ),
        (
            b"the same with SA_RESTART",
            READ,
            [reader.descriptor(), &raw mut number as u64, 8],
            SA_RESTART,
        ),
        (
            b"it waits in nanosleep, with SA_RESTART",
            NANOSLEEP,
            [long.as_ptr() as u64, 0, 0],
            SA_RESTART,
        ),
    ] {
        title(words);
        // `nanosleep` is never made again if a handler runs: signal(7).
        MAY_BE_BEFORE.store((flags == SA_RESTART && nr == READ).into(), Ordering::SeqCst);
        hears(SIGUSR1, answers, flags, 0);
        let caller = Caller::new(SIGUSR1);
        let [first, second, third] = args;
        // SAFETY: that is the call.
        let answer = unsafe { asks(nr, first, second, third) };
        caller.enough();
        say_place(nr, first);
        say(b"    the call says ", answer);
    }
}

/// What a handler does to the context, with this number.
type Change = fn(&mut Context, u64);
/// A child is interrupted, and its handler does this. Then it goes on, or hears why it can't.
fn a_child_with(value: u64, change: Change) {
    static CHANGE: AtomicU64 = AtomicU64::new(0);
    static VALUE: AtomicU64 = AtomicU64::new(0);
    static FRAME: AtomicU64 = AtomicU64::new(0);
    extern "C" fn changes(_: i32, info: &Info, context: &mut Context) {
        FRAME.store(&raw const *info as u64, Ordering::SeqCst);
        // SAFETY: a `Change` has been put there.
        let change = unsafe { core::mem::transmute::<u64, Change>(CHANGE.load(Ordering::SeqCst)) };
        change(context, VALUE.load(Ordering::SeqCst))
    }
    extern "C" fn says_why(signal: i32, info: &Info, _: &mut Context) {
        say(b"    signal ", signal.into());
        say(b"      code ", info.code.into());
        let address = info.pid as u32 as u64 | u64::from(info.uid) << 32;
        // A stack is somewhere else in each run, and how much a signal puts there is the CPU's business. The program's code is somewhere
        // else after each change, so here it says how far that is from something that it knows.
        let from = |place: u64| address.wrapping_sub(place) as i64;
        let code = rights as *const () as u64;
        const NEAR_THE_FRAME: i64 = 1 << 20;
        if (-NEAR_THE_FRAME..NEAR_THE_FRAME).contains(&from(FRAME.load(Ordering::SeqCst))) {
            title(b"      address on its stack")
        } else if (-4096..4096).contains(&from(code)) {
            say(b"      address, from the function `rights` ", from(code))
        } else {
            say(b"      address ", address as i64)
        }
        exit(5)
    }
    let child = fork();
    if child == 0 {
        CHANGE.store(change as *const () as u64, Ordering::SeqCst);
        VALUE.store(value, Ordering::SeqCst);
        Stack::new().set();
        for signal in [SIGILL, SIGTRAP, SIGBUS, SIGSEGV] {
            hears(signal, says_why, SA_ONSTACK, 0)
        }
        hears(SIGUSR1, changes, 0, 0);
        let flags = sends_itself_one(0);
        say_kept(flags);
        exit(0)
    }
    say(b"    it ends with ", end_of(child).into())
}
const PROGRAM_COUNTER: Change = |context, at| context.program_counter = at;
#[cfg(target_arch = "x86_64")]
const STACK_POINTER: Change = |context, at| context.stack_pointer = at;
#[cfg(target_arch = "aarch64")]
const STATUS_TOO: Change = |context, bits| context.status |= bits;

/// SIGUSR1's handler runs, and then this looks at the flags at once. Before that, it sets these ones.
#[cfg(target_arch = "x86_64")]
fn sends_itself_one(flags: u64) -> u64 {
    let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
    let after: u64;
    // SAFETY: afterwards, the flags are again as the compiler wants them.
    unsafe {
        core::arch::asm!(
            "push {flags}",
            "popfq",
            "syscall",
            "pushfq",
            "pop {flags}",
            "push 0x202",
            "popfq",
            flags = inout(reg) flags | 0x202 => after,
            inout("rax") TGKILL => _,
            in("rdi") process,
            in("rsi") thread,
            in("rdx") SIGUSR1,
            out("rcx") _,
            out("r11") _,
        )
    };
    after
}
#[cfg(target_arch = "x86_64")]
fn say_kept(_: u64) {
    title(b"    it goes on")
}
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct Floats {
    control: [u16; 4],
    instruction: u64,
    operand: u64,
    /// The register MXCSR.
    sse: u32,
    sse_mask: u32,
    old: [[u64; 2]; 8],
    sse_registers: [[u64; 2]; FLOATS],
}
#[cfg(target_arch = "x86_64")]
fn rights() {
    /// Trap, interrupts, and the bit that is always there.
    const TF: u64 = 1 << 8;
    const IF: u64 = 1 << 9;
    const ALWAYS: u64 = 2;
    /// From here on, no bit is a flag.
    const OTHERS: i64 = 22;
    static SET: AtomicU64 = AtomicU64::new(0);
    static CLEAR: AtomicU64 = AtomicU64::new(0);
    static WERE: AtomicU64 = AtomicU64::new(0);
    extern "C" fn flags(_: i32, _: &Info, context: &mut Context) {
        WERE.store(context.status, Ordering::SeqCst);
        context.status |= SET.load(Ordering::SeqCst);
        context.status &= !CLEAR.load(Ordering::SeqCst);
    }
    hears(SIGUSR1, flags, 0, 0);
    title(b"the flags, and CF and SF are set");
    let now = sends_itself_one(0x81);
    say(b"  in the context ", WERE.load(Ordering::SeqCst) as i64);
    say(b"  after that ", now as i64);
    title(b"a handler sets one, and it's there after that");
    // Whoever has set the trap flag hears of it at once. That comes below.
    for bit in (0..OTHERS).filter(|bit| 1 << bit != TF) {
        SET.store(1 << bit, Ordering::SeqCst);
        let now = sends_itself_one(0);
        say(b"  bit ", bit);
        say(b"    ", (now >> bit & 1) as i64);
    }
    SET.store(u64::MAX << OTHERS, Ordering::SeqCst);
    say(
        b"  one of the others ",
        (sends_itself_one(0) >> OTHERS != 0).into(),
    );
    SET.store(0, Ordering::SeqCst);
    title(b"a handler clears one, and it's there after that");
    for (words, bit) in [
        (&b"  the one for interrupts "[..], IF),
        (b"  the one that is always there ", ALWAYS),
    ] {
        CLEAR.store(bit, Ordering::SeqCst);
        say(words, (sends_itself_one(0) & bit != 0).into());
    }
    CLEAR.store(0, Ordering::SeqCst);

    title(b"a handler sets the trap flag, and the next one clears it");
    extern "C" fn clears(_: i32, info: &Info, context: &mut Context) {
        say(b"  signal ", info.signal.into());
        say(b"    code ", info.code.into());
        say(
            b"    the flag is in the context ",
            (context.status & TF != 0).into(),
        );
        context.status &= !TF;
    }
    hears(SIGTRAP, clears, 0, 0);
    SET.store(TF, Ordering::SeqCst);
    sends_itself_one(0);
    title(b"  it goes on");

    title(b"the segments");
    extern "C" fn says_them(_: i32, _: &Info, context: &mut Context) {
        // The first flag says what the CPU saves of floating point.
        say(b"  flags of the context ", (context.flags & !1) as i64);
        for (words, segment) in [&b"  CS "[..], b"  GS ", b"  FS ", b"  SS "]
            .iter()
            .zip(context.segments)
        {
            say(words, segment.into())
        }
    }
    hears(SIGUSR1, says_them, 0, 0);
    sends_itself_one(0);
    const CS: Change = |context, segment| context.segments[0] = segment as u16;
    const SS: Change = |context, segment| context.segments[3] = segment as u16;
    for (words, change) in [
        (&b"a handler sets CS "[..], CS),
        (b"a handler sets SS ", SS),
    ] {
        for segment in [0, 8, 0x10, 0x18] {
            say(words, segment as i64);
            a_child_with(segment, change)
        }
    }
    title(b"a handler puts the program counter where the CPU has no address");
    a_child_with(1 << 62, PROGRAM_COUNTER);
    title(b"the stack pointer");
    a_child_with(1 << 62, STACK_POINTER);

    title(b"floating point. A handler changes each register in the context");
    extern "C" fn floats(_: i32, _: &Info, context: &mut Context) {
        // SAFETY: the kernel has put it there.
        let floats = unsafe { &mut *context.floats };
        say_wrong(
            b"  halves of registers with another value ",
            floats.sse_registers.as_flattened(),
            before,
        );
        for (which, value) in floats
            .sse_registers
            .as_flattened_mut()
            .iter_mut()
            .enumerate()
        {
            *value = after(which)
        }
        context.program_counter += FAULT_LEN;
    }
    hears(SIGILL, floats, 0, 0);
    let mut registers = core::array::from_fn(|which| [before(2 * which), before(2 * which + 1)]);
    // SAFETY: the handler lets it go on after the fault.
    unsafe { faults_with_floats(&raw mut registers) };
    say_wrong(
        b"  after that, halves that have something else ",
        registers.as_flattened(),
        after,
    );
    title(b"a handler says that there are none");
    extern "C" fn forgets(_: i32, _: &Info, context: &mut Context) {
        context.floats = core::ptr::null_mut();
        context.program_counter += FAULT_LEN;
    }
    hears(SIGILL, forgets, 0, 0);
    // SAFETY: the same.
    unsafe { faults_with_floats(&raw mut registers) };
    say_wrong(
        b"  after that, halves that aren't 0 ",
        registers.as_flattened(),
        |_| 0,
    );
    const FLOATS_AT: Change = |context, at| context.floats = at as *mut Floats;
    const NOT_ALIGNED: Change =
        |context, more| context.floats = context.floats.wrapping_byte_add(more as usize);
    const CONTROL: Change = |context, value| {
        // SAFETY: the kernel has put it there.
        unsafe { (*context.floats).sse = value as u32 }
    };
    for (words, value, change) in [
        (&b"they are nowhere"[..], NOWHERE, FLOATS_AT),
        (b"they are in the kernel", KERNELS, FLOATS_AT),
        (b"their address is one too high", 1, NOT_ALIGNED),
        (
            b"MXCSR has bits that there aren't",
            u32::MAX.into(),
            CONTROL,
        ),
    ] {
        title(words);
        a_child_with(value, change)
    }
}

#[cfg(target_arch = "aarch64")]
fn sends_itself_one(_: u64) -> u64 {
    send(SIGUSR1);
    // Another one says what the first has left.
    static STATUS: AtomicU64 = AtomicU64::new(0);
    extern "C" fn looks(_: i32, _: &Info, context: &mut Context) {
        STATUS.store(context.status, Ordering::SeqCst)
    }
    hears(SIGUSR2, looks, 0, 0);
    send(SIGUSR2);
    STATUS.load(Ordering::SeqCst)
}
/// The bits of a mode, and those that keep interrupts away.
#[cfg(target_arch = "aarch64")]
fn say_kept(status: u64) {
    say(
        b"    it goes on. Its mode and what it has blocked ",
        (status & 0x3df) as i64,
    )
}
#[cfg(target_arch = "aarch64")]
fn rights() {
    title(b"the status of a program");
    a_child_with(0, STATUS_TOO);
    title(b"a handler asks for another mode");
    // From EL0 with the other stack pointer to EL3, and then a program of 32 bits.
    for mode in (1..16).chain([0x10, 0x13, 0x1f]) {
        say(b"  mode ", mode as i64);
        a_child_with(mode, STATUS_TOO)
    }
    title(b"it keeps interrupts away");
    for bit in 6..10 {
        say(b"  bit ", bit);
        a_child_with(1 << bit, STATUS_TOO)
    }
    title(b"a handler puts the program counter between two instructions");
    a_child_with(rights as *const () as u64 + 2, PROGRAM_COUNTER);
}

fn main(start: Start) {
    block_only(NONE_AT_ALL);
    no_core_dumps();
    match start.part {
        b"" => {
            every_register();
            signals_and_its_set();
            the_stack_for_handlers();
            somewhere_else();
            title(b"a handler puts the program counter where nothing is");
            a_child_with(NOWHERE, PROGRAM_COUNTER);
            title(b"in the kernel");
            a_child_with(KERNELS, PROGRAM_COUNTER);
        }
        b"calls" => calls(),
        b"rights" => rights(),
        _ => no_such_part(),
    }
}
