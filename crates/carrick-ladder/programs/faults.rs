#![no_std]
#![no_main]

//! sigaction(2) has a list of what a handler hears about a fault: `si_code` and `si_addr`. It doesn't say which mistake gives which of
//! them, nor what is in the context for a fault. Real Linux has answered that. What an x86-64 numbers its faults by, and an arm64
//! its syndromes, is in the CPUs' manuals.
//!
//! - `faults` asks about memory that a program may not touch.
//! - `faults instructions` asks about instructions that can't be carried out. Each CPU has its own.
//! - `faults order` asks who hears of a fault, and when: a signal that is blocked or ignored, another one that comes too, and
//!   handlers that mend the mistake.
//! - `faults at-once` asks which handler comes first when a signal and a fault-like signal arrive together (needs `rt_tgsigqueueinfo`).
//!
//! It never says where something is, but only what is there.

use core::arch::asm;
use core::ffi::CStr;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGILL: u64 = 4;
const SIGTRAP: u64 = 5;
const SIGBUS: u64 = 7;
const SIGFPE: u64 = 8;
/// Whatever comes from a fault.
const EACH: [u64; 5] = [SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP];

const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

const NONE: u64 = 0;
const READS: u64 = 1;
const BOTH: u64 = 3;

/// `ucontext_t`, as far as it is asked about here. The names are those in `context`.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct Context {
    before: [u64; 5],
    general: [u64; 15],
    stack_pointer: u64,
    program_counter: u64,
    status: u64,
    segments: [u16; 4],
    /// REG_ERR, REG_TRAPNO, REG_OLDMASK and REG_CR2.
    error: u64,
    trap: u64,
    old_mask: u64,
    address: u64,
    floats: u64,
    reserved: [u64; 8],
    mask: u64,
}
#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct Context {
    before: [u64; 5],
    mask: u64,
    reserved: [u64; 16],
    address: u64,
    general: [u64; 31],
    stack_pointer: u64,
    program_counter: u64,
    status: u64,
    records: Records,
}
/// What follows the registers: records one after the other, each with its name and its length, and an empty one at the end.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
struct Records([u64; 512]);
#[cfg(target_arch = "aarch64")]
impl Records {
    /// ESR_ELx, if there is a record of it: `struct esr_context`.
    fn syndrome(&self) -> Option<u64> {
        const ITS_NAME: u64 = 0x4553_5201;
        let mut at = 0;
        loop {
            let [name, len] = [self.0[at] & 0xffff_ffff, self.0[at] >> 32];
            match (name, len) {
                (ITS_NAME, _) => return Some(self.0[at + 1]),
                (0, _) | (_, 0) => return None,
                _ => at += len as usize / 8,
            }
        }
    }
}
const _: () = {
    use core::mem::offset_of;
    let all = [offset_of!(Context, mask), offset_of!(Context, address)];
    if cfg!(target_arch = "x86_64") {
        assert!(all[0] == 296 && all[1] == 216)
    } else {
        assert!(all[0] == 40 && all[1] == 176)
    }
};

/// The address that is touched, and the instruction that does it.
static TOUCHED: AtomicU64 = AtomicU64::new(0);
static INSTRUCTION: AtomicU64 = AtomicU64::new(0);

/// An instruction that makes a fault, with others before it. It gets one number, in `rdi` or `x0`. Where it is goes to
/// [`INSTRUCTION`]. If a handler mends the mistake, the program goes on behind it.
macro_rules! fault {
    ($with:expr, [$($before:literal),*], $fault:literal) => {{
        let with: u64 = $with;
        // SAFETY: it changes only registers that a call may change, or a handler ends the process.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!(
                "lea rax, [rip + 2f]",
                "mov [rsi], rax",
                $($before,)*
                "2:",
                $fault,
                in("rdi") with,
                in("rsi") INSTRUCTION.as_ptr(),
                clobber_abi("C"),
            );
            #[cfg(target_arch = "aarch64")]
            asm!(
                "adr x9, 2f",
                "str x9, [x1]",
                $($before,)*
                "2:",
                $fault,
                in("x0") with,
                in("x1") INSTRUCTION.as_ptr(),
                clobber_abi("C"),
            );
        }
    }};
}
fn reads(at: u64) {
    TOUCHED.store(at, SeqCst);
    #[cfg(target_arch = "x86_64")]
    fault!(at, [], "mov al, [rdi]");
    #[cfg(target_arch = "aarch64")]
    fault!(at, [], "ldrb w9, [x0]");
}
fn reads_eight(at: u64) {
    TOUCHED.store(at, SeqCst);
    #[cfg(target_arch = "x86_64")]
    fault!(at, [], "mov rax, [rdi]");
    #[cfg(target_arch = "aarch64")]
    fault!(at, [], "ldr x9, [x0]");
}
/// It writes a 0.
fn writes(at: u64) {
    TOUCHED.store(at, SeqCst);
    #[cfg(target_arch = "x86_64")]
    fault!(at, [], "mov byte ptr [rdi], 0");
    #[cfg(target_arch = "aarch64")]
    fault!(at, [], "strb wzr, [x0]");
}
/// It goes on there.
fn goes_to(at: u64) {
    TOUCHED.store(at, SeqCst);
    #[cfg(target_arch = "x86_64")]
    fault!(at, [], "call rdi");
    #[cfg(target_arch = "aarch64")]
    fault!(at, [], "blr x0");
}
fn no_such_instruction() {
    #[cfg(target_arch = "x86_64")]
    fault!(0, [], "ud2");
    #[cfg(target_arch = "aarch64")]
    fault!(0, [], "udf #0");
}
fn a_breakpoint() {
    #[cfg(target_arch = "x86_64")]
    fault!(0, [], "int3");
    #[cfg(target_arch = "aarch64")]
    fault!(0, [], "brk #0");
}

type Handler = extern "C" fn(i32, &Info, &mut Context);
fn hears(signal: u64, handler: Handler, flags: u64, mask: u64) {
    Action {
        handler: handler as *const () as u64,
        mask,
        ..Action::heard(flags)
    }
    .set(signal)
}
/// Where the kernel has the sender of another signal, a fault has its address.
fn address(info: &Info) -> u64 {
    u64::from(info.pid as u32) | u64::from(info.uid) << 32
}

/// Says what is at this address, and never which one it is.
fn say_what(words: &[u8], at: u64) {
    const PAGES: u64 = !(PAGE as u64 - 1);
    const WITHOUT_ITS_TOP: u64 = !0 >> 8;
    let [touched, instruction] = [&TOUCHED, &INSTRUCTION].map(|one| one.load(SeqCst));
    let what: &[u8] = if at == 0 {
        b"0"
    } else if at == touched {
        b"what it has touched"
    } else if at == instruction {
        b"the instruction"
    } else if instruction < at && at <= instruction + 4 {
        b"behind the instruction"
    } else if at == touched & WITHOUT_ITS_TOP {
        b"what it has touched, without the top byte"
    } else if at == (touched & PAGES) + PAGE as u64 {
        b"the page behind what it has touched"
    } else {
        b"something else"
    };
    let mut line = [0u8; 100];
    let (first, rest) = line.split_at_mut(words.len());
    first.copy_from_slice(words);
    rest[..what.len()].copy_from_slice(what);
    title(&line[..words.len() + what.len()])
}
/// The CPU's own words for the fault.
#[cfg(target_arch = "x86_64")]
fn say_cpus(context: &Context) {
    say(b"      trap ", context.trap as i64);
    say(b"      error code ", context.error as i64);
    say_what(b"      CR2 in the context: ", context.address);
}
#[cfg(target_arch = "aarch64")]
fn say_cpus(context: &Context) {
    say_what(
        b"      the fault's address in the context: ",
        context.address,
    );
    let Some(syndrome) = context.records.syndrome() else {
        return title(b"      no syndrome");
    };
    let class = syndrome >> 26 & 0x3f;
    say(b"      a syndrome. Its class ", class as i64);
    // Memory that the program reads, writes or runs. The two lowest bits say how deep the CPU was in its tables.
    if matches!(class, 0x20 | 0x24) {
        say(b"        why ", (syndrome >> 2 & 0xf) as i64);
        say(b"        a write ", (syndrome >> 6 & 1) as i64);
    } else {
        say(b"        the rest ", (syndrome & 0x1ff_ffff) as i64)
    }
}
extern "C" fn tells(signal: i32, info: &Info, context: &mut Context) {
    // The flag for alignment stays set in a handler, and this program's own code doesn't care for it.
    #[cfg(target_arch = "x86_64")]
    // SAFETY: no code expects that flag.
    unsafe {
        asm!("pushfq", "btr qword ptr [rsp], 18", "popfq")
    };
    say(b"    signal ", signal.into());
    say(b"      code ", info.code.into());
    say(b"      errno ", info.error.into());
    say_what(b"      si_addr: ", address(info));
    let nothing = info.value == 0 && info.rest == [0; 12];
    say(b"      the rest is 0 ", nothing.into());
    say_what(b"      the program counter: ", context.program_counter);
    say_cpus(context);
    exit(3)
}
/// A child does this. Its handler tells what it hears.
#[track_caller]
fn a_child(words: &[u8], does: impl FnOnce()) {
    title(words);
    let child = fork();
    if child == 0 {
        for signal in EACH {
            hears(signal, tells, 0, EVERY_ONE)
        }
        does();
        title(b"    it goes on");
        exit(0)
    }
    let status = end_of(child);
    if status != 0 && status != 3 << 8 {
        say(b"    no handler hears of it. It ends with ", status.into())
    }
}

#[track_caller]
fn pages(count: u64, may: u64) -> u64 {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let len = count * PAGE as u64;
    must(call(MMAP, [0, len, may, PRIVATE_ANONYMOUS, u64::MAX, 0]))
}
#[track_caller]
fn change(at: u64, may: u64) {
    must(call(MPROTECT, [at, PAGE as u64, may]));
}
/// A page that somebody has written to, and that may be used only so from now on.
#[track_caller]
fn a_used_page(may: u64) -> u64 {
    let at = pages(1, BOTH);
    // SAFETY: the page is this program's own.
    unsafe { (at as *mut u8).write_volatile(1) };
    change(at, may);
    at
}
/// The page behind the end of this file, which is the program itself.
#[track_caller]
fn behind_a_file(path: &CStr) -> u64 {
    const LSEEK: u64 = number(8, 62);
    const PRIVATE: u64 = 2;
    let page = PAGE as u64;
    let file = must(call(OPENAT, [0, path.as_ptr() as u64, 0]));
    let size = must(call(LSEEK, [file, 0, 2]));
    let from = size.next_multiple_of(page) - page;
    let at = must(call(MMAP, [0, 2 * page, BOTH, PRIVATE, file, from]));
    must(call(CLOSE, [file]));
    at + page
}
/// Each way to touch a place.
const WAYS: [(&[u8], fn(u64)); 3] = [
    (b"  it reads", reads),
    (b"  it writes", writes),
    (b"  it goes on there", goes_to),
];
/// Not the first byte of a page, so that one can see whether the lowest bits come along.
const INSIDE: u64 = 0x128;
fn memory(path: &CStr) {
    let each = |words: &[u8], at: u64, ways: &[(&[u8], fn(u64))]| {
        title(words);
        for (words, touches) in ways {
            a_child(words, || touches(at));
        }
    };
    each(b"nothing is there", NOWHERE, &WAYS);
    each(b"the kernel's half", KERNELS + INSIDE, &WAYS);
    each(
        b"a page that may not be used, and nobody ever has",
        pages(1, NONE) + INSIDE,
        &WAYS,
    );
    each(
        b"a page that may not be used, and somebody has written to it before",
        a_used_page(NONE) + INSIDE,
        &WAYS,
    );
    // It could be read, so nobody does.
    each(
        b"a page that may only be read, and nobody ever has",
        pages(1, READS) + INSIDE,
        &WAYS[1..],
    );
    each(
        b"a page that may only be read, and somebody has written to it before",
        a_used_page(READS) + INSIDE,
        &WAYS[1..],
    );
    each(
        b"a page behind the end of a file",
        behind_a_file(path) + INSIDE,
        &WAYS[..2],
    );
    title(b"eight bytes, and the last one of them is in the next page");
    let two = pages(2, BOTH);
    let next = two + PAGE as u64;
    change(next, NONE);
    a_child(b"  it reads them", || reads_eight(next - 7));
}

/// A program's addresses end before this one, and the kernel's begin behind it. An x86-64 with five levels of tables has 57 bits for an
/// address, so bit 52 would be in a program's half there. An arm64 ignores the top byte, so it can't be bit 62 there.
const NEITHER: u64 = 1 << if cfg!(target_arch = "x86_64") { 62 } else { 52 } | INSIDE;
#[cfg(target_arch = "x86_64")]
fn instructions() {
    title(b"an address in neither half");
    a_child(b"  it reads", || reads(NEITHER));
    a_child(b"  it writes", || writes(NEITHER));
    a_child(b"  it reads by its frame pointer", || {
        TOUCHED.store(NEITHER, SeqCst);
        fault!(NEITHER, ["push rbp", "mov rbp, rdi"], "mov rbp, [rbp]")
    });
    title(b"instructions that are not for programs");
    a_child(b"  HLT", || fault!(0, [], "hlt"));
    a_child(b"  CLI", || fault!(0, [], "cli"));
    a_child(b"  a gate that isn't there: INT 0x81", || {
        fault!(0, [], "int 0x81")
    });
    a_child(b"  a gate that is the CPU's: INT 13", || {
        fault!(0, [], "int 13")
    });
    a_child(b"  a segment that isn't there", || {
        fault!(0, ["mov eax, 0x1230"], "mov gs, eax")
    });
    title(b"alignment");
    a_child(b"  MOVAPS at an odd address", || {
        let at = pages(1, BOTH) + 1;
        TOUCHED.store(at, SeqCst);
        fault!(at, [], "movaps xmm0, [rdi]")
    });
    a_child(b"  the program has set the flag for alignment", || {
        let at = pages(1, BOTH) + 1;
        TOUCHED.store(at, SeqCst);
        fault!(
            at,
            ["pushfq", "bts qword ptr [rsp], 18", "popfq"],
            "mov eax, [rdi]"
        )
    });
    title(b"whole numbers");
    a_child(b"  a division by 0", || fault!(0, [], "div edi"));
    a_child(b"  a quotient that is too large", || {
        fault!(u64::MAX, ["mov eax, 0x80000000", "mov edx, -1"], "idiv edi")
    });
    title(b"vectors, and no mistake is masked");
    // MXCSR with no mistake noted, and none masked.
    let mut all = 0u32;
    let all = &raw mut all as u64;
    // 1.0 is 0x3f800000, and the next ones are the largest power of two, the smallest that is whole, and 3.0.
    a_child(b"  a division by 0", || {
        fault!(
            all,
            [
                "ldmxcsr [rdi]",
                "mov eax, 0x3f800000",
                "movd xmm0, eax",
                "xorps xmm1, xmm1"
            ],
            "divss xmm0, xmm1"
        )
    });
    a_child(b"  0 by 0", || {
        fault!(
            all,
            ["ldmxcsr [rdi]", "xorps xmm0, xmm0", "xorps xmm1, xmm1"],
            "divss xmm0, xmm1"
        )
    });
    a_child(b"  a result that is too large", || {
        fault!(
            all,
            ["ldmxcsr [rdi]", "mov eax, 0x7f000000", "movd xmm0, eax"],
            "mulss xmm0, xmm0"
        )
    });
    a_child(b"  a result that is too small", || {
        fault!(
            all,
            ["ldmxcsr [rdi]", "mov eax, 0x00800000", "movd xmm0, eax"],
            "mulss xmm0, xmm0"
        )
    });
    a_child(b"  a result that isn't exact", || {
        fault!(
            all,
            [
                "ldmxcsr [rdi]",
                "mov eax, 0x3f800000",
                "movd xmm0, eax",
                "mov eax, 0x40400000",
                "movd xmm1, eax"
            ],
            "divss xmm0, xmm1"
        )
    });
    title(b"the x87, and no mistake is masked. The next instruction for it makes the fault");
    let mut control = 0x0340u16;
    let control = &raw mut control as u64;
    a_child(b"  a division by 0", || {
        fault!(
            control,
            ["fninit", "fldcw [rdi]", "fld1", "fldz", "fdivp"],
            "fwait"
        )
    });
    a_child(b"  0 by 0", || {
        fault!(
            control,
            ["fninit", "fldcw [rdi]", "fldz", "fldz", "fdivp"],
            "fwait"
        )
    });
    title(b"others");
    a_child(b"  an instruction that doesn't exist", no_such_instruction);
    a_child(b"  a breakpoint", a_breakpoint);
    title(b"a handler has mended a page, and then comes another fault");
    a_child(b"  an instruction that doesn't exist", || {
        hears(SIGSEGV, mends, 0, EVERY_ONE);
        reads(a_used_page(NONE) + INSIDE);
        no_such_instruction()
    });
}
#[cfg(target_arch = "aarch64")]
fn instructions() {
    title(b"an address in neither half");
    a_child(b"  it reads", || reads(NEITHER));
    a_child(b"  it writes", || writes(NEITHER));
    title(b"the top byte of an address");
    let tag = 0x55 << 56;
    a_child(b"  memory that is there", || reads(pages(1, BOTH) | tag));
    a_child(b"  nothing is there", || reads(NOWHERE | tag));
    title(b"instructions that are not for programs");
    a_child(b"  it asks for SCTLR_EL1", || {
        fault!(0, [], "mrs x9, sctlr_el1")
    });
    a_child(b"  HLT", || fault!(0, [], "hlt #0"));
    title(b"alignment");
    a_child(b"  LDXR, over a border of sixteen bytes", || {
        let at = pages(1, BOTH) + 12;
        TOUCHED.store(at, SeqCst);
        fault!(at, [], "ldxr x9, [x0]")
    });
    a_child(b"  STLR, over a border of sixteen bytes", || {
        let at = pages(1, BOTH) + 12;
        TOUCHED.store(at, SeqCst);
        fault!(at, [], "stlr xzr, [x0]")
    });
    a_child(b"  a stack pointer that isn't a multiple of 16", || {
        // Its handler runs below that, so there has to be room.
        let at = pages(16, BOTH) + 15 * PAGE as u64 + 8;
        TOUCHED.store(at, SeqCst);
        fault!(at, ["mov sp, x0"], "ldr x9, [sp]")
    });
    a_child(b"  an instruction at an odd address", || {
        goes_to(a_breakpoint as *const () as u64 + 2)
    });
    title(b"whole numbers");
    a_child(b"  a division by 0", || {
        fault!(0, ["mov x9, #1"], "udiv x9, x9, x0")
    });
    title(b"others");
    a_child(b"  an instruction that doesn't exist", no_such_instruction);
    a_child(b"  BRK 0", a_breakpoint);
    a_child(b"  BRK 1000", || fault!(0, [], "brk #1000"));
    title(b"a handler has mended a page, and then comes another fault");
    a_child(b"  an instruction that doesn't exist", || {
        hears(SIGSEGV, mends, 0, EVERY_ONE);
        reads(a_used_page(NONE) + INSIDE);
        no_such_instruction()
    });
}

/// How often [`mends`] and its like have run.
static RUNS: AtomicU64 = AtomicU64::new(0);
fn runs() -> u64 {
    RUNS.fetch_add(1, SeqCst) + 1
}
#[track_caller]
fn mend() {
    change(TOUCHED.load(SeqCst) & !(PAGE as u64 - 1), BOTH)
}
/// The page may be used from now on.
extern "C" fn mends(_: i32, _: &Info, _: &mut Context) {
    runs();
    mend();
}
/// It changes nothing. A second time it gives up.
extern "C" fn mends_nothing(_: i32, _: &Info, _: &mut Context) {
    let run = runs();
    say(b"    the handler runs ", run as i64);
    if run == 2 {
        exit(3)
    }
}
/// It makes the same mistake again.
extern "C" fn makes_another(signal: i32, info: &Info, context: &mut Context) {
    mends_nothing(signal, info, context);
    reads(NOWHERE)
}
/// SIGUSR1 isn't blocked any more when the program goes on.
extern "C" fn lets_the_other_come(_: i32, _: &Info, context: &mut Context) {
    title(b"    the fault's handler runs");
    say_set(b"      waiting are ", waiting());
    context.mask &= !only(SIGUSR1);
}
extern "C" fn mends_as_the_other(_: i32, _: &Info, context: &mut Context) {
    title(b"    SIGUSR1's handler runs, and mends the page");
    say_what(b"      the program counter: ", context.program_counter);
    mend();
}
/// Says who runs, and where the program was.
extern "C" fn says_who(signal: i32, _: &Info, context: &mut Context) {
    say(b"    a handler begins. Its signal is ", signal.into());
    // A handler that is just about to run has the other one's first instruction there.
    let first = says_who as *const () as u64;
    let another = context.program_counter == first;
    say(b"      it interrupts another handler ", another.into());
}

/// A child does this, and its parent says how it has ended.
#[track_caller]
fn ends(words: &[u8], does: impl FnOnce()) {
    title(words);
    let child = fork();
    if child == 0 {
        does();
        title(b"    it goes on");
        exit(0)
    }
    say(b"    it ends with ", (end_of(child) & !128).into())
}
const MISTAKES: [(&[u8], u64, fn()); 3] = [
    (b"  nothing is there", SIGSEGV, || reads(NOWHERE)),
    (b"  no such instruction", SIGILL, no_such_instruction),
    (b"  a breakpoint", SIGTRAP, a_breakpoint),
];
fn order() {
    title(b"the signal has a handler, and is blocked");
    for (words, signal, makes) in MISTAKES {
        ends(words, || {
            hears(signal, mends_nothing, 0, EVERY_ONE);
            block_only(only(signal));
            makes()
        })
    }
    title(b"the signal is ignored");
    for (words, signal, makes) in MISTAKES {
        ends(words, || {
            Action::plain(IGNORE).set(signal);
            makes()
        })
    }
    title(b"the thread that makes the mistake blocks the signal, and another thread doesn't");
    ends(b"  nothing is there", || {
        extern "C" fn makes(_: u64) {
            block_only(only(SIGSEGV));
            reads(NOWHERE)
        }
        hears(SIGSEGV, mends_nothing, 0, EVERY_ONE);
        Thread::new(makes, 0).join()
    });
    title(b"nothing is there, and the handler changes nothing");
    ends(b"  it comes back", || {
        hears(SIGSEGV, mends_nothing, 0, EVERY_ONE);
        reads(NOWHERE)
    });
    ends(b"  it comes back, with SA_RESETHAND", || {
        hears(SIGSEGV, mends_nothing, SA_RESETHAND, EVERY_ONE);
        reads(NOWHERE)
    });
    ends(b"  it makes the same mistake", || {
        hears(SIGSEGV, makes_another, 0, NONE_AT_ALL);
        reads(NOWHERE)
    });
    ends(b"  it makes the same mistake, with SA_NODEFER", || {
        hears(SIGSEGV, makes_another, SA_NODEFER, NONE_AT_ALL);
        reads(NOWHERE)
    });
    title(b"the handler mends the page");
    for (words, touches) in [WAYS[0], WAYS[1]] {
        ends(words, || {
            hears(SIGSEGV, mends, 0, EVERY_ONE);
            let at = a_used_page(NONE);
            touches(at);
            say(b"    handlers have run ", RUNS.load(SeqCst) as i64);
            // SAFETY: the handler has made it one that everybody may use.
            let is = unsafe { (at as *const u8).read_volatile() };
            say(b"    there is ", is.into());
        })
    }
    ends(
        b"SIGUSR1 waits, because it's blocked. Then comes a fault",
        || {
            hears(SIGSEGV, lets_the_other_come, 0, EVERY_ONE);
            hears(SIGUSR1, mends_as_the_other, 0, EVERY_ONE);
            block_only(only(SIGUSR1));
            send(SIGUSR1);
            reads(a_used_page(NONE))
        },
    );
}
/// No program can make a signal come in the same moment as a fault. But it can send itself one that looks like a fault's, with
/// this code, and both wait until it lets them come: rt_sigqueueinfo(2).
fn both_at_once() {
    /// SI_USER, and SEGV_MAPERR.
    const CODES: [(&[u8], i32); 2] = [
        (b"  SIGSEGV has the code of a sent one", 0),
        (b"  SIGSEGV has the code of a fault", 1),
    ];
    const MASKS: [(&[u8], u64); 2] = [
        (b"    a handler can be interrupted", NONE_AT_ALL),
        (b"    a handler can't be interrupted", EVERY_ONE),
    ];
    title(b"SIGUSR1 and SIGSEGV come at once. The program has sent both to itself");
    for (words, code) in CODES {
        title(words);
        for (words, mask) in MASKS {
            ends(words, || {
                for signal in [SIGUSR1, SIGSEGV] {
                    hears(signal, says_who, 0, mask)
                }
                block_only(EVERY_ONE);
                send_with(SIGUSR1, 0);
                send_with(SIGSEGV, code);
                block_only(NONE_AT_ALL);
            })
        }
    }
}
/// This thread sends itself a signal with this code.
#[track_caller]
fn send_with(signal: u64, code: i32) {
    const RT_TGSIGQUEUEINFO: u64 = number(297, 240);
    let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
    let info = Info {
        signal: signal as i32,
        code,
        ..Info::EMPTY
    };
    let at = &raw const info as u64;
    must(call(RT_TGSIGQUEUEINFO, [process, thread, signal, at]));
}

fn main(start: Start) {
    no_core_dumps();
    block_only(NONE_AT_ALL);
    match start.part {
        b"" => memory(start.path),
        b"instructions" => instructions(),
        b"order" => order(),
        b"at-once" => both_at_once(),
        _ => no_such_part(),
    }
}
