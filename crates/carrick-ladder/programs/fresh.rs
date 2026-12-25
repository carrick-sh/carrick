#![no_std]
#![no_main]

//! What a program finds that another one has become. It becomes itself, four times, and before that it leaves as much behind
//! as it can: in every register, among its descriptors, and in the memory that its arguments are in. Its first argument says
//! which time it is.

use core::{arch::asm, ffi::CStr, panic::PanicInfo, ptr};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

/// The number of each call on x86-64 and on arm64: syscalls(2).
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const WRITE: u64 = number(1, 64);
const FCNTL: u64 = number(72, 25);
const EXECVE: u64 = number(59, 221);
const EXIT_GROUP: u64 = number(231, 94);

// All registers are saved before anything else can change them. `main` gets the general ones with the flags, and the others.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "pushfq",
    "push rax",
    "push rbx",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push rbp",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "cld",
    "mov rdi, rsp",
    "and rsp, -16",
    "sub rsp, 512",
    "fxsave [rsp]",
    "mov rsi, rsp",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".arch_extension fp",
    ".arch_extension simd",
    ".globl _start",
    "_start:",
    "sub sp, sp, #256",
    "stp x0, x1, [sp]",
    "stp x2, x3, [sp, #16]",
    "stp x4, x5, [sp, #32]",
    "stp x6, x7, [sp, #48]",
    "stp x8, x9, [sp, #64]",
    "stp x10, x11, [sp, #80]",
    "stp x12, x13, [sp, #96]",
    "stp x14, x15, [sp, #112]",
    "stp x16, x17, [sp, #128]",
    "stp x18, x19, [sp, #144]",
    "stp x20, x21, [sp, #160]",
    "stp x22, x23, [sp, #176]",
    "stp x24, x25, [sp, #192]",
    "stp x26, x27, [sp, #208]",
    "stp x28, x29, [sp, #224]",
    "mrs x1, nzcv",
    "stp x30, x1, [sp, #240]",
    "mov x0, sp",
    "sub sp, sp, #544",
    "stp q0, q1, [sp]",
    "stp q2, q3, [sp, #32]",
    "stp q4, q5, [sp, #64]",
    "stp q6, q7, [sp, #96]",
    "stp q8, q9, [sp, #128]",
    "stp q10, q11, [sp, #160]",
    "stp q12, q13, [sp, #192]",
    "stp q14, q15, [sp, #224]",
    "stp q16, q17, [sp, #256]",
    "stp q18, q19, [sp, #288]",
    "stp q20, q21, [sp, #320]",
    "stp q22, q23, [sp, #352]",
    "stp q24, q25, [sp, #384]",
    "stp q26, q27, [sp, #416]",
    "stp q28, q29, [sp, #448]",
    "stp q30, q31, [sp, #480]",
    "add x3, sp, #512",
    "mrs x1, fpcr",
    "mrs x2, fpsr",
    "stp x1, x2, [x3]",
    "mrs x1, tpidr_el0",
    "stp x1, xzr, [x3, #16]",
    "mov x1, sp",
    "bl {main}",
    main = sym main,
);

/// All but the stack pointer, and then the flags.
type General = [u64; number(16, 32) as usize];
/// The flags that a program can see and change: CF, PF, AF, ZF, SF, DF and OF, and N, Z, C and V.
const FLAGS: u64 = number(0xcd5, 0xf000_0000);
fn clean_general(found: &General) -> bool {
    // The flags are the highest on the stack, so the last here.
    let [others @ .., flags] = found;
    others.iter().all(|one| *one == 0) && flags & FLAGS == 0
}
/// What `fxsave` writes, or the vectors, FPCR, FPSR, TPIDR_EL0 and a zero.
type Others = [u64; number(64, 68) as usize];
#[cfg(target_arch = "x86_64")]
fn clean_others(found: &Others) -> bool {
    // The x87 control word, with its status and its tags. Then the addresses of its last instruction and operand, MXCSR
    // with its mask, eight x87 registers, and sixteen vectors.
    let [control, instruction, operand, mxcsr, registers @ ..] = found;
    let clean = registers[..16 + 32].iter().all(|one| *one == 0);
    (*control, *instruction, *operand, *mxcsr as u32) == (0x37f, 0, 0, 0x1f80) && clean
}
#[cfg(target_arch = "aarch64")]
fn clean_others(found: &Others) -> bool {
    found.iter().all(|one| *one == 0)
}

fn call(n: u64, [first, second, third]: [u64; 3]) -> i64 {
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: only one of these calls changes this program's memory, and its caller gives it a place.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") first, in("rsi") second, in("rdx") third,
            lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: none of these calls changes this program's memory.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") first => answer, in("x1") second, in("x2") third)
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code, 0, 0]);
    loop {}
}
/// The thread pointer of x86-64 and its twin: arch_prctl(2). On arm64 `_start` has read the only one.
#[cfg(target_arch = "x86_64")]
mod bases {
    use super::{call, exit};
    const ARCH_PRCTL: u64 = 158;
    const SET_GS: u64 = 0x1001;
    const SET_FS: u64 = 0x1002;
    const GET_FS: u64 = 0x1003;
    const GET_GS: u64 = 0x1004;
    pub fn are_clear() -> bool {
        [GET_FS, GET_GS].iter().all(|get| {
            let mut base = 1u64;
            let at = &raw mut base;
            if call(ARCH_PRCTL, [*get, at as u64, 0]) != 0 {
                exit(5)
            }
            // SAFETY: it's ours. The kernel has just written there.
            unsafe { at.read_volatile() == 0 }
        })
    }
    pub fn fill() {
        for (set, to) in [(SET_FS, 0x1234_5000), (SET_GS, 0x6789_a000)] {
            if call(ARCH_PRCTL, [set, to, 0]) != 0 {
                exit(6)
            }
        }
    }
}
#[cfg(target_arch = "aarch64")]
mod bases {
    pub fn are_clear() -> bool {
        true
    }
    pub fn fill() {}
}
/// It becomes this program again, from the start. All registers and flags that the call doesn't need are full of ones.
fn again(args: *const u64, env: *const u64) -> ! {
    more::fill();
    let path = c"/fresh".as_ptr();
    #[cfg(target_arch = "x86_64")]
    // SAFETY: nothing comes back from it.
    unsafe {
        asm!(
            // Rounds down, with single precision, and flushes small numbers to zero. No exception is asked for.
            "push 0x47f",
            "fldcw [rsp]",
            "push 0xbfc0",
            "ldmxcsr [rsp]",
            "fld1",
            "fld1",
            "fld1",
            "pcmpeqd xmm0, xmm0",
            "pcmpeqd xmm1, xmm1",
            "pcmpeqd xmm2, xmm2",
            "pcmpeqd xmm3, xmm3",
            "pcmpeqd xmm4, xmm4",
            "pcmpeqd xmm5, xmm5",
            "pcmpeqd xmm6, xmm6",
            "pcmpeqd xmm7, xmm7",
            "pcmpeqd xmm8, xmm8",
            "pcmpeqd xmm9, xmm9",
            "pcmpeqd xmm10, xmm10",
            "pcmpeqd xmm11, xmm11",
            "pcmpeqd xmm12, xmm12",
            "pcmpeqd xmm13, xmm13",
            "pcmpeqd xmm14, xmm14",
            "pcmpeqd xmm15, xmm15",
            "mov rbx, -1",
            "mov rbp, rbx",
            "mov r8, rbx",
            "mov r9, rbx",
            "mov r10, rbx",
            "mov r12, rbx",
            "mov r13, rbx",
            "mov r14, rbx",
            "mov r15, rbx",
            // -1 + -1 sets most flags, and `std` one more.
            "mov rcx, rbx",
            "add rcx, rcx",
            "std",
            "syscall",
            "ud2",
            in("rax") EXECVE, in("rdi") path, in("rsi") args, in("rdx") env, options(noreturn),
        )
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: nothing comes back from it.
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "mov x3, #-1",
            "movi v0.16b, #255",
            "movi v1.16b, #255",
            "movi v2.16b, #255",
            "movi v3.16b, #255",
            "movi v4.16b, #255",
            "movi v5.16b, #255",
            "movi v6.16b, #255",
            "movi v7.16b, #255",
            "movi v8.16b, #255",
            "movi v9.16b, #255",
            "movi v10.16b, #255",
            "movi v11.16b, #255",
            "movi v12.16b, #255",
            "movi v13.16b, #255",
            "movi v14.16b, #255",
            "movi v15.16b, #255",
            "movi v16.16b, #255",
            "movi v17.16b, #255",
            "movi v18.16b, #255",
            "movi v19.16b, #255",
            "movi v20.16b, #255",
            "movi v21.16b, #255",
            "movi v22.16b, #255",
            "movi v23.16b, #255",
            "movi v24.16b, #255",
            "movi v25.16b, #255",
            "movi v26.16b, #255",
            "movi v27.16b, #255",
            "movi v28.16b, #255",
            "movi v29.16b, #255",
            "movi v30.16b, #255",
            "movi v31.16b, #255",
            // Rounds down and flushes small numbers to zero, and every exception has happened.
            "mov x4, #0x1800000",
            "msr fpcr, x4",
            "mov x4, #0x1f",
            "msr fpsr, x4",
            "msr tpidr_el0, x3",
            "mov x4, x3",
            "mov x5, x3",
            "mov x6, x3",
            "mov x7, x3",
            "mov x9, x3",
            "mov x10, x3",
            "mov x11, x3",
            "mov x12, x3",
            "mov x13, x3",
            "mov x14, x3",
            "mov x15, x3",
            "mov x16, x3",
            "mov x17, x3",
            "mov x18, x3",
            "mov x19, x3",
            "mov x20, x3",
            "mov x21, x3",
            "mov x22, x3",
            "mov x23, x3",
            "mov x24, x3",
            "mov x25, x3",
            "mov x26, x3",
            "mov x27, x3",
            "mov x28, x3",
            "mov x29, x3",
            "mov x30, x3",
            // -1 + -1 sets N and C.
            "adds xzr, x3, x3",
            "svc #0",
            "brk #1",
            in("x8") EXECVE, in("x0") path, in("x1") args, in("x2") env, options(noreturn),
        )
    }
}

/// One line, all in one `write`.
struct Line {
    bytes: [u8; 256],
    len: usize,
}
impl Line {
    fn of(words: &str) -> Line {
        let line = Line {
            bytes: [0; 256],
            len: 0,
        };
        line.and(words.as_bytes())
    }
    fn and(mut self, more: &[u8]) -> Line {
        for byte in more {
            self.bytes[self.len] = *byte;
            self.len += 1;
        }
        self
    }
    fn number(self, number: i64) -> Line {
        let mut digits = [0; 20];
        let mut at = digits.len();
        let mut rest = number.unsigned_abs();
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        let sign: &[u8] = if number < 0 { b"-" } else { b"" };
        self.and(sign).and(&digits[at..])
    }
    fn say(self) {
        let line = self.and(b"\n");
        if call(WRITE, [1, line.bytes.as_ptr() as u64, line.len as u64]) != line.len as i64 {
            exit(1)
        }
    }
}
fn tell(words: &str, yes: bool) {
    let answer: &[u8] = if yes { b": yes" } else { b": no" };
    Line::of(words).and(answer).say()
}

const PAGE: usize = 4096;
/// `MAX_ARG_STRLEN`: so long may one string be, with its zero.
const STRING: usize = 128 << 10;
/// So much may all strings have, with the path and 8 bytes for each: a quarter of the stack limit.
const ALL: usize = 2 << 20;
/// The longest strings, as many as there can be.
const LONG: usize = 15;
/// Whatever is in here is on pages that nobody has touched before.
#[repr(C, align(4096))]
struct Room {
    long: [[u8; STRING]; LONG],
    rest: [u8; STRING],
    untouched: [u8; 3 * PAGE],
}
static mut ROOM: Room = Room {
    long: [[0; STRING]; LONG],
    rest: [0; STRING],
    untouched: [0; 3 * PAGE],
};
/// How long the last of the long strings is, so that all of them together have as much as they may: first come the path, `long`
/// and `END=1`, and 8 bytes for each of all 18.
const REST: usize = ALL - 7 - 5 - 6 - 18 * 8 - LONG * STRING;

/// Every string of a list, up to its null pointer.
unsafe fn strings(mut at: *const *const i8) -> impl Iterator<Item = &'static CStr> {
    core::iter::from_fn(move || {
        // SAFETY: that's how a program's first stack is.
        unsafe {
            let one = *at;
            at = at.add(1);
            (!one.is_null()).then(|| CStr::from_ptr(one.cast()))
        }
    })
}
/// `AT_EXECFN` from what lies behind the environment: getauxval(3).
unsafe fn path_of(mut at: *const [u64; 2]) -> &'static CStr {
    const AT_EXECFN: u64 = 31;
    loop {
        // SAFETY: that's how a program's first stack is.
        let [kind, value] = unsafe { *at };
        match kind {
            // SAFETY: the same.
            AT_EXECFN => {
                return unsafe { CStr::from_ptr(ptr::with_exposed_provenance(value as usize)) };
            }
            0 => exit(2),
            // SAFETY: it isn't the last one.
            _ => at = unsafe { at.add(1) },
        }
    }
}

extern "C" fn main(general: &General, others: &Others) -> ! {
    // The first stack begins where the stack pointer was, and that is behind the saved registers.
    let stack = (&raw const *general).wrapping_add(1).cast::<u64>();
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then the environment.
    let (count, args, env, path) = unsafe {
        let count = *stack as usize;
        let args = stack.add(1).cast::<*const i8>();
        let env = args.add(count + 1);
        let behind = env.add(strings(env).count() + 1);
        (count, args, env, path_of(behind.cast()))
    };
    // SAFETY: the same.
    let (args, env) = unsafe { (|| strings(args), || strings(env)) };
    let Some(first) = args().next() else { exit(3) };

    Line::of("arguments: ").number(count as i64).say();
    let shown = |words: &str, one: &CStr| {
        let bytes = one.to_bytes();
        let shown = &bytes[..bytes.len().min(16)];
        let line = Line::of(words).and(shown).and(b"], ");
        line.number(bytes.len() as i64).and(b" bytes").say()
    };
    args().for_each(|one| shown("argument [", one));
    env().for_each(|one| shown("environment [", one));
    shown("path [", path);
    let mut next = first.as_ptr();
    let close = args().chain(env()).chain([path]).all(|one| {
        let follows = one.as_ptr() == next;
        next = next.wrapping_add(one.to_bytes_with_nul().len());
        follows
    });
    tell("they lie side by side in this order", close);
    // SAFETY: 8 bytes that are on the page of the path's zero, or the first thing that this tells is wrong.
    let zeros = unsafe { next.cast::<[u8; 8]>().read() } == [0; 8];
    let end = next as usize + 8;
    tell(
        "behind them are 8 zeros and a page's end",
        zeros && end % PAGE == 0,
    );
    tell(
        "the stack pointer is a multiple of 16",
        stack as usize % 16 == 0,
    );
    tell("all general registers are 0", clean_general(general));
    let others = clean_others(others) && more::are_clear();
    tell("everything else is as at a start", others);
    const F_DUPFD: u64 = 0;
    const F_GETFD: u64 = 1;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    for descriptor in [2, 5, 6] {
        let flags = call(FCNTL, [descriptor, F_GETFD, 0]);
        Line::of("descriptor ")
            .number(descriptor as i64)
            .and(b": ")
            .number(flags)
            .say()
    }

    #[expect(static_mut_refs, reason = "one thread, and this is the only borrow")]
    // SAFETY: as it says.
    let Room {
        long,
        rest,
        untouched,
    } = unsafe { &mut ROOM };
    let text = |text: &CStr| text.as_ptr() as u64;
    match first.to_bytes() {
        // The first of all.
        b"/fresh" => {
            call(FCNTL, [1, F_DUPFD_CLOEXEC, 5]);
            call(FCNTL, [1, F_DUPFD, 6]);
            let args = [
                text(c"strings"),
                text(c""),
                text(c"two words"),
                text(c"strings"),
                0,
            ];
            let env = [
                text(c"A=1"),
                text(c""),
                text(c"no equals sign"),
                text(c"A=1"),
                0,
            ];
            again(args.as_ptr(), env.as_ptr())
        }
        // With no list at all.
        b"strings" => again(ptr::null(), ptr::null()),
        // The one before has got no argument, and this one has an empty one.
        b"" => {
            let args = [text(c"untouched"), untouched[PAGE..].as_ptr() as u64, 0];
            again(args.as_ptr(), args[2..].as_ptr())
        }
        b"untouched" => {
            let mut args = [0; LONG + 3];
            args[0] = text(c"long");
            for (n, one) in long.iter_mut().enumerate() {
                let (zero, text) = one.split_last_mut().unwrap_or_else(|| exit(4));
                text.fill(b'a' + n as u8);
                *zero = 0;
                args[n + 1] = one.as_ptr() as u64
            }
            let rest = &mut rest[..REST];
            rest[..REST - 1].fill(b'z');
            args[LONG + 1] = rest.as_ptr() as u64;
            let env = [text(c"END=1"), 0];
            again(args.as_ptr(), env.as_ptr())
        }
        _ => {
            let whole = args().skip(1).all(|one| {
                let bytes = one.to_bytes();
                bytes.iter().all(|byte| *byte == bytes[0])
            });
            tell("each long one is whole", whole);
            exit(0)
        }
    }
}

/// What neither `fxsave` nor `bases` knows of. On arm64 `_start` has saved everything.
///
/// There are the selectors DS and ES. And if the CPU has AVX, each vector has an upper half. The compiler uses no AVX here, so
/// those halves stay as they are until somebody asks.
#[cfg(target_arch = "x86_64")]
mod more {
    use super::bases;
    use core::arch::{asm, x86_64::__cpuid};
    /// The CPU has them, and the kernel keeps them for us: `XGETBV` and register 0.
    fn has_upper_halves() -> bool {
        const OSXSAVE_AND_AVX: u32 = 3 << 27;
        const SSE_AND_AVX: u32 = 3 << 1;
        if __cpuid(1).ecx & OSXSAVE_AND_AVX != OSXSAVE_AND_AVX {
            return false;
        }
        let kept: u32;
        // SAFETY: OSXSAVE says that a program may ask.
        unsafe { asm!("xgetbv", in("ecx") 0, out("eax") kept, out("edx") _) }
        kept & SSE_AND_AVX == SSE_AND_AVX
    }
    pub fn are_clear() -> bool {
        let mut upper = [[0u64; 2]; 16];
        if has_upper_halves() {
            // SAFETY: the CPU has them, and there is room for 16.
            unsafe {
                asm!(
                    "vextractf128 [{0}], ymm0, 1",
                    "vextractf128 [{0} + 16], ymm1, 1",
                    "vextractf128 [{0} + 32], ymm2, 1",
                    "vextractf128 [{0} + 48], ymm3, 1",
                    "vextractf128 [{0} + 64], ymm4, 1",
                    "vextractf128 [{0} + 80], ymm5, 1",
                    "vextractf128 [{0} + 96], ymm6, 1",
                    "vextractf128 [{0} + 112], ymm7, 1",
                    "vextractf128 [{0} + 128], ymm8, 1",
                    "vextractf128 [{0} + 144], ymm9, 1",
                    "vextractf128 [{0} + 160], ymm10, 1",
                    "vextractf128 [{0} + 176], ymm11, 1",
                    "vextractf128 [{0} + 192], ymm12, 1",
                    "vextractf128 [{0} + 208], ymm13, 1",
                    "vextractf128 [{0} + 224], ymm14, 1",
                    "vextractf128 [{0} + 240], ymm15, 1",
                    in(reg) &raw mut upper,
                )
            }
        }
        let (ds, es): (u16, u16);
        // SAFETY: it only reads them.
        unsafe { asm!("mov {:x}, ds", "mov {:x}, es", out(reg) ds, out(reg) es) }
        let upper = upper.iter().flatten().all(|one| *one == 0);
        upper && (ds, es) == (0, 0) && bases::are_clear()
    }
    pub fn fill() {
        bases::fill();
        // SAFETY: the stack's selector is good for data too, and no address here depends on DS or ES.
        unsafe { asm!("mov {0:x}, ss", "mov ds, {0:x}", "mov es, {0:x}", out(reg) _) }
        if has_upper_halves() {
            // SAFETY: the CPU has them. All bits of each vector are 1 then, and nobody needs the old ones.
            unsafe {
                asm!(
                    "vcmpps ymm0, ymm0, ymm0, 15",
                    "vcmpps ymm1, ymm0, ymm0, 15",
                    "vcmpps ymm2, ymm0, ymm0, 15",
                    "vcmpps ymm3, ymm0, ymm0, 15",
                    "vcmpps ymm4, ymm0, ymm0, 15",
                    "vcmpps ymm5, ymm0, ymm0, 15",
                    "vcmpps ymm6, ymm0, ymm0, 15",
                    "vcmpps ymm7, ymm0, ymm0, 15",
                    "vcmpps ymm8, ymm0, ymm0, 15",
                    "vcmpps ymm9, ymm0, ymm0, 15",
                    "vcmpps ymm10, ymm0, ymm0, 15",
                    "vcmpps ymm11, ymm0, ymm0, 15",
                    "vcmpps ymm12, ymm0, ymm0, 15",
                    "vcmpps ymm13, ymm0, ymm0, 15",
                    "vcmpps ymm14, ymm0, ymm0, 15",
                    "vcmpps ymm15, ymm0, ymm0, 15",
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                )
            }
        }
    }
}
#[cfg(target_arch = "aarch64")]
use bases as more;
