#![no_std]
#![no_main]

//! Does what its arguments ask for, one after the other, and then ends with 0. So a test can make any call and
//! any mistake, on real Linux and on carrick. Numbers are hexadecimal.
//!
//! | Argument | What it does |
//! |---|---|
//! | `call:N,A,B,C,D,E,F` | makes call number N, and writes the answer to standard error, as a decimal number and a newline |
//! | `put:X,A`, `get:X` | puts the 8 bytes of A at X, or writes the 8 that are there as if a call had answered them |
//! | `svc1:N,A,B,C` | the same with `svc #1`, on arm64 |
//! | `int80:N` | makes a 32-bit call, on x86-64 |
//! | `children:N,M,W` | forks twice, and the two end at once, with N and M. Waits for the first, or if W isn't 0 for the second. Then for the other one. Says what each status was, or what else the wait has answered |
//! | `child:N` | forks. The child does what the next N arguments ask for, and ends with 0. The parent waits for it, says what its status was, and goes on behind them |
//! | `args`, `env` | writes each argument or each string of the environment, and a newline |
//! | `random` | writes the 16 bytes that `AT_RANDOM` points to |
//! | `vector` | writes each entry of the auxiliary vector as if two calls had answered its key and its value, and then 0 |
//! | `named:K` | writes the string that the entry with key K points to, and a newline |
//! | `features` | writes EDX of CPUID's function 1 as if a call had answered it, on x86-64 |
//! | `id:N` | reads the ID register with number N, below c100, and writes it as if a call had answered it, on arm64 |
//! | `id-nowhere:N` | the same into register 31, which is none, and writes 0 if that didn't end up in x0 |
//! | `id-write:N` | writes 0 to it |
//! | `uses:N` | does something with feature N, in the order of `use_feature`, and writes what came of it, on arm64 |
//! | `read:X`, `write:X`, `jump:X` | does that with address X |
//! | `fs:X`, `gs:X` | writes the 8 bytes at X behind where that segment begins, on x86-64 |
//! | `stack:X` | makes X its stack pointer, and pushes something |
//! | `undefined`, `breakpoint`, `privileged`, and on x86-64 `divide`, `float`, `step`, `gate` | that fault |
//!
//! `BUFFER` is the end of the program: right behind it there is a hole.

use core::{arch::asm, ffi::CStr, panic::PanicInfo, slice};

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

// Three instructions for each ID register: read it, write to it, and read it into nothing. The assembler wants their numbers
// at build time. The first two use x0.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".balign 4",
    "ids:",
    ".set n, 0",
    ".rept 0x100",
    ".inst 0xd5380000 | n << 5",
    "ret",
    ".inst 0xd5180000 | n << 5",
    "ret",
    ".inst 0xd538001f | n << 5",
    "ret",
    // The first 128 have 0 for the second of their five numbers, and the others 1.
    ".if n == 0x7f",
    ".set n, 0x7ff",
    ".endif",
    ".set n, n + 1",
    ".endr",
);
#[cfg(target_arch = "aarch64")]
unsafe extern "C" {
    static ids: u8;
}
/// Which of the three.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
enum Id {
    Read,
    Write,
    Nowhere,
}
/// Runs it with 0 in x0, and gives back what is there then.
#[cfg(target_arch = "aarch64")]
fn id(which: Id, number: u64) -> u64 {
    let place = match number {
        0xc000..0xc080 => number - 0xc000,
        0xc800..0xc880 => number - 0xc800 + 0x80,
        _ => exit(2),
    };
    let at = (&raw const ids).wrapping_add(place as usize * 24 + which as usize * 8);
    let value;
    // SAFETY: two instructions, and they change nothing else.
    unsafe { asm!("blr {}", in(reg) at, inout("x0") 0u64 => value, out("x30") _) }
    value
}
/// What comes of an instruction that only a CPU with this feature has. Each has the same operands on every CPU.
#[cfg(target_arch = "aarch64")]
fn use_feature(which: u64) -> [u64; 2] {
    /// Two words that change together have to be aligned like this.
    #[repr(align(16))]
    struct Pair([u64; 2]);
    let mut there = Pair([0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210]);
    let (at, given) = (
        &raw mut there,
        [0x1111_2222_3333_4444_u64, 0x5555_6666_7777_8888],
    );
    // SAFETY: they use only `there`, `given`, and registers that they name.
    unsafe {
        match which {
            // A sum of two floating-point numbers: 1.5 + 2.25.
            0 => {
                asm!(".arch_extension fp", "fmov d0, #1.5", "fmov d1, #2.25", "fadd d0, d0, d1", "str d0, [{}]",
                in(reg) at, out("v0") _, out("v1") _)
            }
            // Two sums at once.
            1 => {
                asm!(".arch_extension simd", "ldr q0, [{0}]", "ldr q1, [{1}]", "add v0.2d, v0.2d, v1.2d", "str q0, [{0}]",
                in(reg) at, in(reg) &given, out("v0") _, out("v1") _)
            }
            2 => {
                asm!(".arch_extension crc", "crc32x {1:w}, {1:w}, {2}", "crc32cx {2:w}, {1:w}, {2}", "stp {1}, {2}, [{0}]",
                in(reg) at, inout(reg) 0xffff_ffffu64 => _, inout(reg) given[0] => _)
            }
            // It adds, then it swaps both words if they are what they should be.
            3 => {
                asm!(".arch_extension lse", "ldaddal {two}, {was}, [{at}]", "add x2, {was}, {two}", "ldr x3, [{at}, #8]",
                "caspal x2, x3, x4, x5, [{at}]", at = in(reg) at, two = in(reg) 2u64, was = out(reg) _,
                inout("x2") 0u64 => _, inout("x3") 0u64 => _, in("x4") given[0], in("x5") given[1])
            }
            _ => exit(2),
        }
    }
    there.0
}

#[cfg(target_arch = "x86_64")]
const WRITE: u64 = 1;
#[cfg(target_arch = "x86_64")]
const EXIT_GROUP: u64 = 231;
#[cfg(target_arch = "x86_64")]
const CLONE: u64 = 56;
#[cfg(target_arch = "x86_64")]
const WAIT4: u64 = 61;
#[cfg(target_arch = "aarch64")]
const WRITE: u64 = 64;
#[cfg(target_arch = "aarch64")]
const EXIT_GROUP: u64 = 94;
#[cfg(target_arch = "aarch64")]
const CLONE: u64 = 220;
#[cfg(target_arch = "aarch64")]
const WAIT4: u64 = 260;
/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

const AT_RANDOM: u64 = 25;
const PAGE: usize = 4096;
/// More than a pipe of Linux holds, or a stream of ours.
const LEN: usize = 20 * PAGE;
#[repr(C, align(4096))]
struct Buffer([u8; LEN]);
static mut BUFFER: Buffer = Buffer([0; LEN]);

/// A call's number, and what it's passed.
type Numbers = [u64; 7];

#[cfg(target_arch = "x86_64")]
fn call([n, a, b, c, d, e, f]: Numbers) -> u64 {
    let answer;
    // SAFETY: whoever asks for a call that changes this program's memory has it coming.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _)
    }
    answer
}
#[cfg(target_arch = "aarch64")]
fn call([n, a, b, c, d, e, f]: Numbers) -> u64 {
    let answer;
    // SAFETY: whoever asks for a call that changes this program's memory has it coming.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a => answer, in("x1") b, in("x2") c,
            in("x3") d, in("x4") e, in("x5") f)
    }
    answer
}
#[cfg(target_arch = "aarch64")]
fn svc1([n, a, b, c, ..]: Numbers) -> u64 {
    let answer;
    // SAFETY: as above.
    unsafe { asm!("svc #1", in("x8") n, inlateout("x0") a => answer, in("x1") b, in("x2") c) }
    answer
}

fn exit(code: u64) -> ! {
    call([EXIT_GROUP, code, 0, 0, 0, 0, 0]);
    loop {}
}
/// The child's number, or 0 in the child.
fn fork() -> u64 {
    call([CLONE, SIGCHLD, 0, 0, 0, 0, 0])
}
/// Waits for this child, and says what its status was, or what else the wait has answered. Then it is `false`. Whether there is
/// a core as well is for the machine to say, so that is left out.
fn hears_of(child: u64) -> bool {
    const CORE: u32 = 0x80;
    let mut status = 0u32;
    let got = call([WAIT4, child, &raw mut status as u64, 0, 0, 0, 0]);
    let there = got == child;
    say(if there { (status & !CORE).into() } else { got });
    there
}
fn children([first, second, turned, ..]: Numbers) {
    let fork = |code| match fork() {
        0 => exit(code),
        child => child,
    };
    let both = [fork(first), fork(second)];
    let order = if turned == 0 { [0, 1] } else { [1, 0] };
    for which in order {
        if !hears_of(both[which]) {
            return;
        }
    }
}
/// Whose the next arguments are.
struct Row {
    /// So many are this process's own. Then it ends.
    own: u64,
    /// So many are its child's, and it leaves them out.
    childs: u64,
}
impl Row {
    fn child(&mut self, n: u64) {
        match fork() {
            0 => self.own = n,
            child => {
                hears_of(child);
                self.childs = n
            }
        }
    }
    fn next_is_own(&mut self) -> bool {
        if self.own == 0 {
            exit(0)
        }
        self.own -= 1;
        let own = self.childs == 0;
        self.childs -= u64::from(!own);
        own
    }
}
/// All of it, or the program ends with 1.
fn write(fd: u64, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let (at, len) = (bytes.as_ptr() as u64, bytes.len() as u64);
        let done = call([WRITE, fd, at, len, 0, 0, 0]);
        match bytes.get(done as usize..) {
            Some(rest) if done > 0 => bytes = rest,
            _ => exit(1),
        }
    }
}
fn say(answer: u64) {
    let mut text = [0; 24];
    let mut at = text.len();
    let mut put = |byte| {
        at -= 1;
        text[at] = byte;
    };
    put(b'\n');
    let negative = (answer as i64) < 0;
    let mut left = (answer as i64).unsigned_abs();
    loop {
        put(b'0' + (left % 10) as u8);
        left /= 10;
        if left == 0 {
            break;
        }
    }
    if negative {
        put(b'-')
    }
    write(2, &text[at..])
}
/// Up to seven numbers with commas between them. One that is missing is 0.
fn numbers(text: &[u8]) -> Numbers {
    let mut all = [0; 7];
    let mut which = 0;
    for byte in text {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b',' if which < 6 => {
                which += 1;
                continue;
            }
            _ => exit(2),
        };
        all[which] = all[which] << 4 | digit as u64;
    }
    all
}

/// Strings, up to a null pointer. Returns what is behind that.
unsafe fn strings(mut at: *const u64, mut each: impl FnMut(&'static CStr)) -> *const u64 {
    // SAFETY: that's how a program's first stack is.
    unsafe {
        while *at != 0 {
            each(CStr::from_ptr(*at as *const _));
            at = at.add(1);
        }
        at.add(1)
    }
}
fn line(text: &CStr) {
    write(1, text.to_bytes());
    write(1, b"\n")
}

extern "C" fn main(stack: *const u64) -> ! {
    let buffer = (&raw mut BUFFER).cast::<u8>();
    for n in 0..LEN {
        // SAFETY: inside it, and nobody else is here. Volatile, or the compiler wants a `memset` that we
        // haven't got.
        unsafe { buffer.add(n).write_volatile(b'a' + (n % 23) as u8) }
    }
    // SAFETY: that's how a program's first stack is. The first word says how many arguments there are.
    unsafe {
        let args = stack.add(1);
        let env = strings(args, |_| ());
        let mut row = Row {
            own: u64::MAX,
            childs: 0,
        };
        strings(args.add(1), |arg| {
            if row.next_is_own() {
                ask(arg.to_bytes(), args, env, &mut row)
            }
        });
    }
    exit(0)
}
/// The value of the auxiliary vector's entry with this key, which is there.
unsafe fn entry(env: *const u64, key: u64) -> u64 {
    // SAFETY: that's how a program's first stack is.
    unsafe {
        let mut at = strings(env, |_| ());
        while *at != key {
            at = at.add(2)
        }
        *at.add(1)
    }
}
unsafe fn ask(what: &[u8], args: *const u64, env: *const u64, row: &mut Row) {
    let colon = what.iter().position(|&byte| byte == b':');
    let (word, rest) = match colon {
        Some(at) => (&what[..at], &what[at + 1..]),
        None => (what, &[][..]),
    };
    let numbers = numbers(rest);
    let x = numbers[0];
    // SAFETY: what is asked for here is meant to end the program, except for the first few.
    unsafe {
        match word {
            b"call" => say(call(numbers)),
            #[cfg(target_arch = "aarch64")]
            b"svc1" => say(svc1(numbers)),
            b"children" => children(numbers),
            b"child" => row.child(x),
            b"put" => (x as *mut u64).write_volatile(numbers[1]),
            b"get" => say((x as *const u64).read_volatile()),
            b"args" => _ = strings(args, line),
            b"env" => _ = strings(env, line),
            b"random" => write(
                1,
                slice::from_raw_parts(entry(env, AT_RANDOM) as *const u8, 16),
            ),
            b"vector" => {
                let mut at = strings(env, |_| ());
                while *at != 0 {
                    say(*at);
                    say(*at.add(1));
                    at = at.add(2)
                }
                say(0)
            }
            b"named" => line(CStr::from_ptr(entry(env, x) as *const _)),
            #[cfg(target_arch = "x86_64")]
            b"features" => say(core::arch::x86_64::__cpuid(1).edx.into()),
            #[cfg(target_arch = "aarch64")]
            b"id" => say(id(Id::Read, x)),
            #[cfg(target_arch = "aarch64")]
            b"id-nowhere" => say(id(Id::Nowhere, x)),
            #[cfg(target_arch = "aarch64")]
            b"id-write" => _ = id(Id::Write, x),
            #[cfg(target_arch = "aarch64")]
            b"uses" => use_feature(x).into_iter().for_each(say),
            #[cfg(target_arch = "x86_64")]
            b"read" => asm!("mov al, [{}]", in(reg) x, out("al") _),
            #[cfg(target_arch = "x86_64")]
            b"write" => asm!("mov byte ptr [{}], 1", in(reg) x),
            #[cfg(target_arch = "x86_64")]
            b"jump" => asm!("jmp {}", in(reg) x),
            #[cfg(target_arch = "x86_64")]
            b"fs" => {
                let there: u64;
                asm!("mov {}, fs:[{}]", out(reg) there, in(reg) x);
                write(1, &there.to_ne_bytes())
            }
            #[cfg(target_arch = "x86_64")]
            b"gs" => {
                let there: u64;
                asm!("mov {}, gs:[{}]", out(reg) there, in(reg) x);
                write(1, &there.to_ne_bytes())
            }
            #[cfg(target_arch = "x86_64")]
            b"stack" => asm!("mov rsp, {}", "push rax", "ud2", in(reg) x),
            #[cfg(target_arch = "x86_64")]
            b"undefined" => asm!("ud2"),
            #[cfg(target_arch = "x86_64")]
            b"breakpoint" => asm!("int3"),
            #[cfg(target_arch = "x86_64")]
            b"privileged" => asm!("hlt"),
            #[cfg(target_arch = "x86_64")]
            b"divide" => asm!("div ecx", in("ecx") 0, inout("eax") 1 => _, inout("edx") 0 => _),
            // A division by zero again, on the x87 this time, which only says so if it's asked to.
            #[cfg(target_arch = "x86_64")]
            b"float" => {
                let control: u16 = 0x37b;
                asm!("fninit", "fldcw [{}]", "fld1", "fldz", "fdivp", "fwait", in(reg) &control)
            }
            #[cfg(target_arch = "x86_64")]
            b"step" => asm!("pushfq", "or dword ptr [rsp], 0x100", "popfq", "nop", "nop"),
            #[cfg(target_arch = "x86_64")]
            b"int80" => asm!("int 0x80", inout("eax") x as u32 => _),
            #[cfg(target_arch = "x86_64")]
            b"gate" => asm!("int 0x81"),
            #[cfg(target_arch = "aarch64")]
            b"read" => asm!("ldrb {0:w}, [{0}]", inout(reg) x => _),
            #[cfg(target_arch = "aarch64")]
            b"write" => asm!("strb wzr, [{}]", in(reg) x),
            #[cfg(target_arch = "aarch64")]
            b"jump" => asm!("br {}", in(reg) x),
            #[cfg(target_arch = "aarch64")]
            b"stack" => asm!("mov sp, {}", "str xzr, [sp, #-16]!", "udf #0", in(reg) x),
            #[cfg(target_arch = "aarch64")]
            b"undefined" => asm!("udf #0"),
            #[cfg(target_arch = "aarch64")]
            b"breakpoint" => asm!("brk #0"),
            #[cfg(target_arch = "aarch64")]
            b"privileged" => asm!("msr daifset, #15"),
            _ => exit(2),
        }
    }
}
