#![no_std]
#![no_main]

//! Which parts of a running program nobody may write to: ETXTBSY of open(2) and execve(2). `busy_program` asks about a program of one file, and this asks
//! what is left open. `/a` is a tree in memory from which programs may run.
//!
//! **What the pages don't say:** whether a program still counts as running when it has unmapped all of its own code. Whether its interpreter is as busy
//! as itself: elf(5). And which mapping counts as somebody who may write, when its file is closed again.
//!
//! The programs that it starts are itself, with one more word. They say through a pipe that they run, so nobody has to guess when.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const DUP3: u64 = number(292, 24);
const EXECVE: u64 = number(59, 221);
const KILL: u64 = number(62, 129);
const FCHMODAT: u64 = number(268, 53);
const P: u64 = PAGE as u64;
const READS: u64 = 1;
const WRITES: u64 = 2;
const RUNS: u64 = 4;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const OF_NO_FILE: u64 = 0x20;

/// Where a program that runs finds the pipe to say so, and the one whose end is its own end.
const SAYS: u64 = 40;
const WAITS: u64 = 41;

const PROGRAM: &CStr = c"/a/program";
const INTERPRETER: &CStr = c"/a/interpreter";

fn writes(path: &CStr) -> i64 {
    opens(open(path, O_WRONLY))
}
#[track_caller]
fn new_file(path: &CStr) -> u64 {
    let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
    must(call(FCHMODAT, [AT_FDCWD, path.as_ptr() as u64, 0o755]));
    file
}
#[track_caller]
fn fill(file: u64, bytes: &[u8]) {
    let len = bytes.len() as u64;
    if must(call(WRITE, [file, bytes.as_ptr() as u64, len])) != len {
        stop(b"  not all of it fits ", 0)
    }
}
/// A copy of this program.
#[track_caller]
fn new_program(path: &CStr) {
    let file = new_file(path);
    let from = must(open(c"/proc/self/exe", 0));
    let mut bytes = [0u8; 2048];
    loop {
        let len = must(call(READ, [from, bytes.as_mut_ptr() as u64, 2048]));
        if len == 0 {
            break;
        }
        fill(file, &bytes[..len as usize])
    }
    must(call(CLOSE, [from]));
    must(call(CLOSE, [file]));
}

struct Running {
    child: u64,
    says: Reader,
    ends: Writer,
}
impl Running {
    #[track_caller]
    fn new(path: &CStr, word: &CStr) -> Running {
        let (says, ends) = (Pipe::new(), Pipe::new());
        let child = fork();
        if child == 0 {
            must(call(DUP3, [says.writer().0, SAYS, 0]));
            must(call(DUP3, [ends.reader().0, WAITS, 0]));
            let args = [path.as_ptr() as u64, word.as_ptr() as u64, 0];
            let path = path.as_ptr() as u64;
            Writer(SAYS).give(call(EXECVE, [path, args.as_ptr() as u64, 0]));
            exit(0)
        }
        Running {
            child,
            says: says.reader(),
            ends: ends.writer(),
        }
    }
    #[track_caller]
    fn goes(self) {
        must(call(KILL, [self.child, 9]));
        end_of(self.child);
        self.says.close();
        self.ends.close()
    }
}
/// 1 if it runs, or the error.
#[track_caller]
fn starts(path: &CStr) -> i64 {
    let running = Running::new(path, c"stays");
    let began = running.says.take();
    running.goes();
    began
}

// Unmaps so many bytes from there on, says what `munmap` has answered, and waits until it's killed. It has the address, the length, and a place for
// the number. If nobody hears that, it ends. It stands for itself: it calls nobody, and uses no address of its own.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl leaves_its_code",
    "leaves_its_code:",
    "mov r12, rdx",
    "mov eax, 11",
    "syscall",
    "mov [r12], rax",
    "mov eax, 1",
    "mov edi, 40",
    "mov rsi, r12",
    "mov edx, 8",
    "syscall",
    "cmp eax, 8",
    "jne 2f",
    "mov eax, 0",
    "mov edi, 41",
    "mov rsi, r12",
    "mov edx, 1",
    "syscall",
    "2: mov eax, 231",
    "mov edi, 0",
    "syscall",
    ".globl leaves_its_code_end",
    "leaves_its_code_end:",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl leaves_its_code",
    "leaves_its_code:",
    "mov x19, x2",
    "mov x8, #215",
    "svc #0",
    "str x0, [x19]",
    "mov x0, #40",
    "mov x1, x19",
    "mov x2, #8",
    "mov x8, #64",
    "svc #0",
    "cmp x0, #8",
    "b.ne 2f",
    "mov x0, #41",
    "mov x1, x19",
    "mov x2, #1",
    "mov x8, #63",
    "svc #0",
    "2: mov x0, #0",
    "mov x8, #94",
    "svc #0",
    ".globl leaves_its_code_end",
    "leaves_its_code_end:",
);
unsafe extern "C" {
    static leaves_its_code: u8;
    static leaves_its_code_end: u8;
    /// The linker's: where the program begins and ends in memory.
    static __executable_start: u8;
    static _end: u8;
}
/// The CPUs have to hear that there is new code: the "Arm Architecture Reference Manual", "Concurrent modification and execution of instructions".
#[cfg(target_arch = "aarch64")]
fn is_new(at: u64, len: u64) {
    for at in (at..at + len).step_by(4) {
        // SAFETY: that changes nothing in memory, and the address may be read.
        unsafe {
            core::arch::asm!("dc cvau, {0}", "dsb ish", "ic ivau, {0}", "dsb ish", "isb", in(reg) at)
        }
    }
}
#[cfg(target_arch = "x86_64")]
fn is_new(_: u64, _: u64) {}

/// Runs on from a page that is of no file, and has nothing left of the program's.
fn bare() -> ! {
    let (code, code_end) = (&raw const leaves_its_code, &raw const leaves_its_code_end);
    let len = code_end as usize - code as usize;
    let at = must(call(
        MMAP,
        [0, P, READS | WRITES, PRIVATE | OF_NO_FILE, u64::MAX, 0],
    ));
    // SAFETY: the page is new, and the code is shorter.
    unsafe { core::ptr::copy_nonoverlapping(code, at as *mut u8, len) }
    is_new(at, len as u64);
    must(call(MPROTECT, [at, P, READS | RUNS]));
    let from = &raw const __executable_start as u64 / P * P;
    let end = (&raw const _end as u64).next_multiple_of(P);
    let mut said = 0i64;
    // SAFETY: that is the code above, which has this form. It never comes back.
    let goes: extern "C" fn(u64, u64, *mut i64) -> ! =
        unsafe { core::mem::transmute(at as *const u8) };
    goes(from, end - from, &raw mut said)
}

/// elf(5): a program of one page that has nothing of its own but the name of its interpreter.
#[repr(C)]
struct WithAnInterpreter {
    ident: [u8; 16],
    kind: u16,
    machine: u16,
    version: u32,
    entry: u64,
    parts: u64,
    sections: u64,
    flags: u32,
    size: u16,
    part_size: u16,
    part_count: u16,
    section: [u16; 3],
    part: [Part; 2],
    name: [u8; 16],
}
#[repr(C)]
struct Part {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    physical: u64,
    file: u64,
    memory: u64,
    align: u64,
}
const AT: u64 = 0x1000_0000;
const fn part(kind: u32, offset: u64, len: u64, align: u64) -> Part {
    Part {
        kind,
        flags: 4,
        offset,
        address: AT + offset,
        physical: AT + offset,
        file: len,
        memory: len,
        align,
    }
}
static WITH_AN_INTERPRETER: WithAnInterpreter = WithAnInterpreter {
    ident: *b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0",
    kind: 2,
    machine: number(62, 183) as u16,
    version: 1,
    entry: AT,
    parts: 64,
    sections: 0,
    flags: 0,
    size: 64,
    part_size: 56,
    part_count: 2,
    section: [64, 0, 0],
    part: [
        part(3, 176, 15, 1),
        part(1, 0, size_of::<WithAnInterpreter>() as u64, 0x10000),
    ],
    name: *b"/a/interpreter\0\0",
};

fn without_its_code() {
    title(b"a program that has unmapped all of itself:");
    let running = Running::new(PROGRAM, c"bare");
    say(b"  munmap ", running.says.take());
    say(b"  to write to it ", writes(PROGRAM));
    running.goes();
    say(b"  after its end ", writes(PROGRAM));
}
fn by_its_interpreter() {
    title(b"a program with an interpreter:");
    let path = c"/a/interpreted";
    let file = new_file(path);
    let all = &raw const WITH_AN_INTERPRETER;
    // SAFETY: it has no gaps, so all of its bytes are there.
    fill(file, unsafe {
        core::slice::from_raw_parts(all.cast(), size_of::<WithAnInterpreter>())
    });
    must(call(CLOSE, [file]));
    new_program(INTERPRETER);
    let running = Running::new(path, c"stays");
    say(b"  it runs ", running.says.take());
    say(b"  to write to it ", writes(path));
    say(b"  to write to its interpreter ", writes(INTERPRETER));
    running.goes();
    let writer = must(open(INTERPRETER, O_WRONLY));
    say(
        b"  to start it while its interpreter is open to write ",
        starts(path),
    );
    must(call(CLOSE, [writer]));
}
/// The file is closed again in each, and only the mapping is left.
fn beside_a_mapping() {
    title(b"to start a program that somebody has mapped:");
    for (words, flags, rights, kind) in [
        (
            &b"  shared, to read, and it was open to write "[..],
            O_RDWR,
            READS,
            SHARED,
        ),
        (
            b"  shared, to read, and it was open to read ",
            0,
            READS,
            SHARED,
        ),
        (
            b"  for oneself, to write, and it was open to write ",
            O_RDWR,
            READS | WRITES,
            PRIVATE,
        ),
    ] {
        let file = must(open(PROGRAM, flags));
        let at = must(call(MMAP, [0, P, rights, kind, file, 0]));
        must(call(CLOSE, [file]));
        say(words, starts(PROGRAM));
        must(call(MUNMAP, [at, P]));
    }
    title(b"a program that somebody has mapped to run:");
    let file = must(open(PROGRAM, 0));
    let at = must(call(MMAP, [0, P, READS | RUNS, PRIVATE, file, 0]));
    must(call(CLOSE, [file]));
    say(b"  to write to it ", writes(PROGRAM));
    must(call(MUNMAP, [at, P]));
    title(b"what runs already, and somebody wants to map it:");
    let running = Running::new(PROGRAM, c"stays");
    say(b"  it runs ", running.says.take());
    let file = must(open(PROGRAM, 0));
    let map = |rights| call(MMAP, [0, P, rights, SHARED, file, 0]);
    say(b"  shared, to read ", map(READS).min(1));
    say(b"  shared, to write ", map(READS | WRITES).min(1));
    must(call(CLOSE, [file]));
    running.goes();
}

pub fn main(start: Start) {
    match start.arguments().nth(1).map(CStr::to_bytes) {
        None => {}
        Some(b"stays") => {
            Writer(SAYS).give(1);
            Reader(WAITS).wait();
            exit(0)
        }
        Some(b"bare") => bare(),
        Some(_) => no_such_part(),
    }
    new_program(PROGRAM);
    without_its_code();
    by_its_interpreter();
    beside_a_mapping()
}
