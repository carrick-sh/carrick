//! What the programs from the manual pages need beside their questions. `programs::build` puts this file beside each program, and
//! `mod shared;` takes it in. Nobody needs all of it.
//!
//! **A program always ends, and it says what was wrong,** whatever a kernel answers. So what a question is about is printed as it
//! came, also if it's an error. A call that the program can't do without goes through [`must`]. And a process that waits for
//! another one hears if that is gone, because each side of a [`Pipe`] closes the end that it doesn't use.
#![allow(dead_code)]

use core::{
    arch::asm,
    ffi::CStr,
    panic::{Location, PanicInfo},
};

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let line = info.location().map_or(0, |at| at.line().into());
    say(b"this program is wrong in line ", line);
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {begin}",
    begin = sym begin,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {begin}",
    begin = sym begin,
);
/// How somebody has started this program.
pub struct Start {
    /// The path that it was started by.
    pub path: &'static CStr,
    /// Which of its questions it asks: its argument, or nothing if it has none.
    pub part: &'static [u8],
    /// All that the kernel has left on the stack: [`Strings`].
    pub stack: *const u64,
}
/// The kernel leaves the number of the arguments on the stack, and then their addresses.
extern "C" fn begin(stack: *const u64) -> ! {
    // SAFETY: each address leads to a text with a zero at its end, and none of that ever goes away.
    let text = |which: usize| unsafe { CStr::from_ptr(*stack.add(1 + which) as *const _) };
    // SAFETY: it's always there.
    let count = unsafe { *stack };
    let part = if count == 2 { text(1).to_bytes() } else { b"" };
    crate::main(Start {
        path: text(0),
        part,
        stack,
    });
    exit(0)
}
/// For an argument that nobody knows.
pub fn no_such_part() -> ! {
    title(b"this program has no such part");
    exit(2)
}

/// The number of each call on x86-64 and on arm64, as the `libc` crate has them.
pub const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
pub const READ: u64 = number(0, 63);
pub const WRITE: u64 = number(1, 64);
pub const CLOSE: u64 = number(3, 57);
pub const FSTAT: u64 = number(5, 80);
pub const MMAP: u64 = number(9, 222);
pub const MPROTECT: u64 = number(10, 226);
pub const RT_SIGACTION: u64 = number(13, 134);
pub const SCHED_YIELD: u64 = number(24, 124);
pub const DUP: u64 = number(32, 23);
pub const GETPID: u64 = number(39, 172);
pub const CLONE: u64 = number(56, 220);
pub const WAIT4: u64 = number(61, 260);
pub const CHDIR: u64 = number(80, 49);
pub const SYSINFO: u64 = number(99, 179);
pub const SETPGID: u64 = number(109, 154);
pub const GETPPID: u64 = number(110, 173);
pub const PRCTL: u64 = number(157, 167);
pub const GETTID: u64 = number(186, 178);
pub const EXIT_GROUP: u64 = number(231, 94);
pub const WAITID: u64 = number(247, 95);
pub const OPENAT: u64 = number(257, 56);
pub const NEWFSTATAT: u64 = number(262, 79);
pub const SET_ROBUST_LIST: u64 = number(273, 99);
pub const GET_ROBUST_LIST: u64 = number(274, 100);
pub const PIPE2: u64 = number(293, 59);
pub const PRLIMIT64: u64 = number(302, 261);
pub const GETRANDOM: u64 = number(318, 278);

/// What isn't given is 0.
pub fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller gives it memory of its own, or an address that is wrong on purpose.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), in("r9") arg(5), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller gives it memory of its own, or an address that is wrong on purpose.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4), in("x5") arg(5))
    }
    answer
}
pub fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// The program can't go on. It says in which of its lines that was, and why.
#[track_caller]
fn stop(why: &[u8], answer: i64) -> ! {
    say(
        b"this program can't go on. It has come to line ",
        Location::caller().line().into(),
    );
    say(why, answer);
    exit(1)
}
/// The answer of a call that the program can't do without.
#[track_caller]
pub fn must(answer: i64) -> u64 {
    if answer < 0 {
        stop(b"  a call that it needs has answered ", answer)
    }
    answer as u64
}

/// The longest line, with its newline.
const LINE: usize = 128;
/// All in one `write`, so that nobody else's line gets into it. If it can't be written, there is nobody to tell.
fn write(line: &[u8]) {
    let len = line.len() as u64;
    if call(WRITE, [1, line.as_ptr() as u64, len]) != len as i64 {
        exit(1)
    }
}
/// The words and a newline, for the lines below it.
pub fn title(words: &[u8]) {
    let mut line = [b'\n'; LINE];
    line[..words.len()].copy_from_slice(words);
    write(&line[..words.len() + 1])
}
/// The words, a number and a newline.
pub fn say(words: &[u8], number: i64) {
    let mut line = [0; LINE];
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
    at -= words.len();
    line[at..][..words.len()].copy_from_slice(words);
    write(&line[at..])
}
/// 1 if a call has answered this number, and 0 if that was another one. If it was an error, that one.
pub fn is(answer: i64, number: u64) -> i64 {
    if answer < 0 {
        answer
    } else {
        (answer as u64 == number).into()
    }
}

pub const PAGE: usize = 4096;
/// Nothing is ever mapped here.
pub const NOWHERE: u64 = 8;
/// No program can have anything here, whatever its CPU makes of the top bits. It isn't one of the last addresses of all, because
/// Linux 6.12 takes those for errors of its own.
pub const KERNELS: u64 = 0xffff_ffff_fff0_0000;
/// More than any process number can be: proc_sys_kernel(5), `pid_max`.
pub const NOBODY: u64 = 1 << 22;
/// In the upper half of an argument of which only the lower half counts.
pub const HIGH: u64 = 1 << 32;
/// What a byte is before the kernel writes to it.
pub const OLD: u8 = 0xa5;
/// All of it is as old, and nobody may write there.
pub static READ_ONLY: [u8; 256] = [OLD; 256];
/// How many bytes somebody has written.
pub fn changed(bytes: &[u8]) -> i64 {
    bytes.iter().filter(|byte| **byte != OLD).count() as i64
}
/// The same for [`READ_ONLY`].
pub fn changed_where_one_may_only_read() -> i64 {
    changed(core::hint::black_box(&READ_ONLY))
}
/// `repr`, so that it ends with a page. If it's all that a program has in its `.bss`, there is a hole behind it.
#[repr(C, align(4096))]
pub struct Memory<const LEN: usize>(pub [u8; LEN]);

/// The signal of a child that ends.
pub const SIGCHLD: u64 = 17;
/// 0 in the child, and the child's number in its parent.
#[track_caller]
pub fn fork() -> u64 {
    must(call(CLONE, [SIGCHLD]))
}
/// Waits for this child, and says how it has ended: wait(2) has the bits.
#[track_caller]
pub fn end_of(child: u64) -> u32 {
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64]);
    if must(answer) != child {
        stop(b"  a wait for one child has told another one: ", answer)
    }
    status
}
/// It ends with this code, or this program can't go on.
#[track_caller]
pub fn ended(child: u64, code: u32) {
    let status = end_of(child);
    if status != code << 8 {
        stop(b"  a child has ended with the status ", status.into())
    }
}

/// Carries one number at a time from one process to another. After a `fork` both processes have a copy of it, and each takes the
/// end that it needs. That closes the other one.
#[derive(Clone, Copy)]
pub struct Pipe {
    pub out: u64,
    into: u64,
}
impl Pipe {
    #[track_caller]
    pub fn new() -> Pipe {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [out, into] = ends.map(u64::from);
        Pipe { out, into }
    }
    #[track_caller]
    pub fn reader(self) -> Reader {
        must(call(CLOSE, [self.into]));
        Reader(self.out)
    }
    #[track_caller]
    pub fn writer(self) -> Writer {
        must(call(CLOSE, [self.out]));
        Writer(self.into)
    }
    /// For a process that has no use for it.
    #[track_caller]
    pub fn close(self) {
        self.reader().close()
    }
}
pub struct Reader(u64);
impl Reader {
    /// What `read` has answered, and the number.
    fn read(&self) -> (i64, i64) {
        let mut number = 0i64;
        let answer = call(READ, [self.0, &raw mut number as u64, 8]);
        (answer, number)
    }
    /// Waits until there is a number. If nobody is left who could give one, this program can't go on.
    #[track_caller]
    pub fn take(&self) -> i64 {
        match self.read() {
            (8, number) => number,
            (answer, _) => stop(b"  nobody gives it a number. `read` said ", answer),
        }
    }
    /// Waits until somebody gives a number, or nobody is left who could.
    #[track_caller]
    pub fn wait(&self) {
        must(self.read().0);
    }
    #[track_caller]
    pub fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}
pub struct Writer(u64);
impl Writer {
    #[track_caller]
    pub fn give(&self, number: i64) {
        let answer = call(WRITE, [self.0, &raw const number as u64, 8]);
        if answer != 8 {
            stop(b"  nobody takes its number. `write` said ", answer)
        }
    }
    #[track_caller]
    pub fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}

pub const MUNMAP: u64 = number(11, 215);
impl Pipe {
    /// Whether the kernel can read the byte at this place: 1, or the error.
    pub fn offer(&self, place: u64) -> i64 {
        call(WRITE, [self.into, place, 1])
    }
}
/// What is in each of so many pages: the letter that it begins with, `0` for a new one, or `-` if nobody may read there. The kernel
/// says whether one may, and then this program looks itself.
#[track_caller]
pub fn see(words: &[u8], at: u64, pages: u64) {
    let mut line = [0; LINE];
    line[..words.len()].copy_from_slice(words);
    let pipe = Pipe::new();
    for page in 0..pages {
        let from = at + page * PAGE as u64;
        let found = if pipe.offer(from) == 1 {
            // SAFETY: the kernel has just read there, and nobody has changed it since.
            match unsafe { (from as *const u8).read_volatile() } {
                0 => b'0',
                letter => letter,
            }
        } else {
            b'-'
        };
        line[words.len() + page as usize] = found;
    }
    pipe.close();
    title(&line[..words.len() + pages as usize]);
}

/// The strings that a program was started with: its arguments, and with the next call its environment.
pub struct Strings(*const u64);
impl Start {
    pub fn arguments(&self) -> Strings {
        // SAFETY: the number of the arguments comes before their addresses, and it's always there.
        Strings(unsafe { self.stack.add(1) })
    }
    /// What the kernel says about the program itself: getauxval(3) has the numbers. Nothing if it doesn't say that.
    pub fn about(&self, what: u64) -> Option<u64> {
        let mut environment = self.arguments().behind();
        while environment.next().is_some() {}
        let Strings(mut at) = environment.behind();
        // SAFETY: behind the environment there are pairs of numbers, and the last one begins with 0.
        unsafe {
            while *at != 0 {
                if *at == what {
                    return Some(*at.add(1));
                }
                at = at.add(2)
            }
        }
        None
    }
}
impl Strings {
    /// What comes behind these strings.
    pub fn behind(mut self) -> Strings {
        while self.next().is_some() {}
        // SAFETY: a 0 is behind the last address, and something always follows it.
        Strings(unsafe { self.0.add(1) })
    }
}
impl Iterator for Strings {
    type Item = &'static CStr;
    fn next(&mut self) -> Option<&'static CStr> {
        // SAFETY: each address leads to a text with a zero at its end, and none of that ever goes away. A 0 ends the list.
        unsafe {
            if *self.0 == 0 {
                return None;
            }
            let text = CStr::from_ptr(*self.0 as *const _);
            self.0 = self.0.add(1);
            Some(text)
        }
    }
}

/// The folder where a process is, instead of a descriptor: openat(2).
pub const AT_FDCWD: u64 = -100i64 as u64;
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_EMPTY_PATH: u64 = 0x1000;
pub const LSEEK: u64 = number(8, 62);
pub const PREAD64: u64 = number(17, 67);
pub const GETCWD: u64 = number(79, 17);
pub const READLINKAT: u64 = number(267, 78);
pub const FACCESSAT: u64 = number(269, 48);
/// open(2) has the names, and these four numbers are others on each CPU.
pub const O_DIRECTORY: u64 = number(0o200000, 0o40000);
pub const O_NOFOLLOW: u64 = number(0o400000, 0o100000);
pub const O_PATH: u64 = 0o10000000;
pub const O_WRONLY: u64 = 1;
pub const O_RDWR: u64 = 2;
pub const O_CREAT: u64 = 0o100;
pub const O_EXCL: u64 = 0o200;
pub const O_TRUNC: u64 = 0o1000;
/// A new descriptor, or an error.
pub fn open(path: &CStr, flags: u64) -> i64 {
    open_from(AT_FDCWD, path, flags)
}
pub fn open_from(folder: u64, path: &CStr, flags: u64) -> i64 {
    call(OPENAT, [folder, path.as_ptr() as u64, flags, 0o644])
}
/// 1 if it could be opened, and otherwise the error. It's closed again.
#[track_caller]
pub fn opens(answer: i64) -> i64 {
    if answer < 0 {
        return answer;
    }
    must(call(CLOSE, [answer as u64]));
    1
}
pub const GETDENTS64: u64 = number(217, 61);
/// `struct stat`, as fstat(2) and the header files describe it. The order is another one on each CPU.
#[repr(C)]
#[cfg(target_arch = "x86_64")]
pub struct Stat {
    pub device: u64,
    pub inode: u64,
    pub links: u64,
    pub mode: u32,
    pub user: u32,
    pub group: u32,
    _gap: u32,
    pub which: u64,
    pub size: i64,
    pub block: i64,
    pub blocks: i64,
    pub read: [i64; 2],
    pub written: [i64; 2],
    pub changed: [i64; 2],
    _rest: [u64; 3],
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
pub struct Stat {
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
    pub links: u32,
    pub user: u32,
    pub group: u32,
    pub which: u64,
    _gap: u64,
    pub size: i64,
    pub block: i32,
    _gap_2: i32,
    pub blocks: i64,
    pub read: [i64; 2],
    pub written: [i64; 2],
    pub changed: [i64; 2],
    _rest: [u32; 2],
}
impl Stat {
    /// What is at this path, or the error.
    pub fn of(folder: u64, path: &CStr, flags: u64) -> Result<Stat, i64> {
        Stat::filled(|place| call(NEWFSTATAT, [folder, path.as_ptr() as u64, place, flags]))
    }
    /// What this descriptor stands for.
    pub fn opened(file: u64) -> Result<Stat, i64> {
        Stat::filled(|place| call(FSTAT, [file, place]))
    }
    /// What another call of the family says. It gets the place.
    pub fn filled(ask: impl FnOnce(u64) -> i64) -> Result<Stat, i64> {
        // SAFETY: any bytes are numbers.
        let mut stat = unsafe { core::mem::zeroed::<Stat>() };
        match ask(&raw mut stat as u64) {
            0 => Ok(stat),
            error => Err(error),
        }
    }
    /// What kind of file it is: inode(7), `S_IFMT`, without the zeros behind it. 4 is a folder, 8 a file, and 10 a link.
    pub fn kind(&self) -> i64 {
        (self.mode >> 12 & 0o17).into()
    }
}
pub const IOCTL: u64 = number(16, 29);

/// For a program whose children end by a fault: there is no core dump of this process, nor of those that it starts from now on.
/// Some machines call a program of theirs for each one, and it still works on them when the next ones come: core(5), prctl(2).
#[track_caller]
pub fn no_core_dumps() {
    const PR_SET_DUMPABLE: u64 = 4;
    must(call(PRCTL, [PR_SET_DUMPABLE, 0]));
}
