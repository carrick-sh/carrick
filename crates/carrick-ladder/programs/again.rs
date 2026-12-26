#![no_std]
#![no_main]

//! It goes on when there is no memory, and asks again. If that was a `fork`, a `write` or an `mremap`, it first looks whether the
//! call has really done nothing. If a child is killed, another one does its work. So if memory is missing only once, all is as ever.
//!
//! If a call still has none after a few tries, this ends with 2, so it always ends.
//!
//! Each child reads into pages that nobody has touched, and writes from others. So it may need a page in the middle of a call,
//! when some bytes have gone already and it has the pipe's turn or that of the output. If it's killed then, its parent uses
//! both after it.

use core::{arch::asm, cell::UnsafeCell, panic::PanicInfo};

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
const CLOSE: u64 = number(3, 57);
const MMAP: u64 = number(9, 222);
const MUNMAP: u64 = number(11, 215);
const MREMAP: u64 = number(25, 216);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const FCNTL: u64 = number(72, 25);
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
/// The lowest free number from here on: fcntl(2).
const F_DUPFD: u64 = 0;
const ANY: u64 = u64::MAX;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const ECHILD: i64 = -10;
const KILLED: u32 = 9;

/// The call's answer, once there is memory for it.
fn again(mut ask: impl FnMut() -> i64) -> u64 {
    for _ in 0..TRIES {
        let answer = ask();
        if answer != ENOMEM {
            return must(answer);
        }
    }
    exit(2)
}
/// 0 in the child, and the child's number in its parent.
fn fork() -> u64 {
    again(|| {
        let child = call(CLONE, [SIGCHLD]);
        if child == ENOMEM {
            // At this point it has no others.
            let nobody = call(WAIT4, [ANY]);
            if nobody != ECHILD {
                say(
                    b"there was no memory for a child, and here is one: ",
                    nobody,
                );
                exit(3)
            }
        }
        child
    })
}
/// How this child ended: wait(2) has the bits.
fn end_of(child: u64) -> u32 {
    let mut status = 0;
    if must(call(WAIT4, [child, &raw mut status as u64])) != child {
        exit(1)
    }
    status
}
/// Its reading end, and its writing end.
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    again(|| call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}
fn close(end: u64) {
    must(call(CLOSE, [end]));
}
/// Writes all of these bytes, in as many calls as that takes.
fn give(to: u64, bytes: *const u8, len: u64) {
    let mut done = 0;
    while done < len {
        done += again(|| call(WRITE, [to, bytes as u64 + done, len - done]));
    }
}
/// Reads until nobody can write any more. How many bytes came.
fn take(from: u64, into: *mut u8, len: u64) -> u64 {
    let mut done = 0;
    loop {
        match again(|| call(READ, [from, into as u64 + done, len - done])) {
            0 => return done,
            more => done += more,
        }
    }
}

const ROUNDS: u64 = 3;
/// For each call, and for each round.
const TRIES: u64 = 4;
const PAGE: u64 = 4096;
/// What goes to a child: more than a page, and less than two.
const LEN: u64 = 5000;
/// What comes back: the same, zeros up to the end of that page, and then a page of zeros that nobody has touched.
const BACK: u64 = 3 * PAGE;
/// Where a child's last byte is. It's so far behind the others that no kernel brings its page along with one of theirs.
const LAST: u64 = 100 * PAGE;
/// Pages that nobody touches before a child does.
#[repr(C, align(4096))]
struct Untouched(UnsafeCell<[u8; (LAST + PAGE) as usize]>);
// SAFETY: this program has no threads.
unsafe impl Sync for Untouched {}
static UNTOUCHED: Untouched = Untouched(UnsafeCell::new([0; (LAST + PAGE) as usize]));

/// Sends back what it reads, and more. Its very last act is a byte of its own, 0, from yet another page. So it needs memory while it has
/// the output's turn. Once that byte has gone out, nothing can come between.
fn child(from: u64, to: u64) -> ! {
    let pages = UNTOUCHED.0.get().cast::<u8>();
    if take(from, pages, LEN + 1) != LEN {
        exit(6)
    }
    give(to, pages, BACK);
    give(1, pages.wrapping_add(LAST as usize), 1);
    exit(7)
}
/// Three pages with 1, 2 and 3 in them, and room behind them.
struct Three(u64);
impl Three {
    const ROOM: u64 = 8 * PAGE;
    fn new() -> Three {
        const READ_WRITE: u64 = 3;
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let at = again(|| {
            let args = [0, Three::ROOM, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX];
            call(MMAP, args)
        });
        for page in 0..3 {
            // SAFETY: they are its own, and nobody else knows of them.
            unsafe { ((at + page * PAGE) as *mut u8).write_volatile(page as u8 + 1) }
        }
        Three(at)
    }
    /// So many of them are there, from the first one on.
    fn has(at: u64, pages: u64) {
        for page in 0..pages {
            // SAFETY: as above. If a page has gone where it shouldn't, this program ends.
            let holds = unsafe { ((at + page * PAGE) as *const u8).read_volatile() };
            if holds != page as u8 + 1 {
                say(b"another page has ", holds.into());
                exit(8)
            }
        }
    }
    /// The first two go behind all three, and the last one goes away. A child has them too.
    fn become_two(self) {
        const TO: u64 = 1 | 2;
        let Three(at) = self;
        let to = at + 4 * PAGE;
        let there = again(|| {
            let answer = call(MREMAP, [at, 3 * PAGE, 2 * PAGE, TO, to]);
            if answer == ENOMEM {
                Three::has(at, 3)
            }
            answer
        });
        Three::has(there, 2);
        for page in 0..3 {
            let nothing = call(MREMAP, [at + page * PAGE, PAGE, PAGE]);
            if nothing != EFAULT {
                say(b"a page is still there: ", nothing);
                exit(8)
            }
        }
        again(|| call(MUNMAP, [at, Three::ROOM]));
    }
}
/// Did all go as it should? If not, its child was killed.
fn goes_well(round: u64) -> bool {
    let (there, back) = (pipe(), pipe());
    let three = Three::new();
    let sent = round as u8 + 1;
    let mut bytes = [sent; BACK as usize + 1];
    give(there[1], bytes.as_ptr(), LEN);
    // So a child waits for nobody. If there is one that this process hasn't heard of, it ends all the same.
    close(there[1]);
    let child_is = fork();
    if child_is == 0 {
        child(there[0], back[1])
    }
    close(back[1]);
    three.become_two();
    bytes.fill(0);
    let came = take(back[0], bytes.as_mut_ptr(), BACK + 1);
    let end = end_of(child_is);
    // Whatever the child has left in there. That is nothing, if all went well.
    let mut rest = [0; 1000];
    let mut left = 0;
    loop {
        match again(|| call(READ, [there[0], rest.as_mut_ptr() as u64, 1000])) {
            0 => break,
            more => left += more,
        }
    }
    close(there[0]);
    close(back[0]);
    if end == KILLED {
        return false;
    }
    let (first, rest) = bytes.split_at(LEN as usize);
    let all_came = came == BACK
        && first.iter().all(|&byte| byte == sent)
        && rest.iter().all(|&byte| byte == 0);
    if end != 7 << 8 || !all_came || left != 0 {
        say(b"bytes that came back: ", came as i64);
        say(b"the child ended with ", end.into());
        exit(4)
    }
    true
}

extern "C" fn main(_: *const u64) -> ! {
    for round in 0..ROUNDS {
        if !(0..TRIES).any(|_| goes_well(round)) {
            exit(2)
        }
        // Each time the table has to grow for it.
        let far = 100 << round;
        let copy = again(|| call(FCNTL, [1, F_DUPFD, far]));
        if copy != far {
            exit(5)
        }
        close(copy);
        say(b"rounds: ", round as i64 + 1);
    }
    say(b"the last wait answers ", call(WAIT4, [ANY]));
    exit(0)
}
