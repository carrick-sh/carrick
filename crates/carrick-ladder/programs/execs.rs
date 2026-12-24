#![no_std]
#![no_main]

//! What execve(2) refuses, and which of two mistakes wins. Each call here fails, so this program needs no child, and it's still
//! there at the end. It brings `no_program`, which may be run and is none, and `not_executable`, which is none either. So
//! ENOEXEC (-8) says that Linux had nothing against anything else.

use core::{arch::asm, panic::PanicInfo};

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
const WRITE: u64 = number(1, 64);
const EXECVE: u64 = number(59, 221);
const EXIT_GROUP: u64 = number(231, 94);
const PRLIMIT64: u64 = number(302, 261);

/// If it has a fourth argument, that is 0.
fn call(n: u64, [first, second, third]: [u64; 3]) -> i64 {
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: none of these calls changes this program's memory.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") first, in("rsi") second, in("rdx") third,
            in("r10") 0u64, lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: none of these calls changes this program's memory.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") first => answer, in("x1") second, in("x2") third,
            in("x3") 0u64)
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code, 0, 0]);
    loop {}
}
/// The words, a number and a newline, all in one `write`.
fn say(words: &str, number: i64) {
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
    for &byte in words.as_bytes().iter().chain(b": ").rev() {
        at -= 1;
        line[at] = byte;
    }
    let line = &line[at..];
    if call(WRITE, [1, line.as_ptr() as u64, line.len() as u64]) != line.len() as i64 {
        exit(1)
    }
}

/// Nothing is ever mapped here.
const NOWHERE: u64 = 8;
/// No program can have anything here.
const KERNELS: u64 = 1 << 63;
const NULL: u64 = 0;
/// `MAX_ARG_STRLEN`: so long may one string be, with its zero.
const STRING: usize = 128 << 10;
const PATH: usize = 4096;
const PAGE: usize = 4096;
/// A quarter of the stack limit, which is 8 MiB: `programs/surroundings.rs`.
const ALL: usize = 2 << 20;
/// Sets the stack limit, and leaves the hard one where it is.
fn limit_the_stack(soft: u64) {
    const RLIMIT_STACK: u64 = 3;
    let new = [soft, u64::MAX];
    let answer = call(PRLIMIT64, [0, RLIMIT_STACK, new.as_ptr() as u64]);
    if answer != 0 {
        exit(2)
    }
}

#[repr(C, align(4096))]
struct Page([u8; PAGE]);
/// All the memory of this program but its stack. It's the last thing in the image, so behind it is a hole.
#[repr(C)]
struct Room {
    args: [u64; 300_000],
    env: [u64; 300_000],
    /// Nothing but `x`, and a zero at the end.
    text: [u8; STRING + 1],
    path: [u8; PATH + 1],
    /// Nothing but `x`, up to the hole.
    last: [Page; 33],
}
static mut ROOM: Room = Room {
    args: [0; 300_000],
    env: [0; 300_000],
    text: [0; STRING + 1],
    path: [0; PATH + 1],
    last: [const { Page([0; PAGE]) }; 33],
};

/// Puts so many of these in front of a null pointer. Returns where the list is.
fn list(of: &mut [u64], each: impl IntoIterator<Item = u64>) -> u64 {
    let mut n = 0;
    for one in each {
        of[n] = one;
        n += 1;
    }
    of[n] = 0;
    of.as_ptr() as u64
}
/// The same pointer so often.
fn times(n: usize, one: u64) -> impl Iterator<Item = u64> {
    core::iter::repeat_n(one, n)
}

extern "C" fn main(_: *const u64) -> ! {
    #[expect(static_mut_refs, reason = "one thread, and this is the only borrow")]
    // SAFETY: as it says.
    let Room {
        args,
        env,
        text,
        path,
        last,
    } = unsafe { &mut ROOM };
    text[..STRING].fill(b'x');
    last.iter_mut().for_each(|page| page.0.fill(b'x'));
    let hole = last.as_ptr_range().end as u64;
    say(
        "a write from behind the last page",
        call(WRITE, [1, hole, 1]),
    );

    // So many bytes with a zero at the end, and so many without one in front of the hole.
    let end = text.as_ptr_range().end as u64;
    let good = |len: usize| end - len as u64;
    let torn = |len: usize| hole - len as u64;
    let (short, long) = (good(2), good(STRING + 1));
    let file = c"/no_program".as_ptr() as u64;
    let refused = c"/not_executable".as_ptr() as u64;
    let missing = c"/no_such_file".as_ptr() as u64;
    let ask =
        |words: &str, path: u64, args: u64, env: u64| say(words, call(EXECVE, [path, args, env]));

    ask("nothing wrong but the file", file, NULL, NULL);
    ask("no path", NULL, NULL, NULL);
    ask("a path that is nowhere", NOWHERE, NULL, NULL);
    ask("a path in the kernel's half", KERNELS, NULL, NULL);
    ask("an empty path", c"".as_ptr() as u64, NOWHERE, NOWHERE);
    ask(
        "a path that runs into a hole",
        torn(PATH - 1),
        NOWHERE,
        NOWHERE,
    );
    ask(
        "a path that is too long before a hole",
        torn(PATH),
        NOWHERE,
        NOWHERE,
    );
    // Folders that aren't there, one in the other.
    for (n, byte) in path[..PATH].iter_mut().enumerate() {
        *byte = if n % 2 == 0 { b'/' } else { b'x' }
    }
    ask("a path that is too long", path.as_ptr() as u64, NULL, NULL);
    path[PATH - 1] = 0;
    ask("the longest path", path.as_ptr() as u64, NOWHERE, NOWHERE);

    // The file comes before the lists.
    ask("no file, and a bad list", missing, NOWHERE, NOWHERE);
    ask(
        "a file that may not be run, and a bad list",
        refused,
        NOWHERE,
        NOWHERE,
    );
    ask("a file that may not be run", refused, NULL, NULL);
    let many = list(args, times(299_999, NOWHERE));
    ask(
        "a file that may not be run, and too many strings",
        refused,
        many,
        NULL,
    );

    // Both lists come before the strings.
    ask("a bad list of arguments", file, NOWHERE, NULL);
    ask("a bad list for the environment", file, NULL, NOWHERE);
    ask("a list in the kernel's half", file, KERNELS, NULL);
    let one = list(args, [long]);
    ask(
        "a string that is too long, and a bad environment",
        file,
        one,
        NOWHERE,
    );
    // Its last pointers are in front of the hole.
    let endless = hole - 8 * 100;
    ask("arguments without an end", file, endless, NULL);
    ask("an environment without an end", file, NULL, endless);
    let odd = args.as_mut_ptr().cast::<u8>().wrapping_add(3).cast::<u64>();
    // SAFETY: both are inside `args`.
    unsafe {
        odd.write_unaligned(short);
        odd.wrapping_add(1).write_unaligned(0);
    }
    ask("a list at an odd address", file, odd as u64, NULL);

    // Of two bad strings the later one wins, and the environment is later.
    ask(
        "a string that is nowhere",
        file,
        list(args, [short, NOWHERE]),
        NULL,
    );
    ask(
        "a string in the kernel's half",
        file,
        list(args, [short, KERNELS]),
        NULL,
    );
    ask(
        "one that is too long, then a bad one",
        file,
        list(args, [long, NOWHERE]),
        NULL,
    );
    ask(
        "a bad one, then one that is too long",
        file,
        list(args, [NOWHERE, long]),
        NULL,
    );
    let (bad, too_long) = (list(args, [NOWHERE]), list(env, [long]));
    ask(
        "a bad argument, and an environment that is too long",
        file,
        bad,
        too_long,
    );
    let (too_long, bad) = (list(args, [long]), list(env, [NOWHERE]));
    ask(
        "an argument that is too long, and a bad environment",
        file,
        too_long,
        bad,
    );

    // One string.
    ask("the longest string", file, list(args, [good(STRING)]), NULL);
    ask("one byte more", file, list(args, [good(STRING + 1)]), NULL);
    ask(
        "one that ends in the hole",
        file,
        list(args, [torn(STRING - 1)]),
        NULL,
    );
    ask(
        "one byte more before the hole",
        file,
        list(args, [torn(STRING)]),
        NULL,
    );

    // All of them. The path counts, and so do 8 bytes for each string. 15 of the longest leave less than one more.
    let left = ALL - c"/no_program".to_bytes_with_nul().len() - 15 * (STRING + 8) - 8;
    let full = |more: usize| times(15, good(STRING)).chain([good(left + more)]);
    ask(
        "as many bytes as there may be",
        file,
        list(args, full(0)),
        NULL,
    );
    ask("one more", file, list(args, full(1)), NULL);
    // A program that gets no argument has an empty one, with 9 bytes.
    let one = list(args, [good(1)]);
    let less = |more: usize| times(15, good(STRING)).chain([good(left - 9 + more)]);
    ask("as many in the environment", file, one, list(env, less(0)));
    ask("one more there", file, one, list(env, less(1)));
    ask(
        "as many without any argument",
        file,
        NULL,
        list(env, less(0)),
    );
    ask(
        "one more without any argument",
        file,
        NULL,
        list(env, less(1)),
    );

    // Nobody looks at a string if the pointers alone are too many.
    let most = (ALL - c"/no_program".to_bytes_with_nul().len()) / 8;
    ask(
        "as many bad strings as there may be",
        file,
        list(args, times(most, NOWHERE)),
        NULL,
    );
    ask(
        "one more of them",
        file,
        list(args, times(most + 1, NOWHERE)),
        NULL,
    );
    ask(
        "as many in the environment, without an argument",
        file,
        NULL,
        list(env, times(most - 1, NOWHERE)),
    );
    ask(
        "one more of them there",
        file,
        NULL,
        list(env, times(most, NOWHERE)),
    );

    // All of them again, with another stack limit: a quarter of that, but never less than 128 KiB or more than 6 MiB. And the
    // strings, the path and 8 zeros have to fit into the whole pages of it, where the first one is always there.
    let exactly = |all: usize| {
        let left = all - c"/no_program".to_bytes_with_nul().len();
        let last = left % (STRING + 8) - 8;
        times(left / (STRING + 8), good(STRING)).chain([good(last)])
    };
    for (soft, all) in [
        (0, PAGE),
        (2 * PAGE as u64 - 1, PAGE),
        (2 * PAGE as u64, 2 * PAGE),
        ((128 << 10) - 1, 31 * PAGE),
        (128 << 10, 128 << 10),
        (0x8_0003, 128 << 10),
        (0x8_0004, (128 << 10) + 1),
        (1 << 20, 256 << 10),
        ((24 << 20) - 4, (6 << 20) - 1),
        (24 << 20, 6 << 20),
        ((24 << 20) + 4, 6 << 20),
        (u64::MAX, 6 << 20),
    ] {
        limit_the_stack(soft);
        say("with this stack limit", soft as i64);
        ask(
            "as many bytes as there may be",
            file,
            list(args, exactly(all)),
            NULL,
        );
        ask("one more", file, list(args, exactly(all + 1)), NULL);
    }
    // There the pointers don't count.
    limit_the_stack(2 * PAGE as u64);
    let rest = 2 * PAGE - 8 - c"/no_program".to_bytes_with_nul().len() - 100;
    let many = |more: usize| times(100, good(1)).chain([good(rest + more)]);
    ask("two pages of many strings", file, list(args, many(0)), NULL);
    ask("one byte more", file, list(args, many(1)), NULL);
    exit(0)
}
