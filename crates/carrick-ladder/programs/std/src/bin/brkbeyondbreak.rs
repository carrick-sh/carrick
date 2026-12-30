//! Pages past the program break are not mapped, before or after an execve.
//!
//! brk(2): the program break is the end of the process's data segment. To raise it gives the process memory, and to lower it
//! takes that away. So whoever reads, writes or runs what is beyond it gets SIGSEGV, after a change to a lower break too, and
//! execve(2) leaves nothing of the old program's memory.
//!
//! The page doesn't say what holds between the break and the end of its page, or whether memory from `brk` can be run. This
//! prints what Linux does there.
//!
//! In the old carrick it did: the new image could read, write and run what the previous one had left there.
//!
//! This makes the call `brk` itself, because musl's `sbrk` refuses every change. Nothing is allocated until the break is
//! back where it was, so the C library's own heap stays right.

use conformance_probes::Child;
use faults::{note_faults, read, run, write};
use slice5::must;

#[path = "../slice5/faults.rs"]
mod faults;

#[path = "../slice5/mod.rs"]
mod slice5;

const PAGE: u64 = 4096;
const EXEC_FILL: u64 = 4 * 1024 * 1024;
const AFTER_EXEC: [(&str, u64); 4] = [
    ("next_page", 0),
    ("plus_64k", 64 * 1024),
    ("plus_1m", 1024 * 1024),
    ("plus_3m", 3 * 1024 * 1024),
];

unsafe fn brk(to: u64) -> u64 {
    libc::syscall(libc::SYS_brk, to) as u64
}

fn page_up(at: u64) -> u64 {
    at.next_multiple_of(PAGE)
}

unsafe fn check(at: u64) -> [(i32, i32); 3] {
    [read(at), write(at), run(at)]
}

fn report(what: &str, results: [(i32, i32); 3]) {
    for (kind, (signal, code)) in ["read", "write", "exec"].iter().zip(results) {
        println!("{what}_{kind} signal={signal} code={code}");
    }
}

unsafe fn before_exec() {
    let initial = brk(0);
    let aligned = page_up(initial);
    let mut moved = brk(aligned) == aligned;
    moved &= brk(aligned + 100) == aligned + 100;
    let same_page = check(aligned + 104);
    let next_page = check(aligned + PAGE);
    let grown = aligned + 16 * PAGE;
    moved &= brk(grown) == grown;
    let written = (0..16).all(|page| write(aligned + page * PAGE) == (0, 0));
    moved &= brk(aligned) == aligned;
    let after_shrink = check(aligned + 4 * PAGE);
    moved &= brk(grown) == grown;
    let regrown_zero = ((aligned + 4 * PAGE) as *const u32).read_volatile() == 0;

    // A child has the same break, and moves only its own.
    let pid = must(libc::fork());
    if pid == 0 {
        let inside = read(aligned + 4 * PAGE) == (0, 0);
        let beyond = read(grown + PAGE) == (libc::SIGSEGV, 1);
        brk(aligned);
        let shrunk = read(aligned + 4 * PAGE) == (libc::SIGSEGV, 1);
        libc::_exit(i32::from(inside) | i32::from(beyond) << 1 | i32::from(shrunk) << 2);
    }
    let child = Child::of(pid).ended();
    let parent = read(aligned + 4 * PAGE);
    moved &= brk(initial) == initial;

    println!("brk_moves={moved} written={written}");
    report("same_page", same_page);
    report("next_page", next_page);
    report("after_shrink", after_shrink);
    println!("regrown_zero={regrown_zero}");
    let child = libc::WEXITSTATUS(child);
    println!("child_inside_read={}", child & 1 != 0);
    println!("child_beyond_faults={}", child & 2 != 0);
    println!("child_shrunk_faults={}", child & 4 != 0);
    println!("parent_read signal={} code={}", parent.0, parent.1);

    let from = page_up(brk(0));
    let to = from + EXEC_FILL;
    let grown = brk(to) == to;
    let filled = (from..to)
        .step_by(PAGE as usize)
        .all(|page| write(page) == (0, 0));
    println!("exec_fill={}", grown && filled);
    let argv = [
        c"brkbeyondbreak".as_ptr(),
        c"after-exec".as_ptr(),
        core::ptr::null(),
    ];
    libc::execv(c"/proc/self/exe".as_ptr(), argv.as_ptr());
    panic!("execv: {}", conformance_probes::errno());
}

fn main() {
    unsafe {
        note_faults();
        if std::env::args_os().len() == 1 {
            before_exec();
        }
        let aligned = page_up(brk(0));
        let results = AFTER_EXEC.map(|(_, offset)| check(aligned + offset));
        for ((name, _), result) in AFTER_EXEC.iter().zip(results) {
            report(&format!("after_exec_{name}"), result);
        }
    }
}
