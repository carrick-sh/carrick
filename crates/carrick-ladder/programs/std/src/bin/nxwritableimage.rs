//! Writable memory a process did not map PROT_EXEC does not execute.
//!
//! Linux maps each part of a program with that part's permissions, so `.data` and `.bss` are read/write and
//! non-executable. The main stack, the `brk` heap and an anonymous read/write mapping are non-executable too. An
//! instruction fetch from any of them is SIGSEGV with SEGV_ACCERR.
//!
//! The old carrick ran code from all but the last, in the first image, in a forked child and after an execve. So each of
//! the three tries every place: it writes a function there that only returns, and calls it.
//!
//! This makes the call `brk` itself, because musl's `sbrk` refuses every change.

use conformance_probes::{Child, errno};
use core::ptr::null_mut;
use faults::{fill_with_returns, note_faults, run};
use slice5::must;

#[path = "../slice5/faults.rs"]
mod faults;

#[path = "../slice5/mod.rs"]
mod slice5;

const PAGE: usize = 4096;
static mut DATA: [u32; 16] = [1; 16];
static mut BSS: [u32; 16] = [0; 16];

unsafe fn runs(code: *mut u32) -> (i32, i32) {
    fill_with_returns(code.cast(), 4);
    run(code as u64)
}

#[inline(never)]
unsafe fn runs_on_the_stack() -> (i32, i32) {
    let mut stack = [0u32; 16];
    let result = runs(stack.as_mut_ptr());
    core::hint::black_box(&mut stack);
    result
}

unsafe fn runs_in_the_brk_heap() -> (i32, i32) {
    let start = libc::syscall(libc::SYS_brk, 0) as usize;
    let page = start.next_multiple_of(PAGE);
    let end = libc::syscall(libc::SYS_brk, page + PAGE) as usize;
    assert_eq!(end, page + PAGE, "brk");
    let result = runs(page as *mut u32);
    libc::syscall(libc::SYS_brk, start);
    result
}

unsafe fn runs_in_a_mapping() -> (i32, i32) {
    let mapping = libc::mmap(
        null_mut(),
        PAGE,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    assert_ne!(mapping, libc::MAP_FAILED, "mmap: {}", errno());
    let result = runs(mapping.cast());
    must(libc::munmap(mapping, PAGE));
    result
}

unsafe fn report(who: &str) {
    let mut heap = Box::new([0u32; 16]);
    for (place, (signal, code)) in [
        ("data", runs((&raw mut DATA).cast())),
        ("bss", runs((&raw mut BSS).cast())),
        ("stack", runs_on_the_stack()),
        ("brk_heap", runs_in_the_brk_heap()),
        ("malloc_heap", runs(heap.as_mut_ptr())),
        ("mmap_rw", runs_in_a_mapping()),
    ] {
        println!("{who}_{place}_exec signal={signal} code={code}");
    }
}

fn main() {
    unsafe {
        note_faults();
        if std::env::args_os().len() > 1 {
            report("after_exec");
            return;
        }
        report("first");
        let pid = must(libc::fork());
        if pid == 0 {
            report("child");
            libc::_exit(0);
        }
        println!("child_status={}", Child::of(pid).ended());
        let argv = [
            c"nxwritableimage".as_ptr(),
            c"after-exec".as_ptr(),
            core::ptr::null(),
        ];
        libc::execv(c"/proc/self/exe".as_ptr(), argv.as_ptr());
        panic!("execv: {}", errno());
    }
}
