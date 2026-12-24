//! Four threads start programs at once, each 50 times: `vfork`, `execve`, and a wait for that child. While a child still
//! shares the memory, only the thread that made it stands still. The other three go on, and make children of their own.

use conformance_probes::{Child, report};
use slice5::must;
use std::ffi::CString;

#[path = "../slice5/mod.rs"]
mod slice5;

const THREADS: usize = 4;
const TIMES: usize = 50;

/// Like `vfork`, and the child only makes calls. It has the stack of its parent, and so it must not return from here.
#[cfg(target_arch = "aarch64")]
unsafe fn start(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32 {
    let flags = (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64;
    let mut pid = flags;
    core::arch::asm!(
        "svc 0",
        "cbnz x0, 2f",
        "mov x0, x20",
        "mov x1, x21",
        "mov x2, x22",
        "mov x8, {execve}",
        "svc 0",
        "mov x0, 127",
        "mov x8, {exit}",
        "svc 0",
        "2:",
        execve = const libc::SYS_execve,
        exit = const libc::SYS_exit,
        inout("x0") pid,
        inout("x1") 0u64 => _,
        inout("x2") 0u64 => _,
        in("x3") 0u64,
        in("x4") 0u64,
        inout("x8") libc::SYS_clone => _,
        in("x20") path,
        in("x21") argv,
        in("x22") envp,
    );
    pid as i32
}
#[cfg(target_arch = "x86_64")]
unsafe fn start(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32 {
    let flags = (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64;
    let mut pid = libc::SYS_clone;
    core::arch::asm!(
        "syscall",
        "test rax, rax",
        "jnz 2f",
        "mov rdi, r12",
        "mov rsi, r13",
        "mov rdx, r14",
        "mov eax, {execve}",
        "syscall",
        "mov edi, 127",
        "mov eax, {exit}",
        "syscall",
        "2:",
        execve = const libc::SYS_execve,
        exit = const libc::SYS_exit,
        inout("rax") pid,
        inout("rdi") flags => _,
        inout("rsi") 0u64 => _,
        inout("rdx") 0u64 => _,
        in("r10") 0u64,
        in("r8") 0u64,
        in("r12") path,
        in("r13") argv,
        in("r14") envp,
        out("rcx") _,
        out("r11") _,
    );
    pid as i32
}

/// How many of its children ended with 7, which only the new program does.
fn start_many(path: &CString) -> usize {
    let argv = [
        path.as_ptr().cast(),
        c"child".as_ptr().cast(),
        core::ptr::null(),
    ];
    let envp = [core::ptr::null()];
    let started = (0..TIMES).map(|_| unsafe {
        let pid = start(path.as_ptr().cast(), argv.as_ptr(), envp.as_ptr());
        if pid < 0 {
            // Linux gives the error itself, and the C library didn't make this call.
            *libc::__errno_location() = -pid;
            must(-1);
        }
        Child::of(pid).ended()
    });
    let well = |&status: &i32| libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 7;
    started.filter(well).count()
}

fn main() {
    let mut args = std::env::args();
    let path = CString::new(args.next().unwrap()).unwrap();
    if args.next().is_some() {
        std::process::exit(7);
    }
    let threads: Vec<_> = (0..THREADS)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || start_many(&path))
        })
        .collect();
    let well: usize = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .sum();
    report!(
        children_ended_well = well,
        all_of_them = well == THREADS * TIMES,
    );
}
