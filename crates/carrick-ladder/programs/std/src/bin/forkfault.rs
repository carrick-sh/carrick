//! Fault delivery in a forked (NOT exec'd) child: LTP's tst_test framework
//! forks and runs the test function in the child, so a synchronous SIGSEGV
//! there must be delivered to the child's handler exactly as in the parent.
//! The x86/KVM lane historically crashed the whole child with a KVM_RUN
//! EFAULT instead of injecting the handler (LTP mmap05's TBROK "Child
//! returned with 125"). Bounded: the child recovers via mprotect-in-handler
//! (the same pattern as `roprotect`), the parent waitpid()s with a status
//! check, and nothing blocks indefinitely (a wedged child is killed by the
//! harness case deadline).

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::must;
use slice6::{at, close, cut, how, in_a_child, map, new, page, remove};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering::SeqCst};

static FAULTS: AtomicUsize = AtomicUsize::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);
static PLACE: AtomicUsize = AtomicUsize::new(0);
/// The page is there, and nobody may touch it: sigaction(2).
const SEGV_ACCERR: i32 = 2;

type Handler = extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void);

extern "C" fn repairs(_: i32, why: *mut libc::siginfo_t, _: *mut libc::c_void) {
    if FAULTS.fetch_add(1, SeqCst) > 8 {
        unsafe { libc::_exit(3) }
    }
    CODE.store(unsafe { (*why).si_code }, SeqCst);
    let page_there = PLACE.load(SeqCst) as *mut libc::c_void;
    unsafe {
        must(libc::mprotect(
            page_there,
            page(),
            libc::PROT_READ | libc::PROT_WRITE,
        ))
    };
}
extern "C" fn ends(_: i32, why: *mut libc::siginfo_t, _: *mut libc::c_void) {
    unsafe { libc::_exit(if (*why).si_code == SEGV_ACCERR { 0 } else { 1 }) }
}
fn on_a_fault(handler: Handler) {
    unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        action.sa_sigaction = handler as usize;
        action.sa_flags = libc::SA_SIGINFO;
        must(libc::sigaction(
            libc::SIGSEGV,
            &action,
            core::ptr::null_mut(),
        ));
    }
}
/// The handler makes the page readable, and the same read goes on.
fn memory() -> i32 {
    on_a_fault(repairs);
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    let there = map(-1, 0, page(), libc::PROT_NONE, flags);
    PLACE.store(there as usize, SeqCst);
    unsafe { there.read_volatile() };
    match (FAULTS.load(SeqCst), CODE.load(SeqCst)) {
        (1, SEGV_ACCERR) => 0,
        (0, _) => 2,
        _ => 1,
    }
}
fn main() {
    println!("memory={}", how(in_a_child(memory)));
    // The same in a shared mapping of a file. The handler ends the child.
    let path = at("forkfault_file");
    let file = new(&path);
    cut(file, page());
    let of_a_file = in_a_child(|| {
        on_a_fault(ends);
        let there = map(file, 0, page(), libc::PROT_NONE, libc::MAP_SHARED);
        unsafe { there.read_volatile() };
        2
    });
    println!("file={}", how(of_a_file));
    close(file);
    remove(&path);
}
