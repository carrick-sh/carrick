//! Leaving an `SA_ONSTACK` handler with `siglongjmp` must not leave the thread
//! permanently marked as executing on the alternate signal stack.
//!
//! Linux treats the handler as gone once userspace jumps back to the saved
//! context: a later `sigaltstack(NULL, &old)` query does not report
//! `SS_ONSTACK`, changing the altstack is allowed, and a later signal can use
//! the configured altstack again. Carrick used to track altstack activity only
//! with frames popped by `rt_sigreturn`, so `siglongjmp` stranded stale
//! `SS_ONSTACK` state.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering::SeqCst};

const LEN: usize = 64 * 1024;

/// More than a `jmp_buf` needs on either CPU.
#[repr(C, align(16))]
struct Place(#[allow(dead_code)] [usize; 64]);
static mut PLACE: Place = Place([0; 64]);

static SIGNAL: AtomicI32 = AtomicI32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);
static ADDRESS: AtomicUsize = AtomicUsize::new(0);
static STACK: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    #[link_name = "__sigsetjmp"]
    fn sigsetjmp(place: *mut Place, with_signals: i32) -> i32;
    fn siglongjmp(place: *mut Place, answer: i32) -> !;
}
fn notes(signal: i32, info: *mut libc::siginfo_t) {
    let here = 0_u8;
    SIGNAL.store(signal, SeqCst);
    STACK.store((&raw const here) as usize, SeqCst);
    unsafe {
        CODE.store((*info).si_code, SeqCst);
        if [libc::SIGSEGV, libc::SIGBUS].contains(&signal) {
            ADDRESS.store((*info).si_addr() as usize, SeqCst);
        }
    }
}
extern "C" fn jumps(signal: i32, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    notes(signal, info);
    unsafe { siglongjmp(&raw mut PLACE, 1) }
}
extern "C" fn returns(signal: i32, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    notes(signal, info);
}
type Handler = extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void);
fn handles(signal: i32, by: Option<Handler>, flags: i32) {
    unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        action.sa_sigaction = by.map_or(libc::SIG_DFL, |by| by as usize);
        action.sa_flags = flags | libc::SA_SIGINFO;
        must(libc::sigaction(signal, &action, core::ptr::null_mut()));
    }
}
/// Whether the handler jumped back here out of this. Nothing else is in this function: its variables might have any value after the jump.
#[inline(never)]
fn jumped(does: &dyn Fn()) -> bool {
    if unsafe { sigsetjmp(&raw mut PLACE, 1) } != 0 {
        return true;
    }
    does();
    false
}
fn fault(at: *mut u8) -> bool {
    jumped(&|| {
        unsafe { at.read_volatile() };
    })
}
fn said(who: &str, jumped: bool, at: *mut u8) {
    let (signal, code) = (SIGNAL.load(SeqCst), CODE.load(SeqCst));
    let right = ADDRESS.load(SeqCst) == at as usize;
    println!("{who}_jumped={jumped} signal={signal} code={code} its_address={right}");
}
fn stack(at: *mut u8) -> libc::stack_t {
    libc::stack_t {
        ss_sp: at.cast(),
        ss_flags: 0,
        ss_size: LEN,
    }
}
fn is_on_it() -> bool {
    unsafe {
        let mut now: libc::stack_t = core::mem::zeroed();
        must(libc::sigaltstack(core::ptr::null(), &mut now));
        now.ss_flags & libc::SS_ONSTACK != 0
    }
}
fn main() {
    let page = page();
    let (ours, both) = (
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    let stacks = [(); 2].map(|()| map(-1, 0, LEN, both, ours));
    handles(libc::SIGSEGV, Some(jumps), 0);
    handles(libc::SIGBUS, Some(jumps), 0);
    // A page that nobody has. Nothing is printed between: that may take memory there.
    let nobodys = map(-1, 0, page, libc::PROT_READ, ours);
    unmap(nobodys, page);
    let back = fault(nobodys);
    // A child whose signal does what it does by itself, and one that lets no such signal come.
    let plain = in_a_child(|| {
        handles(libc::SIGSEGV, None, 0);
        unsafe { nobodys.read_volatile() }.into()
    });
    let blocked = in_a_child(|| unsafe {
        let mut set: libc::sigset_t = core::mem::zeroed();
        must(libc::sigaddset(&mut set, libc::SIGSEGV));
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            core::ptr::null_mut(),
        ));
        nobodys.read_volatile().into()
    });
    said("nobodys_page", back, nobodys);
    println!("plain={}", how(plain));
    println!("blocked={}", how(blocked));
    // A page behind the end of a file.
    let path = at("carrick-fault");
    let file = new(&path);
    cut(file, page);
    let there = map(file, 0, 2 * page, libc::PROT_READ, libc::MAP_SHARED);
    let behind = unsafe { there.add(page) };
    said("behind_the_end", fault(behind), behind);
    unmap(there, 2 * page);
    close(file);
    remove(&path);

    // A handler on a stack of its own that jumps away from it. The kernel then finds the thread on its first stack again, so the other
    // one may be changed.
    must(unsafe { libc::sigaltstack(&stack(stacks[0]), core::ptr::null_mut()) });
    let was_on = |nth: usize| {
        (stacks[nth] as usize..stacks[nth] as usize + LEN).contains(&STACK.load(SeqCst))
    };
    handles(libc::SIGUSR1, Some(jumps), libc::SA_ONSTACK);
    let raises = || assert_eq!(unsafe { libc::raise(libc::SIGUSR1) }, 0, "raise");
    println!("jumped={} was_on={}", jumped(&raises), was_on(0));
    println!("still_on_it={}", is_on_it());
    let error = refused(unsafe { libc::sigaltstack(&stack(stacks[1]), core::ptr::null_mut()) });
    println!("another_stack={error}");
    handles(libc::SIGUSR1, Some(returns), libc::SA_ONSTACK);
    raises();
    println!("was_on_the_other={} still_on_it={}", was_on(1), is_on_it());
}
