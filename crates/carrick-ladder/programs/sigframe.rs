#![no_std]
#![no_main]

//! signal(7), "Execution of signal handlers": before a handler runs, the kernel puts what the signal has interrupted on a stack. This asks
//! what happens if it can't write there, and what somebody hears who has a handler for SIGSEGV. The pages only say that a process without
//! one ends. Real Linux says the rest.
//!
//! How much the kernel writes depends on the CPU. Here it has either enough room for every one, or too little for each.
//!
//! - `sigframe` sends signals with calls.
//! - `sigframe faults` makes real faults, whose handler has no room or isn't there.
//! - `sigframe restorer` has a handler that nobody told where to return to.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

/// `stack_t`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Stack {
    at: u64,
    flags: u32,
    gap: u32,
    size: u64,
}
/// Enough for every CPU.
const PAGES: u64 = 16;
const SIZE: u64 = PAGES * PAGE as u64;
impl Stack {
    /// A stack of whole pages, with these rights.
    #[track_caller]
    fn with(rights: u64) -> Stack {
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let args = [0, SIZE, rights, PRIVATE_ANONYMOUS, u64::MAX, 0];
        Stack {
            at: must(call(MMAP, args)),
            flags: 0,
            gap: 0,
            size: SIZE,
        }
    }
    /// Only the first 256 bytes from the top may be written.
    #[track_caller]
    fn with_a_small_end() -> Stack {
        let stack = Stack::with(READ);
        let last = stack.at + SIZE - PAGE as u64;
        must(call(MPROTECT, [last, PAGE as u64, READ | WRITE]));
        Stack {
            size: SIZE - PAGE as u64 + 256,
            ..stack
        }
    }
    fn top(&self) -> u64 {
        self.at + self.size
    }
    /// mprotect(2) has ENOMEM for addresses where nothing is.
    #[track_caller]
    fn is_nowhere(&self) {
        const ENOMEM: i64 = -12;
        for page in 0..PAGES {
            let at = self.at + page * PAGE as u64;
            let answer = call(MPROTECT, [at, PAGE as u64, READ]);
            if answer != ENOMEM {
                stop(b"  something is where nothing should be: ", answer)
            }
        }
    }
    /// Handlers with SA_ONSTACK run there from now on.
    #[track_caller]
    fn set(&self) {
        must(call(SIGALTSTACK, [&raw const *self as u64, 0]));
    }
}
const NONE: u64 = 0;
const READ: u64 = 1;
const WRITE: u64 = 2;

/// What a handler for SIGSEGV hears, and it comes back.
fn say_faults() {
    say(b"      a handler has run ", how_many());
    heard(|info, _| {
        say(b"        signal ", info.signal.into());
        say(b"          errno ", info.error.into());
        say(b"          code ", info.code.into());
        let address = info.pid as u32 as u64 | u64::from(info.uid) << 32;
        say(b"          address ", address as i64);
    });
}
/// A child does this. If it gets on, it ends with 0. Whether there is a core dump is for the machine to say. That is the bit 128.
fn a_child(words: &[u8], does: impl FnOnce()) {
    title(words);
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    say(b"    it ends with ", (end_of(child) & !128).into());
}
/// SIGUSR1's handler would run on the stack that is set, and it hasn't got room there.
fn sends_itself_one() {
    static RUNS: AtomicU64 = AtomicU64::new(0);
    extern "C" fn runs(_: i32) {
        RUNS.fetch_add(1, Ordering::SeqCst);
    }
    Action {
        handler: runs as *const () as u64,
        flags: SA_ONSTACK | SA_RESTORER,
        mask: NONE_AT_ALL,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    send(SIGUSR1);
    title(b"      it goes on");
    say(
        b"      SIGUSR1's handler has run ",
        RUNS.load(Ordering::SeqCst) as i64,
    );
    say_faults();
    say_set(b"      blocked ", blocked());
    say_set(b"      waiting ", waiting());
}

/// The stack for handlers, in each way that is no good.
fn stacks() -> [(&'static [u8], Stack); 4] {
    let all: [(&[u8], Stack); 4] = [
        (b"  nothing is there", Stack::with(READ)),
        (b"  it may not be used", Stack::with(NONE)),
        (b"  it may only be read", Stack::with(READ)),
        (
            b"  only 256 bytes may be written",
            Stack::with_a_small_end(),
        ),
    ];
    // Last of all, or the next one would get its place.
    let (_, nothing) = all[0];
    must(call(MUNMAP, [nothing.at, SIZE]));
    nothing.is_nowhere();
    all
}
fn no_room() {
    let stacks = stacks();
    title(b"a handler has no room on its stack, and SIGSEGV does what it does by default");
    for (words, stack) in stacks {
        a_child(words, || {
            stack.set();
            sends_itself_one()
        });
    }
    title(b"SIGSEGV has a handler on the program's own stack");
    for (words, stack) in stacks {
        a_child(words, || {
            Action::heard(0).set(SIGSEGV);
            stack.set();
            sends_itself_one()
        });
    }
    title(b"nothing is there. SIGSEGV has a handler, or none");
    let (_, stack) = stacks[0];
    a_child(b"  a handler on the same stack", || {
        Action::heard(SA_ONSTACK).set(SIGSEGV);
        stack.set();
        sends_itself_one()
    });
    a_child(b"  a handler, and it's blocked", || {
        Action::heard(0).set(SIGSEGV);
        block_only(only(SIGSEGV));
        stack.set();
        sends_itself_one()
    });
    a_child(b"  it's ignored", || {
        Action::plain(IGNORE).set(SIGSEGV);
        stack.set();
        sends_itself_one()
    });
    a_child(b"  a handler with SA_RESETHAND", || {
        Action::heard(SA_RESETHAND).set(SIGSEGV);
        stack.set();
        sends_itself_one();
        let mut now = Action::UNKNOWN;
        let at = &raw mut now as u64;
        must(call(RT_SIGACTION, [SIGSEGV, 0, at, SET_LEN]));
        say(
            b"      SIGSEGV does what it does by default ",
            (now.handler == DEFAULT).into(),
        );
    });
    title(b"nothing is there, and the signal is SIGSEGV itself");
    a_child(b"  a child sends itself one", || {
        Action::heard(SA_ONSTACK).set(SIGSEGV);
        stack.set();
        send(SIGSEGV)
    });
}
/// A fault, whose signal has a handler that has no room.
fn a_fault_without_room() {
    title(b"a child reads where nothing is, and SIGSEGV's handler has no room");
    for (words, stack) in stacks() {
        a_child(words, || {
            Action::heard(SA_ONSTACK).set(SIGSEGV);
            stack.set();
            // SAFETY: this ends the child, as it should.
            unsafe { core::ptr::with_exposed_provenance::<u8>(NOWHERE as usize).read_volatile() };
        });
    }
}
/// Two signals come at once. One has no room, and the other one has.
fn another_comes_too() {
    let (_, stack) = stacks()[0];
    a_child(
        b"two signals come at once, and only the first one has no room",
        || {
            Action::heard(0).set(SIGSEGV);
            Action::heard(SA_ONSTACK).set(SIGUSR1);
            Action::heard(0).set(SIGUSR2);
            stack.set();
            block_only(EVERY_ONE);
            send(SIGUSR1);
            send(SIGUSR2);
            block_only(NONE_AT_ALL);
            say_heard(b"      handlers have run ");
        },
    );
}

/// A call, while the stack pointer is there.
fn with_a_stack_at(top: u64, nr: u64, args: [u64; 3]) -> i64 {
    let answer: i64;
    // SAFETY: the call uses no stack. Afterwards, the old one is there again. No handler runs on the new one, or it has room there.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "xchg rsp, {top}",
            "syscall",
            "xchg rsp, {top}",
            top = inout(reg) top => _,
            inout("rax") nr => answer,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            out("rcx") _,
            out("r11") _,
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "mov {old}, sp",
            "mov sp, {top}",
            "svc #0",
            "mov sp, {old}",
            old = out(reg) _,
            top = in(reg) top,
            in("x8") nr,
            inout("x0") args[0] => answer,
            in("x1") args[1],
            in("x2") args[2],
        );
    }
    answer
}
/// The program's own stack is no good, as it is for one that has used it up.
fn its_own_stack() {
    let good = Stack::with(READ | WRITE);
    let me = |signal: u64| {
        let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
        [process, thread, signal]
    };
    title(b"a program's own stack is no good, and a signal comes");
    for (words, stack) in stacks() {
        a_child(words, || {
            Action::heard(0).set(SIGUSR1);
            with_a_stack_at(stack.top(), TGKILL, me(SIGUSR1));
        });
        a_child(b"    SIGSEGV has a handler on a good one", || {
            Action::heard(0).set(SIGUSR1);
            Action::heard(SA_ONSTACK).set(SIGSEGV);
            good.set();
            let answer = with_a_stack_at(stack.top(), TGKILL, me(SIGUSR1));
            say(b"      it goes on, and its call has answered ", answer);
            say_faults();
        });
        a_child(b"    SIGUSR1 has a handler on a good one", || {
            Action::heard(SA_ONSTACK).set(SIGUSR1);
            good.set();
            let answer = with_a_stack_at(stack.top(), TGKILL, me(SIGUSR1));
            say(b"      its call has answered ", answer);
            say_heard(b"      handlers have run ");
        });
    }
}
/// `rt_sigreturn` takes what is on the stack, and nothing is there.
fn nothing_to_go_back_to() {
    let good = Stack::with(READ | WRITE);
    let [(words, stack), ..] = stacks();
    title(b"rt_sigreturn, and nothing is on the stack that it could take");
    a_child(words, || {
        with_a_stack_at(stack.at, RT_SIGRETURN, [0; 3]);
    });
    a_child(
        b"  SIGSEGV has a handler, which ends the child with 5",
        || {
            extern "C" fn ends(_: i32, info: *const Info) {
                // SAFETY: the kernel has given it one.
                let info = unsafe { *info };
                say(b"      code ", info.code.into());
                let address = info.pid as u32 as u64 | u64::from(info.uid) << 32;
                say(b"      address ", address as i64);
                exit(5)
            }
            Action {
                handler: ends as *const () as u64,
                ..Action::heard(SA_ONSTACK)
            }
            .set(SIGSEGV);
            good.set();
            with_a_stack_at(stack.at, RT_SIGRETURN, [0; 3]);
        },
    );
}
/// The handler itself is no good.
fn a_handler_nowhere() {
    extern "C" fn says_where(_: i32, info: *const Info) {
        // SAFETY: the kernel has given it one.
        let info = unsafe { *info };
        say(b"      code ", info.code.into());
        let address = info.pid as u32 as u64 | u64::from(info.uid) << 32;
        say(b"      address ", address as i64);
        say_set(b"      blocked ", blocked());
        exit(5)
    }
    title(b"a handler where nothing is");
    let nowhere = Action {
        handler: NOWHERE,
        mask: only(SIGUSR2),
        ..Action::heard(0)
    };
    a_child(b"  by default", || {
        nowhere.set(SIGUSR1);
        send(SIGUSR1)
    });
    a_child(
        b"  SIGSEGV has a handler, which ends the child with 5",
        || {
            nowhere.set(SIGUSR1);
            Action {
                handler: says_where as *const () as u64,
                mask: NONE_AT_ALL,
                ..Action::heard(0)
            }
            .set(SIGSEGV);
            send(SIGUSR1)
        },
    );
}
/// On x86-64, a program has to say where a handler returns to. On arm64, the kernel has a place for that.
fn without_a_restorer() {
    a_child(b"a handler without SA_RESTORER", || {
        let mut action = Action::heard(0);
        action.flags &= !SA_RESTORER;
        action.restorer = 0;
        action.set(SIGUSR1);
        send(SIGUSR1);
        say_heard(b"      it goes on. Handlers have run ")
    });
}

fn main(start: Start) {
    no_core_dumps();
    block_only(NONE_AT_ALL);
    match start.part {
        b"" => {
            no_room();
            another_comes_too();
            its_own_stack();
            nothing_to_go_back_to()
        }
        b"faults" => {
            a_fault_without_room();
            a_handler_nowhere()
        }
        b"restorer" => without_a_restorer(),
        _ => no_such_part(),
    }
}
