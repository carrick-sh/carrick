//! The tests of `kernel/memory.rs` that run a program's machine code. So only a real CPU can.
use crate::{
    cx::Cx,
    space_tests::{self, Active, RUN, WRITE, map, protect, put, range, va},
};
use carrick_arch::{Access, PAGE, Trap, UserVa};
use carrick_wire::bytes_of;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "code_runs_once_it_may" => code_runs_once_it_may(cx),
        "code_runs_whichever_way_it_comes" => code_runs_whichever_way_it_comes(cx),
        _ => return false,
    }
    true
}

/// A program that puts `n` in a register and calls the kernel.
fn says(n: u16) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return 0xb8 | u64::from(n) << 8 | 0x050f << 40; // mov eax, n; syscall
    #[cfg(target_arch = "aarch64")]
    return 0xd280_0000 | u64::from(n) << 5 | 0xd400_0001 << 32; // movz x0, n; svc 0
}
/// Runs what is at `at`, and returns what it said.
fn run(at: UserVa) -> (Trap, u64) {
    let (trap, regs) = space_tests::run(at);
    #[cfg(target_arch = "x86_64")]
    return (trap, regs.rax);
    #[cfg(target_arch = "aarch64")]
    return (trap, regs.general[0]);
}
/// The way of every program's code: written, made runnable, and run at once, by every CPU. The page is
/// always the same, so a CPU could still have the code of last time.
pub fn code_runs_once_it_may(cx: &mut Cx) {
    static CODE: AtomicU64 = AtomicU64::new(0);
    let space = Active::shared(cx);
    let first = cx.cpu.0 == 0;
    if first {
        let at = map(cx, &space, None, 1, WRITE).expect("room");
        CODE.store(at.get(), SeqCst);
    }
    cx.meet();
    let at = va(CODE.load(SeqCst));
    for round in 0..cx.rounds() {
        let n = round as u16;
        if first {
            let mut code = [0; 8];
            code.copy_from_slice(bytes_of(&says(n)));
            put(cx, &space, at.get(), &mut code).expect("it may be written");
        }
        cx.meet();
        let access = Access::Execute;
        assert_eq!(
            run(at).0,
            Trap::PageFault { va: at, access },
            "it may not run"
        );
        cx.meet();
        if first {
            protect(cx, &space, range(at, 1), Some(RUN)).expect("it\'s mapped");
        }
        cx.meet();
        let says = (Trap::Syscall { imm: 0 }, u64::from(n));
        assert_eq!(run(at), says, "a CPU ran old code");
        assert_eq!(
            put(cx, &space, at.get(), &mut [0]),
            Err(0),
            "it may not be written"
        );
        cx.meet();
        if first {
            protect(cx, &space, range(at, 1), Some(WRITE)).expect("it\'s mapped");
        }
        cx.round_done();
    }
}

/// Two other ways to a page that may run: its rights had all gone, or it could run from the start. Then it
/// holds zeros, and not what another program ran there. The last of several pages, not the first.
pub fn code_runs_whichever_way_it_comes(cx: &mut Cx) {
    const PAGES: usize = 3;
    let page = |at: UserVa, n: usize| va(at.get() + (n * PAGE) as u64);
    for round in 0..cx.rounds() {
        let n = round as u16;
        let space = Active::own(cx);
        let at = map(cx, &space, None, PAGES, WRITE).expect("room");
        let last = page(at, PAGES - 1);
        let mut code = [0; 8];
        code.copy_from_slice(bytes_of(&says(n)));
        put(cx, &space, last.get(), &mut code).expect("it may be written");
        for rights in [None, Some(RUN)] {
            protect(cx, &space, range(at, PAGES), rights).expect("it's mapped");
        }
        let says = (Trap::Syscall { imm: 0 }, u64::from(n));
        assert_eq!(run(last), says, "a CPU ran old code");
        drop(space);
        cx.drain();

        // Enough of them, so that the frame with the old code is among them.
        const MORE: usize = 16;
        let space = Active::own(cx);
        let at = map(cx, &space, None, MORE, RUN).expect("room");
        for n in 0..MORE {
            let (trap, _) = run(page(at, n));
            let old = matches!(trap, Trap::Syscall { .. });
            assert!(!old, "a CPU ran old code, and it was another program's");
        }
        drop(space);
        cx.drain();
        cx.round_done();
    }
}
