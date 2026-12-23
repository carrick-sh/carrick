//! The tests of `kernel/memory.rs` that run a program's machine code. So only a real CPU can.
use crate::{
    cx::Cx,
    shared_tests,
    space_tests::{self, Active, RUN, WRITE, map, protect, put, range, va},
    start,
};
use carrick_arch::{Access, Arch, PAGE, Ticks, Trap, UserRegs, UserVa};
use carrick_ladder::one_each::Cpu;
use carrick_wire::bytes_of;
use core::sync::atomic::{
    AtomicU64,
    Ordering::{Relaxed, SeqCst},
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "code_runs_once_it_may" => code_runs_once_it_may(cx),
        "code_runs_whichever_way_it_comes" => code_runs_whichever_way_it_comes(cx),
        "a_big_space_is_written_again" => a_big_space_is_written_again(cx),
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

/// A program that writes one byte into each page from one address up to another, and calls the kernel.
#[cfg(target_arch = "x86_64")]
const WRITES_EACH_PAGE: [u64; 3] = [
    0x0010_00c7_8148_0788, // l: mov [rdi], al; add rdi, 4096
    0x050f_f272_f739_4800, // cmp rdi, rsi; jb l; syscall
    0,
];
#[cfg(target_arch = "aarch64")]
const WRITES_EACH_PAGE: [u64; 3] = [
    0x9140_0421_3900_0020, // l: strb w0, [x1]; add x1, x1, 4096
    0x54ff_ffa3_eb02_003f, // cmp x1, x2; b.lo l
    0xd400_0001,           // svc 0
];
fn regs(code: UserVa, from: UserVa, to: u64) -> <Cpu as Arch>::Regs {
    let mut regs = <Cpu as Arch>::Regs::start(code, code);
    #[cfg(target_arch = "x86_64")]
    let [first, end] = [&mut regs.rdi, &mut regs.rsi];
    #[cfg(target_arch = "aarch64")]
    let [_, first, end, ..] = &mut regs.general;
    (*first, *end) = (from.get(), to);
    regs
}
/// How long a program needs for one page if its space is large and it writes to each: when the page is its own, when it
/// has a child that has them all too, and when that child has gone. It prints nanoseconds, and wants nothing but the
/// right number of faults, because a machine that is busy with something else would fail it.
fn a_big_space_is_written_again(cx: &mut Cx) {
    const PAGES: usize = 6_000;
    let nanos = |from: Ticks| {
        let ticks = u128::from(Cpu::now().0 - from.0);
        let each = ticks * 1_000_000_000 / u128::from(start::record().counter_hz) / PAGES as u128;
        each as u64
    };
    if cx.cpu.0 == 0 {
        let parent = Active::own(cx).leave();
        let code = va(1 << 21);
        let first = va(1 << 30);
        Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(code), 1, WRITE).expect("room");
            let mut bytes = [0; 24];
            bytes.copy_from_slice(bytes_of(&WRITES_EACH_PAGE));
            put(cx, space, code.get(), &mut bytes).expect("it may be written");
            protect(cx, space, range(code, 1), Some(RUN)).expect("it's mapped");
            map(cx, space, Some(first), PAGES, WRITE).expect("room")
        });
        // Returns how many faults it had, and how long each page took.
        let writes = |cx: &mut Cx| {
            Active::with(cx, &parent, |cx, space| {
                let end = first.get() + (PAGES * PAGE) as u64;
                let mut regs = regs(code, first, end);
                let (from, mut faults) = (Cpu::now(), 0);
                loop {
                    match Cpu::enter_user(&mut regs) {
                        Trap::PageFault { va, access } => {
                            faults += 1;
                            space
                                .resolve(&mut cx.at, &cx.me, va, access)
                                .expect("it may do that");
                            // As a kernel does it before it goes back.
                            cx.drain()
                        }
                        Trap::Pending => _ = Cpu::cpu().pending.swap(0, SeqCst),
                        Trap::Syscall { .. } => break,
                        other => panic!("{other:?}"),
                    }
                }
                (faults, nanos(from))
            })
        };
        writes(cx);
        for _ in 0..cx.rounds() {
            let (own, own_ns) = writes(cx);
            let from = Cpu::now();
            let child = shared_tests::fork(cx, &parent);
            let fork_ns = nanos(from);
            let (shared, shared_ns) = writes(cx);
            drop(child);
            cx.drain();
            drop(shared_tests::fork(cx, &parent));
            cx.drain();
            let (last, last_ns) = writes(cx);
            assert_eq!([own, shared, last], [0, PAGES, PAGES], "faults");
            for (out, ns) in (cx.shared.out.iter()).zip([own_ns, fork_ns, shared_ns, last_ns]) {
                let least = out.load(Relaxed);
                if least == 0 || ns < least {
                    out.store(ns, Relaxed)
                }
            }
            cx.round_done()
        }
    } else {
        (0..cx.rounds()).for_each(|_| cx.round_done())
    }
    cx.meet()
}
