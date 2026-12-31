//! x86-64 probes from the #4422 review, adapted as permanent guest checks.
use crate::support::*;

#[cfg(target_arch = "x86_64")]
mod imp {
    use super::*;
    use carrick_arch::*;
    use carrick_bare::Meeting;

    const CODE: u64 = 0x40_0000;
    const SP: u64 = 0x80_0000;
    const RW: Rights = Rights {
        write: true,
        execute: false,
    };
    const RO: Rights = Rights {
        write: false,
        execute: false,
    };

    fn make_space(code: &[u8]) -> Space {
        let space = Space::new();
        space.map(SP - 4096, new_frame(), RW);
        space.map_code(CODE, code, 1);
        space.activate();
        space
    }
    fn start() -> Regs {
        Regs::start(user(CODE), user(SP))
    }

    /// One program loads DS, ES, FS and GS; a second program in a fresh space with default `Extra`
    /// reads four zeros; restoring the first program's `Extra` restores all four selectors and both
    /// bases; and a forged `Extra` with kernel or invalid selectors yields four zeros cleanly.
    pub fn selectors(cx: &mut Cx) {
        // mov eax, 0x2b; mov ds, eax; mov es, eax; mov fs, eax; mov eax, 0x33; mov gs, eax; syscall
        make_space(&[
            0xb8, 0x2b, 0, 0, 0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xe0, 0xb8, 0x33, 0, 0, 0, 0x8e,
            0xe8, 0x0f, 0x05,
        ]);
        let mut a = Extra::default();
        a.fs_base = 0x1234_5678;
        a.gs_base = 0x8765_4321;
        A::load_extra(&a);
        assert_eq!(enter_user(&mut start()), Trap::Syscall { imm: 0 });
        A::save_extra(&mut a);
        // `mov fs, 0x2b` and `mov gs, 0x33` inside program A reset both bases to the descriptor
        // base (0) per Intel SDM Vol. 2 `MOV` / AMD64 APM Vol. 2.
        assert_eq!((a.ds, a.es, a.fs, a.gs), (0x2b, 0x2b, 0x2b, 0x33));
        assert_eq!((a.fs_base, a.gs_base), (0, 0));

        // Now set non-zero bases alongside non-zero selectors in `Extra` and verify `load_extra`
        // preserves both across `iretq` and `syscall`.
        (a.fs_base, a.gs_base) = (0x1234_5678, 0x8765_4321);
        // mov ebx, ds; mov ebp, es; mov esi, fs; mov edi, gs; syscall
        make_space(&[0x8c, 0xdb, 0x8c, 0xc5, 0x8c, 0xe6, 0x8c, 0xef, 0x0f, 0x05]);
        A::load_extra(&Extra::default());
        let mut regs = start();
        assert_eq!(enter_user(&mut regs), Trap::Syscall { imm: 0 });
        assert_eq!(
            [regs.rbx, regs.rbp, regs.rsi, regs.rdi],
            [0; 4],
            "the last program's selectors leaked"
        );

        // Reload A's state and verify the program reads its own selectors and bases back.
        A::load_extra(&a);
        let mut regs = start();
        assert_eq!(enter_user(&mut regs), Trap::Syscall { imm: 0 });
        assert_eq!(
            [regs.rbx, regs.rbp, regs.rsi, regs.rdi],
            [0x2b, 0x2b, 0x2b, 0x33],
            "saved selectors did not survive switch"
        );
        let mut got = Extra::default();
        A::save_extra(&mut got);
        assert_eq!((got.ds, got.es, got.fs, got.gs), (0x2b, 0x2b, 0x2b, 0x33));
        assert_eq!(
            (got.fs_base, got.gs_base),
            (0x1234_5678, 0x8765_4321),
            "saved segment bases did not survive switch"
        );

        // Null selectors with non-zero RPL (`3`) are normalized to `0` to match `iretq`.
        let mut null3 = Extra::default();
        (null3.ds, null3.es, null3.fs, null3.gs) = (3, 3, 3, 3);
        A::load_extra(&null3);
        let mut regs = start();
        assert_eq!(enter_user(&mut regs), Trap::Syscall { imm: 0 });
        let mut got3 = Extra::default();
        A::save_extra(&mut got3);
        assert_eq!([regs.rbx, regs.rbp, regs.rsi, regs.rdi], [0; 4]);
        assert_eq!((got3.ds, got3.es, got3.fs, got3.gs), (0, 0, 0, 0));

        // A forged `Extra` carrying kernel/TSS/garbage selectors must be zeroed without faulting.
        let mut forged = Extra::default();
        (forged.ds, forged.es, forged.fs, forged.gs) = (0x08, 0x10, 0x40, 0x1234);
        A::load_extra(&forged);
        let mut regs = start();
        assert_eq!(enter_user(&mut regs), Trap::Syscall { imm: 0 });
        assert_eq!(
            [regs.rbx, regs.rbp, regs.rsi, regs.rdi],
            [0; 4],
            "forged selectors survived load_extra"
        );

        cx.shared.out[0].store(u64::from(cx.rounds()), Relaxed);
        cx.record_done(cx.rounds());
    }

    /// The top page of the 47-bit user half is reserved as a guard page (AMD pub 55449 erratum
    /// 1058), `user_u32` refuses the last three bytes, and `read_user` recovers cleanly on both the
    /// guard page and the canonical boundary.
    pub fn last_word(cx: &mut Cx) {
        const CANONICAL_USER_END: u64 = 1 << 47;
        assert_eq!(
            UserVa::END,
            CANONICAL_USER_END - PAGE as u64,
            "last page of 47-bit user half must be reserved"
        );
        for blocked in [
            UserVa::END,
            CANONICAL_USER_END - 1,
            CANONICAL_USER_END,
            0xffff_8000_0000_0000,
        ] {
            assert_eq!(UserVa::new(blocked), None, "allowed {blocked:#x}");
        }
        let space = make_space(&[0x0f, 0x05]);
        space.map(UserVa::END - PAGE as u64, new_frame(), RO);
        for delta in [1u64, 2, 3] {
            let at = user(UserVa::END - delta);
            assert_eq!(A::user_u32(at, UserOp::Load), Err(Refused), "END-{delta}");
            assert_eq!(
                A::user_u32(at, UserOp::CompareAndSwap { old: 0, new: 1 }),
                Err(Refused),
                "cas END-{delta}"
            );
        }
        assert_eq!(A::user_u32(user(UserVa::END - 4), UserOp::Load), Ok(0));
        // Crossing from the last usable page into the guard page stops at UserVa::END.
        let mut buf = [0x99u8; 8];
        // SAFETY: `UserVa::END - 4` is in the user half and `buf` is 8 writable bytes.
        let left = unsafe { A::read_user(buf.as_mut_ptr(), user(UserVa::END - 4), 8) };
        assert_eq!(left, 4, "copy past UserVa::END did not stop at guard page");
        assert_eq!(&buf[..4], &[0; 4]);
        // Entering user mode with a non-canonical PC must return `OutOfReach` without letting
        // `iretq` fault in ring 0.
        let mut regs = start();
        programs::set_pc(&mut regs, CANONICAL_USER_END);
        assert_eq!(
            A::enter_user(&mut regs).trap,
            Trap::Fault(UserFault::OutOfReach {
                va: CANONICAL_USER_END,
                access: Access::Execute,
            })
        );
        cx.shared.out[0].store(u64::from(cx.rounds()), Relaxed);
        cx.record_done(cx.rounds());
    }

    /// A program sets `AC` and loads selector 7 (LDT index 0, RPL 3) with a fake descriptor mapped
    /// at address 0. With `LDTR` cleared by `lldt 0`, the CPU raises `#GP` instead of reading
    /// address 0 (AMD pub 55449 erratum 1053).
    pub fn local_table(cx: &mut Cx) {
        // pushfq; or dword ptr [rsp], 0x40000; popfq; mov eax, 7; mov ds, eax; mov ebx, ds; syscall
        let space = make_space(&[
            0x9c, 0x81, 0x0c, 0x24, 0, 0, 4, 0, 0x9d, 0xb8, 7, 0, 0, 0, 0x8e, 0xd8, 0x8c, 0xdb,
            0x0f, 0x05,
        ]);
        let table = new_frame();
        // SAFETY: freshly allocated frame.
        unsafe { A::window(table).cast::<u64>().write(0x00cf_f300_0000_ffff) };
        space.map(0, table, RW);
        let mut regs = start();
        let trap = enter_user(&mut regs);
        assert_eq!(
            trap,
            Trap::Fault(UserFault::GeneralProtection),
            "ds={:#x}",
            regs.rbx
        );
        cx.shared.out[0].store(u64::from(cx.rounds()), Relaxed);
        cx.record_done(cx.rounds());
    }

    /// Single-stepping across `SYSCALL` must never deliver `#DB` into the kernel.
    pub fn step_over_syscall(cx: &mut Cx) {
        // pushfq; or dword ptr [rsp], 0x100; popfq; syscall; nop
        make_space(&[0x9c, 0x81, 0x0c, 0x24, 0, 1, 0, 0, 0x9d, 0x0f, 0x05, 0x90]);
        for round in 0..cx.rounds() {
            let mut regs = start();
            assert_eq!(
                enter_user(&mut regs),
                Trap::Syscall { imm: 0 },
                "round {round}"
            );
            assert_eq!(
                enter_user(&mut regs),
                Trap::Fault(UserFault::Step),
                "round {round} after syscall"
            );
            cx.record_done(round + 1);
        }
        cx.shared.out[0].store(u64::from(cx.rounds()), Relaxed);
    }

    /// Five instructions tell a program where the kernel keeps its tables, and what `CR0` says. If the CPU that the
    /// program is shown has UMIP, each of them faults on every CPU, and nothing comes back, neither in memory nor in
    /// a register. If it hasn't, they work, as they do on Linux there. `out[0]` says how many CPUs have it.
    pub fn tables_places(cx: &mut Cx) {
        const ANSWER: u64 = 0x60_0000;
        const NOTHING: u64 = 0xaaaa_aaaa_aaaa_aaaa;
        let page = |n: usize| CODE + (n * PAGE) as u64;
        let space = make_space(programs::ask_umip());
        for (n, ask) in programs::TABLE_QUESTIONS.iter().enumerate() {
            space.map_code(page(n + 1), (ask.code)(), 1);
        }
        let answer = new_frame();
        space.map(ANSWER, answer, RW);
        // SAFETY: nothing goes back, and all the kernel's uses are atomic.
        let answer = unsafe { A::window(answer).cast::<[AtomicU64; 2]>().as_ref() };

        // The program asks its CPU itself, as a library would.
        let mut regs = start();
        assert_eq!(enter_user(&mut regs), Trap::Syscall { imm: 0 });
        let has_umip = regs.rax & 1 << 2 != 0;
        if has_umip {
            cx.shared.out[0].fetch_add(1, Relaxed);
        }
        for round in 1..=cx.rounds() {
            for (n, ask) in programs::TABLE_QUESTIONS.iter().enumerate() {
                answer.iter().for_each(|word| word.store(NOTHING, Relaxed));
                let mut regs = Regs::start(user(page(n + 1)), user(SP));
                (regs.rax, regs.rdi) = (NOTHING, ANSWER);
                let trap = enter_user(&mut regs);
                let got = [regs.rax, answer[0].load(Relaxed), answer[1].load(Relaxed)];
                let name = ask.name;
                if has_umip {
                    assert_eq!(
                        (trap, got),
                        (Trap::Fault(UserFault::GeneralProtection), [NOTHING; 3]),
                        "a program read what only the kernel may know, with {name}"
                    );
                } else {
                    assert_eq!(
                        trap,
                        Trap::Syscall { imm: 0 },
                        "{name} on a CPU without UMIP"
                    );
                    assert_ne!(got, [NOTHING; 3], "{name} says nothing");
                }
            }
            cx.record_done(round);
        }
    }

    const SPACES: usize = 3;
    const PAGES: u64 = 8;
    const STORM_VA: u64 = 0x54_0000_0000;
    static STORM_SPACES: [AtomicU64; SPACES] = [const { AtomicU64::new(0) }; SPACES];
    static BUSY: [AtomicU64; SPACES] = [const { AtomicU64::new(0) }; SPACES];
    static FLOOR: [[AtomicU64; PAGES as usize]; SPACES] =
        [const { [const { AtomicU64::new(0) }; PAGES as usize] }; SPACES];
    static STORM_STOP: AtomicU32 = AtomicU32::new(0);
    static WRITERS_DONE: AtomicU32 = AtomicU32::new(0);
    static READERS_READY: AtomicU32 = AtomicU32::new(0);
    static READERS_READ: AtomicU32 = AtomicU32::new(0);

    /// A third of the CPUs unmap and poison pages across three spaces while the rest switch
    /// spaces, read, and idle.
    pub fn flush_storm(cx: &mut Cx) {
        let writers = (cx.cpus / 3).max(1);
        if cx.cpu == FIRST {
            for slot in &STORM_SPACES {
                let space = Space::new();
                for page in 0..PAGES {
                    space.map(STORM_VA + PAGE as u64 * page, new_frame(), RO);
                }
                let shared = new_bytes(size_of::<Space>()).cast::<Space>();
                // SAFETY: fresh memory of its own, which nobody frees.
                unsafe { shared.write(space) };
                slot.store(shared as u64, Release);
            }
        }
        let spaces: [&'static Space; SPACES] = core::array::from_fn(|i| {
            loop {
                match STORM_SPACES[i].load(Acquire) {
                    0 => core::hint::spin_loop(),
                    addr => {
                        // SAFETY: CPU 0 initialized each `Space` before publishing its address.
                        break unsafe { &*(addr as *const Space) };
                    }
                }
            }
        });
        let mut round = 0u32;
        if cx.cpu.0 >= writers {
            let i = cx.chance.below(SPACES as u64) as usize;
            let page = cx.chance.below(PAGES);
            spaces[i].activate();
            let mut got = 0u64;
            let to = (&raw mut got).cast();
            // SAFETY: writers wait for `READERS_READY`, so every page is still mapped.
            let left = unsafe { A::read_user(to, user(STORM_VA + PAGE as u64 * page), 8) };
            assert_eq!(left, 0, "initial storm read faulted");
            assert_eq!(got, 0, "initial storm read saw {got:#x}");
            READERS_READY.fetch_add(1, AcqRel);
            let mut my_reads = 0u64;
            while STORM_STOP.load(Acquire) == 0 {
                cx.follow_first();
                let i = cx.chance.below(SPACES as u64) as usize;
                let page = cx.chance.below(PAGES);
                spaces[i].activate();
                for _ in 0..cx.chance.below(60) {
                    let floor = FLOOR[i][page as usize].load(SeqCst);
                    let mut got = 0u64;
                    let to = (&raw mut got).cast();
                    // SAFETY: user address in active space, 8-byte kernel local.
                    let left = unsafe { A::read_user(to, user(STORM_VA + PAGE as u64 * page), 8) };
                    assert!(
                        left != 0 || (got >= floor && got >> 48 == 0),
                        "got={got:#x}, floor={floor:#x}"
                    );
                    if left == 0 {
                        cx.shared.out[0].fetch_add(1, Relaxed);
                        if my_reads == 0 {
                            cx.shared.out[1].fetch_add(1, Relaxed);
                            READERS_READ.fetch_add(1, Release);
                        }
                        my_reads += 1;
                    }
                }
                let next = cx.chance.below(6);
                if next < 2 {
                    A::activate_kernel();
                }
                if (1..3).contains(&next) {
                    A::cpu().pending.swap(0, SeqCst);
                    A::alarm(Some(Ticks(A::now().0 + cx.chance.below(200_000))));
                    A::idle();
                }
            }
            cx.record_done(cx.rounds());
        } else {
            let readers = cx.cpus - writers;
            while READERS_READY.load(Acquire) < readers {
                core::hint::spin_loop();
            }
            while round < cx.rounds() || READERS_READ.load(Acquire) < readers {
                if round < cx.rounds() {
                    round += 1;
                }
                let i = cx.chance.below(SPACES as u64) as usize;
                let page = cx.chance.below(PAGES);
                if cx.chance.below(4) == 0 {
                    spaces[cx.chance.below(SPACES as u64) as usize].activate();
                }
                while BUSY[i].swap(1, SeqCst) != 0 {
                    core::hint::spin_loop();
                }
                let entry = spaces[i].entry(user(STORM_VA + PAGE as u64 * page));
                let raw = entry.swap(0, SeqCst);
                let Entry::Page(frame, _) = Pte::decode(raw) else {
                    panic!("no page");
                };
                let pages = if cx.chance.below(3) == 0 { 40 } else { 4 };
                A::flush(
                    spaces[i].root(),
                    VaRange {
                        start: user(STORM_VA),
                        pages: Pages(pages),
                    },
                )
                .wait();
                // SAFETY: all accesses to this frame word are atomic.
                let word = unsafe { A::window(frame).cast::<AtomicU64>().as_ref() };
                let old = word.swap(0xdead << 48, SeqCst);
                cx.spin(200);
                FLOOR[i][page as usize].store(old + 1, SeqCst);
                word.store(old + 1, SeqCst);
                entry.store(raw, SeqCst);
                BUSY[i].store(0, SeqCst);
                cx.record_done(round);
            }
            if WRITERS_DONE.fetch_add(1, AcqRel) + 1 == writers {
                STORM_STOP.store(1, Release);
            }
            while STORM_STOP.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
        }
    }

    /// Its own number is the only thing that a CPU writes here (Intel SDM Vol. 3, "SELF IPI Register").
    const SEND_TO_SELF: u32 = 0x83f;
    const UNKNOWN: u32 = 0x44;

    /// The crash record names the place where it came, which `out` has from 1 on: `[pc, sp, frame]`.
    pub fn unknown_interrupt(cx: &mut Cx) {
        let out = cx.shared.out[1].as_ptr();
        // SAFETY: `out` has room for the three, and nothing comes back.
        unsafe {
            core::arch::asm!(
                "lea rsi, [rip + 2f]",
                "mov [rdi], rsi",
                "mov [rdi + 8], rsp",
                "mov [rdi + 16], rbp",
                "wrmsr",
                "2: jmp 2b",
                in("rdi") out,
                in("ecx") SEND_TO_SELF,
                in("eax") UNKNOWN,
                in("edx") 0,
                options(noreturn)
            )
        }
    }
    /// As above, but it comes while a program runs.
    pub fn unknown_interrupt_in_a_program(cx: &mut Cx) {
        make_space(&[0xeb, 0xfe]); // jumps to itself
        let mut regs = start();
        regs.rbp = 0x1234_5678;
        for (out, value) in cx.shared.out[1..].iter().zip([CODE, SP, regs.rbp]) {
            out.store(value, Relaxed);
        }
        programs::with_interrupts_masked(|| {
            // Or the kernel would turn back before the program runs.
            A::cpu().pending.store(0, SeqCst);
            // SAFETY: it waits until the program runs, because interrupts are off until then.
            unsafe {
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") SEND_TO_SELF,
                    in("eax") UNKNOWN,
                    in("edx") 0,
                    options(nostack)
                )
            }
            let trap = A::enter_user(&mut regs).trap;
            panic!("it came back with {trap:?}")
        })
    }

    const MASKED_VA: u64 = 0x56_0000_0000;
    const GOOD: u64 = 0x5555_5555_5555_5555;
    const POISON: u64 = 0xaaaa_aaaa_aaaa_aaaa;
    static MASKED_SPACE: AtomicU64 = AtomicU64::new(0);
    static MASKED_READY: AtomicU32 = AtomicU32::new(0);
    static MASKED_POISONED: AtomicU32 = AtomicU32::new(0);
    static MASKED_SKIPPED: AtomicU64 = AtomicU64::new(0);
    /// The reader still has the page, and can't answer.
    static MASKED: Meeting =
        Meeting::new("a flush is asked of a CPU that has its interrupts masked");

    /// `Flush::wait` waits out a short masked section on a reader CPU before it returns, so the caller may
    /// poison the unmapped frame. That reader is the last CPU. The others have the space too, and answer at
    /// once, so it's never the first that the flush waits for.
    ///
    /// In each round the reader stays in its section until it has been asked to flush, and then for as long as
    /// a flush that doesn't wait for it would need to poison the frame many times over.
    pub fn flush_waits_out_masked_section(cx: &mut Cx) {
        assert!(cx.cpus >= 2, "needs at least 2 CPUs");
        let rounds = cx.rounds();
        if cx.cpu == FIRST {
            let space = Space::new();
            let frames = [new_frame(), new_frame()];
            for frame in frames {
                // SAFETY: freshly allocated frame, atomic u64 word.
                unsafe { A::window(frame).cast::<AtomicU64>().as_ref() }.store(GOOD, Release);
            }
            space.map(MASKED_VA, frames[0], RO);
            let pte = space.entry(user(MASKED_VA));
            let shared = new_bytes(size_of::<Space>()).cast::<Space>();
            // SAFETY: fresh memory of its own, which nobody frees.
            unsafe { shared.write(space) };
            // SAFETY: just initialized and lives forever.
            let space = unsafe { &*shared };
            MASKED_SPACE.store(shared as u64, Release);
            space.activate();
            while MASKED_READY.load(Acquire) < cx.cpus - 1 {
                core::hint::spin_loop();
            }
            let range = VaRange {
                start: user(MASKED_VA),
                pages: Pages(1),
            };
            let mut masked = MASKED.comes(rounds);
            for round in 0..rounds {
                let old = frames[(round & 1) as usize];
                let new = frames[((round + 1) & 1) as usize];
                // SAFETY: `new` is unmapped.
                unsafe { A::window(new).cast::<AtomicU64>().as_ref() }.store(GOOD, Release);
                masked.wait();
                pte.store(Pte::encode(Entry::Absent), Release);
                let sb = programs::skipped_parked();
                let flush = A::flush(space.root(), range);
                masked.come();
                flush.wait();
                MASKED_SKIPPED.store(programs::skipped_parked() - sb, Release);
                // SAFETY: `old` is unmapped and every CPU has flushed.
                unsafe { A::window(old).cast::<AtomicU64>().as_ref() }.store(POISON, Release);
                pte.store(Pte::encode(Entry::Page(new, RO)), Release);
                MASKED_POISONED.store(round + 1, Release);
                cx.record_done(round + 1);
            }
            return;
        }
        let space = loop {
            let addr = MASKED_SPACE.load(Acquire);
            if addr != 0 {
                // SAFETY: CPU 0 initialized `Space` before publishing `MASKED_SPACE`.
                break unsafe { &*(addr as *const Space) };
            }
            core::hint::spin_loop();
        };
        space.activate();
        MASKED_READY.fetch_add(1, AcqRel);
        if cx.cpu == CpuId(cx.cpus - 1) {
            let mut masked = MASKED.stays(rounds);
            for round in 0..rounds {
                let mut saw_poison = false;
                let mut left_first = 0usize;
                let mut poisoned_in_cli = false;
                programs::with_interrupts_masked(|| {
                    let mut val = 0u64;
                    // SAFETY: user address in active space, 8-byte kernel local.
                    left_first = unsafe { A::read_user((&raw mut val).cast(), user(MASKED_VA), 8) };
                    if left_first == 0 && val == POISON {
                        saw_poison = true;
                    }
                    // From here on this CPU holds the translation, and hears nothing.
                    masked.stay();
                    // Wait until either `wait()` broke and CPU 0 poisoned early, or the bounded
                    // stretch finishes so `sti` lets the flush IPI through.
                    for _ in 0..50_000 {
                        if MASKED_POISONED.load(Acquire) > round {
                            poisoned_in_cli = true;
                            break;
                        }
                        core::hint::spin_loop();
                    }
                    let mut after = 0u64;
                    // SAFETY: user address in active space, 8-byte kernel local.
                    let left = unsafe { A::read_user((&raw mut after).cast(), user(MASKED_VA), 8) };
                    if left == 0 && after == POISON {
                        saw_poison = true;
                    }
                });
                let skipped = MASKED_SKIPPED.load(Acquire);
                assert!(
                    !saw_poison && (!poisoned_in_cli || skipped > 0),
                    "round {round}: Flush::wait returned early while reader had IF=0 (saw_poison={saw_poison}, skipped={skipped})"
                );
                // Wait for CPU 0 to finish poisoning and remap before the next round.
                while MASKED_POISONED.load(Acquire) <= round {
                    core::hint::spin_loop();
                }
                cx.record_done(round + 1);
            }
        } else {
            while MASKED_POISONED.load(Acquire) < rounds {
                core::hint::spin_loop();
            }
            cx.record_done(rounds);
        }
    }

    /// A thread's stack isn't global, so a CPU forgets it whenever it loads a table. `a_stack_takes_anothers_place` may see a
    /// CPU that doesn't forget, but only where nothing else makes it forget: a host may do that too. This reads the entries,
    /// so it is exact on every machine.
    pub fn stacks_arent_global(cx: &mut Cx) {
        /// Of a page's entry (Intel SDM Vol. 3, "Global Pages").
        const GLOBAL: u64 = 1 << 8;
        let is_global = |at: usize| kernel_entry(at).load(Acquire) & GLOBAL != 0;
        // The stack that this runs on is the CPU's own, and never goes.
        let here = 0u8;
        assert!(is_global((&raw const here).addr()), "it isn't this bit");
        for round in 0..cx.rounds() {
            let lowest = new_stack(round as usize).lowest().addr().get();
            for page in 0..KernelStack::PAGES {
                assert!(
                    !is_global(lowest + page * PAGE),
                    "page {page} of a thread's stack is global"
                );
            }
            cx.record_done(round + 1);
        }
        cx.shared.out[0].store(u64::from(cx.rounds()), Relaxed);
    }

    /// A CPU that hasn't said which table it has is left out when a stack goes away. `a_stack_takes_anothers_place` may see
    /// what comes of that, as above. This asks each CPU before it has ever had a program's space, so it is exact.
    pub fn every_cpu_starts_with_a_table(cx: &mut Cx) {
        assert!(
            programs::has_a_table(),
            "a flush of the stacks would leave this CPU out"
        );
        for _ in 0..cx.rounds() {
            cx.bump_done();
        }
    }

    static REACH_READY: AtomicU32 = AtomicU32::new(0);
    static REACH_HEARD: AtomicU32 = AtomicU32::new(0);
    static REACH_NUMBER: AtomicU64 = AtomicU64::new(0);

    /// A flush interrupts sixteen CPUs with one write, so for each sixteen it's another write. A whole flush
    /// doesn't show that one is missing, because it also ends when the host takes the CPU off its core. With 32
    /// of 64 CPUs left out, `flush_never_late` passed.
    pub fn flush_reaches_every_cpu(cx: &mut Cx) {
        /// The host may be slow to interrupt a CPU, but not slower than for so many interrupts later.
        const LATER: u32 = 1_000;
        let others = cx.cpus - 1;
        for round in 1..=cx.rounds() {
            if cx.cpu == FIRST {
                while REACH_READY.load(Acquire) < others * round {
                    core::hint::spin_loop();
                }
                let all = u64::MAX >> (64 - cx.cpus);
                REACH_NUMBER.store(programs::ask_for_flush(all & !1), Release);
                while REACH_HEARD.load(Acquire) < others * round {
                    core::hint::spin_loop();
                }
            } else {
                let last = REACH_NUMBER.load(Acquire);
                REACH_READY.fetch_add(1, AcqRel);
                let mut number = last;
                while number == last {
                    core::hint::spin_loop();
                    number = REACH_NUMBER.load(Acquire);
                }
                for _ in 0..LATER {
                    if programs::flushes_done() >= number {
                        break;
                    }
                    crate::faults::hear_an_interrupt();
                }
                assert!(
                    programs::flushes_done() >= number,
                    "nobody told this CPU to flush"
                );
                REACH_HEARD.fetch_add(1, AcqRel);
            }
            cx.bump_done();
        }
    }
}

pub fn selectors(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::selectors(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn last_word(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::last_word(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn local_table(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::local_table(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn step_over_syscall(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::step_over_syscall(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn flush_storm(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::flush_storm(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn flush_waits_out_masked_section(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::flush_waits_out_masked_section(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn flush_reaches_every_cpu(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::flush_reaches_every_cpu(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn stacks_arent_global(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::stacks_arent_global(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn every_cpu_starts_with_a_table(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::every_cpu_starts_with_a_table(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn unknown_interrupt(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::unknown_interrupt(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn unknown_interrupt_in_a_program(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::unknown_interrupt_in_a_program(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
pub fn tables_places(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::tables_places(cx);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
