//! Checks boot-time address isolation (before any space is active) and concurrent `map_stack`.
use crate::support::*;
use carrick_arch::*;

/// Marker stored in `CrashRecord.thread` for the null-write crash test.
const NULL_THREAD_MARK: u64 = 0x0bad_c0de_0000_0001;

/// Before any space is activated, `user_u32` and `copy_user` must refuse guest RAM addresses.
pub fn user_access_refused(cx: &mut Cx) {
    let frame = new_frame();
    let ptr = A::window(frame).cast::<AtomicU32>();
    // SAFETY: `frame` is freshly allocated and owned by this CPU.
    let cell = unsafe { ptr.as_ref() };
    cell.store(0x1111_2222, Release);
    let va = frame.start().0;
    let mut buf = [0u8; 8];
    for round in 0..cx.rounds() {
        let cas = A::user_u32(
            user(va),
            UserOp::CompareAndSwap {
                old: 0x1111_2222,
                new: 0x6666_6666,
            },
        );
        assert_eq!(cas, Err(Refused), "round {round}: kernel RAM was writable");
        assert_eq!(
            cell.load(Acquire),
            0x1111_2222,
            "round {round}: static changed"
        );
        assert_eq!(
            A::user_u32(user(va), UserOp::Load),
            Err(Refused),
            "round {round}: kernel RAM was readable"
        );
        // SAFETY: `buf` is a local buffer and `va` is a user address (must refuse cleanly).
        let left = unsafe { A::copy_user(buf.as_mut_ptr(), va as *const u8, buf.len()) };
        assert_eq!(left, buf.len(), "round {round}: copy_user touched RAM");
        if cx.cpu == FIRST {
            cx.shared.out[0].store((round + 1) as u64, Relaxed);
        }
        cx.record_done(round + 1);
    }
}

/// Before any space is activated, writing through a null pointer in the kernel must fault.
pub fn null_write_faults(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return;
    }
    cx.shared.out[0].store(cx.rounds() as u64, Relaxed);
    cx.record_done(cx.rounds());
    set_crash_thread(cx.cpu, NULL_THREAD_MARK);
    let addr = core::hint::black_box(0usize);
    // SAFETY: deliberately triggers a kernel fault to prove address 0 is unmapped at boot.
    unsafe { (addr as *mut u64).write_volatile(0xdead) };
    panic!("null write before any space did not fault");
}

static ENTER: AtomicU32 = AtomicU32::new(0);
static EXIT: AtomicU32 = AtomicU32::new(0);
static WINNERS: AtomicU32 = AtomicU32::new(0);
static PHASE: AtomicU32 = AtomicU32::new(0);

/// Multiple CPUs calling `map_stack` concurrently in the same empty L3 chunk must lose no table.
pub fn concurrent_map_stack(cx: &mut Cx) {
    assert!(cx.cpus >= 2, "concurrent_map_stack needs at least 2 CPUs");
    assert!(cx.cpus <= 64, "too many CPUs for one stack chunk");
    let rounds = cx.rounds() as usize;
    // Chunk 0 holds CPU stacks, chunk 1 is reserved for `overflow.rs`.
    let base_place = 128;
    assert!(
        base_place + rounds * 64 <= A::STACKS,
        "rounds exceed available stack chunks"
    );

    for round in 0..rounds {
        let pages = core::array::from_fn(|_| new_frame());
        let table = new_frame();
        let place = base_place + round * 64 + cx.cpu.0 as usize;

        // Release all CPUs into `map_stack` together so they collide on the empty chunk entry.
        let target = round as u32 + 1;
        if ENTER.fetch_add(1, AcqRel) + 1 == cx.cpus {
            WINNERS.store(0, Release);
            EXIT.store(0, Release);
            ENTER.store(0, Release);
            PHASE.store(target * 2 - 1, Release);
        } else {
            while PHASE.load(Acquire) != target * 2 - 1 {
                core::hint::spin_loop();
            }
        }

        // SAFETY: `place` is unique to this CPU and round, and `pages`/`table` are fresh.
        let (stack, spare) = unsafe { A::map_stack(place, pages, table) };
        assert_eq!(
            A::stack_at(place),
            stack.lowest(),
            "place {place}: `stack_at` isn't where `map_stack` put it"
        );
        if spare.is_none() {
            WINNERS.fetch_add(1, AcqRel);
        }
        // Every page of the returned stack must actually be mapped and writable.
        for page in 0..KernelStack::PAGES {
            let word = (0x5a00_0000_0000_0000u64)
                | ((round as u64) << 24)
                | ((cx.cpu.0 as u64) << 8)
                | page as u64;
            // SAFETY: `stack` is freshly mapped and owned solely by this CPU.
            unsafe {
                let p = stack.lowest().add(page * PAGE).cast::<u64>().as_ptr();
                p.write_volatile(word);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the word that it has just written"
                )]
                let is = p.read_volatile();
                assert_eq!(
                    is, word,
                    "round {round} cpu {} page {page}: stack lost",
                    cx.cpu.0
                );
            }
        }

        cx.record_done(target);
        if EXIT.fetch_add(1, AcqRel) + 1 == cx.cpus {
            assert_eq!(
                WINNERS.load(Acquire),
                1,
                "round {round}: expected exactly 1 table winner"
            );
            cx.shared.out[0].store(target as u64, Relaxed);
            PHASE.store(target * 2, Release);
        } else {
            while PHASE.load(Acquire) != target * 2 {
                core::hint::spin_loop();
            }
        }
    }
}
