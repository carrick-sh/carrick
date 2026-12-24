//! Multi-CPU wake, idle, TLB flush, and address-space switch tests.
use crate::support::*;
use carrick_arch::*;

static WAKE_ROUND: AtomicU64 = AtomicU64::new(0);

/// CPU 0 sleeps in `idle()` with no alarm set; helpers must wake it with `A::wake`.
pub fn wake_reaches_target(cx: &mut Cx) {
    assert!(
        cx.cpus >= 2,
        "wake_reaches_the_target needs at least 2 CPUs"
    );
    let rounds = cx.rounds() as u64;
    if cx.cpu == FIRST {
        for round in 1..=rounds {
            A::cpu().pending.swap(0, SeqCst);
            WAKE_ROUND.store(round, Release);
            A::idle();
            assert_ne!(
                A::cpu().pending.swap(0, SeqCst),
                0,
                "round {round}: woke empty"
            );
            cx.shared.out[0].store(round, Relaxed);
            cx.record_done(round as u32);
        }
        WAKE_ROUND.store(rounds + 1, Release);
    } else {
        cx.bump_done();
        let mut last = 0;
        loop {
            let now = WAKE_ROUND.load(Acquire);
            if now > rounds {
                break;
            }
            if now > last {
                last = now;
                cx.spin(200);
                A::wake(FIRST);
                cx.bump_done();
            } else {
                core::hint::spin_loop();
            }
        }
    }
}

static IDLE_DONE: AtomicU32 = AtomicU32::new(0);

/// Helpers hammer `A::wake(FIRST)` at random pauses while CPU 0 loops in `A::idle()`.
pub fn idle_never_misses_wake(cx: &mut Cx) {
    assert!(
        cx.cpus >= 2,
        "idle_never_misses_a_wake needs at least 2 CPUs"
    );
    let rounds = cx.rounds() as u64;
    if cx.cpu == FIRST {
        for round in 1..=rounds {
            A::cpu().pending.swap(0, SeqCst);
            A::idle();
            cx.shared.out[0].store(round, Relaxed);
            cx.record_done(round as u32);
        }
        IDLE_DONE.store(1, Release);
    } else {
        cx.bump_done();
        while IDLE_DONE.load(Acquire) == 0 {
            cx.spin(64);
            A::wake(FIRST);
            cx.bump_done();
        }
    }
}

const FLUSH_VA: u64 = 0x50_0000_1000;
const RO: Rights = Rights {
    write: false,
    execute: false,
};
static FLUSH_SPACE: AtomicU64 = AtomicU64::new(0);
static FLUSH_READY: AtomicU32 = AtomicU32::new(0);
static FLUSH_EPOCH: AtomicU64 = AtomicU64::new(0);
static FLUSH_ACK: AtomicU32 = AtomicU32::new(0);

pub fn flush_never_late(cx: &mut Cx) {
    flush_test(cx, true);
}
pub fn control_flush_without_flush(cx: &mut Cx) {
    flush_test(cx, false);
}

fn flush_test(cx: &mut Cx, do_flush: bool) {
    assert!(cx.cpus >= 2, "flush test needs at least 2 CPUs");
    let rounds = cx.rounds() as u64;
    if cx.cpu == FIRST {
        let space = Space::new();
        let a = new_frame();
        let b = new_frame();
        // SAFETY: `a` is freshly allocated and not mapped yet.
        unsafe { A::window(a).cast::<u32>().as_ptr().write(0) };
        space.map(FLUSH_VA, a, RO);
        let pte = space.entry(user(FLUSH_VA));
        let shared = new_bytes(size_of::<Space>()).cast::<Space>();
        // SAFETY: fresh memory of its own, which nobody frees.
        unsafe { shared.write(space) };
        // SAFETY: `shared` was just initialized and lives forever.
        let space = unsafe { &*shared };
        FLUSH_SPACE.store(shared as u64, Release);
        space.activate();
        while FLUSH_READY.load(Acquire) < cx.cpus - 1 {
            core::hint::spin_loop();
        }
        let range = VaRange {
            start: user(FLUSH_VA),
            pages: Pages(1),
        };
        for round in 1..=rounds {
            let range = VaRange {
                pages: Pages(if round % 3 == 0 { 40 } else { 1 }),
                ..range
            };
            let (old, new) = if round & 1 == 1 { (a, b) } else { (b, a) };
            // SAFETY: `new` is not currently mapped by any CPU.
            unsafe { A::window(new).cast::<AtomicU32>().as_ref() }.store(round as u32, Release);
            // Remove the old entry and flush before poisoning `old` or mapping `new` (rule PAGE).
            pte.store(Pte::encode(Entry::Absent), Release);
            if do_flush {
                A::flush(space.root(), range).wait();
            } else {
                core::sync::atomic::fence(SeqCst);
            }
            // Poison `old`: any CPU still using a stale TLB entry sees this instead of `round`.
            // SAFETY: `old` is a live frame in our direct window.
            unsafe { A::window(old).cast::<AtomicU32>().as_ref() }
                .store(0xbad0_0000 | round as u32, Release);
            pte.store(Pte::encode(Entry::Page(new, RO)), Release);
            A::publish_entries();
            if do_flush {
                let got = load_once_mapped(FLUSH_VA);
                assert_eq!(got, round as u32, "this CPU's own old page");
            }
            FLUSH_ACK.store(0, Release);
            FLUSH_EPOCH.store(round, Release);
            cx.shared.out[0].store(round, Relaxed);
            while FLUSH_ACK.load(Acquire) < cx.cpus - 1 {
                core::hint::spin_loop();
            }
            cx.record_done(round as u32);
        }
    } else {
        let space = loop {
            let addr = FLUSH_SPACE.load(Acquire);
            if addr != 0 {
                // SAFETY: `FIRST` initialized `Space` before publishing `FLUSH_SPACE`, and it
                // lives for the whole run.
                break unsafe { &*(addr as *const Space) };
            }
            core::hint::spin_loop();
        };
        space.activate();
        assert_eq!(A::user_u32(user(FLUSH_VA), UserOp::Load), Ok(0));
        FLUSH_READY.fetch_add(1, AcqRel);
        for round in 1..=rounds {
            // Keep the old translation hot in this CPU's TLB until the epoch flips.
            while FLUSH_EPOCH.load(Acquire) < round {
                let _ = A::user_u32(user(FLUSH_VA), UserOp::Load);
            }
            let got = load_once_mapped(FLUSH_VA);
            assert_eq!(got, round as u32, "stale translation on round {round}");
            cx.record_done(round as u32);
            FLUSH_ACK.fetch_add(1, AcqRel);
        }
    }
}

/// Waits until this CPU's table walk sees the page that is mapped at `at`, which on arm64 may take a
/// moment. A stale translation doesn't refuse: it gives what the old page says, for the caller to
/// compare.
fn load_once_mapped(at: u64) -> u32 {
    loop {
        if let Ok(got) = A::user_u32(user(at), UserOp::Load) {
            return got;
        }
        core::hint::spin_loop();
    }
}

/// A CPU uses pages, takes them away, flushes them as one range, and puts others in their place. It
/// must see nothing of the old ones. The other rows flush one page, and look on other CPUs.
pub fn flushes_own_range(cx: &mut Cx) {
    own_range_test(cx, true);
}
pub fn control_own_range_not_flushed(cx: &mut Cx) {
    own_range_test(cx, false);
}

fn own_range_test(cx: &mut Cx, do_flush: bool) {
    const VA: u64 = 0x57_0000_0000;
    const OLD: u32 = 0xaaaa_0001;
    const NEW: u32 = 0xbbbb_0002;
    // On arm64 all spaces share one id, so another CPU's flush would hide that ours is missing.
    assert_eq!(cx.cpus, 1, "this test runs on one CPU");
    let space = Space::new();
    let [old, new] = [OLD, NEW].map(|says| {
        let frame = new_frame();
        // SAFETY: a fresh frame, owned by this CPU.
        unsafe { A::window(frame).cast::<u32>().as_ptr().write(says) };
        frame
    });
    let at = |page: usize| VA + (page * PAGE) as u64;
    for round in 1..=cx.rounds() {
        // From some number of pages on, a leaf drops the whole space instead: 32 on x86-64, and 512
        // on arm64.
        for pages in [1, 2, 3, 31, 32, 33, 511, 512, 600] {
            for page in 0..pages {
                space.map(at(page), old, RO);
            }
            space.activate();
            for page in 0..pages {
                assert_eq!(load_once_mapped(at(page)), OLD, "page {page} of {pages}");
            }
            for page in 0..pages {
                space.unmap(at(page));
            }
            if do_flush {
                let range = VaRange {
                    start: user(at(0)),
                    pages: Pages(pages),
                };
                A::flush(space.root(), range).wait();
            }
            for page in 0..pages {
                space.map(at(page), new, RO);
            }
            for page in 0..pages {
                assert_eq!(
                    load_once_mapped(at(page)),
                    NEW,
                    "stale translation on round {round}, page {page} of {pages}"
                );
            }
            // The next turn starts with nothing mapped and nothing remembered.
            for page in 0..pages {
                space.unmap(at(page));
            }
            A::activate_kernel();
        }
        cx.record_done(round);
    }
}

/// Alternates two address spaces mapping the same VA to different values.
pub fn space_switch_drops_old(cx: &mut Cx) {
    const VA: u64 = 0x60_0000_1000;
    let first = Space::new();
    let second = Space::new();
    let f1 = new_frame();
    let f2 = new_frame();
    // SAFETY: fresh frames, owned by this CPU.
    unsafe {
        A::window(f1).cast::<u32>().as_ptr().write(0xaaaa_0001);
        A::window(f2).cast::<u32>().as_ptr().write(0xbbbb_0002);
    }
    first.map(VA, f1, RO);
    second.map(VA, f2, RO);
    for round in 0..cx.rounds() {
        first.activate();
        assert_eq!(
            A::user_u32(user(VA), UserOp::Load),
            Ok(0xaaaa_0001),
            "round {round}: saw second space"
        );
        second.activate();
        assert_eq!(
            A::user_u32(user(VA), UserOp::Load),
            Ok(0xbbbb_0002),
            "round {round}: saw first space"
        );
        if cx.cpu == FIRST {
            cx.shared.out[0].store((round + 1) as u64, Relaxed);
        }
        cx.record_done(round + 1);
    }
}

/// The stack that the first CPU has mapped, for the others to look at.
static STACK_ROUND: AtomicU32 = AtomicU32::new(0);
static STACK_SEEN: AtomicU32 = AtomicU32::new(0);

/// A kernel stack goes away, and another one takes its place. No CPU may still see the old one, not even one that has never
/// had a program. Each round every CPU reads it, so that it has the translation, and then waits without touching it.
pub fn a_stack_takes_anothers_place(cx: &mut Cx) {
    // Nobody else has this one.
    let place = A::STACKS - 1;
    let rounds = cx.rounds();
    let shared = cx.shared;
    let me = cx.cpu;
    // Only to measure: it counts the old pages that it still sees, and goes on. `out` has those of the first CPU, and those of
    // all others.
    let look = |round: u32| {
        for page in 0..KernelStack::PAGES {
            #[expect(
                clippy::disallowed_methods,
                reason = "one number, which the first CPU wrote"
            )]
            // SAFETY: it is mapped until every CPU has said that it has looked.
            let got = unsafe {
                A::stack_at(place)
                    .add(page * PAGE)
                    .cast::<u32>()
                    .read_volatile()
            };
            if got != round {
                shared.out[if me == FIRST { 1 } else { 2 }].fetch_add(1, Relaxed);
            }
        }
    };
    if cx.cpu != FIRST {
        for round in 1..=rounds {
            while STACK_ROUND.load(Acquire) != round {
                core::hint::spin_loop()
            }
            look(round);
            cx.record_done(round);
            STACK_SEEN.fetch_add(1, AcqRel);
        }
        return;
    }
    let stacks: [[Frame; KernelStack::PAGES]; 2] =
        core::array::from_fn(|_| core::array::from_fn(|_| new_frame()));
    let mut table = Some(new_frame());
    for round in 1..=rounds {
        let pages = stacks[round as usize % 2];
        for page in pages {
            // SAFETY: the frame is ours, and no stack has it now.
            unsafe { A::window(page).cast::<u32>().write_volatile(round) }
        }
        let new = table.take().unwrap_or_else(new_frame);
        // SAFETY: the place is free, and every CPU has flushed since it had a stack. The frames are ours.
        table = unsafe { A::map_stack(place, pages, new).1 };
        #[cfg(target_arch = "x86_64")]
        stack_is_global(place);
        look(round);
        STACK_SEEN.store(0, Release);
        STACK_ROUND.store(round, Release);
        while STACK_SEEN.load(Acquire) < cx.cpus - 1 {
            core::hint::spin_loop()
        }
        // SAFETY: all have looked, and nobody does so again before the next round.
        assert_eq!(unsafe { A::unmap_stack(place) }, pages, "its frames");
        A::flush_stacks(&[place]).wait();
        cx.shared.out[0].store(round.into(), Relaxed);
        cx.record_done(round);
    }
}
