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
            pages: 1,
        };
        for round in 1..=rounds {
            let range = VaRange {
                pages: if round % 3 == 0 { 40 } else { 1 },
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
            if do_flush {
                let got = A::user_u32(user(FLUSH_VA), UserOp::Load);
                assert_eq!(got, Ok(round as u32), "this CPU's own old page");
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
            // A reader whose table walk has not yet observed the new mapping retries, and still
            // compares what it reads so a stale translation fails.
            let got = loop {
                if let Ok(got) = A::user_u32(user(FLUSH_VA), UserOp::Load) {
                    break got;
                }
                core::hint::spin_loop();
            };
            assert_eq!(got, round as u32, "stale translation on round {round}");
            cx.record_done(round as u32);
            FLUSH_ACK.fetch_add(1, AcqRel);
        }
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
