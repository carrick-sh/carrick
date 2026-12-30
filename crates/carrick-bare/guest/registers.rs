//! What a program has in its registers, before and after the kernel ran.
use crate::support::*;
use carrick_arch::*;

/// Every register reaches the program as the kernel set it, and comes out as the program left it,
/// however often it was interrupted on the way.
///
/// It goes on until as many rounds as the host asked for were interrupted inside the program, by
/// the alarm or by another CPU. It reports how many rounds that took.
/// Current armed round published by CPU 0 (`0` during calibration, `u64::MAX` when done).
/// Helpers wake CPU 0 at most once per round so they exercise cross-CPU traps without starving it.
static REGISTERS_ROUND: AtomicU64 = AtomicU64::new(0);

pub fn survive_a_trap(cx: &mut Cx) {
    if cx.cpu != FIRST {
        cx.bump_done();
        let mut last = 0;
        loop {
            let now = REGISTERS_ROUND.load(Acquire);
            if now == u64::MAX {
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
        return;
    }
    const CODE: u64 = 0x40_0000;
    // Long enough (~20-40 µs on fast cores) to dwarf timer arming and scheduling jitter so the
    // self-correcting alarm lands inside the program on a large fraction of rounds.
    const TIMES: u64 = 16_000;
    let space = Space::new();
    let end = space.map_code(CODE, programs::count(), TIMES);
    space.map_code(end, programs::call(), 1);
    space.activate();
    let (mut rounds, mut interrupted) = (0u64, 0u32);
    let (mut early_alarms, mut late_alarms) = (0u64, 0u64);
    let (mut alarm_hits, mut wake_hits) = (0u64, 0u64);
    // Start with one uninterrupted measurement, then steer `aim` from what actually happened each
    // round (too early -> grow, too late -> shrink, inside -> hold). `spread = aim` sweeps the
    // whole program from `[1, 2 * aim]` so both entry and the trailing syscall are covered.
    let mut aim = 0u64;
    while interrupted < cx.rounds() {
        let mut regs = Regs::start(user(CODE), user(0));
        programs::fill(&mut regs, || cx.chance.next());
        let mut want = regs.clone();
        programs::counted(&mut want, TIMES);
        let how = programs::called(&mut want);
        // Nobody saves this until another thread runs, so the kernel has to leave it alone.
        let (mut extra, mut now) = (Extra::default(), Extra::default());
        programs::fill_extra(&mut extra, || cx.chance.next());
        A::load_extra(&extra);
        let armed = rounds > 0;
        if armed {
            let spread = aim;
            let jitter = cx.chance.below(spread.saturating_mul(2).saturating_add(1));
            let delay = aim.saturating_sub(spread).saturating_add(jitter).max(1);
            let before_arm = A::now().0;
            A::alarm(Some(Ticks(before_arm.saturating_add(delay))));
            REGISTERS_ROUND.store(rounds + 1, Release);
        } else {
            A::alarm(None);
        }
        let run_start = A::now().0;
        let mut inside = false;
        let mut saw_alarm = false;
        let mut early_alarm = false;
        let stopped = loop {
            match A::enter_user(&mut regs).trap {
                Trap::Pending => {
                    assert!(
                        programs::kernel_is_kept_out(),
                        "round {rounds}: kernel flags dirty after interrupt"
                    );
                    let why = A::cpu().pending.swap(0, SeqCst);
                    let hit = regs.pc() != CODE;
                    if why & CpuHead::ALARM != 0 {
                        saw_alarm = true;
                        if !hit {
                            early_alarm = true;
                        } else {
                            alarm_hits += 1;
                        }
                    }
                    if hit && why & CpuHead::WAKE != 0 {
                        wake_hits += 1;
                    }
                    inside |= hit;
                }
                other @ (Trap::Syscall { .. } | Trap::PageFault { .. } | Trap::Fault(_)) => {
                    assert!(
                        programs::kernel_is_kept_out(),
                        "round {rounds}: kernel flags dirty after exit"
                    );
                    break other;
                }
            }
        };
        if !armed {
            let took = (A::now().0 - run_start).max(1);
            aim = (took / 2).max(1);
        } else if early_alarm {
            early_alarms += 1;
            aim = aim.saturating_add((aim / 8).max(1));
        } else if !saw_alarm {
            A::alarm(None);
            late_alarms += 1;
            aim = aim.saturating_sub((aim / 8).max(1)).max(1);
        }
        assert_eq!(stopped, how, "round {rounds}");
        let wrong = programs::first_difference(&regs, &want);
        assert_eq!(wrong, None, "round {rounds}");
        A::save_extra(&mut now);
        assert!(now == extra, "round {rounds}: the kernel used vector state");
        interrupted += inside as u32;
        rounds += 1;
        cx.shared.out[0].store(rounds, Relaxed);
        cx.shared.out[1].store(early_alarms, Relaxed);
        cx.shared.out[2].store(late_alarms, Relaxed);
        cx.shared.out[3].store(aim, Relaxed);
        cx.shared.out[4].store(alarm_hits, Relaxed);
        cx.shared.out[5].store(wake_hits, Relaxed);
        cx.record_done(interrupted);
    }
    A::alarm(None);
    REGISTERS_ROUND.store(u64::MAX, Release);
}
