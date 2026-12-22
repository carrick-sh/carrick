//! What a program has in its registers, before and after the kernel ran.
use crate::support::*;
use carrick_arch::*;

/// Every register reaches the program as the kernel set it, and comes out as the program left it,
/// however often it was interrupted on the way.
///
/// It goes on until as many rounds as the host asked for were interrupted inside the program, by
/// the alarm or by another CPU. It reports how many rounds that took.
static REGISTERS_DONE: AtomicBool = AtomicBool::new(false);

pub fn survive_a_trap(cx: &mut Cx) {
    if cx.cpu != FIRST {
        cx.bump_done();
        while !REGISTERS_DONE.load(Acquire) {
            A::wake(FIRST);
            cx.bump_done();
            cx.spin(1000);
        }
        return;
    }
    const CODE: u64 = 0x40_0000;
    const TIMES: u64 = 1000;
    let space = Space::new();
    let end = space.map_code(CODE, programs::count(), TIMES);
    space.map_code(end, programs::call(), 1);
    space.activate();
    let (mut rounds, mut interrupted) = (0u64, 0u32);
    // Measure how long arming the timer and running the program each take on this CPU and
    // hypervisor (no fixed tick count, since counter rates and exit costs vary by orders of
    // magnitude across machines).
    let (mut arm_cost, mut body) = (0u64, 0u64);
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
        let before_arm = A::now().0;
        if rounds == 0 {
            A::alarm(Some(Ticks(before_arm.saturating_add(1 << 50))));
            arm_cost = A::now().0 - before_arm;
            A::alarm(None);
        } else {
            let aim = arm_cost.saturating_add(cx.chance.below(body));
            A::alarm(Some(Ticks(before_arm.saturating_add(aim))));
            arm_cost = A::now().0 - before_arm;
        }
        let run_start = A::now().0;
        let mut inside = false;
        let mut saw_pending = false;
        let stopped = loop {
            match A::enter_user(&mut regs) {
                Trap::Pending => {
                    assert!(
                        programs::kernel_is_kept_out(),
                        "round {rounds}: kernel flags dirty after interrupt"
                    );
                    saw_pending = true;
                    A::cpu().pending.swap(0, SeqCst);
                    inside |= regs.pc() != CODE;
                }
                other => {
                    assert!(
                        programs::kernel_is_kept_out(),
                        "round {rounds}: kernel flags dirty after exit"
                    );
                    break other;
                }
            }
        };
        if rounds == 0 || !saw_pending {
            let took = (A::now().0 - run_start).max(1);
            body = if body == 0 { took } else { body.min(took) };
        }
        assert_eq!(stopped, how, "round {rounds}");
        let wrong = programs::first_difference(&regs, &want);
        assert_eq!(wrong, None, "round {rounds}");
        A::save_extra(&mut now);
        assert!(now == extra, "round {rounds}: the kernel used vector state");
        interrupted += inside as u32;
        rounds += 1;
        cx.shared.out[0].store(rounds, Relaxed);
        cx.record_done(interrupted);
    }
    A::alarm(None);
    REGISTERS_DONE.store(true, Release);
}
