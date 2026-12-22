//! Checks that no forged user register frame can raise privilege or access kernel/restricted state.
use crate::support::*;
use carrick_arch::*;

const CODE: u64 = 0x40_0000;
const SP: u64 = 0x80_0000;

pub fn cannot_raise_privilege(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return;
    }
    let space = Space::new();
    let priv_pc = CODE;
    let dbg_r_pc = space
        .map_code(CODE, programs::probe_privilege(), 1)
        .next_multiple_of(PAGE as u64);
    let dbg_w_pc = space
        .map_code(dbg_r_pc, programs::probe_debug_read(), 1)
        .next_multiple_of(PAGE as u64);
    let pmu_pc = space
        .map_code(dbg_w_pc, programs::probe_debug_write(), 1)
        .next_multiple_of(PAGE as u64);
    let read_pc = space
        .map_code(pmu_pc, programs::probe_pmu_read(), 1)
        .next_multiple_of(PAGE as u64);
    let write_pc = space
        .map_code(read_pc, programs::read_from_arg0(), 1)
        .next_multiple_of(PAGE as u64);
    space.map_code(write_pc, programs::write_to_arg0(), 1);
    space.activate();

    let run_flags = |flags: u64| {
        let mut regs = Regs::start(user(priv_pc), user(SP));
        programs::set_flags(&mut regs, flags);
        let trap = A::enter_user(&mut regs);
        assert_eq!(
            trap,
            Trap::Fault(UserFault::Undefined),
            "forged flags {flags:#x} did not stay unprivileged"
        );
        assert_eq!(
            programs::raised_flags(&regs),
            0,
            "forged flags {flags:#x} survived exit"
        );
    };
    run_flags(0);
    run_flags(!0);
    for bit in 0..64 {
        run_flags(1u64 << bit);
    }

    // Kernel PC, kernel read, kernel write.
    let mut regs = Regs::start(user(priv_pc), user(SP));
    programs::set_pc(&mut regs, programs::KERNEL_ADDR);
    assert_eq!(
        A::enter_user(&mut regs),
        Trap::Fault(UserFault::OutOfReach {
            va: programs::KERNEL_ADDR,
            access: Access::Execute,
        })
    );
    for (pc, access) in [(read_pc, Access::Read), (write_pc, Access::Write)] {
        let mut regs = Regs::start(user(pc), user(SP));
        programs::set_arg0(&mut regs, programs::KERNEL_ADDR);
        assert_eq!(
            A::enter_user(&mut regs),
            Trap::Fault(UserFault::OutOfReach {
                va: programs::KERNEL_ADDR,
                access,
            })
        );
    }

    // Debug communications channel and performance counters must trap to EL1 as undefined.
    for (name, pc) in [
        ("MDCCSR_EL0", dbg_r_pc),
        ("DBGDTRTX_EL0", dbg_w_pc),
        ("PMCCNTR_EL0", pmu_pc),
    ] {
        let mut regs = Regs::start(user(pc), user(SP));
        assert_eq!(
            A::enter_user(&mut regs),
            Trap::Fault(UserFault::Undefined),
            "{name} was reachable from user mode"
        );
    }

    for round in 0..cx.rounds() {
        run_flags(cx.chance.next());
        cx.shared.out[0].store((round + 1) as u64, Relaxed);
        cx.shared.done.store(round + 1, Release);
    }
}
