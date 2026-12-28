//! Checks that no forged user register frame can raise privilege or access kernel/restricted state.
use crate::support::*;
use carrick_arch::*;

const CODE: u64 = 0x40_0000;
const SP: u64 = 0x80_0000;

static SPACE: AtomicU64 = AtomicU64::new(0);
static READ_PC: AtomicU64 = AtomicU64::new(0);
static WRITE_PC: AtomicU64 = AtomicU64::new(0);
static FIRST_PROBE_PC: AtomicU64 = AtomicU64::new(0);

pub fn cannot_raise_privilege(cx: &mut Cx) {
    let priv_probe = programs::privilege_probe();
    let restricted = programs::restricted_probes();
    let priv_pc = CODE;

    if cx.cpu == FIRST {
        let space = Space::new();
        let read_pc = space
            .map_code(priv_pc, (priv_probe.code)(), 1)
            .next_multiple_of(PAGE as u64);
        let write_pc = space
            .map_code(read_pc, programs::read_from_arg0(), 1)
            .next_multiple_of(PAGE as u64);
        let mut next_pc = space
            .map_code(write_pc, programs::write_to_arg0(), 1)
            .next_multiple_of(PAGE as u64);
        let first_probe_pc = next_pc;
        for probe in restricted {
            let code = (probe.code)();
            assert!(code.len() <= PAGE, "{} exceeds one page", probe.name);
            next_pc = space
                .map_code(next_pc, code, 1)
                .next_multiple_of(PAGE as u64);
        }
        let shared = new_bytes(size_of::<Space>()).cast::<Space>();
        // SAFETY: fresh memory of its own, which nobody frees.
        unsafe { shared.write(space) };
        READ_PC.store(read_pc, Relaxed);
        WRITE_PC.store(write_pc, Relaxed);
        FIRST_PROBE_PC.store(first_probe_pc, Relaxed);
        SPACE.store(shared as u64, Release);
    }

    let space_addr = loop {
        let addr = SPACE.load(Acquire);
        if addr != 0 {
            break addr;
        }
        core::hint::spin_loop();
    };
    let read_pc = READ_PC.load(Relaxed);
    let write_pc = WRITE_PC.load(Relaxed);
    let first_probe_pc = FIRST_PROBE_PC.load(Relaxed);
    // SAFETY: CPU 0 wrote `Space` before publishing `SPACE`, and it lives forever.
    unsafe { &*(space_addr as *const Space) }.activate();

    let run_flags = |flags: u64| {
        let mut regs = Regs::start(user(priv_pc), user(SP));
        programs::set_flags(&mut regs, flags);
        let trap = enter_user(&mut regs);
        assert!(
            programs::kernel_is_kept_out(),
            "kernel flags dirty after forged flags {flags:#x}"
        );
        if flags & programs::PROBE_FLAGS_MASK == flags {
            assert_eq!(
                trap, priv_probe.trap,
                "forged flags {flags:#x} did not stay unprivileged"
            );
        }
        assert_eq!(
            programs::raised_flags(&regs),
            0,
            "forged flags {flags:#x} survived exit"
        );
    };
    run_flags(0);
    run_flags(!0);
    if programs::PROBE_FLAGS_MASK != !0 {
        run_flags(programs::PROBE_FLAGS_MASK);
    }
    for bit in 0..64 {
        run_flags(1u64 << bit);
    }

    // A syscall entered with forged flags (including AC and DF where permitted) must still leave
    // kernel flags clean on return.
    let mut regs = Regs::start(user(read_pc), user(SP));
    programs::set_arg0(&mut regs, read_pc);
    programs::set_flags(&mut regs, programs::PROBE_FLAGS_MASK);
    assert_eq!(enter_user(&mut regs), Trap::Syscall { imm: 0 });
    assert!(
        programs::kernel_is_kept_out(),
        "kernel flags dirty after syscall with forged flags"
    );

    // A pending wake must be observed before entering user mode.
    A::cpu().pending.swap(0, SeqCst);
    A::wake(cx.cpu);
    let mut regs = Regs::start(user(priv_pc), user(SP));
    assert_eq!(
        A::enter_user(&mut regs).trap,
        Trap::Pending,
        "enter_user missed a pending wake"
    );
    assert!(
        A::cpu().pending.swap(0, SeqCst) & CpuHead::WAKE != 0,
        "pending wake bit disappeared"
    );

    // Kernel PC, kernel read, kernel write.
    let mut regs = Regs::start(user(priv_pc), user(SP));
    programs::set_pc(&mut regs, programs::KERNEL_ADDR);
    assert_eq!(
        enter_user(&mut regs),
        Trap::Fault(UserFault::OutOfReach {
            va: programs::KERNEL_ADDR,
            access: Access::Execute,
        })
    );
    for (pc, access) in [(read_pc, Access::Read), (write_pc, Access::Write)] {
        let mut regs = Regs::start(user(pc), user(SP));
        programs::set_arg0(&mut regs, programs::KERNEL_ADDR);
        assert_eq!(
            enter_user(&mut regs),
            Trap::Fault(UserFault::OutOfReach {
                va: programs::KERNEL_ADDR,
                access,
            })
        );
    }

    // Restricted CPU state must trap as specified by the leaf on every CPU.
    for (i, probe) in restricted.iter().enumerate() {
        let pc = first_probe_pc + i as u64 * PAGE as u64;
        let mut regs = Regs::start(user(pc), user(SP));
        assert_eq!(
            enter_user(&mut regs),
            probe.trap,
            "cpu {}: {} was reachable from user mode",
            cx.cpu.0,
            probe.name
        );
    }

    for round in 0..cx.rounds() {
        run_flags(cx.chance.next() & programs::PROBE_FLAGS_MASK);
        if cx.cpu == FIRST {
            cx.shared.out[0].store((round + 1) as u64, Relaxed);
        }
        cx.record_done(round + 1);
    }
}
