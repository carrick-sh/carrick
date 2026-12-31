//! The instructions of `programs::odd_code`, which ask for something of the kernel's or of the host's. After each, the
//! program goes on, or the kernel hears of a fault. None is for the host.
use crate::support::*;
use carrick_arch::*;
use carrick_bare::ODD_PARTS;
use programs::{ODD_COUNT, ODD_SLOT, odd_code, odd_is_the_kernels};

const CODE: u64 = 0x4000_0000;
const DATA: u64 = 0x60_0000;
/// Longer than any of them needs, except those that wait for an interrupt.
const WAITS: u64 = 1_000_000;

/// In each round one of [`ODD_PARTS`]. Each instruction runs with all registers 0, then with a place in memory, then with
/// all their bits. `out[cpu]` has the last one's first bytes: if it stops the machine, only the host can say which one it
/// was.
pub fn ends_in_the_kernel(cx: &mut Cx) {
    let space = Space::new();
    let data = Rights {
        write: true,
        execute: false,
    };
    space.map(DATA, carrick_bare::odd_memory(new_frame()), data);
    let all = (0..ODD_COUNT).flat_map(|n| {
        let mut slot = [0; ODD_SLOT];
        odd_code(n, &mut slot);
        slot
    });
    space.map_code_bytes(CODE, all);
    space.activate();

    for round in 0..cx.rounds() {
        for n in ((round % ODD_PARTS) as usize..ODD_COUNT).step_by(ODD_PARTS as usize) {
            let mut code = [0; ODD_SLOT];
            let len = odd_code(n, &mut code) as u64;
            let name = code
                .iter()
                .take(8)
                .fold(0, |all, byte| all << 8 | u64::from(*byte));
            cx.shared.out[cx.cpu.0 as usize].store(name, Relaxed);
            let start = CODE + (n * ODD_SLOT) as u64;
            for value in [0, DATA, !0] {
                let mut regs = Regs::start(user(start), user(DATA));
                programs::fill(&mut regs, || value);
                let trap = run(&mut regs);
                let pc = regs.pc();
                assert!(
                    (start..=start + len).contains(&pc),
                    "{name:#018x} with {value:#x} went to {pc:#x} from {start:#x}: {trap:?}"
                );
                assert!(
                    !odd_is_the_kernels(n) || matches!(trap, Trap::Fault(_)),
                    "{name:#018x} with {value:#x} is the kernel's, and a program could use it: {trap:?}"
                );
                assert!(
                    programs::kernel_is_kept_out(),
                    "{name:#018x} with {value:#x} changed the kernel's flags"
                );
            }
        }
        if carrick_bare::rings_for_a_program() {
            A::doorbell();
        }
        cx.record_done(round + 1);
    }
}
/// Some of them wait for an interrupt, so there is one.
fn run(regs: &mut Regs) -> Trap {
    loop {
        A::cpu().pending.swap(0, SeqCst);
        A::alarm(Some(Ticks(A::now().0 + WAITS)));
        let trap = A::enter_user(regs).trap;
        if trap != Trap::Pending {
            A::alarm(None);
            return trap;
        }
    }
}
