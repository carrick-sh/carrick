//! Whatever a program runs, it goes on after that, or the kernel hears of a fault. It never leaves the machine.
use crate::support::*;
use carrick_arch::*;
use programs::{ODD_COUNT, ODD_SLOT, odd_code};

const CODE: u64 = 0x4000_0000;
const DATA: u64 = 0x60_0000;
/// Longer than any of them needs, except those that wait for an interrupt.
const WAITS: u64 = 1_000_000;

/// Each with all registers 0, then with a place in memory, then with all their bits. `out[cpu]` has the last one's
/// first bytes: if it stops the machine, only the host can say which one it was.
pub fn ends_in_the_kernel(cx: &mut Cx) {
    let space = Space::new();
    let data = Rights {
        write: true,
        execute: false,
    };
    space.map(DATA, new_frame(), data);
    // SAFETY: a page of its own, which nobody else has.
    let page = unsafe { core::slice::from_raw_parts_mut(new_bytes(PAGE), PAGE) };
    const PER_PAGE: usize = PAGE / ODD_SLOT;
    for first in (0..ODD_COUNT).step_by(PER_PAGE) {
        page.fill(0);
        for (n, to) in (first..ODD_COUNT).zip(page.chunks_exact_mut(ODD_SLOT)) {
            let mut slot = [0; ODD_SLOT];
            odd_code(n, &mut slot);
            to.copy_from_slice(&slot);
        }
        space.map_code(CODE + (first * ODD_SLOT) as u64, page, 1);
    }
    space.activate();

    for round in 1..=cx.rounds() {
        for n in 0..ODD_COUNT {
            let mut code = [0; ODD_SLOT];
            let len = odd_code(n, &mut code) as u64;
            let name = code.first_chunk().map_or(0, |all| u64::from_be_bytes(*all));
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
                    programs::kernel_is_kept_out(),
                    "{name:#018x} with {value:#x} changed the kernel's flags"
                );
            }
        }
        cx.record_done(round);
    }
}
/// Some of them wait for an interrupt, so there is one.
fn run(regs: &mut Regs) -> Trap {
    loop {
        A::cpu().pending.swap(0, SeqCst);
        A::alarm(Some(Ticks(A::now().0 + WAITS)));
        let trap = A::enter_user(regs);
        if trap != Trap::Pending {
            A::alarm(None);
            return trap;
        }
    }
}
