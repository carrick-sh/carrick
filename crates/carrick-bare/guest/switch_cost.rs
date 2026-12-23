//! How long a program takes for the same work with and without a switch of its address space. `carrick_bare::switch_cost`
//! says what is compared, and why.
use crate::support::*;
use carrick_arch::*;
use carrick_bare::switch_cost::{TURNS, WIDTHS, place};

const CODE: u64 = 0x61_0000_0000;
const SP: u64 = 0x61_0080_0000;
/// Where each of the two sets begins. They never overlap, so both fit into one space.
const SETS: [u64; 2] = [0x62_0000_0000, 0x63_0000_0000];
const RW: Rights = Rights {
    write: true,
    execute: false,
};

/// Each round times every width once in both ways, one right after the other, so what else the host does hits both
/// alike. The shortest timing of each counts.
pub fn measure(cx: &mut Cx) {
    assert_eq!(cx.cpus, 1, "another CPU would only be in the way");
    let most = programs::room_to_touch(WIDTHS[WIDTHS.len() - 1]);
    let (together, apart) = (Space::new(), [Space::new(), Space::new()]);
    for space in [&together, &apart[0], &apart[1]] {
        space.map_code(CODE, programs::touch(), 1);
    }
    for (own, set) in apart.iter().zip(SETS) {
        for page in 0..most.0 {
            let (at, frame) = (set + (page * PAGE) as u64, new_frame());
            own.map(at, frame, RW);
            together.map(at, frame, RW);
        }
    }

    let mut best = [u64::MAX; 2 * WIDTHS.len()];
    for round in 1..=cx.rounds() {
        for (n, &pages) in WIDTHS.iter().enumerate() {
            for switches in [false, true] {
                together.activate();
                // Once for nothing, so that every timing begins with warm caches.
                turns(&apart, pages, switches);
                let start = A::now();
                turns(&apart, pages, switches);
                let took = A::now().0 - start.0;
                let best = &mut best[place(n, switches)];
                *best = took.min(*best);
            }
        }
        cx.record_done(round);
    }
    for (out, best) in cx.shared.out.iter().zip(best) {
        out.store(best, Relaxed);
    }
}

fn turns(apart: &[Space; 2], pages: Pages, switches: bool) {
    for _ in 0..TURNS / 2 {
        for (own, set) in apart.iter().zip(SETS) {
            if switches {
                own.activate();
            }
            let mut regs = Regs::start(user(CODE), user(SP));
            programs::set_touch(&mut regs, user(set), pages);
            let trap = enter_user(&mut regs);
            assert!(matches!(trap, Trap::Syscall { .. }), "{trap:?}");
        }
    }
}
