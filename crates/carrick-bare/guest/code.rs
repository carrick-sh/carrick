//! New code in a frame that has already run old code.
use crate::support::*;
use carrick_arch::*;

const AT: u64 = 0x40_0000;
const SP: u64 = 0x80_0000;
static SPACE: AtomicU64 = AtomicU64::new(0);
static ROUND: AtomicU32 = AtomicU32::new(0);
static RAN: AtomicU32 = AtomicU32::new(0);

pub fn rewritten_runs_new(cx: &mut Cx) {
    rewrite(cx, true);
}
/// Must fail on real hardware with a non-coherent instruction cache, or the row above says nothing
/// about that CPU.
pub fn control_without_publish(cx: &mut Cx) {
    rewrite(cx, false);
}

/// CPU 0 overwrites the last round's code with a tagged call. Then every CPU runs it, itself
/// included.
fn rewrite(cx: &mut Cx, publish: bool) {
    if cx.cpu == FIRST {
        let (space, frame) = (Space::new(), new_frame());
        let (write, execute) = (false, true);
        space.map(AT, frame, Rights { write, execute });
        let shared = new_bytes(size_of::<Space>()).cast::<Space>();
        // SAFETY: fresh memory of its own, which nobody frees.
        unsafe { shared.write(space) };
        for round in 1..=cx.rounds() {
            // SAFETY: `frame` is live and no CPU runs it between two rounds (`RAN` barrier below).
            unsafe { programs::write_code_tag(frame, round as u16) };
            if publish {
                A::publish_code(frame);
            }
            RAN.store(0, SeqCst);
            SPACE.store(shared as u64, SeqCst);
            ROUND.store(round, SeqCst);
            run(round);
            while RAN.load(SeqCst) < cx.cpus {
                core::hint::spin_loop();
            }
            cx.shared.out[0].store(round as u64, Relaxed);
            cx.shared.done.store(round, Release);
        }
    } else {
        for round in 1..=cx.rounds() {
            while ROUND.load(SeqCst) < round {
                core::hint::spin_loop();
            }
            run(round);
        }
    }
}
fn run(round: u32) {
    if round == 1 {
        // SAFETY: CPU 0 wrote it before publishing the address, and nobody changes it.
        unsafe { &*(SPACE.load(SeqCst) as *const Space) }.activate();
    }
    let mut regs = Regs::start(user(AT), user(SP));
    let trap = A::enter_user(&mut regs);
    programs::check_code_tag(trap, &regs, round as u16);
    RAN.fetch_add(1, SeqCst);
}
