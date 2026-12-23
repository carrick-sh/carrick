//! What a program is to a fake CPU: a list of [`Step`]s in its memory.
use super::{FakeCpu, here, machine, memory::reach};
use carrick_arch::*;
use carrick_wire::wrong;
use std::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release, SeqCst},
};

/// Three words, and the first says which it is. Zeros are none of them, so nobody runs a page that is empty,
/// or whose code nobody has published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The call's number and two arguments.
    Call([u64; 3]),
    /// Reads a word from there. It goes where a call's answer would.
    Load(u64),
    /// Where, and what.
    Store(u64, u64),
    /// Goes so many steps back, so many times. There is one counter, so none of those steps may be a
    /// `Repeat`.
    Repeat { back: u64, times: u64 },
    /// Goes so many steps back until the last answer is `n`.
    Until { back: u64, n: u64 },
}
/// What a step begins with. A call's number is added to the first one.
const CALL: u64 = 1 << 62;
const LOAD: u64 = 1 << 63;
const STORE: u64 = LOAD + 1;
const REPEAT: u64 = LOAD + 2;
const UNTIL: u64 = LOAD + 3;
impl Step {
    /// How many bytes a step has.
    pub const LEN: u64 = 24;
    /// How it lies in memory.
    pub const fn words(self) -> [u64; 3] {
        match self {
            Step::Call([n, one, two]) => {
                assert!(n < LOAD - CALL, "no system call has such a number");
                [CALL + n, one, two]
            }
            Step::Load(at) => [LOAD, at, 0],
            Step::Store(at, what) => [STORE, at, what],
            Step::Repeat { back, times } => [REPEAT, back, times],
            Step::Until { back, n } => [UNTIL, back, n],
        }
    }
    /// `None` if nobody would write it so.
    pub const fn read(words: [u64; 3]) -> Option<Step> {
        Some(match words {
            [n @ CALL..LOAD, one, two] => Step::Call([n - CALL, one, two]),
            [LOAD, at, 0] => Step::Load(at),
            [STORE, at, what] => Step::Store(at, what),
            [REPEAT, back, times] => Step::Repeat { back, times },
            [UNTIL, back, n] => Step::Until { back, n },
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct FakeRegs {
    pub pc: u64,
    pub sp: u64,
    /// The call's number and arguments. Its answer goes into the first.
    pub call: [u64; 3],
    /// How often the [`Step::Repeat`] at hand has gone back.
    pub turns: u64,
}
impl UserRegs for FakeRegs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        FakeRegs {
            pc: pc.get(),
            sp: sp.get(),
            call: [0; 3],
            turns: 0,
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}

/// Every other time it comes back for nothing, as a real CPU does after an interrupt that was only for the CPU
/// itself.
pub(super) fn enter_user(regs: &mut FakeRegs) -> Trap {
    let before = machine().cpu(here()).entered.fetch_add(1, Relaxed);
    if before.is_multiple_of(2) && !wrong!(NobodyComesBackForNothing) {
        return Trap::Pending;
    }
    loop {
        if FakeCpu::cpu().pending.load(SeqCst) != 0 {
            return Trap::Pending;
        }
        if let Err(why) = step(regs) {
            return why;
        }
    }
}
/// One step. `Err` if it needs the kernel. After a fault, `pc` is still at the step.
fn step(regs: &mut FakeRegs) -> Result<(), Trap> {
    let (pc, len) = (regs.pc, Step::LEN);
    let word = |n: u64| {
        let at = pc.wrapping_add(n * 8);
        reach_word(at, Access::Execute, |word| word.load(Acquire))
    };
    let words = [word(0)?, word(1)?, word(2)?];
    let before = |steps: u64| pc.wrapping_sub(steps.wrapping_mul(len));
    let undefined = Trap::Fault(UserFault::Undefined);
    let mut next = pc + len;
    match Step::read(words).ok_or(undefined)? {
        Step::Call(call) => {
            (regs.call, regs.pc) = (call, next);
            return Err(Trap::Syscall { imm: 0 });
        }
        Step::Load(at) => regs.call[0] = reach_word(at, Access::Read, |word| word.load(Acquire))?,
        Step::Store(at, what) => reach_word(at, Access::Write, |word| word.store(what, Release))?,
        Step::Repeat { back, times } if regs.turns < times => {
            regs.turns += 1;
            next = before(back)
        }
        Step::Repeat { .. } => regs.turns = 0,
        Step::Until { back, n } if regs.call[0] != n => next = before(back),
        Step::Until { .. } => {}
    }
    regs.pc = next;
    Ok(())
}
/// The word at `at`, or the fault that an instruction would get.
fn reach_word<R>(at: u64, access: Access, f: impl FnOnce(&AtomicU64) -> R) -> Result<R, Trap> {
    let outside = Trap::Fault(UserFault::OutOfReach { va: at, access });
    let va = UserVa::new(at).ok_or(outside)?;
    if !at.is_multiple_of(8) {
        return Err(Trap::Fault(UserFault::Unaligned { va: at }));
    }
    let word = reach(at, 8, access, |there| {
        f(there.view(0).expect("eight aligned bytes"))
    });
    word.map_err(|Refused| Trap::PageFault { va, access })
}
