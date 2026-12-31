//! What a program is to a fake CPU: a list of [`Step`]s in its memory.
use super::{
    FakeCpu, Stay, here, machine,
    memory::{reach, unpublished},
};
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
    /// Puts it into [`FakeExtra`]'s register.
    Keep(u64),
    /// Reads that. It goes where a call's answer would.
    Kept,
    /// Writes the last answer there, or what the last `Load` has read.
    Save(u64),
}
/// What a step begins with. A call's number is added to the first one.
const CALL: u64 = 1 << 62;
const LOAD: u64 = 1 << 63;
const STORE: u64 = LOAD + 1;
const REPEAT: u64 = LOAD + 2;
const UNTIL: u64 = LOAD + 3;
const KEEP: u64 = LOAD + 4;
const KEPT: u64 = LOAD + 5;
const SAVE: u64 = LOAD + 6;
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
            Step::Keep(what) => [KEEP, what, 0],
            Step::Kept => [KEPT, 0, 0],
            Step::Save(at) => [SAVE, at, 0],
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
            [KEEP, what, 0] => Step::Keep(what),
            [KEPT, 0, 0] => Step::Kept,
            [SAVE, at, 0] => Step::Save(at),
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
    fn sp(&self) -> u64 {
        self.sp
    }
    fn call_words(&self) -> (u64, [u64; 6]) {
        (self.call[0], [self.call[1], self.call[2], 0, 0, 0, 0])
    }
    fn mark(&self) -> Mark {
        let [n, one, two] = self.call;
        Mark::of(&[self.pc, self.sp, n, one, two, self.turns])
    }
}

impl carrick_toy::ToyRegs for FakeRegs {
    fn call(&self) -> [u64; 3] {
        self.call
    }
    fn answer(&mut self, value: u64) {
        self.call[0] = value
    }
}

/// The one register that a trap leaves as it is, as a real CPU leaves its vector registers and thread pointers.
/// It belongs to the CPU, so whoever runs there next finds it, whatever thread or program that is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FakeExtra(pub u64);
impl FakeExtra {
    /// What is there when a machine starts.
    pub const LEFT_OVER: u64 = 0xdead_beef;
}
pub(super) fn save_extra(out: &mut FakeExtra) {
    out.0 = machine().cpu(here()).extra.load(Relaxed)
}
pub(super) fn load_extra(from: &FakeExtra) {
    machine().cpu(here()).extra.store(from.0, Relaxed)
}

/// What an x86-64 would say of it: its programs make that CPU's calls too, and its handlers get that CPU's frames.
pub(super) fn cause_of(trap: Trap) -> Cause {
    let page_fault = |access| match access {
        Access::Read => (14, 4),
        Access::Write => (14, 6),
        Access::Execute => (14, 0x14),
    };
    let (number, error) = match trap {
        Trap::Syscall { .. } | Trap::Pending => return Cause::NONE,
        Trap::PageFault { access, .. } | Trap::Fault(UserFault::OutOfReach { access, .. }) => {
            page_fault(access)
        }
        Trap::Fault(UserFault::Undefined | UserFault::ReadsId(_)) => (6, 0),
        Trap::Fault(UserFault::Breakpoint) => (3, 0),
        Trap::Fault(UserFault::Step) => (1, 0),
        Trap::Fault(UserFault::Divide) => (0, 0),
        Trap::Fault(UserFault::Float) => (19, 0),
        Trap::Fault(UserFault::GeneralProtection) => (13, 0),
        Trap::Fault(UserFault::Stack) => (12, 0),
        Trap::Fault(UserFault::Unaligned { .. }) => (17, 0),
    };
    Cause(number << 32 | error)
}
/// Every third time it comes back for nothing, as a real CPU does after an interrupt that was only for the CPU
/// itself. If it were every second time, and two programs took turns, it would always be the same one's.
pub(super) fn enter_user(regs: &mut FakeRegs) -> Trap {
    let before = machine().cpu(here()).entered.fetch_add(1, Relaxed);
    if before.is_multiple_of(3) && !wrong!(NobodyComesBackForNothing) {
        return Trap::Pending;
    }
    if wrong!(EveryProgramStartsClean) {
        load_extra(&FakeExtra::default())
    }
    loop {
        if FakeCpu::cpu().pending.load(SeqCst) != 0 {
            return Trap::Pending;
        }
        match step(regs) {
            Ok(()) => it_goes_on(),
            Err(why) => {
                let (last, count) = SAME_FAULT.get();
                let count = if last == regs.pc { count + 1 } else { 1 };
                match why {
                    Trap::Syscall { imm } => {
                        it_goes_on();
                        return Trap::Syscall { imm };
                    }
                    Trap::PageFault { va, access } if is_on_its_way(va, access) => {
                        // Somebody else has to go on first, and the host may have taken its CPU away.
                        std::thread::yield_now();
                        return why;
                    }
                    Trap::PageFault { va, access } => {
                        assert!(
                            count < 100,
                            "a fault that never ends: page {:#x} ({access:?}) at pc {:#x}",
                            va.get() & !(PAGE as u64 - 1),
                            regs.pc,
                        );
                        SAME_FAULT.set((regs.pc, count));
                        return why;
                    }
                    Trap::Fault(fault) => {
                        assert!(
                            count < 100,
                            "a fault that never ends: {fault:?} at pc {:#x}",
                            regs.pc,
                        );
                        SAME_FAULT.set((regs.pc, count));
                        return why;
                    }
                    Trap::Pending => return why,
                }
            }
        }
    }
}
std::thread_local! {
    /// Tracks consecutive faults at the same `pc` on this guest thread (each kernel stack has its
    /// own host thread) so a skipped TLB flush stops fast.
    static SAME_FAULT: std::cell::Cell<(u64, u32)> = const { std::cell::Cell::new((u64::MAX, 0)) };
    /// The entry that this thread has met before it was published, and where each CPU was just after that. Only until the program goes on.
    static ON_ITS_WAY: std::cell::RefCell<Option<(u64, Vec<Stay>)>> =
        const { std::cell::RefCell::new(None) };
    static AT_A_FAULT: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}
/// The program has done a step or made a call. So its next fault is a new one.
fn it_goes_on() {
    SAME_FAULT.set((u64::MAX, 0));
    if !wrong!(ANoteOutlivesItsFault) {
        ON_ITS_WAY.set(None)
    }
}
/// Does `then` in the middle of the next fault of a program on this thread, before anybody looks whether its entry is on its way.
pub fn at_next_fault(then: impl FnOnce() + 'static) {
    AT_A_FAULT.set(Some(Box::new(then)))
}
/// Whether another CPU has written an entry that allows this, and is about to publish it. Until then a CPU may go on faulting there
/// (`Tables::fill_one_shared`), and how often it does says nothing: only the host decides how fast the other one is.
///
/// The kernel publishes an entry before it does anything else. So once every other CPU has entered a program, slept or halted since,
/// nobody will do so any more, and the faults count.
fn is_on_its_way(va: UserVa, access: Access) -> bool {
    if wrong!(WhatIsOnItsWayCounts) {
        return false;
    }
    let places = || -> Vec<_> { machine().cpus.iter().map(super::One::stay).collect() };
    // Before it looks for the entry, so that whatever a CPU has published before it went elsewhere is seen then.
    let now = places();
    if let Some(then) = AT_A_FAULT.take() {
        then()
    }
    let entry = unpublished(va, access);
    ON_ITS_WAY.with_borrow_mut(|met| {
        let Some(entry) = entry else {
            *met = None;
            return false;
        };
        if let Some((it, before)) = met
            && *it == entry
        {
            let mut others = (0..)
                .zip(before.iter().zip(&now))
                .filter(|(cpu, _)| *cpu != here().0);
            return others.any(|(_, (before, now))| before.is_in_the_kernel() && before == now)
                || wrong!(ItIsOnItsWayForEver);
        }
        // After it was seen: whoever wrote it may have come from a program since `now`.
        let since = if wrong!(ThePlacesAreOld) {
            now
        } else {
            places()
        };
        *met = Some((entry, since));
        // This one counts. Otherwise nobody would notice a kernel that writes another entry each time.
        wrong!(ANewEntryIsFree)
    })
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
        Step::Keep(what) => load_extra(&FakeExtra(what)),
        Step::Kept => {
            let mut kept = FakeExtra::default();
            save_extra(&mut kept);
            regs.call[0] = kept.0
        }
        Step::Save(at) => {
            let what = regs.call[0];
            reach_word(at, Access::Write, |word| word.store(what, Release))?
        }
    }
    regs.pc = next;
    Ok(())
}
/// The word at `at`, or the fault that an instruction would get.
fn reach_word<R>(at: u64, access: Access, f: impl FnOnce(&AtomicU64) -> R) -> Result<R, Trap> {
    let outside = Trap::Fault(UserFault::OutOfReach { va: at, access });
    let va = UserVa::new(at).ok_or(outside)?;
    if !at.is_multiple_of(8) {
        return Err(Trap::Fault(UserFault::Unaligned { va: Some(at) }));
    }
    let word = reach(at, 8, access, |there| {
        f(there.view(0).expect("eight aligned bytes"))
    });
    word.map_err(|Refused| Trap::PageFault { va, access })
}
