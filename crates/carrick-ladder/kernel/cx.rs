//! What each row of `memory_tests.rs` and `space_tests.rs` gets, on a real CPU and on the fake one.
use carrick_arch::{Arch, CpuId, Frame, Gpa, PAGE};
use carrick_bare::Shared;
use carrick_ladder::one_each::{Cpu, OneEach, own_errands};
use carrick_sync::{At, Current, Top};
use core::{
    hint::spin_loop,
    ops::Range,
    sync::atomic::{
        AtomicU32,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

/// What a test gets. Each runs on every CPU at once.
pub struct Cx {
    pub at: At<'static, Top>,
    /// This CPU's only thread.
    pub me: Current<'static, OneEach>,
    pub cpu: CpuId,
    pub cpus: u32,
    pub shared: &'static Shared,
    /// What the machine's memory was made of.
    pub free: Range<Frame>,
    chance: u64,
}
impl Cx {
    pub fn new(
        at: At<'static, Top>,
        me: Current<'static, OneEach>,
        cpu: CpuId,
        cpus: u32,
        shared: &'static Shared,
        free: Range<Gpa>,
    ) -> Cx {
        OneEach::runs(&me);
        Cx {
            at,
            me,
            cpu,
            cpus,
            shared,
            free: Frame(free.start.0 / PAGE as u64)..Frame(free.end.0 / PAGE as u64),
            chance: Cpu::now().0 << 8 | u64::from(cpu.0) | 1 << 63,
        }
    }
    pub fn rounds(&self) -> u32 {
        self.shared.rounds.load(Relaxed)
    }
    /// The runner wants to hear of one now and then, from each CPU for itself. One that says nothing for a minute is stuck. So a CPU
    /// that only does the same until another one is done counts too, while the test goes on (#4580).
    pub fn round_done(&self) {
        self.shared.done[self.cpu.0 as usize].fetch_add(1, Release);
    }
    /// All rounds are done, and the other CPUs still go on. If one of them hasn't counted them by now, it looks stuck to the runner
    /// as soon as the test takes long enough. So this doesn't wait for a busy machine to show it.
    pub fn everybody_has_counted(&self) {
        for (cpu, has) in (0..self.cpus).zip(&self.shared.done) {
            let (has, all) = (has.load(Acquire), self.rounds());
            assert_eq!(has, all, "CPU {cpu} counts its rounds only at the end")
        }
    }
    /// A number below `n` that looks random, and differs from run to run.
    pub fn below(&mut self, n: usize) -> usize {
        self.chance ^= self.chance << 13;
        self.chance ^= self.chance >> 7;
        self.chance ^= self.chance << 17;
        (self.chance % n as u64) as usize
    }
    /// From now on these are the same in every run. So whatever goes wrong goes wrong again.
    #[cfg(test)]
    pub fn always_as(&mut self, seed: u32) {
        self.chance = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1
    }
    /// What was dropped on this CPU is gone afterwards.
    pub fn drain(&mut self) {
        own_errands(&mut self.at.lend())
    }
    /// Returns once every CPU has come here as often as this one.
    pub fn meet(&self) {
        static CAME: AtomicU32 = AtomicU32::new(0);
        let ticket = CAME.fetch_add(1, AcqRel);
        let all = (ticket / self.cpus + 1) * self.cpus;
        while CAME.load(Acquire) < all {
            spin_loop()
        }
    }
}
