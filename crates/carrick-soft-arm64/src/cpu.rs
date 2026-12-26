//! One CPU of a machine. Each runs on a thread of the host, and all of them at the same moment.
use crate::dispatch::{DispatchCache, ExecuteBlock, RunWork, Stop, run};
use crate::handler::{Event, ExclusiveMonitor};
use crate::host::{HostBlockRunner, HostCode, HostError};
use crate::memory::{Memory, Shared};
use crate::state::CpuState;
use crate::translate::BlockLimits;
use carrick_machine::CpuId;
use carrick_soft::block_cache::ResidencyCensus;
use carrick_soft::budget::HostBytes;
use carrick_wire::wrong;
use std::sync::{Arc, Mutex};

/// So many blocks may a CPU keep the others stopped after a load-exclusive. The architecture promises nothing to a
/// guest that does more between the two halves. Then the others run again, the load is forgotten, and the store-exclusive
/// fails.
pub const WINDOW_BLOCKS: u64 = 64;

/// See the top of this file.
pub struct Cpu {
    pub state: CpuState,
    shared: Arc<Shared>,
    id: CpuId,
    monitor: ExclusiveMonitor,
    runner: HostBlockRunner,
    cache: DispatchCache<HostCode>,
    pub work: RunWork,
    /// The CPU is alone for a load-exclusive, for so many more blocks.
    window: Option<u64>,
    /// A panic ended this CPU while it was running; replacing `state` cannot clear it.
    broken: bool,
}

impl Cpu {
    /// `id` is another one for each CPU of the machine.
    pub fn new(shared: Arc<Shared>, id: CpuId, state: CpuState) -> Result<Cpu, HostError> {
        let budget = shared.budget();
        Ok(Cpu {
            state,
            shared,
            id,
            monitor: ExclusiveMonitor::default(),
            runner: HostBlockRunner::new(budget)?,
            cache: DispatchCache::new(budget),
            work: RunWork::default(),
            window: None,
            broken: false,
        })
    }

    /// Whether a panic has left this CPU broken.
    pub(crate) const fn is_broken(&self) -> bool {
        self.broken || self.state.broken
    }

    /// All of the host's memory that this CPU takes for translated code now. It stays within its share of the machine's budget.
    pub fn translation_bytes(&self) -> HostBytes {
        self.cache
            .translation_bytes()
            .plus(self.runner.table_bytes())
    }
    /// How many blocks it has, and how many had to go.
    pub fn code_residency(&self) -> ResidencyCensus {
        self.cache.census()
    }

    /// Runs until the caller has something to do: it was kicked, the guest called it, or the CPU can't go on. `blocks`
    /// is how many it may run at most.
    pub fn run(&mut self, blocks: u64) -> (u64, Stop<HostError>) {
        /// Only for a planted mistake: the CPUs take turns.
        static TURN: Mutex<()> = Mutex::new(());
        if self.is_broken() {
            return (0, Stop::Broken);
        }
        carrick_soft::guard_panic(self, |this| {
            let Cpu {
                state,
                shared,
                id,
                monitor,
                runner,
                cache,
                work,
                window,
                broken: _,
            } = this;
            let control = &shared.interrupts.door(*id).control;
            let mut memory = Memory::new(shared, id.0 as usize);
            let mut ran = 0;
            let stop = loop {
                let left = blocks - ran;
                let turn = wrong!(CpusTakeTurns).then(|| TURN.lock());
                memory.come_in();
                let report = run(
                    state,
                    monitor,
                    &mut memory,
                    runner,
                    BlockLimits::default(),
                    // Each block of a window is counted, and so is each turn.
                    if window.is_some() || turn.is_some() {
                        left.min(1)
                    } else {
                        left
                    },
                    control,
                    cache,
                );
                memory.go_out();
                drop(turn);
                ran += report.blocks;
                work.accumulate(report.work);
                if let Some(blocks) = window {
                    *blocks = blocks.saturating_sub(report.blocks);
                    if *blocks == 0 || (report.blocks != 0 && !monitor.is_open()) {
                        *window = None;
                        if !wrong!(LoadsStayOpen) {
                            monitor.clear();
                        }
                        memory.let_others_go();
                    }
                }
                memory.pay();
                match report.stop {
                    Stop::GoOut => {}
                    Stop::GiveWay => {
                        work.gave_way += 1;
                        std::thread::yield_now()
                    }
                    Stop::Event {
                        event: Event::NotAlone,
                        ..
                    } => {
                        memory.stop_others();
                        *window = Some(WINDOW_BLOCKS);
                    }
                    Stop::Budget if ran < blocks => {}
                    stop => break stop,
                }
            };
            // Whoever called may take its time.
            *window = None;
            monitor.clear();
            memory.let_others_go();
            (ran, stop)
        })
    }
}

impl carrick_soft::GuardedCpu for Cpu {
    #[cold]
    #[inline(never)]
    fn break_on_panic(&mut self) {
        if !wrong!(PanicLeavesCpuWhole) {
            self.broken = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{
        CounterSource, ExceptionLevel, InterruptMasks, ProgramCounter, Pstate, StackSelect,
    };
    use carrick_machine::{CpuCount, GuestRam, Images, RAM_BASE};
    use carrick_soft::budget::TranslationBudget;
    use carrick_wire::bytes_of;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    /// `Cpu::run` marks the `Cpu` broken on a panic outside `dispatch::run`, and replacing the
    /// public `Cpu::state` cannot un-break a broken `Cpu`.
    #[test]
    fn a_cpu_that_panicked_never_runs_again() {
        const RAM: u64 = 2 << 20;
        let ram = Arc::new(GuestRam::new(RAM_BASE, RAM).unwrap());
        let images = Images::after(RAM, 1 << crate::cpu_profile::PA_BITS).unwrap();
        let shared = Arc::new(
            Shared::new(
                ram.clone(),
                images,
                CpuCount::new(1).unwrap(),
                TranslationBudget::DEFAULT,
            )
            .unwrap(),
        );

        // 1. Panic directly inside `Cpu::run` before `dispatch::run` is ever entered.
        let mut out_of_range = Cpu::new(shared.clone(), CpuId(1), CpuState::default()).unwrap();
        let caught = catch_unwind(AssertUnwindSafe(|| out_of_range.run(1)));
        assert!(caught.is_err(), "expected panic on out-of-range CPU id");
        let retry = catch_unwind(AssertUnwindSafe(|| out_of_range.run(1)));
        assert_eq!(
            retry.ok(),
            Some((0, Stop::Broken)),
            "it ran again after a panic"
        );

        // 2. Panic inside `dispatch::run`: `Cpu` keeps its own broken flag, so overwriting
        // `pub Cpu::state` with a fresh unbroken state still refuses to run.
        static COUNTER_FUSE: AtomicBool = AtomicBool::new(false);
        fn panicking_counter() -> u64 {
            assert!(!COUNTER_FUSE.swap(false, SeqCst), "counter fuse blown");
            42
        }
        // MRS X0, CNTPCT_EL0; MOVZ X0, #7
        let code: [u32; 2] = [0xd53b_e020, 0xd280_00e0];
        ram.write(RAM_BASE, &[bytes_of(&code)]).unwrap();

        let el1 = Pstate {
            el: ExceptionLevel::El1,
            sp: StackSelect::El1,
            daif: InterruptMasks::ALL,
            ..Default::default()
        };
        let mut initial = CpuState::default();
        initial.pc = ProgramCounter(RAM_BASE.0);
        initial.pstate = el1;
        initial.counter = CounterSource::provider(panicking_counter, 0);
        COUNTER_FUSE.store(true, SeqCst);

        let mut cpu = Cpu::new(shared, CpuId(0), initial).unwrap();
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.run(2)));
        assert!(caught.is_err(), "expected counter panic");

        let mut fresh = CpuState::default();
        fresh.pc = ProgramCounter(RAM_BASE.0 + 4);
        fresh.pstate = el1;
        cpu.state = fresh.clone();
        assert_eq!(cpu.run(1), (0, Stop::Broken), "it ran again after a panic");
        assert_eq!(
            cpu.state, fresh,
            "replacing Cpu::state let a broken CPU run"
        );
    }
}
