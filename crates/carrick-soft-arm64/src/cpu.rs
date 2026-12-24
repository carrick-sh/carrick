//! One CPU of a machine. Each runs on a thread of the host, and all of them at the same moment.
use crate::dispatch::{DispatchCache, ExecuteBlock, RunControl, RunWork, Stop, run};
use crate::handler::{Event, ExclusiveMonitor};
use crate::host::{HostBlockRunner, HostCode, HostError};
use crate::memory::{Memory, Shared};
use crate::state::CpuState;
use crate::translate::BlockLimits;
use carrick_soft::block_cache::ResidencyCensus;
use carrick_soft::budget::HostBytes;
use carrick_wire::wrong;
use std::sync::Mutex;

/// So many blocks may a CPU keep the others stopped after a load-exclusive. The architecture promises nothing to a
/// guest that does more between the two halves. Then the others run again, and the store-exclusive fails.
pub const WINDOW_BLOCKS: u64 = 64;

/// See the top of this file.
pub struct Cpu<'m> {
    pub state: CpuState,
    control: &'m RunControl,
    memory: Memory<'m>,
    monitor: ExclusiveMonitor,
    runner: HostBlockRunner,
    cache: DispatchCache<HostCode>,
    pub work: RunWork,
    /// The CPU is alone for a load-exclusive, for so many more blocks.
    window: Option<u64>,
}

impl<'m> Cpu<'m> {
    /// `number` is another one for each CPU of the machine.
    pub fn new(
        shared: &'m Shared<'m>,
        number: usize,
        control: &'m RunControl,
        state: CpuState,
    ) -> Result<Cpu<'m>, HostError> {
        Ok(Cpu {
            state,
            control,
            memory: Memory::new(shared, number),
            monitor: ExclusiveMonitor::default(),
            runner: HostBlockRunner::new(shared.budget())?,
            cache: DispatchCache::new(shared.budget()),
            work: RunWork::default(),
            window: None,
        })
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
        let mut ran = 0;
        let stop = loop {
            let left = blocks - ran;
            let turn = wrong!(CpusTakeTurns).then(|| TURN.lock());
            self.memory.come_in();
            let report = run(
                &mut self.state,
                &mut self.monitor,
                &mut self.memory,
                &mut self.runner,
                BlockLimits::default(),
                // Each block of a window is counted, and so is each turn.
                if self.window.is_some() || turn.is_some() {
                    left.min(1)
                } else {
                    left
                },
                self.control,
                &mut self.cache,
            );
            self.memory.go_out();
            drop(turn);
            ran += report.blocks;
            self.work.accumulate(report.work);
            if let Some(window) = &mut self.window {
                *window = window.saturating_sub(report.blocks);
                if *window == 0 || (report.blocks != 0 && !self.monitor.is_open()) {
                    self.close_window();
                }
            }
            self.memory.pay();
            match report.stop {
                Stop::GoOut => {}
                Stop::Event {
                    event: Event::NotAlone,
                    ..
                } => {
                    self.memory.stop_others();
                    self.window = Some(WINDOW_BLOCKS);
                }
                Stop::Budget if ran < blocks => {}
                stop => break stop,
            }
        };
        // Whoever called may take its time.
        self.close_window();
        (ran, stop)
    }

    fn close_window(&mut self) {
        self.window = None;
        self.memory.let_others_go();
    }
}
