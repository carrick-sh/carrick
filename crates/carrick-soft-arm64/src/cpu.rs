//! One CPU of a machine. Each runs on a thread of the host, and all of them at the same moment.
use crate::dispatch::{DispatchCache, ExecuteBlock, RunWork, Stop, run};
use crate::handler::RunMemory as _;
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
/// guest that does more between the two halves. Then the others run again, and the store-exclusive fails.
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
        let Cpu {
            state,
            shared,
            id,
            monitor,
            runner,
            cache,
            work,
            window,
        } = self;
        let control = &shared.interrupts.door(*id).control;
        let mut memory = Memory::new(shared, id.0 as usize);
        let mut ran = 0;
        let stop = loop {
            let left = blocks - ran;
            let turn = wrong!(CpusTakeTurns).then(|| TURN.lock());
            {
                use crate::trial::*;
                is(id.0 as usize, COMES);
                let since = std::time::Instant::now();
                memory.come_in();
                add(&COMING, since);
                is(id.0 as usize, RUNS);
                CPUS[id.0 as usize].ins.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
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
            crate::trial::is(id.0 as usize, crate::trial::HOST);
            crate::trial::BLOCKS.fetch_add(report.blocks, std::sync::atomic::Ordering::Relaxed);
            drop(turn);
            ran += report.blocks;
            work.accumulate(report.work);
            if let Some(blocks) = window {
                *blocks = blocks.saturating_sub(report.blocks);
                if *blocks == 0 || (report.blocks != 0 && !monitor.is_open()) {
                    *window = None;
                    memory.let_others_go();
                }
            }
            work.flush_stops += u64::from(memory.pay());
            match report.stop {
                Stop::GoOut => {}
                Stop::GiveWay => {
                    work.gave_way += 1;
                    crate::trial::CPUS[id.0 as usize].gave.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    std::thread::yield_now()
                }
                Stop::Event {
                    event: Event::NotAlone,
                    ..
                } => {
                    memory.stop_others();
                    crate::trial::STOPPED_FOR_WINDOW.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    *window = Some(WINDOW_BLOCKS);
                }
                Stop::Budget if ran < blocks => {}
                stop => break stop,
            }
        };
        // Whoever called may take its time, and the next `DSB` may come much later.
        state.owes_flush = false;
        memory.complete_flushes();
        work.flush_stops += u64::from(memory.pay());
        *window = None;
        memory.let_others_go();
        (ran, stop)
    }
}
