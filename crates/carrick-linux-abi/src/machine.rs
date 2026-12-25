//! What a machine says of itself: sysinfo(2).
use carrick_arch::Pages;
use carrick_wire::{record, wrong};
use core::time::Duration;

/// A machine, all of it: whoever runs there, in whichever container.
#[derive(Clone, Copy, Debug)]
pub struct WholeMachine {
    /// Since it has started.
    pub up: Duration,
    pub memory: Pages,
    /// Of those, what nobody uses.
    pub free: Pages,
    /// Bare: a count of processes.
    pub processes: usize,
}
record! {
    /// `struct sysinfo` of sysinfo(2), on a CPU with 64 bits.
    ///
    /// High memory is for CPUs with 32 bits, so there is none.
    ///
    /// Bare: only a program reads these. `up` is in seconds. `memory`, `free`, `shared`, `buffers`, `swap`, `free_swap`, `high` and
    /// `free_high` count what `unit` says, and that is one byte. `loads` are averages, and `processes` is a count.
    pub struct Sysinfo {
        up: u64,
        loads: [u64; 3],
        memory: u64,
        free: u64,
        shared: u64,
        buffers: u64,
        swap: u64,
        free_swap: u64,
        processes: u16,
        _gap: [u16; 3],
        high: u64,
        free_high: u64,
        unit: u32,
        _gap2: u32,
    }
}
/// Nobody counts yet how many threads want to run, nor what is shared, and there is neither swap nor a cache of blocks. So all these are 0.
impl From<WholeMachine> for Sysinfo {
    fn from(machine: WholeMachine) -> Sysinfo {
        let WholeMachine {
            up,
            memory,
            free,
            processes,
        } = machine;
        // The second that has begun counts, on real Linux too (6.12, x86-64). `linuxs_uptime_is_a_clock_too` asks it.
        let begun = u64::from(up.subsec_nanos() > 0 && !wrong!(ASecondCountsOnceItIsOver));
        Sysinfo {
            up: up.as_secs().saturating_add(begun),
            loads: [0; 3],
            memory: memory.bytes(),
            free: free.bytes(),
            shared: 0,
            buffers: 0,
            swap: 0,
            free_swap: 0,
            // It has only 16 bits.
            processes: u16::try_from(processes).unwrap_or(u16::MAX),
            _gap: [0; 3],
            high: 0,
            free_high: 0,
            unit: 1,
            _gap2: 0,
        }
    }
}
