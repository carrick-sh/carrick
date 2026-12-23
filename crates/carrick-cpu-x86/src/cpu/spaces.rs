//! Which space each CPU has, and how to be sure that all of them forgot an old page.
//!
//! All ordering steps live in `crate::flush_protocol`, which `tests/flush_model.rs` also runs
//! exhaustively. An idle CPU has no space, so nobody wakes it for a flush.
use super::{CPUS, Cpu, DIRECT, here, interrupts, kernel_root, mask, unmask, window};
use crate::flush_protocol::{self, FlushOps};
#[cfg(feature = "programs")]
use carrick_arch::CpuId;
use carrick_arch::{Flush, Frame, Gpa, PAGE, VaRange};
use carrick_wire::{
    BootRecord, wrong,
    x86::{FLUSHES_PARKED, StealTime},
};
use core::{
    arch::asm,
    convert::Infallible,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*},
};

static ASKED: AtomicU64 = AtomicU64::new(0);
/// Which space a CPU has, by its first table's address, and how far it has got.
#[repr(C, align(64))]
pub(super) struct Active {
    next: AtomicU64,
    active: AtomicU64,
    seen: AtomicU64,
}
impl Active {
    pub(super) const fn new() -> Active {
        Active {
            next: AtomicU64::new(0),
            active: AtomicU64::new(0),
            seen: AtomicU64::new(0),
        }
    }
}

static CPU_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Whether the hypervisor says which CPUs it has parked, and drops their translations when asked.
static HOST_HELPS: AtomicBool = AtomicBool::new(false);
/// EXPERIMENT (#4498): a parked CPU is left to the host, and interrupted all the same.
static BOTH: AtomicBool = AtomicBool::new(false);
pub(super) fn init(record: &BootRecord) {
    CPU_COUNT.store(record.cpus as usize, Relaxed);
    BOTH.store(record.platform[0] & 2 != 0, Relaxed);
    if record.platform[0] & FLUSHES_PARKED != 0 {
        let steal = &raw const here().steal as u64 - DIRECT;
        super::write_msr(StealTime::REGISTER, steal | 1);
        HOST_HELPS.store(true, Relaxed);
    }
}

/// A space's first table.
pub struct Root(Gpa);
impl Root {
    /// # Safety
    /// `table` is a zeroed frame that nobody else uses, for as long as the root lives.
    pub(super) unsafe fn new(table: Frame) -> Root {
        let root = Root(table.start());
        // SAFETY: a table is one frame of entries, and all its uses are atomic. The assembler made
        // the kernel's, whose upper half never changes.
        let (kernel, new) = unsafe {
            let new = window(root.0).cast::<[AtomicU64; PAGE / 8]>();
            (&kernel_root, new.as_ref())
        };
        for (from, to) in kernel.iter().zip(new).skip(256) {
            to.store(from.load(Relaxed), Relaxed);
        }
        root
    }
}

fn load_table(at: u64) {
    // SAFETY: every first table has the same kernel in its upper half. This drops everything
    // that this CPU remembers of a program.
    unsafe { asm!("mov cr3, {}", in(reg) at, options(nostack, preserves_flags)) }
}

struct HardwareOps {
    range: Option<VaRange>,
}
impl FlushOps for HardwareOps {
    type Yield = Infallible;

    #[inline(always)]
    fn mask(&self) {
        mask();
    }
    #[inline(always)]
    fn unmask(&self) {
        unmask();
    }
    #[inline(always)]
    fn load_asked(&self) -> Result<u64, Infallible> {
        Ok(ASKED.load(SeqCst))
    }
    #[inline(always)]
    fn fetch_add_asked(&self) -> Result<u64, Infallible> {
        Ok(ASKED.fetch_add(1, SeqCst))
    }
    #[inline(always)]
    fn load_next(&self, cpu: usize) -> Result<u64, Infallible> {
        Ok(CPUS[cpu].active.next.load(SeqCst))
    }
    #[inline(always)]
    fn store_next(&self, cpu: usize, space: u64) -> Result<(), Infallible> {
        CPUS[cpu].active.next.store(space, SeqCst);
        Ok(())
    }
    #[inline(always)]
    fn load_active(&self, cpu: usize) -> Result<u64, Infallible> {
        Ok(CPUS[cpu].active.active.load(SeqCst))
    }
    #[inline(always)]
    fn store_active(&self, cpu: usize, space: u64) -> Result<(), Infallible> {
        CPUS[cpu].active.active.store(space, SeqCst);
        Ok(())
    }
    #[inline(always)]
    fn load_seen(&self, cpu: usize) -> Result<u64, Infallible> {
        Ok(CPUS[cpu].active.seen.load(SeqCst))
    }
    #[inline(always)]
    fn store_seen(&self, cpu: usize, num: u64) -> Result<(), Infallible> {
        CPUS[cpu].active.seen.store(num, SeqCst);
        Ok(())
    }
    #[inline(always)]
    fn load_table(&self, space: u64) -> Result<(), Infallible> {
        load_table(space);
        Ok(())
    }
    #[inline(always)]
    fn reload_current_table(&self) -> Result<(), Infallible> {
        let table: u64;
        // SAFETY: reads CR3.
        unsafe { asm!("mov {}, cr3", out(reg) table, options(nomem, nostack, preserves_flags)) };
        load_table(table);
        Ok(())
    }
    #[inline(always)]
    fn flush_local(&self) {
        if let Some(range) = self.range {
            drop_here(range);
        }
    }
    #[inline(always)]
    fn flush_if_parked(&self, cpu: usize) -> Result<bool, Infallible> {
        Ok(left_to_host(&CPUS[cpu]) && !BOTH.load(Relaxed))
    }
    #[inline(always)]
    fn send_flush_ipi(&self, mask: u64) -> Result<(), Infallible> {
        interrupts::ask_for_flush(mask);
        Ok(())
    }
    #[inline(always)]
    fn wait_hint(&self) -> Result<(), Infallible> {
        core::hint::spin_loop();
        Ok(())
    }
}

fn arrive(at: Gpa) {
    let me = here().head.id.0 as usize;
    let Ok(()) = flush_protocol::arrive(&HardwareOps { range: None }, me, at.0);
}
pub(super) fn activate(root: &Root) {
    arrive(root.0)
}
pub(super) fn activate_kernel() {
    arrive(Gpa(&raw const kernel_root as u64 - DIRECT))
}
/// Another CPU's request, in its interrupt.
pub(super) fn answer() {
    let me = here().head.id.0 as usize;
    let Ok(()) = flush_protocol::answer(&HardwareOps { range: None }, me);
}

#[cfg(feature = "programs")]
static SKIPPED_PARKED: AtomicU64 = AtomicU64::new(0);

/// Has the host parked this CPU, and will it drop everything before the CPU goes on?
fn left_to_host(cpu: &Cpu) -> bool {
    let skipped = HOST_HELPS.load(Relaxed) && cpu.steal.flush_if_parked();
    #[cfg(feature = "programs")]
    if skipped {
        SKIPPED_PARKED.fetch_add(1, Relaxed);
    }
    skipped
}

#[cfg(feature = "programs")]
pub(crate) fn host_helps() -> bool {
    HOST_HELPS.load(Relaxed)
}
#[cfg(feature = "programs")]
pub(crate) fn is_parked(cpu: CpuId) -> bool {
    CPUS[cpu.0 as usize].steal.parked.load(SeqCst) & StealTime::PARKED != 0
}
#[cfg(feature = "programs")]
pub(crate) fn steal_version(cpu: CpuId) -> u32 {
    CPUS[cpu.0 as usize].steal.version.load(SeqCst)
}
#[cfg(feature = "programs")]
pub(crate) fn skipped_parked() -> u64 {
    SKIPPED_PARKED.load(Relaxed)
}
#[cfg(feature = "programs")]
pub(crate) fn flush_local_only(range: VaRange) {
    drop_here(range);
}

/// The CPUs that were interrupted, one bit for each, and what they have to reach.
pub struct Flushing {
    root: Gpa,
    asked: u64,
    number: u64,
}
pub(super) fn flush(root: &Root, range: VaRange) -> Flushing {
    let me = here().head.id.0 as usize;
    let cpus = CPU_COUNT.load(Relaxed);
    let Ok((asked, number)) =
        flush_protocol::start_flush(&HardwareOps { range: Some(range) }, me, root.0.0, cpus);
    Flushing {
        root: root.0,
        asked,
        number,
    }
}
fn drop_here(range: VaRange) {
    /// From here on it's quicker to drop the whole space than to name its pages.
    const MANY: usize = 32;
    if range.pages.0 < MANY {
        for page in 0..range.pages.0 {
            let at = range.start.get() + (page * PAGE) as u64;
            // SAFETY: only drops a cached translation.
            unsafe { asm!("invlpg [{}]", in(reg) at, options(nostack, preserves_flags)) }
        }
    } else {
        load_table(here().active.active.load(Relaxed));
    }
}
/// EXPERIMENT (#4498). Which way the last flush reached the second CPU, and how often each way was taken.
/// 1: it was interrupted, and answered. 2: it was parked at once, and left to the host. 3: it was
/// interrupted, and left to the host while we waited.
pub static WAY: AtomicU64 = AtomicU64::new(0);
pub static WAYS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
impl Flushing {
    fn note(asked: u64, number: u64) {
        let answered = CPUS[1].active.seen.load(SeqCst) >= number;
        let way = match (asked, answered) {
            (0, _) => 2,
            (_, true) => 1,
            (_, false) => 3,
        };
        WAY.store(way, SeqCst);
        WAYS[way as usize].fetch_add(1, SeqCst);
    }
}
impl Flush for Flushing {
    fn wait(self) {
        let (asked, number) = (self.asked, self.number);
        self.wait_for_all();
        Self::note(asked, number)
    }
}
impl Flushing {
    fn wait_for_all(self) {
        if wrong!(FlushReturnsEarly) {
            return;
        }
        let Ok(()) = flush_protocol::wait_flush(
            &HardwareOps { range: None },
            self.root.0,
            self.asked,
            self.number,
            CPU_COUNT.load(Relaxed),
        );
    }
}
