//! Which space each CPU has, and how to be sure that all of them forgot an old page.
//!
//! All ordering steps live in `crate::flush_protocol`, which `tests/flush_model.rs` also runs
//! exhaustively. An idle CPU has no space, so nobody wakes it for a flush. Only when stacks go away, every CPU has to
//! forget them.
use super::{CPUS, Cpu, DIRECT, here, interrupts, kernel_root, mask, unmask, window};
use crate::flush_protocol::{self, FlushOps, Whose};
#[cfg(feature = "programs")]
use carrick_arch::CpuId;
use carrick_arch::{Flush, Frame, Gpa, PAGE, VaRange};
use carrick_wire::{
    BootRecord, wrong,
    x86::{BRINGS_IMAGES, FLUSHES_PARKED, StealTime},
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
/// Whether the hypervisor can bring many pages of an image at once.
static HOST_BRINGS: AtomicBool = AtomicBool::new(false);
pub(super) fn host_brings_images() -> bool {
    HOST_BRINGS.load(Relaxed)
}
pub(super) fn init(record: &BootRecord) {
    CPU_COUNT.store(record.cpus as usize, Relaxed);
    HOST_BRINGS.store(record.platform[0] & BRINGS_IMAGES != 0, Relaxed);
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
    drops: Drops,
}
/// What a CPU that asks the others drops itself.
enum Drops {
    Nothing,
    Pages(VaRange),
    /// All that isn't global.
    All,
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
        match self.drops {
            Drops::Nothing => (),
            Drops::Pages(range) => drop_here(range),
            Drops::All => {
                let Ok(()) = self.reload_current_table();
            }
        }
    }
    #[inline(always)]
    fn flush_if_parked(&self, cpu: usize) -> Result<bool, Infallible> {
        Ok(left_to_host(&CPUS[cpu]))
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
    let Ok(()) = flush_protocol::arrive(
        &HardwareOps {
            drops: Drops::Nothing,
        },
        me,
        at.0,
    );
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
    let Ok(()) = flush_protocol::answer(
        &HardwareOps {
            drops: Drops::Nothing,
        },
        me,
    );
}
/// How many flushes anybody has asked for so far. That is the last one's number.
pub(super) fn asked() -> u64 {
    ASKED.load(SeqCst)
}
/// The number of the last one that this CPU says it has done.
pub(super) fn done() -> u64 {
    here().active.seen.load(SeqCst)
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
pub(crate) fn ask_for_flush(cpus: u64) -> u64 {
    let number = ASKED.fetch_add(1, SeqCst) + 1;
    interrupts::ask_for_flush(cpus);
    number
}
#[cfg(feature = "programs")]
pub(crate) fn flushes_done() -> u64 {
    done()
}
#[cfg(feature = "programs")]
pub(crate) fn has_a_table() -> bool {
    here().active.active.load(SeqCst) != 0
}
#[cfg(feature = "programs")]
pub(crate) fn flush_local_only(range: VaRange) {
    drop_here(range);
}

/// The CPUs that were interrupted, one bit for each, and what they have to reach.
pub struct Flushing {
    whose: Whose,
    asked: u64,
    number: u64,
}
pub(super) fn flush(root: &Root, range: VaRange) -> Flushing {
    start(Drops::Pages(range), Whose::Space(root.0.0))
}
pub(super) fn flush_stacks() -> Flushing {
    start(Drops::All, Whose::Kernel)
}
fn start(drops: Drops, whose: Whose) -> Flushing {
    let me = here().head.id.0 as usize;
    let cpus = CPU_COUNT.load(Relaxed);
    let Ok((asked, number)) = flush_protocol::start_flush(&HardwareOps { drops }, me, whose, cpus);
    Flushing {
        whose,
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
impl Flush for Flushing {
    fn wait(self) {
        if wrong!(FlushReturnsEarly) {
            return;
        }
        let Ok(()) = flush_protocol::wait_flush(
            &HardwareOps {
                drops: Drops::Nothing,
            },
            self.whose,
            self.asked,
            self.number,
            CPU_COUNT.load(Relaxed),
        );
    }
}
