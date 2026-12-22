//! Which space each CPU has, and how to be sure that all of them forgot an old page.
//!
//! Each CPU remembers translations until it is told otherwise, and only it can drop them. So whoever
//! changes a table interrupts every CPU that has the space, and waits for all of them.
//!
//! Every request gets a number. A CPU says how far it has got:
//!
//! ```text
//! asker:   change the table; n = ++ASKED; who has the space?; interrupt them; wait for seen >= n
//! asked:   n = ASKED; drop everything; seen = n
//! arrives: next = space; n = ASKED; load the table; seen = n; active = space; next = 0
//! ```
//!
//! - *A CPU arrives while the table changes.* Either the asker sees it in `next`, or it wrote `next`
//!   after the asker looked. Then it loads the table after the change, and has nothing old.
//! - *A CPU leaves meanwhile.* `active` names the old space until the CPU has dropped it.
//! - *The asker reads `next` before `active`.* The other way round, it could see `active` before the
//!   change and `next` after it, and miss the CPU in both.
//! - *The numbers are for all spaces together.* With one count for each, a CPU that comes from
//!   another space would show that one's larger number.
//!
//! An idle CPU has no space, so nobody wakes it for this.
use super::{CPUS, Cpu, DIRECT, here, interrupts, kernel_root, mask, unmask, window};
#[cfg(feature = "programs")]
use carrick_arch::CpuId;
use carrick_arch::{Flush, Frame, Gpa, PAGE, VaRange};
use carrick_wire::{
    BootRecord,
    x86::{FLUSHES_PARKED, StealTime},
};
use core::{
    arch::asm,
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
    fn has(&self, root: &Root) -> bool {
        self.next.load(SeqCst) == root.0.0 || self.active.load(SeqCst) == root.0.0
    }
}

static CPU_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Whether the hypervisor says which CPUs it has parked, and drops their translations when asked.
static HOST_HELPS: AtomicBool = AtomicBool::new(false);
pub(super) fn init(record: &BootRecord) {
    CPU_COUNT.store(record.cpus as usize, Relaxed);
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
fn arrive(at: Gpa) {
    let me = &here().active;
    mask();
    me.next.store(at.0, SeqCst);
    let seen = ASKED.load(SeqCst);
    load_table(at.0);
    me.seen.store(seen, SeqCst);
    me.active.store(at.0, SeqCst);
    me.next.store(0, SeqCst);
    unmask();
}
pub(super) fn activate(root: &Root) {
    arrive(root.0)
}
pub(super) fn activate_kernel() {
    arrive(Gpa(&raw const kernel_root as u64 - DIRECT))
}
/// Another CPU's request, in its interrupt.
pub(super) fn answer() {
    let seen = ASKED.load(SeqCst);
    let table: u64;
    // SAFETY: reads CR3.
    unsafe { asm!("mov {}, cr3", out(reg) table, options(nomem, nostack, preserves_flags)) };
    load_table(table);
    here().active.seen.store(seen, SeqCst);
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
    let number = ASKED.fetch_add(1, SeqCst) + 1;
    let me = here();
    let mut asked = 0;
    for (id, cpu) in CPUS[..CPU_COUNT.load(Relaxed)].iter().enumerate() {
        if !cpu.active.has(root) {
            continue;
        }
        if core::ptr::eq(cpu, me) {
            drop_here(range);
        } else if !left_to_host(cpu) {
            asked |= 1 << id;
        }
    }
    interrupts::ask_for_flush(asked);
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
impl Flush for Flushing {
    fn wait(self) {
        let root = Root(self.root);
        for (id, cpu) in CPUS.iter().enumerate() {
            if self.asked >> id & 1 == 0 {
                continue;
            }
            while cpu.active.seen.load(SeqCst) < self.number
                && cpu.active.has(&root)
                && !left_to_host(cpu)
            {
                core::hint::spin_loop();
            }
        }
    }
}
