//! Native execution primitives over the resident process owner.

use crate::entry::{fatal_boot, halt};
use crate::table_span;
use carrick_core_abi::{NATIVE_ROOT_EXIT_PORT, NativeRootExit};
use carrick_el1::isa::x86::{self, context};
use carrick_el1_abi::{BornInZoneSource, CurrentTask, ReservationMm};
use carrick_sched_core::{ParkedContextWords, SlotId, WakeEffects};
use core::sync::atomic::Ordering;

pub fn source(slot: SlotId) -> BornInZoneSource<'static, ParkedContextWords> {
    let layout = carrick_el1::isa::x86_kernel_layout();
    // SAFETY: the stopped carrier initialized and retains this typed compact
    // zone in the supervisor region for the complete execution lifetime.
    let zone =
        unsafe { &*(layout.zone.raw() as *const carrick_el1::memory::reservations::X86Cpl0Zone) };
    BornInZoneSource { zone, slot }
}

pub fn task() -> &'static CurrentTask {
    let binding = context::current_cpu_binding().unwrap_or_else(|| fatal_boot!());
    if binding.task_address == 0 {
        fatal_boot!();
    }
    // SAFETY: this bound CPU owns the retained current-task record.
    unsafe { &*(binding.task_address as *const CurrentTask) }
}

/// Save the complete SYSCALL return using the early assembly-owned XSAVE,
/// with the syscall position the frame carries: a frame rewound onto its
/// `SYSCALL`, restored by a sigreturn or entering a handler is never saved
/// as one after its `SYSCALL` (#2900).
pub fn capture(
    frame: &crate::entry::NativeFrame,
    xstate: &context::scheduler::XsaveArea,
) -> ParkedContextWords {
    let current_task = task();
    let mm = ReservationMm::new(current_task.mm.key.load(Ordering::Acquire))
        .unwrap_or_else(|| fatal_boot!());
    let words = table_span::live_words(mm).unwrap_or_else(|| fatal_boot!());
    let address = words.context.unwrap_or_else(|| fatal_boot!());
    let fs = read_msr(0xc000_0100);
    let user_gs = read_msr(0xc000_0102);
    let native = context::context_words::from_syscall(frame, address, fs, user_gs, xstate)
        .unwrap_or_else(|_| fatal_boot!());
    let position = carrick_guest_arch::SyscallReturnFrame::syscall_position(frame)
        .unwrap_or_else(|| fatal_boot!());
    context::context_words::from_native(&native, position)
}

pub fn read_msr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: architectural TLS MSRs are enabled in native CPU topology.
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nostack, preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Publish migrations through the existing scheduler before delivering IPIs.
pub fn migrate(slot: SlotId) {
    let mut effects = WakeEffects::default();
    source(slot).zone.migrate_queued(slot, &mut effects);
    for target in effects.sgi_slots() {
        if x86::interrupt::send_resched(target).is_err() {
            fatal_boot!();
        }
    }
}

/// Publish the terminal completion for root exits.
pub fn publish_root_exit(
    current: &CurrentTask,
    status: carrick_personality_api::TerminationStatus,
) -> ! {
    let binding = carrick_core::entry::binding(&current.execution, &current.mm);
    let exit = NativeRootExit::new(binding, status).unwrap_or_else(|| fatal_boot!());
    // SAFETY: owned retirement authenticated this exact VM completion.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") NATIVE_ROOT_EXIT_PORT,
            in("rax") &exit as *const _ as u64,
            options(nostack, preserves_flags)
        );
    }
    halt();
}

/// The root CR3 names on this CPU now: the one read the maintenance park,
/// the switch-in keep decision and the test image's switch-in observation
/// take.
pub fn live_root() -> Option<carrick_guest_arch::RootGpa> {
    x86::hardware_live_root().ok()
}

/// Switch CR3 to the carrier's maintenance root unless it is already live.
/// Returns whether the carrier published one. The slot's occupancy is left to
/// the caller, which names the next space (exec) or its absence (exit).
pub fn park_on_maintenance_root(source: BornInZoneSource<'static, ParkedContextWords>) -> bool {
    let maintenance = source.zone.spaces.idle_ttbr();
    if maintenance != 0 {
        let Some(root) = carrick_guest_arch::RootGpa::page_aligned(
            carrick_guest_arch::FrameGpa::new(maintenance),
        ) else {
            fatal_boot!();
        };
        // Already parked on the maintenance root: no second CR3 write.
        if live_root() != Some(root) && x86::interrupt::install_maintenance_root(root).is_err() {
            fatal_boot!();
        }
    }
    maintenance != 0
}

/// Whether a switch-in of `mm` on `source`'s slot may keep the installed
/// space with no install: the shared [`carrick_sched_core::switch_in_root`]
/// (#1100, #1405) on the slot's word, the live CR3 and `mm`'s open grant.
/// `false` sends the switch-in through [`leave_space`] and then the
/// installer protocol, so a refused install never publishes vacancy while
/// CR3 still stands on `mm`'s root (#3249: the slot's absence is the proof
/// the host retires a child root's binding on). CPL0 installs only
/// published spaces, so an unpublished word is refused, never kept.
pub fn keeps_installed_space(
    source: BornInZoneSource<'static, ParkedContextWords>,
    mm: u64,
) -> bool {
    const ROOT_BASE: u64 = !0xfff;
    let authority = match source.zone.spaces.kept_authority(mm) {
        carrick_sched_core::KeptAuthority::Open(grant) => {
            carrick_sched_core::KeptAuthority::Open(carrick_sched_core::KeptGrant {
                root: grant.root & ROOT_BASE,
                ..grant
            })
        }
        _ => carrick_sched_core::KeptAuthority::Refused,
    };
    carrick_sched_core::switch_in_root(
        source.zone.installed_space(source.slot),
        mm,
        live_root().map(|root| root.address().raw()),
        authority,
        source.zone.spaces.idle_ttbr() & ROOT_BASE,
    ) == carrick_sched_core::SwitchInRoot::Keep
}

/// Leave the installed process root for the carrier's maintenance root, then
/// publish the slot's absence. `None` when the carrier published no
/// maintenance root (the slot is still released); otherwise what left the
/// slot, which a [`carrick_sched_core::VacatedSpace::Retiring`] caller hands
/// to the retired-space owner.
pub fn leave_space(
    source: BornInZoneSource<'static, ParkedContextWords>,
) -> Option<carrick_sched_core::VacatedSpace> {
    let parked = park_on_maintenance_root(source);
    let vacated = source.zone.release_space(source.slot);
    parked.then_some(vacated)
}
