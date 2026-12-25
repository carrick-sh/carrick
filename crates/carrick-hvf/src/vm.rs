//! What all CPUs share.
use crate::{HvfCpu, check};
use applevisor_sys::*;
use carrick_machine::{
    Backend, Bell, Counter, CpuError, CpuId, CreateError, EntryState, Gpa, GuestRam, HostFacts,
    HostTicks, ImageFile, Images, Kick, Machine, MapError, RAM_BASE, Seat, VmConfig, most_ram,
};
use carrick_wire::{MAX_CPUS, arm64};
use std::{
    arch::asm,
    io,
    num::NonZeroU64,
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{
            AtomicU64,
            Ordering::{Relaxed, SeqCst},
            fence,
        },
    },
};

pub struct Hvf {
    /// The first to go, so that nothing in the guest can reach the memory while it is given back.
    _vm: Vm,
    ram: Arc<GuestRam>,
    images: Images,
    pub(crate) bell: Arc<dyn Bell>,
    pub(crate) kicks: Vec<Kick<hv_vcpu_t>>,
    /// The one that every CPU of the guest reads.
    pub(crate) counter: Counter,
    /// Every return of `hv_vcpu_run`, on all CPUs.
    pub(crate) exits: AtomicU64,
}

// The interrupt controller, below RAM. The redistributors come last, because the hypervisor makes
// room for as many CPUs as it could ever have.
const DISTRIBUTOR: u64 = 0x0800_0000;
const REDISTRIBUTORS: u64 = 0x0a00_0000;
/// The interrupt that we raise for CPU 0. The hypervisor offers 32 and up.
const HOST_INTERRUPT: u32 = 64;

impl Backend for Hvf {
    type Cpu = HvfCpu;
    type Options = ();
    const MACHINE: Machine = Machine::AARCH64;

    fn create(cfg: &VmConfig, _: (), bell: Arc<dyn Bell>) -> Result<(Hvf, HostFacts), CreateError> {
        let bits = ask(hv_vm_config_get_max_ipa_size)?;
        if ask(hv_vm_get_max_vcpu_count)? < cfg.cpus.get() {
            return Err(CreateError::Lacks("room for that many CPUs"));
        }
        check_gic(cfg.cpus.get())?;
        check_features()?;
        let reach = 1u64.checked_shl(bits);
        let reach = reach.ok_or(CreateError::Lacks("a size of guest addresses that we know"))?;
        let images = Images::after(cfg.ram, reach)?;
        let ram = Arc::new(GuestRam::new(RAM_BASE, cfg.ram)?);
        let hz = counter_hz();
        let counter = Counter::begin(host_ticks);
        let facts = HostFacts {
            counter_hz: hz,
            wall: counter.wall_at_zero(hz),
            max_ram: most_ram(reach),
            images_base: images.base(),
            images_len: images.room(),
            platform: {
                let mut platform = [0; 4];
                platform[arm64::DISTRIBUTOR] = DISTRIBUTOR;
                platform[arm64::REDISTRIBUTORS] = REDISTRIBUTORS;
                platform[arm64::HOST_INTERRUPT] = HOST_INTERRUPT.into();
                platform
            },
        };
        let vm = Vm::new(bits)?;
        // SAFETY: `Hvf` keeps the RAM as long as the machine.
        unsafe { show(ram.base(), ram.mapping(), HV_MEMORY_WRITE) }.map_err(CreateError::Host)?;
        // Only for the study of #4821.
        let (memory, len) = ram.mapping();
        match carrick_machine::study_how() {
            3 => carrick_machine::study_lock(memory, len as usize).map_err(CreateError::Host)?,
            6 => {
                let may = HV_MEMORY_READ | HV_MEMORY_EXEC | HV_MEMORY_WRITE;
                // SAFETY: the same range with the same rights.
                check(unsafe { hv_vm_protect(ram.base().0, len as usize, may) })
                    .map_err(CreateError::Host)?
            }
            _ => {}
        }
        let hvf = Hvf {
            _vm: vm,
            ram,
            images,
            bell,
            kicks: (0..cfg.cpus.get()).map(|_| Kick::new()).collect(),
            counter,
            exits: AtomicU64::new(0),
        };
        Ok((hvf, facts))
    }
    fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }
    fn map_image(&self, image: ImageFile) -> Result<Gpa, MapError> {
        self.images.add(image, |at, image, _| {
            // SAFETY: `Images` keeps it from now on.
            unsafe { show(at, image.mapping(), 0) }
        })
    }
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<HvfCpu, CpuError> {
        HvfCpu::new(self.clone(), seat, entry).map_err(CpuError)
    }
    fn interrupt(&self, cpu: CpuId) {
        self.kick_of(cpu); // there is one
        let line = HOST_INTERRUPT.saturating_add(cpu.0);
        // Apple's text about this call doesn't say what the CPU then sees of our writes.
        fence(SeqCst);
        // SAFETY: any thread may call it. An interrupt sent before the guest enables its
        // controller is dropped (measured 0 taken on M4, matching `Backend::interrupt`).
        let raised = check(unsafe { hv_gic_set_spi(line, true) });
        debug_assert!(raised.is_ok(), "{raised:?}");
    }
    fn kick(&self, cpu: CpuId) {
        let kick = self.kick_of(cpu);
        // Capture the return value while `Kick` holds the lock, then check after releasing it so a
        // failure never poisons the lock.
        let mut sent = 0;
        kick.send(|handle| {
            // SAFETY: holding the lock keeps `Drop` from calling `hv_vcpu_destroy` while
            // `hv_vcpus_exit` runs, and the thread-exit guard clears leaked handles.
            sent = unsafe { hv_vcpus_exit(&handle, 1) };
        });
        let sent = check(sent);
        debug_assert!(sent.is_ok(), "{sent:?}");
    }
    fn entry_refusals(&self) -> u64 {
        0
    }
    fn entry_moves(&self) -> u64 {
        0
    }
    fn exits(&self) -> u64 {
        self.exits.load(Relaxed)
    }
}
impl Hvf {
    pub(crate) fn kick_of(&self, cpu: CpuId) -> &Kick<hv_vcpu_t> {
        self.kicks.get(cpu.0 as usize).unwrap_or_else(|| {
            panic!(
                "CPU {} does not exist (machine has {} CPUs)",
                cpu.0,
                self.kicks.len()
            )
        })
    }
}

/// The process's one machine, with an interrupt controller and nothing else.
struct Vm(());
impl Vm {
    fn new(address_bits: u32) -> Result<Vm, CreateError> {
        // SAFETY: a new object, which we give back.
        let created = unsafe {
            let config = hv_vm_config_create();
            let sized = hv_vm_config_set_ipa_size(config, address_bits);
            let created = if sized == 0 {
                hv_vm_create(config)
            } else {
                sized
            };
            os_release(config);
            created
        };
        if created == hv_error_t::HV_BUSY as hv_return_t {
            return Err(CreateError::OnePerProcess);
        }
        create_error(created)?;
        let vm = Vm(());
        // SAFETY: as above. It comes after the machine and before any CPU.
        let made = unsafe {
            let config = hv_gic_config_create();
            let mut made = hv_gic_config_set_distributor_base(config, DISTRIBUTOR);
            if made == 0 {
                made = hv_gic_config_set_redistributor_base(config, REDISTRIBUTORS);
            }
            if made == 0 {
                made = hv_gic_create(config);
            }
            os_release(config);
            made
        };
        create_error(made)?;
        Ok(vm)
    }
}
impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: each CPU keeps the machine, so none is left.
        let gone = check(unsafe { hv_vm_destroy() });
        debug_assert!(gone.is_ok(), "{gone:?}");
    }
}

/// Lets the guest read and run this memory, and whatever `more` says.
///
/// # Safety
/// The memory stays mapped as long as the machine.
unsafe fn show(
    at: Gpa,
    (memory, len): (NonNull<u8>, u64),
    more: hv_memory_flags_t,
) -> io::Result<()> {
    let may = HV_MEMORY_READ | HV_MEMORY_EXEC | more;
    let len = usize::try_from(len).map_err(io::Error::other)?;
    // SAFETY: the caller's promise.
    check(unsafe { hv_vm_map(memory.as_ptr().cast(), at.0, len, may) })
}

/// Maps the hypervisor's creation errors to ours, before falling back to [`CreateError::Host`].
fn create_error(answer: hv_return_t) -> Result<(), CreateError> {
    const BUSY: hv_return_t = hv_error_t::HV_BUSY as hv_return_t;
    const DENIED: hv_return_t = hv_error_t::HV_DENIED as hv_return_t;
    const NO_RESOURCES: hv_return_t = hv_error_t::HV_NO_RESOURCES as hv_return_t;
    const UNSUPPORTED: hv_return_t = hv_error_t::HV_UNSUPPORTED as hv_return_t;
    match answer {
        BUSY | NO_RESOURCES => Err(CreateError::Busy),
        DENIED => Err(CreateError::Denied),
        UNSUPPORTED => Err(CreateError::Absent),
        other => check(other).map_err(CreateError::Host),
    }
}
/// Every CPU of a guest must have what a program is told of, and what the kernel needs to answer it.
fn check_features() -> Result<(), CreateError> {
    // SAFETY: a new object, which we give back.
    let config = unsafe { hv_vcpu_config_create() };
    let read = |register| {
        let mut value = 0;
        // SAFETY: it writes one number.
        create_error(unsafe { hv_vcpu_config_get_feature_reg(config, register, &mut value) })?;
        Ok(value)
    };
    let features = read(hv_feature_reg_t::ID_AA64PFR0_EL1);
    let instructions = read(hv_feature_reg_t::ID_AA64ISAR0_EL1);
    let memory = read(hv_feature_reg_t::ID_AA64MMFR2_EL1);
    // SAFETY: nobody uses it any more.
    unsafe { os_release(config) };
    let (features, instructions, memory) = (features?, instructions?, memory?);
    let read = |register| match register {
        arm64::ID_AA64PFR0_EL1 => features,
        arm64::ID_AA64ISAR0_EL1 => instructions,
        arm64::ID_AA64MMFR2_EL1 => memory,
        other => unreachable!("nobody has asked the hypervisor for {other:#x}"),
    };
    let needed = arm64::SHOWN.iter().chain([&arm64::SAYS_WHICH]);
    arm64::lacks(needed, read).map_or(Ok(()), |what| Err(CreateError::Lacks(what)))
}
fn check_gic(cpus: u32) -> Result<(), CreateError> {
    let (mut spi_base, mut spi_count) = (0u32, 0u32);
    // SAFETY: writes two `u32`s.
    create_error(unsafe { hv_gic_get_spi_interrupt_range(&mut spi_base, &mut spi_count) })?;
    let (mut dist_size, mut dist_align) = (0usize, 0usize);
    let (mut redist_size, mut redist_align) = (0usize, 0usize);
    // SAFETY: writes one `usize`.
    create_error(unsafe { hv_gic_get_distributor_size(&mut dist_size) })?;
    // SAFETY: as above.
    create_error(unsafe { hv_gic_get_distributor_base_alignment(&mut dist_align) })?;
    // SAFETY: as above.
    create_error(unsafe { hv_gic_get_redistributor_region_size(&mut redist_size) })?;
    // SAFETY: as above.
    create_error(unsafe { hv_gic_get_redistributor_base_alignment(&mut redist_align) })?;
    gic_fits(
        cpus,
        spi_base,
        spi_count,
        dist_size,
        dist_align,
        redist_size,
        redist_align,
    )
}
fn gic_fits(
    cpus: u32,
    spi_base: u32,
    spi_count: u32,
    dist_size: usize,
    dist_align: usize,
    redist_size: usize,
    redist_align: usize,
) -> Result<(), CreateError> {
    let spi_end = spi_base.saturating_add(spi_count);
    let needed_end = HOST_INTERRUPT.saturating_add(cpus);
    if HOST_INTERRUPT < spi_base || needed_end > spi_end {
        return Err(CreateError::Lacks(
            "room in the interrupt controller for that many CPUs",
        ));
    }
    let aligned_fit = |base: u64, size: usize, align: usize, limit: u64| {
        align > 0
            && base.is_multiple_of(align as u64)
            && base
                .checked_add(size as u64)
                .is_some_and(|end| end <= limit)
    };
    if !aligned_fit(DISTRIBUTOR, dist_size, dist_align, REDISTRIBUTORS)
        || !aligned_fit(REDISTRIBUTORS, redist_size, redist_align, RAM_BASE.0)
    {
        return Err(CreateError::Lacks(
            "room below RAM for the interrupt controller",
        ));
    }
    Ok(())
}
/// A number that the hypervisor knows without a machine.
fn ask(what: unsafe extern "C" fn(*mut u32) -> hv_return_t) -> Result<u32, CreateError> {
    let mut answer = 0;
    // SAFETY: it writes one number.
    create_error(unsafe { what(&mut answer) })?;
    Ok(answer)
}
/// The host's own counter, which macOS calls Mach time.
#[expect(deprecated, reason = "the replacement is one more crate, for one call")]
fn host_ticks() -> HostTicks {
    // Apple doesn't say whether the read may move before earlier work. ISB keeps it from that.
    // SAFETY: it changes no register and no memory.
    unsafe { asm!("isb", options(nostack, preserves_flags)) };
    // SAFETY: always allowed.
    HostTicks(unsafe { libc::mach_absolute_time() })
}
/// The guest's counter is as fast as the host's.
#[expect(deprecated, reason = "the replacement is one more crate, for one call")]
fn counter_hz() -> NonZeroU64 {
    let mut tick = libc::mach_timebase_info { numer: 0, denom: 0 };
    // SAFETY: it writes the length of a tick, in nanoseconds.
    unsafe { libc::mach_timebase_info(&mut tick) };
    // It can't overflow: both are 32 bits.
    let hz = 1_000_000_000u64.saturating_mul(tick.denom.into());
    let hz = hz.checked_div(tick.numer.into());
    hz.and_then(NonZeroU64::new).expect("the counter runs")
}
const _: () = assert!(HOST_INTERRUPT as usize + MAX_CPUS <= 128);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gic_range_and_layout_must_fit() {
        let ok = |cpus, base, count, dist, d_align, redist, r_align| {
            gic_fits(cpus, base, count, dist, d_align, redist, r_align)
        };
        assert!(ok(64, 32, 96, 0x10000, 0x10000, 0x800000, 0x10000).is_ok());
        assert!(matches!(
            ok(20, 32, 48, 0x10000, 0x10000, 0x800000, 0x10000),
            Err(CreateError::Lacks(_))
        ));
        assert!(matches!(
            ok(1, 65, 64, 0x10000, 0x10000, 0x800000, 0x10000),
            Err(CreateError::Lacks(_))
        ));
        assert!(matches!(
            ok(4, 32, 96, 0x10000, 0x10000000, 0x800000, 0x10000),
            Err(CreateError::Lacks(_))
        ));
        assert!(matches!(
            ok(4, 32, 96, 0x03000000, 0x10000, 0x800000, 0x10000),
            Err(CreateError::Lacks(_))
        ));
        assert!(matches!(
            ok(4, 32, 96, 0x10000, 0x10000, 0x1_0000_0000, 0x10000),
            Err(CreateError::Lacks(_))
        ));
    }
}
