//! What all CPUs share.
use crate::{HvfCpu, check};
use applevisor_sys::*;
use carrick_machine::{
    Backend, Bell, CpuError, CpuId, CreateError, EntryState, Gpa, GuestRam, HostFacts, ImageFile,
    Images, Kick, MapError, RAM_BASE, Seat, VmConfig, most_ram,
};
use carrick_wire::{MAX_CPUS, arm64};
use std::{io, num::NonZeroU64, ptr::NonNull, sync::Arc};

pub struct Hvf {
    /// The first to go, so that nothing in the guest can reach the memory while it is given back.
    _vm: Vm,
    ram: Arc<GuestRam>,
    images: Images,
    pub(crate) bell: Arc<dyn Bell>,
    pub(crate) kicks: Vec<Kick<hv_vcpu_t>>,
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
    const ELF_MACHINE: u32 = 183;

    fn create(cfg: &VmConfig, _: (), bell: Arc<dyn Bell>) -> Result<(Hvf, HostFacts), CreateError> {
        let bits = ask(hv_vm_config_get_max_ipa_size)?;
        if ask(hv_vm_get_max_vcpu_count)? < cfg.cpus.get() {
            return Err(CreateError::Lacks("room for that many CPUs"));
        }
        let reach = 1 << bits;
        let images = Images::after(cfg.ram, reach)?;
        let ram = Arc::new(GuestRam::new(RAM_BASE, cfg.ram)?);
        let facts = HostFacts {
            counter_hz: counter_hz(),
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
        let hvf = Hvf {
            _vm: vm,
            ram,
            images,
            bell,
            kicks: (0..cfg.cpus.get()).map(|_| Kick::new()).collect(),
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
        let place = self.check_cpu(cpu);
        // SAFETY: any thread may call it. An interrupt sent before the guest enables its
        // controller is dropped (measured 0 taken on M4, matching `Backend::interrupt`).
        let raised = check(unsafe { hv_gic_set_spi(HOST_INTERRUPT + place as u32, true) });
        debug_assert!(raised.is_ok(), "{raised:?}");
    }
    fn kick(&self, cpu: CpuId) {
        let place = self.check_cpu(cpu);
        // Capture the return value while `Kick` holds the lock, then check after releasing it so a
        // failure never poisons the lock.
        let mut sent = 0;
        self.kicks[place].send(|handle| {
            // SAFETY: holding the lock keeps `Drop` from calling `hv_vcpu_destroy` while
            // `hv_vcpus_exit` runs, and the thread-exit guard clears leaked handles.
            sent = unsafe { hv_vcpus_exit(&handle, 1) };
        });
        let sent = check(sent);
        debug_assert!(sent.is_ok(), "{sent:?}");
    }
}
impl Hvf {
    fn check_cpu(&self, cpu: CpuId) -> usize {
        let place = cpu.0 as usize;
        assert!(
            place < self.kicks.len(),
            "CPU {} does not exist (machine has {} CPUs)",
            cpu.0,
            self.kicks.len()
        );
        place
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
    // SAFETY: the caller's promise.
    check(unsafe { hv_vm_map(memory.as_ptr().cast(), at.0, len as usize, may) })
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
/// A number that the hypervisor knows without a machine.
fn ask(what: unsafe extern "C" fn(*mut u32) -> hv_return_t) -> Result<u32, CreateError> {
    let mut answer = 0;
    // SAFETY: it writes one number.
    create_error(unsafe { what(&mut answer) })?;
    Ok(answer)
}
/// The guest reads the same counter as this process, which macOS calls Mach time.
#[allow(deprecated, reason = "the replacement is one more crate, for one call")]
fn counter_hz() -> NonZeroU64 {
    let mut tick = libc::mach_timebase_info { numer: 0, denom: 0 };
    // SAFETY: it writes the length of a tick, in nanoseconds.
    unsafe { libc::mach_timebase_info(&mut tick) };
    let hz = 1_000_000_000 * u64::from(tick.denom) / u64::from(tick.numer);
    NonZeroU64::new(hz).expect("the counter runs")
}
const _: () = assert!(HOST_INTERRUPT as usize + MAX_CPUS <= 128);
