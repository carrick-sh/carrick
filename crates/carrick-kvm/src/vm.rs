//! What all CPUs share.
use crate::{
    KvmCpu,
    calls::{ioctl, request},
    kick::Kick,
};
use carrick_cpu_model::{CpuModel, Lacks, Regs};
use carrick_machine::{
    Backend, Bell, Counter, CpuError, CpuId, CreateError, EntryState, Gpa, GuestRam, HostFacts,
    HostTicks, ImageFile, Images, Machine, MapError, RAM_BASE, Seat, Ticks, VmConfig, most_ram,
};
use carrick_wire::{Cursor, MAX_CPUS, wrong, x86};
use kvm_bindings::{
    CpuId as Leaves, KVM_API_VERSION, KVM_CAP_SPLIT_IRQCHIP, KVM_CAP_VCPU_ATTRIBUTES,
    KVM_CAP_VM_TSC_CONTROL, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, KVM_MAX_CPUID_ENTRIES,
    KVM_MEM_READONLY, kvm_cpuid_entry2, kvm_enable_cap, kvm_msi, kvm_userspace_memory_region,
};
use kvm_ioctls::{Cap, VmFd};
use std::{
    arch::x86_64::{_mm_lfence, _rdtsc},
    io,
    num::{NonZeroU32, NonZeroU64},
    ptr::{NonNull, null},
    sync::{
        Arc,
        atomic::{
            AtomicU64,
            Ordering::{Relaxed, SeqCst},
            fence,
        },
    },
};

pub struct Kvm {
    pub(crate) vm: VmFd,
    ram: Arc<GuestRam>,
    images: Images,
    pub(crate) bell: Arc<dyn Bell>,
    pub(crate) kicks: Vec<Kick>,
    model: CpuModel,
    /// The features of KVM's own that the guest may use.
    features: u32,
    /// The one that every CPU of the guest reads.
    pub(crate) counter: Counter,
    /// Transient `KVM_EXIT_FAIL_ENTRY` (reason 7) refusals seen across all CPUs of this machine.
    pub(crate) entry_refusals: AtomicU64,
    /// How often a CPU's thread went to another host CPU because of them.
    pub(crate) entry_moves: AtomicU64,
    /// Every other return of `KVM_RUN`, on all of them.
    pub(crate) exits: AtomicU64,
}
pub struct KvmOptions {
    /// Any standard signal (1 to 31, except `SIGKILL` and `SIGSTOP`) that nobody else in this
    /// process uses. Real-time signals above 31 are refused because pending-signal queues can fill
    /// and drop them (`EAGAIN`). Its action never runs, and no handler is installed: each CPU's
    /// thread blocks it, and only `KVM_RUN` lets it through. It may be ignored, but then from before `create` on.
    /// Whoever begins to ignore it while the machine runs throws away a kick that is on its way.
    ///
    /// One with a handler is [`CreateError::SignalInUse`], because a CPU's thread could take one that was sent
    /// to the whole process. A handler that comes later isn't noticed, nor is whoever waits for it with
    /// `signalfd` or `sigwait`.
    ///
    /// If `on_stop` or the bell blocks another signal and it is left pending, every `KVM_RUN`
    /// returns `EINTR` immediately until that signal is taken (a kick still gets out).
    pub kick_signal: i32,
}

/// The API numbers these as "KVM CPUID bits". The first two leaves of KVM's own name it, and list
/// its features.
const SIGNATURE: u32 = 0x4000_0000;
const FEATURES: u32 = 0x4000_0001;
const STEAL_TIME: u32 = 1 << 5;
const PV_TLB_FLUSH: u32 = 1 << 9;

/// Knowing who is parked helps only if KVM also does the flush.
fn supports_parked_flush(features_eax: u32) -> bool {
    let both = STEAL_TIME | PV_TLB_FLUSH;
    features_eax & both == both
}

impl Backend for Kvm {
    type Cpu = KvmCpu;
    type Options = KvmOptions;
    const MACHINE: Machine = Machine::X86_64;

    fn create(
        cfg: &VmConfig,
        own: KvmOptions,
        bell: Arc<dyn Bell>,
    ) -> Result<(Kvm, HostFacts), CreateError> {
        let kvm = kvm_ioctls::Kvm::new().map_err(refused)?;
        if u32::try_from(kvm.get_api_version()) != Ok(KVM_API_VERSION) {
            return Err(CreateError::Lacks("the one version of KVM's API"));
        }
        let vm = kvm.create_vm().map_err(refused)?;
        for (cap, what) in [
            (KVM_CAP_SPLIT_IRQCHIP, "local APICs alone in the kernel"),
            (KVM_CAP_VCPU_ATTRIBUTES, "a TSC offset for each CPU"),
            (Cap::SignalMsi as u32, "interrupts by message"),
            (Cap::ReadonlyMem as u32, "read-only memory"),
            (Cap::TscDeadlineTimer as u32, "the TSC deadline timer"),
        ] {
            if vm.check_extension_raw(cap.into()) <= 0 {
                return Err(CreateError::Lacks(what));
            }
        }
        if kvm.get_max_vcpus() < cfg.cpus.get() as usize {
            return Err(CreateError::Lacks("room for that many CPUs"));
        }
        // No I/O controller at all: the host raises interrupts by message.
        let apics = kvm_enable_cap {
            cap: KVM_CAP_SPLIT_IRQCHIP,
            ..Default::default()
        };
        vm.enable_cap(&apics).map_err(host)?;

        let khz = tsc_khz(&kvm, &vm)?;
        let shown = (kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)).map_err(host)?;
        let get = |function, index| {
            let mut all = shown.as_slice().iter();
            let leaf = all.find(|l| l.function == function && l.index == index)?;
            Some(Regs {
                eax: leaf.eax,
                ebx: leaf.ebx,
                ecx: leaf.ecx,
                edx: leaf.edx,
            })
        };
        let model = CpuModel::new(get, khz).map_err(|Lacks(what)| CreateError::Lacks(what))?;
        let flushes = get(FEATURES, 0).is_some_and(|l| supports_parked_flush(l.eax));
        let features = if flushes {
            STEAL_TIME | PV_TLB_FLUSH
        } else {
            0
        };

        let reach = 1 << model.physical_bits();
        let images = Images::after(cfg.ram, reach)?;
        let ram = Arc::new(GuestRam::new(RAM_BASE, cfg.ram)?);
        let hz = NonZeroU64::from(khz).saturating_mul(NonZeroU64::new(1000).expect("not zero"));
        let counter = Counter::begin(host_ticks);
        let facts = HostFacts {
            counter_hz: hz,
            max_ram: most_ram(reach),
            images_base: images.base(),
            images_len: images.room(),
            platform: [if flushes { x86::FLUSHES_PARKED } else { 0 }, 0, 0, 0],
        };
        let kicks = (0..cfg.cpus.get()).map(|_| Kick::new(own.kick_signal));
        let kvm = Kvm {
            vm,
            ram,
            images,
            bell,
            kicks: kicks.collect::<Result<_, _>>()?,
            model,
            features,
            counter,
            entry_refusals: AtomicU64::new(0),
            entry_moves: AtomicU64::new(0),
            exits: AtomicU64::new(0),
        };
        // SAFETY: `Kvm` keeps the RAM as long as the machine.
        unsafe { kvm.show(0, 0, kvm.ram.base(), kvm.ram.mapping()) }.map_err(CreateError::Host)?;
        Ok((kvm, facts))
    }
    fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }
    fn now(&self) -> Ticks {
        self.counter.now()
    }
    fn map_image(&self, image: ImageFile) -> Result<Gpa, MapError> {
        self.images.add(image, |at, image, before| {
            // RAM is in the first.
            let slot = before.saturating_add(1);
            let slot = u32::try_from(slot).map_err(io::Error::other)?;
            let flags = if wrong!(AnImageIsMemory) {
                0
            } else {
                KVM_MEM_READONLY
            };
            // SAFETY: `Images` keeps it from now on.
            unsafe { self.show(slot, flags, at, image.mapping()) }?;
            if let Ok(step) = std::env::var("ZZ_PREFAULT") {
                self.zz_prefault(at, image.mapping().1, step.parse().unwrap());
            }
            Ok(())
        })
    }
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<KvmCpu, CpuError> {
        KvmCpu::new(self.clone(), seat, entry).map_err(CpuError)
    }
    fn interrupt(&self, cpu: CpuId) {
        assert!(
            (cpu.0 as usize) < self.kicks.len(),
            "CPU {} does not exist (machine has {} CPUs)",
            cpu.0,
            self.kicks.len()
        );
        let message = kvm_msi {
            // To one APIC, by its id. The architecture's own format for a message.
            address_lo: 0xfee0_0000 | cpu.0 << 12,
            data: x86::HOST_VECTOR.into(),
            ..Default::default()
        };
        // KVM's documentation doesn't say what the CPU then sees of our writes, so we don't rely on it.
        fence(SeqCst);
        // KVM refuses with EPERM while that CPU's APIC is still off, and nobody is asleep there yet.
        // The kernel turns it on first, and then looks once for what the host has left.
        let sent = self.vm.signal_msi(message);
        let early = |why: &kvm_ioctls::Error| why.errno() == libc::EPERM;
        debug_assert!(sent.as_ref().err().is_none_or(early), "{sent:?}");
    }
    fn kick(&self, cpu: CpuId) {
        self.kick_of(cpu).send();
    }
    fn entry_refusals(&self) -> u64 {
        self.entry_refusals.load(Relaxed)
    }
    fn entry_moves(&self) -> u64 {
        self.entry_moves.load(Relaxed)
    }
    fn exits(&self) -> u64 {
        self.exits.load(Relaxed)
    }
}
const _: () = assert!(MAX_CPUS < 255, "an APIC's id has eight bits in a message");

impl Kvm {
    pub(crate) fn kick_of(&self, cpu: CpuId) -> &Kick {
        self.kicks.get(cpu.0 as usize).unwrap_or_else(|| {
            panic!(
                "CPU {} does not exist (machine has {} CPUs)",
                cpu.0,
                self.kicks.len()
            )
        })
    }
    /// Scratch, an experiment: KVM brings in the image, `step` pages with each call. A CPU that never runs asks, as the others are busy.
    /// The number of the call: `KVM_PRE_FAULT_MEMORY` in rust-vmm's `kvm-bindings` (Apache-2.0).
    fn zz_prefault(&self, at: Gpa, len: u64, step: u64) {
        let start = std::time::Instant::now();
        let id = CpuId(u32::try_from(self.kicks.len()).unwrap());
        let cpu = self.vm.create_vcpu(id.0.into()).unwrap();
        cpu.set_cpuid2(&self.leaves(id)).unwrap();
        let (mut calls, mut from) = (0, 0);
        while from < len {
            let mut range = kvm_bindings::kvm_pre_fault_memory {
                gpa: at.0 + from,
                size: (step * 4096).min(len - from),
                ..Default::default()
            };
            // SAFETY: KVM writes to `range` how far it has come.
            let said = unsafe { ioctl(&cpu, 0xc040_aed5, &raw mut range) };
            calls += 1;
            if let Err(why) = said {
                eprintln!("zz prefault: {why} at {from}");
                break;
            }
            from = range.gpa - at.0;
        }
        eprintln!("zz prefault: {calls} calls of {step} pages, {from} of {len} bytes, {:?}", start.elapsed());
    }
    /// # Safety
    /// The host's memory stays mapped as long as the machine.
    unsafe fn show(
        &self,
        slot: u32,
        flags: u32,
        at: Gpa,
        (memory, len): (NonNull<u8>, u64),
    ) -> io::Result<()> {
        let region = kvm_userspace_memory_region {
            slot,
            flags,
            guest_phys_addr: at.0,
            memory_size: len,
            userspace_addr: memory.as_ptr() as u64,
        };
        // SAFETY: the caller's promise.
        Ok(unsafe { self.vm.set_user_memory_region(region) }?)
    }
    /// What `CPUID` says on this CPU.
    pub(crate) fn leaves(&self, cpu: CpuId) -> Leaves {
        let id = u8::try_from(cpu.0).expect("there are fewer CPUs");
        let ours = self.model.leaves(id).into_iter();
        let ours = ours.map(|leaf| kvm_cpuid_entry2 {
            function: leaf.function,
            index: leaf.index.unwrap_or(0),
            flags: leaf.index.map_or(0, |_| KVM_CPUID_FLAG_SIGNIFCANT_INDEX),
            eax: leaf.regs.eax,
            ebx: leaf.regs.ebx,
            ecx: leaf.regs.ecx,
            edx: leaf.regs.edx,
            ..Default::default()
        });
        // Advertise KVM's own leaves. `KVM_CAP_ENFORCE_PV_FEATURE_CPUID` is enabled on each vCPU
        // where the host supports it so hidden PV features cannot be used.
        let name = Cursor::new(b"KVMKVMKVM\0\0\0").take();
        let [ebx, ecx, edx] = name.expect("three numbers");
        let kvms = [
            kvm_cpuid_entry2 {
                function: SIGNATURE,
                eax: FEATURES,
                ebx,
                ecx,
                edx,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: FEATURES,
                eax: self.features,
                ..Default::default()
            },
        ];
        Leaves::from_entries(&ours.chain(kvms).collect::<Vec<_>>()).expect("few enough")
    }
}

/// The host's own counter.
fn host_ticks() -> HostTicks {
    // SAFETY: every x86-64 has both. LFENCE keeps the read from moving before earlier work.
    HostTicks(unsafe {
        _mm_lfence();
        _rdtsc()
    })
}
/// How fast every CPU's counter runs. Uses the VM ioctl when `KVM_CAP_VM_TSC_CONTROL` is present,
/// and otherwise asks a scratch vCPU so no vCPU id is consumed on `vm`.
fn tsc_khz(kvm: &kvm_ioctls::Kvm, vm: &VmFd) -> Result<NonZeroU32, CreateError> {
    let khz = if vm.check_extension_raw(KVM_CAP_VM_TSC_CONTROL.into()) > 0 {
        // SAFETY: it takes no argument.
        unsafe { ioctl(vm, request::GET_TSC_KHZ, null::<()>()) }.map_err(CreateError::Host)?
    } else if vm.check_extension(Cap::GetTscKhz) {
        let probe = kvm.create_vm().map_err(refused)?;
        let cpu = probe.create_vcpu(0).map_err(host)?;
        cpu.get_tsc_khz().map_err(host)?
    } else {
        return Err(CreateError::Lacks("a TSC that keeps its rate"));
    };
    NonZeroU32::new(khz).ok_or(CreateError::Lacks("a TSC that keeps its rate"))
}

fn host(why: kvm_ioctls::Error) -> CreateError {
    CreateError::Host(why.into())
}
/// Opening KVM or making a machine failed.
fn refused(why: kvm_ioctls::Error) -> CreateError {
    match why.errno() {
        libc::ENOENT | libc::ENXIO | libc::ENODEV => CreateError::Absent,
        libc::EACCES | libc::EPERM => CreateError::Denied,
        libc::EBUSY => CreateError::Busy,
        _ => host(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever has no descriptors left should hear that, and not that there are too many machines.
    #[test]
    fn what_the_host_refuses_keeps_its_name() {
        let why = |errno| refused(kvm_ioctls::Error::new(errno));
        assert!(matches!(why(libc::EBUSY), CreateError::Busy));
        for errno in [libc::EMFILE, libc::ENFILE] {
            let CreateError::Host(why) = why(errno) else {
                panic!("{:?}", why(errno))
            };
            assert_eq!(why.raw_os_error(), Some(errno));
        }
    }
    #[test]
    fn parked_flush_requires_both_features() {
        assert!(!supports_parked_flush(0));
        assert!(!supports_parked_flush(STEAL_TIME));
        assert!(!supports_parked_flush(PV_TLB_FLUSH));
        assert!(supports_parked_flush(STEAL_TIME | PV_TLB_FLUSH));
    }
}
