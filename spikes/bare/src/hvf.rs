//! Hypervisor.framework, arm64, macOS 15 or later: one VM, its in-kernel
//! interrupt controller, and one host thread per CPU.
#![allow(deprecated)] // libc's mach clock calls, to avoid one more crate
use crate::{Exit, Holds, abi::*, map_anonymous, remap, tables};
use applevisor_sys::*;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};

const MSI_FRAME: u64 = 0x0900_0000;
/// Ways to raise the host's interrupt; the guest programs both as edges.
pub const RAISES: &[&str] = &["hv_gic_set_spi", "hv_gic_send_msi"];
/// How macOS schedules the CPU threads. Time-constraint is what audio uses and
/// comes last: a thread that had it can't go back to a quality-of-service class.
pub const SETTINGS: &[&str] =
    &["threads=default", "threads=latency-tier-0", "threads=user-interactive", "threads=time-constraint"];
static SETTING: AtomicUsize = AtomicUsize::new(0);
/// (bell, the service thread sleeps, the guest CPU idles)
pub const REQUESTS: &[(u64, bool, bool)] = &[(1, true, true), (1, true, false), (0, false, true), (0, false, false)];
/// (how the others hear of it, what they are doing, interrupts-off time in us)
pub const FLUSHES: &[(u64, u64, u64)] = &[
    (HOW_HARDWARE, AT_USER, 0),
    (HOW_HARDWARE, AT_KERNEL_ON, 0),
    (HOW_HARDWARE, AT_KERNEL_OFF, 50),
    (HOW_HARDWARE, AT_IDLE, 0),
    (HOW_IRQ, AT_USER, 0),
    (HOW_IRQ, AT_KERNEL_ON, 0),
    (HOW_IRQ, AT_KERNEL_OFF, 5),
    (HOW_IRQ, AT_KERNEL_OFF, 50),
    (HOW_IRQ, AT_IDLE, 0),
    (HOW_SKIP, AT_IDLE, 0),
    (HOW_WORD, AT_KERNEL_POLL, 0),
];
/// Read the identification registers `CMD_FACTS` reports.
pub fn explain(out: &[u64]) -> String {
    let field = |value: u64, low: u32| value >> low & 15;
    let (mmfr0, ctr) = (out[0], out[1]);
    let id_bits = [8, 0, 16].get(field(mmfr0, 4) as usize).copied().unwrap_or(0);
    let address_bits = [32, 36, 40, 42, 44, 48, 52, 56].get(field(mmfr0, 0) as usize).copied().unwrap_or(0);
    let icache = ["VPIPT", "AIVIVT", "VIPT", "PIPT"][(ctr >> 14 & 3) as usize];
    format!(
        "ID_AA64MMFR0_EL1={mmfr0:#x} (space-id-bits={id_bits} physical-bits={address_bits} TGran4={} TGran16={} TGran64={}) \
         CTR_EL0={ctr:#x} (icache={icache} DIC={} IDC={} iline={}B dline={}B) MMFR1={:#x} MMFR2={:#x} ISAR0={:#x} PFR0={:#x} CNTFRQ={}",
        field(mmfr0, 28),
        field(mmfr0, 20),
        field(mmfr0, 24),
        ctr >> 29 & 1,
        ctr >> 28 & 1,
        4 << field(ctr, 0),
        4 << field(ctr, 16),
        out[2],
        out[3],
        out[4],
        out[5],
        out[6]
    )
}

/// Ways to give a block back. The last one surely does.
pub const GIVE_BACKS: &[&str] =
    &["madvise-free-reusable", "madvise-dontneed", "madvise-zero", "mmap-over-it", "unmap-and-map-again"];
pub const SURE: usize = GIVE_BACKS.len() - 1;
/// Replaces the host's memory without telling the hypervisor.
const REPLACE: usize = 3;
pub const CONTROL_TAKE: Option<usize> = Some(REPLACE);

pub struct Vm {
    pub low: *mut u8,
    pub flat: *mut u8,
    pub flat_len: u64,
    ids: Vec<AtomicU64>,
    pub ticks_per_us: u64,
}
// SAFETY: the raw pointers are process-lifetime mappings.
unsafe impl Sync for Vm {}
unsafe impl Send for Vm {}

/// The CPU, what ended its last run, how its thread is scheduled now, and the
/// clock's ticks per microsecond.
pub struct Cpu(hv_vcpu_t, *const hv_vcpu_exit_t, usize, u32);

#[track_caller]
fn ok(rc: hv_return_t) {
    assert_eq!(rc, 0, "Hypervisor.framework said {rc:#x} (0xfae94007: the program is not signed)");
}
unsafe extern "C" {
    fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
}
const RWX: u64 = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;

impl Vm {
    pub fn new(cpus: usize, image: &[u8], flat_len: u64) -> Vm {
        let (low, flat) = (map_anonymous(LOW_SIZE), map_anonymous(flat_len));
        let mut timebase = libc::mach_timebase_info { numer: 0, denom: 0 };
        // SAFETY: one VM per process, made here; the mappings are never freed.
        unsafe {
            ok(hv_vm_create(null_mut()));
            let config = hv_gic_config_create();
            ok(hv_gic_config_set_distributor_base(config, GICD));
            ok(hv_gic_config_set_redistributor_base(config, GICR));
            ok(hv_gic_config_set_msi_region_base(config, MSI_FRAME));
            ok(hv_gic_config_set_msi_interrupt_range(config, MSI_FIRST as u32, 32));
            ok(hv_gic_create(config));
            std::ptr::copy_nonoverlapping(image.as_ptr(), low, image.len());
            // Blocks: accessed, shareable. Data is writable from both levels,
            // code from neither, and the mapped file from the kernel only.
            let leaf = |pa, holds| {
                pa | 0x701
                    | match holds {
                        Holds::Data => 0x40 | 3 << 53,
                        Holds::Code => 0xc0,
                        Holds::Image => 1 << 54,
                    }
            };
            tables(low, flat_len, |pa| pa | 3, leaf);
            // The first GiB is the interrupt controller: device memory.
            low.add((TABLES - LOW) as usize).cast::<u64>().write(0x405 | 3 << 53);
            sys_icache_invalidate(low.cast(), image.len());
            ok(hv_vm_map(low.cast(), LOW, LOW_SIZE as usize, RWX));
            ok(hv_vm_map(flat.cast(), FLAT, flat_len as usize, RWX));
            libc::mach_timebase_info(&mut timebase);
        }
        Vm {
            low,
            flat,
            flat_len,
            ids: (0..cpus).map(|_| AtomicU64::new(0)).collect(),
            ticks_per_us: timebase.denom as u64 * 1000 / timebase.numer as u64,
        }
    }

    /// Called once, on the thread that will run this CPU.
    pub fn attach(&self, id: usize) -> Cpu {
        let (mut cpu, mut exit) = (0, null());
        // SAFETY: this thread makes, owns and runs the CPU.
        unsafe {
            ok(hv_vcpu_create(&mut cpu, &mut exit, null_mut()));
            let sys = |reg, value| ok(hv_vcpu_set_sys_reg(cpu, reg, value));
            sys(hv_sys_reg_t::MPIDR_EL1, 1 << 31 | id as u64);
            sys(hv_sys_reg_t::MAIR_EL1, 0x00ff); // 0 = cached, 1 = device
            // 39-bit addresses, 4 KiB pages, cached walks, 36-bit physical.
            sys(hv_sys_reg_t::TCR_EL1, 1 << 32 | 1 << 23 | 0x3500 | 25);
            sys(hv_sys_reg_t::TTBR0_EL1, TABLES);
            sys(hv_sys_reg_t::SCTLR_EL1, 0x30d5_1805); // MMU and caches on
            sys(hv_sys_reg_t::SP_EL1, STACKS + (id as u64 + 1) * STACK_SIZE);
            ok(hv_vcpu_set_reg(cpu, hv_reg_t::X0, id as u64));
            ok(hv_vcpu_set_reg(cpu, hv_reg_t::PC, LOW));
            ok(hv_vcpu_set_reg(cpu, hv_reg_t::CPSR, 0x3c5)); // EL1, masked
            ok(hv_vcpu_set_vtimer_offset(cpu, 0)); // guest counter == mach time
        }
        self.ids[id].store(cpu, SeqCst);
        Cpu(cpu, exit, 0, self.ticks_per_us as u32)
    }

    pub fn kick(&self, id: usize) {
        let cpu = self.ids[id].load(SeqCst);
        // SAFETY: a live CPU; any thread may ask it to exit.
        ok(unsafe { hv_vcpus_exit(&cpu, 1) });
    }

    pub fn raise(&self, id: usize, how: usize) {
        // SAFETY: both calls may come from any thread.
        ok(unsafe {
            match how {
                0 => hv_gic_set_spi(SPI_FIRST as u32 + id as u32, true),
                _ => hv_gic_send_msi(MSI_FRAME + 0x40, MSI_FIRST as u32 + id as u32),
            }
        });
    }

    /// Each CPU's thread changes its own schedule before it next runs.
    pub fn set(&self, setting: usize) {
        SETTING.store(setting, SeqCst);
    }
    /// Show the guest a host file at `IMAGE`, to read and to run.
    pub fn map_image(&self, file: *mut u8) -> Result<(), String> {
        // SAFETY: the mapping lives as long as the process.
        let rc = unsafe { hv_vm_map(file.cast(), IMAGE, IMAGE_LEN as usize, HV_MEMORY_READ | HV_MEMORY_EXEC) };
        if rc == 0 { Ok(()) } else { Err(format!("hv_vm_map said {rc:#x}")) }
    }
    pub fn wait_bell(&self) {
        unreachable!("HVF has no in-kernel doorbell")
    }
    pub fn count(&self, _: &str) -> Option<u64> {
        None
    }
}

/// Change how macOS schedules the calling thread.
pub fn schedule_me(vm: &Vm, setting: usize) {
    schedule(setting, vm.ticks_per_us as u32)
}
fn schedule(setting: usize, us: u32) {
    let (mut plain, mut tier_0) = (0i32, 0xff_0001i32);
    let mut tight =
        libc::thread_time_constraint_policy { period: 0, computation: 500 * us, constraint: 1000 * us, preemptible: 1 };
    // SAFETY: the calling thread, and a policy of the shape each name takes.
    let rc = unsafe {
        let me = libc::pthread_mach_thread_np(libc::pthread_self());
        match setting {
            0 => libc::thread_policy_set(me, libc::THREAD_STANDARD_POLICY as u32, &mut plain, 0),
            1 => libc::thread_policy_set(me, libc::THREAD_LATENCY_QOS_POLICY as u32, &mut tier_0, 1),
            2 => libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0),
            _ => libc::thread_policy_set(me, libc::THREAD_TIME_CONSTRAINT_POLICY as u32, (&raw mut tight).cast(), 4),
        }
    };
    assert_eq!(rc, 0, "schedule {setting}");
}
pub fn share_a_core(_: &Vm, _: &std::sync::atomic::AtomicBool) {
    unreachable!("macOS doesn't pin threads")
}

impl Cpu {
    pub fn run(&mut self) -> Exit {
        let setting = SETTING.load(SeqCst);
        if setting != self.2 {
            self.2 = setting;
            schedule(setting, self.3);
        }
        // SAFETY: the owning thread; the exit page lives as long as the CPU.
        let exit = unsafe {
            let rc = hv_vcpu_run(self.0);
            if rc != 0 {
                return Exit::Broken(format!("hv_vcpu_run said {rc:#x}"));
            }
            *self.1
        };
        match (exit.reason, exit.exception.syndrome >> 26) {
            (hv_exit_reason_t::CANCELED, _) => Exit::Kicked,
            (hv_exit_reason_t::EXCEPTION, 0x16) => {
                let mut code = 0;
                // SAFETY: the owning thread reads its own CPU.
                ok(unsafe { hv_vcpu_get_reg(self.0, hv_reg_t::X0, &mut code) });
                Exit::Call(code)
            }
            (hv_exit_reason_t::EXCEPTION, 0x24) if exit.exception.physical_address >> 30 == IMAGE >> 30 => {
                let mut pc = 0;
                // SAFETY: the owning thread; step over the refused write.
                unsafe {
                    ok(hv_vcpu_get_reg(self.0, hv_reg_t::PC, &mut pc));
                    ok(hv_vcpu_set_reg(self.0, hv_reg_t::PC, pc + 4));
                }
                Exit::Refused
            }
            // A data access to flat memory that isn't mapped at this moment.
            (hv_exit_reason_t::EXCEPTION, 0x24) if exit.exception.physical_address >= FLAT => Exit::Unmapped,
            _ => {
                let mut pc = 0;
                // SAFETY: as above.
                ok(unsafe { hv_vcpu_get_reg(self.0, hv_reg_t::PC, &mut pc) });
                Exit::Broken(format!("pc={pc:#x} {exit:x?}"))
            }
        }
    }
}

pub fn now() -> u64 {
    // SAFETY: always allowed.
    unsafe { libc::mach_absolute_time() }
}
/// Ways to kick a CPU, and the broken ones the control must catch.
pub const KICKS: &[&str] = &["hv_vcpus_exit"];
pub const BROKEN_KICKS: &[&str] = &[];
pub fn set_kick(_: usize) {}

pub fn describe() -> String {
    let text = |name: &std::ffi::CStr| {
        let (mut buffer, mut len) = ([0u8; 128], 128usize);
        // SAFETY: writes at most `len` bytes.
        unsafe { libc::sysctlbyname(name.as_ptr(), buffer.as_mut_ptr().cast(), &mut len, null_mut(), 0) };
        String::from_utf8_lossy(&buffer[..len.saturating_sub(1)]).into_owned()
    };
    let (mut most, mut first, mut count) = (0, 0, 0);
    // SAFETY: writes three locals.
    unsafe {
        hv_vm_get_max_vcpu_count(&mut most);
        hv_gic_get_spi_interrupt_range(&mut first, &mut count);
    }
    format!(
        "hvf macos={} cpu={:?} max-cpus={most} spis={first}+{count}",
        text(c"kern.osproductversion"),
        text(c"machdep.cpu.brand_string")
    )
}

/// Take the guest's memory away and leave new, empty memory in its place.
pub fn take(vm: &Vm, offset: u64, len: u64, how: usize) {
    let at = vm.flat.wrapping_add(offset as usize);
    let advice = [libc::MADV_FREE_REUSABLE, libc::MADV_DONTNEED, libc::MADV_ZERO];
    // SAFETY: inside the flat mapping, which only the guest and tests use.
    unsafe {
        match how {
            0..3 => assert_eq!(libc::madvise(at.cast(), len as usize, advice[how]), 0, "madvise {how}"),
            REPLACE => remap(at, len),
            _ => {
                ok(hv_vm_unmap(FLAT + offset, len as usize));
                remap(at, len);
            }
        }
    }
}
/// Let the guest reach that place again.
pub fn put(vm: &Vm, offset: u64, len: u64, how: usize) {
    if how == SURE {
        // SAFETY: `take` left this range of the flat mapping unmapped.
        ok(unsafe { hv_vm_map(vm.flat.add(offset as usize).cast(), FLAT + offset, len as usize, RWX) });
    }
}
/// Brand-new flat memory.
pub fn fresh(vm: &Vm, _how: usize) {
    take(vm, 0, vm.flat_len, SURE);
    put(vm, 0, vm.flat_len, SURE);
}
/// Bytes macOS charges this process for.
pub fn resident() -> u64 {
    // SAFETY: writes one record of the flavour asked for.
    unsafe {
        let mut usage: libc::rusage_info_v4 = std::mem::zeroed();
        assert_eq!(libc::proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V4, (&raw mut usage).cast()), 0);
        usage.ri_phys_footprint
    }
}
