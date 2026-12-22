//! Hypervisor.framework, arm64, macOS 15 or later: one VM, its in-kernel
//! interrupt controller, and one host thread per CPU.
#![allow(deprecated)] // libc's mach clock calls, to avoid one more crate
use crate::{Exit, abi::*, map_anonymous, remap, tables};
use applevisor_sys::*;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};

const MSI_FRAME: u64 = 0x0900_0000;
/// Ways to raise the host's interrupt; the guest programs both as edges.
pub const RAISES: &[&str] = &["hv_gic_set_spi", "hv_gic_send_msi"];
/// How macOS schedules the CPU threads.
pub const SETTINGS: &[&str] = &["threads=default", "threads=time-constraint"];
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

pub struct Vm {
    pub low: *mut u8,
    pub flat: *mut u8,
    pub flat_len: u64,
    ids: Vec<AtomicU64>,
    threads: Vec<AtomicUsize>,
    pub ticks_per_us: u64,
}
// SAFETY: the raw pointers are process-lifetime mappings.
unsafe impl Sync for Vm {}
unsafe impl Send for Vm {}

pub struct Cpu(hv_vcpu_t, *const hv_vcpu_exit_t);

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
            // Blocks: accessed, shareable. The image's code is read-only and
            // executable; the rest is writable from both levels, never executable.
            tables(low, flat_len, |pa| pa | 3, |pa, code| pa | 0x701 | if code { 0xc0 } else { 0x40 | 3 << 53 });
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
            threads: (0..cpus).map(|_| AtomicUsize::new(0)).collect(),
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
            self.threads[id].store(libc::pthread_self() as usize, SeqCst);
        }
        self.ids[id].store(cpu, SeqCst);
        Cpu(cpu, exit)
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

    pub fn set(&self, setting: usize) {
        for thread in &self.threads {
            schedule(thread.load(SeqCst) as libc::pthread_t, setting, self.ticks_per_us as u32);
        }
    }
    pub fn wait_bell(&self) {
        unreachable!("HVF has no in-kernel doorbell")
    }
    pub fn count(&self, _: &str) -> Option<u64> {
        None
    }
}

/// Time-constraint threads are what audio uses: macOS wakes them at once.
fn schedule(thread: libc::pthread_t, setting: usize, us: u32) {
    let port = |t| unsafe { libc::pthread_mach_thread_np(t) };
    let mut tight =
        libc::thread_time_constraint_policy { period: 0, computation: 500 * us, constraint: 1000 * us, preemptible: 1 };
    let mut plain = 0i32; // THREAD_STANDARD_POLICY has no fields
    // SAFETY: a live thread of this process and a policy of the named shape.
    let rc = unsafe {
        match setting {
            0 => libc::thread_policy_set(port(thread), 1, &mut plain, 0),
            _ => libc::thread_policy_set(port(thread), 2, (&raw mut tight).cast(), 4),
        }
    };
    assert_eq!(rc, 0, "thread_policy_set");
}
/// Give the calling thread the same schedule as the CPU threads.
pub fn schedule_me(vm: &Vm, setting: usize) {
    schedule(unsafe { libc::pthread_self() }, setting, vm.ticks_per_us as u32);
}

impl Cpu {
    pub fn run(&mut self) -> Exit {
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
/// HVF has no half-made kick to get wrong.
pub const NAIVE_KICK: Option<fn(bool)> = None;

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

pub fn give_back(vm: &Vm, offset: u64, len: u64, how: usize) {
    let at = vm.flat.wrapping_add(offset as usize);
    let advice = [libc::MADV_FREE_REUSABLE, libc::MADV_DONTNEED, libc::MADV_ZERO];
    // SAFETY: inside the flat mapping; the guest has given these bytes up, so
    // nothing touches them while they are unmapped.
    unsafe {
        match how {
            0..3 => assert_eq!(libc::madvise(at.cast(), len as usize, advice[how]), 0, "madvise {how}"),
            3 => remap(at, len),
            _ => {
                ok(hv_vm_unmap(FLAT + offset, len as usize));
                remap(at, len);
                ok(hv_vm_map(at.cast(), FLAT + offset, len as usize, RWX));
            }
        }
    }
}
/// Brand-new flat memory.
pub fn fresh(vm: &Vm, _how: usize) {
    give_back(vm, 0, vm.flat_len, SURE);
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
