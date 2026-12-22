//! KVM, x86-64. One flat slot per region, the local APICs in the kernel, and
//! nothing else: no PIC, no IOAPIC, no PIT.
use crate::{Exit, abi::*, map_anonymous, remap, tables};
use kvm_bindings::*;
use kvm_ioctls::{IoEventAddress, Kvm, NoDatamatch, VcpuExit, VcpuFd, VmFd};
use std::cell::Cell;
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use vmm_sys_util::eventfd::EventFd;

const HOST_VECTOR: u32 = 0x40;
/// Ways to raise the host's interrupt.
pub const RAISES: &[&str] = &["msi-ioctl", "irqfd"];
/// How long KVM may spin for a wake before a halted CPU's thread sleeps.
pub const SETTINGS: &[&str] = &["hypervisor-spins=0us", "hypervisor-spins<=200us"];
/// (bell, the service thread sleeps, the guest CPU idles)
pub const REQUESTS: &[(u64, bool, bool)] =
    &[(2, true, true), (1, true, true), (2, true, false), (0, false, true), (0, false, false)];
/// (how the others hear of it, what they are doing, interrupts-off time in us)
pub const FLUSHES: &[(u64, u64, u64)] = &[
    (HOW_IRQ, AT_USER, 0),
    (HOW_IRQ, AT_KERNEL_ON, 0),
    (HOW_IRQ, AT_KERNEL_OFF, 5),
    (HOW_IRQ, AT_KERNEL_OFF, 50),
    (HOW_IRQ, AT_IDLE, 0),
    (HOW_SKIP, AT_USER, 0),
    (HOW_SKIP, AT_IDLE, 0),
    (HOW_EACH, AT_USER, 0),
    (HOW_NMI, AT_USER, 0),
    (HOW_NMI, AT_KERNEL_OFF, 50),
    (HOW_WORD, AT_KERNEL_POLL, 0),
];

pub struct Vm {
    vm: VmFd,
    pub low: *mut u8,
    pub flat: *mut u8,
    pub flat_len: u64,
    cpus: Mutex<Vec<Option<VcpuFd>>>,
    stats: Vec<i32>,
    threads: Vec<AtomicU64>,
    irqfds: Vec<EventFd>,
    bell: EventFd,
    pub ticks_per_us: u64,
}
// SAFETY: the raw pointers are process-lifetime mappings.
unsafe impl Sync for Vm {}
unsafe impl Send for Vm {}

/// The CPU, and how it expects to be kicked.
pub struct Cpu(VcpuFd, usize);

/// Ways to kick a CPU. With a handler: SIGUSR1's sets `immediate_exit` for its
/// own thread. Without one: the thread blocks SIGUSR2, KVM unblocks it only
/// inside KVM_RUN, and the thread takes it off the queue afterwards.
pub const KICKS: &[&str] = &["signal-handler", "masked-signal"];
/// Controls, numbered after those: a handler that doesn't set the flag, and a
/// signal taken only before the next run, after its reason was read.
pub const BROKEN_KICKS: &[&str] = &["handler-without-flag", "masked-signal-taken-late"];
static KICK: AtomicUsize = AtomicUsize::new(0);
pub fn set_kick(how: usize) {
    KICK.store(how, SeqCst);
}
const MASKED: usize = 1;
const NAIVE: usize = 2;
const LATE: usize = 3;
thread_local!(static IMMEDIATE: Cell<*mut u8> = const { Cell::new(std::ptr::null_mut()) });
extern "C" fn on_kick(_: i32) {
    let flag = IMMEDIATE.with(Cell::get);
    if !flag.is_null() && KICK.load(SeqCst) != NAIVE {
        // SAFETY: this thread's own mapped kvm_run.
        unsafe { flag.write_volatile(1) }
    }
}

impl Vm {
    pub fn new(cpus: usize, image: &[u8], flat_len: u64) -> Vm {
        let kvm = Kvm::new().expect("open /dev/kvm");
        let vm = kvm.create_vm().unwrap();
        let mut split = kvm_enable_cap { cap: KVM_CAP_SPLIT_IRQCHIP, ..Default::default() };
        split.args[0] = 24;
        vm.enable_cap(&split).unwrap();
        let (low, flat) = (map_anonymous(LOW_SIZE), map_anonymous(flat_len));
        for (slot, base, len, host) in [(0, LOW, LOW_SIZE, low), (1, FLAT, flat_len, flat)] {
            let region = kvm_userspace_memory_region {
                slot,
                flags: 0,
                guest_phys_addr: base,
                memory_size: len,
                userspace_addr: host as u64,
            };
            // SAFETY: the mapping lives as long as the process.
            unsafe { vm.set_user_memory_region(region).unwrap() };
        }
        // SAFETY: the image fits below the tables; both are inside `low`.
        unsafe {
            std::ptr::copy_nonoverlapping(image.as_ptr(), low, image.len());
            tables(low, flat_len, |pa| pa | 7, |pa, _| pa | 0xe7); // present, write, user, 2 MiB
            let root = low.add((TABLES - LOW) as usize + 0x100000).cast::<u64>();
            root.write(TABLES | 7);
        }

        let mut cpuid = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES).unwrap();
        for leaf in cpuid.as_mut_slice().iter_mut().filter(|l| l.function == 1) {
            leaf.ecx |= 1 << 21 | 1 << 24; // x2APIC, TSC deadline timer
        }
        let mut routes = Vec::new();
        let (mut fds, mut stats, mut irqfds) = (Vec::new(), Vec::new(), Vec::new());
        for id in 0..cpus as u64 {
            let cpu = vm.create_vcpu(id).unwrap();
            cpu.set_cpuid2(&cpuid).unwrap();
            let mut s = cpu.get_sregs().unwrap();
            let segment = |selector, type_, l| kvm_segment {
                limit: !0,
                selector,
                type_,
                present: 1,
                db: 1 - l,
                s: 1,
                l,
                g: 1,
                ..Default::default()
            };
            s.cs = segment(8, 11, 1);
            (s.ds, s.es, s.ss) = (segment(16, 3, 0), segment(16, 3, 0), segment(16, 3, 0));
            s.gs.base = SHARED + id * size_of::<Slot>() as u64;
            s.cr0 = 0x8005_0033; // paging, write protect, protected mode
            s.cr3 = TABLES + 0x100000;
            s.cr4 = 0x20; // PAE
            s.efer = 0x500; // long mode
            cpu.set_sregs(&s).unwrap();
            cpu.set_regs(&kvm_regs {
                rip: LOW,
                rdi: id,
                rsp: STACKS + (id + 1) * STACK_SIZE - 8,
                rflags: 2,
                ..Default::default()
            })
            .unwrap();
            // No startup interrupt: every CPU begins at `start`.
            cpu.set_mp_state(kvm_mp_state { mp_state: KVM_MP_STATE_RUNNABLE }).unwrap();
            // Guest TSC == host TSC, so both sides share one clock.
            let zero = 0u64;
            let offset = kvm_device_attr {
                group: KVM_VCPU_TSC_CTRL,
                attr: KVM_VCPU_TSC_OFFSET as u64,
                addr: &raw const zero as u64,
                flags: 0,
            };
            // SAFETY: KVM_SET_DEVICE_ATTR reads `offset` and `zero`;
            // KVM_GET_STATS_FD takes no argument.
            let fd = unsafe {
                assert_eq!(libc::ioctl(cpu.as_raw_fd(), 0x4018_aee1, &offset), 0);
                libc::ioctl(cpu.as_raw_fd(), 0xaece)
            };
            assert!(fd >= 0, "KVM_GET_STATS_FD");
            stats.push(fd);
            fds.push(Some(cpu));
            let mut route = kvm_irq_routing_entry { gsi: id as u32, type_: KVM_IRQ_ROUTING_MSI, ..Default::default() };
            route.u.msi.address_lo = 0xfee0_0000 | (id as u32) << 12;
            route.u.msi.data = HOST_VECTOR;
            routes.push(route);
            irqfds.push(EventFd::new(0).unwrap());
        }
        vm.set_gsi_routing(&KvmIrqRouting::from_entries(&routes).unwrap()).unwrap();
        for (gsi, fd) in irqfds.iter().enumerate() {
            vm.register_irqfd(fd, gsi as u32).unwrap();
        }
        let bell = EventFd::new(0).unwrap();
        vm.register_ioevent(&bell, &IoEventAddress::Pio(0x20), NoDatamatch).unwrap();
        // SAFETY: installs a handler that only touches its own thread's page.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_kick as extern "C" fn(i32) as usize;
            assert_eq!(libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()), 0);
        }
        let ticks_per_us = fds[0].as_ref().unwrap().get_tsc_khz().unwrap() as u64 / 1000;
        Vm {
            vm,
            low,
            flat,
            flat_len,
            cpus: Mutex::new(fds),
            stats,
            threads: (0..cpus).map(|_| AtomicU64::new(0)).collect(),
            irqfds,
            bell,
            ticks_per_us,
        }
    }

    /// Called once, on the thread that will run this CPU.
    pub fn attach(&self, id: usize) -> Cpu {
        let mut cpu = self.cpus.lock().unwrap()[id].take().unwrap();
        let run: *mut kvm_run = cpu.get_kvm_run();
        // SAFETY: the run page is mapped while this thread owns the CPU.
        IMMEDIATE.with(|p| p.set(unsafe { &raw mut (*run).immediate_exit }));
        // SAFETY: always allowed.
        self.threads[id].store(unsafe { libc::pthread_self() }, SeqCst);
        Cpu(cpu, 0)
    }

    pub fn kick(&self, id: usize) {
        // SAFETY: CPU threads live as long as the process.
        unsafe { libc::pthread_kill(self.threads[id].load(SeqCst), signal(KICK.load(SeqCst))) };
    }

    pub fn raise(&self, id: usize, how: usize) {
        if how == 1 {
            return self.irqfds[id].write(1).unwrap();
        }
        let sent = self.vm.signal_msi(kvm_msi {
            address_lo: 0xfee0_0000 | (id as u32) << 12,
            data: HOST_VECTOR,
            ..Default::default()
        });
        assert_eq!(sent.unwrap(), 1, "the interrupt was refused");
    }

    pub fn set(&self, setting: usize) {
        let mut cap = kvm_enable_cap { cap: KVM_CAP_HALT_POLL, ..Default::default() };
        cap.args[0] = [0, 200_000][setting];
        self.vm.enable_cap(&cap).unwrap();
    }
    /// Show the guest a host file at `IMAGE`, to read and to run.
    pub fn map_image(&self, file: *mut u8) -> Result<(), String> {
        let region = kvm_userspace_memory_region {
            slot: 2,
            flags: KVM_MEM_READONLY,
            guest_phys_addr: IMAGE,
            memory_size: IMAGE_LEN,
            userspace_addr: file as u64,
        };
        // SAFETY: the mapping lives as long as the process.
        unsafe { self.vm.set_user_memory_region(region) }.map_err(|e| e.to_string())
    }
    pub fn wait_bell(&self) {
        self.bell.read().unwrap();
    }

    /// The sum over all CPUs of one of KVM's own counters.
    pub fn count(&self, name: &str) -> Option<u64> {
        Some(self.stats.iter().map(|&fd| stat(fd, name)).sum())
    }
}

/// Layout from the `kvm_stats_header` and `kvm_stats_desc` bindings.
fn stat(fd: i32, name: &str) -> u64 {
    let read = |at: usize, len: usize| {
        let mut buffer = vec![0u8; len];
        // SAFETY: reads into the buffer just made.
        let got = unsafe { libc::pread(fd, buffer.as_mut_ptr().cast(), len, at as i64) };
        assert_eq!(got, len as isize);
        buffer
    };
    let u32_at = |b: &[u8], at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    let header = read(0, 24);
    let (name_len, count) = (u32_at(&header, 4), u32_at(&header, 8));
    for i in 0..count {
        let d = read(u32_at(&header, 16) + i * (16 + name_len), 16 + name_len);
        if d[16..].starts_with(name.as_bytes()) && d[16 + name.len()] == 0 {
            let value = read(u32_at(&header, 20) + u32_at(&d, 8), 8);
            return u64::from_ne_bytes(value.try_into().unwrap());
        }
    }
    panic!("KVM has no counter {name}")
}

fn signal(kick: usize) -> i32 {
    if matches!(kick, MASKED | LATE) { libc::SIGUSR2 } else { libc::SIGUSR1 }
}
/// Take a waiting SIGUSR2 off this thread's queue.
fn take_signal() {
    let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: plain local data.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigaddset(&mut set, libc::SIGUSR2);
        while libc::sigtimedwait(&set, std::ptr::null_mut(), &now) == libc::SIGUSR2 {}
    }
}

impl Cpu {
    /// Block SIGUSR2 in this thread, and have KVM_RUN alone let it through.
    fn mask(&mut self) {
        // SAFETY: KVM copies the eight-byte mask during the call.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigaddset(&mut set, libc::SIGUSR2);
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()), 0);
            let nothing_blocked = [8u32, 0, 0]; // struct kvm_signal_mask: length, then the set
            assert_eq!(libc::ioctl(self.0.as_raw_fd(), 0x4004_ae8b, &nothing_blocked), 0);
        }
    }
    pub fn run(&mut self) -> Exit {
        let kick = KICK.load(SeqCst);
        if kick != self.1 {
            self.1 = kick;
            self.mask();
        }
        if kick == LATE {
            take_signal();
        }
        match self.0.run() {
            Ok(VcpuExit::MmioWrite(at, _)) if at >> 30 == IMAGE >> 30 => Exit::Refused,
            Ok(VcpuExit::IoOut(0x10, data)) => Exit::Call(data[0] as u64),
            Ok(other) => Exit::Broken(format!("{other:?}")),
            Err(e) if e.errno() == libc::EINTR => {
                // Clear before the caller reads what the kick was for.
                match kick {
                    LATE => {}
                    MASKED => take_signal(),
                    _ => self.0.set_kvm_immediate_exit(0),
                }
                Exit::Kicked
            }
            Err(e) => Exit::Broken(e.to_string()),
        }
    }
}

pub fn now() -> u64 {
    // SAFETY: LFENCE keeps the read from moving before earlier loads.
    unsafe {
        core::arch::x86_64::_mm_lfence();
        core::arch::x86_64::_rdtsc()
    }
}

pub fn schedule_me(_: &Vm, _: usize) {}

/// Pin CPU 1's thread and the calling one to the same core, and CPU 0's to
/// another. Then wake up often and briefly, which parks CPU 1 each time while
/// little else runs there, so its cached translations survive.
pub fn share_a_core(vm: &Vm, stop: &AtomicBool) {
    // SAFETY: plain masks, and threads that live as long as the process.
    unsafe {
        let size = size_of::<libc::cpu_set_t>();
        let mut allowed: libc::cpu_set_t = std::mem::zeroed();
        assert_eq!(libc::sched_getaffinity(0, size, &mut allowed), 0);
        let cores: Vec<usize> = (0..libc::CPU_SETSIZE as usize).filter(|&c| libc::CPU_ISSET(c, &allowed)).collect();
        let pin = |thread: u64, core: Option<usize>| {
            let mut one: libc::cpu_set_t = std::mem::zeroed();
            core.iter().for_each(|&c| libc::CPU_SET(c, &mut one));
            let set = if core.is_some() { &one } else { &allowed };
            assert_eq!(libc::pthread_setaffinity_np(thread, size, set), 0);
        };
        // Not the last core's hyperthread twin, whichever way they're numbered.
        let (shared, other) = (cores[cores.len() - 1], cores[cores.len() / 2]);
        let cpu = |id: usize| vm.threads[id].load(SeqCst);
        pin(libc::pthread_self(), Some(shared));
        pin(cpu(1), Some(shared));
        pin(cpu(0), Some(other));
        while !stop.load(SeqCst) {
            std::thread::sleep(std::time::Duration::from_micros(200));
            crate::rows::pause(50 * vm.ticks_per_us);
        }
        (0..2).for_each(|id| pin(cpu(id), None));
    }
}
pub fn describe() -> String {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    let cpuinfo = read("/proc/cpuinfo");
    let field = |name| cpuinfo.lines().find(|l| l.starts_with(name)).and_then(|l| l.split(": ").nth(1)).unwrap_or("?");
    let nested = if field("flags").contains(" hypervisor") { "nested" } else { "bare-metal" };
    format!("kvm {nested} linux={} cpu={:?}", read("/proc/sys/kernel/osrelease").trim(), field("model name"))
}

pub fn explain(_: &[u64]) -> String {
    "x86: no address-space ids offered, caches coherent".into()
}

/// Ways to give a block back while it stays mapped in the guest, each with
/// the size of host page KVM may map.
pub const GIVE_BACKS: &[&str] = &["dontneed(2MiB-host-pages)", "dontneed(4KiB-host-pages)"];
/// The one that surely works.
pub const SURE: usize = 0;
/// KVM hears of every change to the host's memory, so the control can only
/// forget to fill the new memory.
pub const CONTROL_TAKE: Option<usize> = None;
pub fn put(_: &Vm, _: u64, _: u64, _: usize) {}
pub fn take(vm: &Vm, offset: u64, len: u64, _how: usize) {
    // SAFETY: inside the flat mapping, which only the guest and tests use.
    let rc = unsafe { libc::madvise(vm.flat.add(offset as usize).cast(), len as usize, libc::MADV_DONTNEED) };
    assert_eq!(rc, 0);
}
/// Brand-new flat memory. Emptying the old would keep its page tables, and a
/// block once mapped by small pages would never get a large one again.
pub fn fresh(vm: &Vm, how: usize) {
    remap(vm.flat, vm.flat_len);
    let pages = [libc::MADV_HUGEPAGE, libc::MADV_NOHUGEPAGE][how];
    // SAFETY: the mapping just made.
    assert_eq!(unsafe { libc::madvise(vm.flat.cast(), vm.flat_len as usize, pages) }, 0);
}
/// Bytes of this process in host memory.
pub fn resident() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    statm.split(' ').nth(1).unwrap().parse::<u64>().unwrap() * 4096
}
