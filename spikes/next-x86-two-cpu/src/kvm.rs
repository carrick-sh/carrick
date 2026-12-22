//! The same guest bytes on two KVM vCPUs: the reference.

use crate::*;
use kvm_bindings::*;
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd};
use std::sync::Barrier;

pub fn kick(threads: &[AtomicU64]) {
    for t in threads {
        let id = t.load(SeqCst);
        if id != 0 {
            unsafe { libc::pthread_kill(id as libc::pthread_t, libc::SIGUSR1) };
        }
    }
}

fn set_up(vcpu: &VcpuFd, id: usize, entry: u64) {
    let mut s = vcpu.get_sregs().unwrap();
    let seg = |selector, type_, l, db| kvm_segment {
        base: 0, limit: 0xffff_ffff, selector, type_, present: 1, dpl: 0, db, s: 1, l, g: 1,
        avl: 0, unusable: 0, padding: 0,
    };
    s.cs = seg(8, 11, 1, 0);
    (s.ss, s.ds, s.es, s.fs, s.gs) = (seg(16, 3, 0, 1), seg(16, 3, 0, 1), seg(16, 3, 0, 1), seg(16, 3, 0, 1), seg(16, 3, 0, 1));
    (s.gdt.base, s.gdt.limit, s.idt.base, s.idt.limit) = (GDT, 23, IDT, 0xfff);
    (s.cr0, s.cr3, s.cr4, s.efer) = (0x8005_0033, PML4, 0x620, 0xd00);
    vcpu.set_sregs(&s).unwrap();
    let regs = kvm_regs { rip: entry, rflags: 2, rsp: 0xb000 + 0x1000 * id as u64, rsi: LAPIC, rdi: SH, ..Default::default() };
    vcpu.set_regs(&regs).unwrap();
    vcpu.set_mp_state(kvm_mp_state { mp_state: KVM_MP_STATE_RUNNABLE }).unwrap();
}

pub fn run(r: &Run, ids: &[AtomicU64]) -> (Vec<End>, Duration, String) {
    extern "C" fn ignore(_: libc::c_int) {}
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = ignore as *const () as usize; // no SA_RESTART: KVM_RUN returns EINTR
        libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut());
    }
    let kvm = Kvm::new().unwrap();
    let vm = kvm.create_vm().unwrap();
    vm.create_irq_chip().unwrap();
    let region = kvm_userspace_memory_region {
        slot: 0, flags: 0, guest_phys_addr: 0, memory_size: RAM as u64, userspace_addr: r.ram.0 as u64,
    };
    // SAFETY: `ram` outlives the VM.
    unsafe { vm.set_user_memory_region(region) }.unwrap();
    let cpuid = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES).unwrap();
    let ready = Barrier::new(r.entries.len() + 1);
    std::thread::scope(|s| {
        let cpus: Vec<_> = r.entries.iter().enumerate().map(|(id, &entry)| {
            let mut vcpu = vm.create_vcpu(id as u64).unwrap();
            vcpu.set_cpuid2(&cpuid).unwrap();
            set_up(&vcpu, id, entry);
            let ready = &ready;
            s.spawn(move || {
                ids[id].store(unsafe { libc::pthread_self() } as u64, SeqCst);
                ready.wait();
                let end = loop {
                    match vcpu.run() {
                        Ok(VcpuExit::IoOut(0xf4, _)) => break End::Done,
                        Ok(VcpuExit::IoOut(0xf5, _)) => break End::Panic,
                        Ok(other) => break End::Error(format!("{other:?}")),
                        Err(e) if e.errno() == libc::EINTR => {
                            if r.stop.load(SeqCst) {
                                break End::Hang(vcpu.get_regs().unwrap().rip);
                            }
                        }
                        Err(e) => break End::Error(e.to_string()),
                    }
                };
                ids[id].store(0, SeqCst);
                end
            })
        }).collect();
        ready.wait();
        let start = Instant::now();
        let ends = cpus.into_iter().map(|c| c.join().unwrap()).collect();
        (ends, start.elapsed(), String::new())
    })
}
