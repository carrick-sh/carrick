//! KVM x86_64 vCPU register mechanics: `impl X86Vcpu for KvmVcpu`, the
//! `kvm_segment` conversion and the stopped-image restore the CPL0 carrier's
//! `carrier_cpu` and `cpl0_boot` drive.
//!
//! This module once also held `KvmVmm`, the `X86Vmm` that ran an
//! `X86EngineCore<KvmVmm>` M2 run-elf loop beside the carrier. Every KVM x86
//! guest now runs through the shared CPL0 carrier and its one
//! `IsaExitService::service_stop`, so that second loop is retired (#4077);
//! what remains is ISA and backend mechanics only.
//!
//! ## Whole-`kvm_sregs` read-modify-write
//!
//! KVM has no per-register x86 ioctl: control regs + EFER + every segment
//! descriptor live in one `kvm_sregs`, GPRs/RIP/RFLAGS in one `kvm_regs`, FP in
//! one `kvm_fpu`. Each `X86Vcpu` setter therefore reads the whole struct,
//! mutates the one field, and writes it back. The "all control regs + 64-bit CS
//! in one `KVM_SET_SREGS`" validation invariant (paging-on-without-64-bit-CS →
//! EINVAL) is preserved because the snapshot/restore path writes the full
//! `kvm_sregs` it captured.
//!
//! ## KERNEL_GS_BASE
//!
//! `gs.base` is the active GS base (what `arch_prctl(ARCH_SET_GS)` programs and
//! the sigframe carries). `KERNEL_GS_BASE` (the SWAPGS shadow) is not used by
//! the ring-3-only guest, so `get/set_gs_base` operate on `sregs.gs.base`.

use carrick_hal::TrapError;
use carrick_x86::{
    BringupLayout, FAULT_DOORBELL_PORT, FaultDoorbellRecord, MsrInstall,
    X86_FAULT_RECORD_U32_WORDS, X86Exit, X86Reg, X86Seg, X86Vcpu, X86VcpuSnapshot,
    fault_exit_from_record,
};
use kvm_bindings::{Msrs, kvm_dtable, kvm_msr_entry, kvm_segment};

use crate::kvm::KvmVcpu;

// ─── impl X86Vcpu for KvmVcpu ────────────────────────────────────────────────

/// Local conversion boundary (Rust's orphan rule forbids implementing the
/// foreign From trait for a foreign kvm_segment with a foreign descriptor).
pub(crate) struct KvmSegment(pub(crate) kvm_segment);
impl From<carrick_x86::SegmentDescriptor> for KvmSegment {
    fn from(descriptor: carrick_x86::SegmentDescriptor) -> Self {
        let ar = descriptor.access_rights();
        Self(kvm_segment {
            base: descriptor.base(),
            limit: descriptor.limit(),
            selector: descriptor.selector(),
            type_: (ar & 15) as u8,
            s: ((ar >> 4) & 1) as u8,
            dpl: ((ar >> 5) & 3) as u8,
            present: ((ar >> 7) & 1) as u8,
            avl: ((ar >> 12) & 1) as u8,
            l: ((ar >> 13) & 1) as u8,
            db: ((ar >> 14) & 1) as u8,
            g: ((ar >> 15) & 1) as u8,
            unusable: ((ar >> 16) & 1) as u8,
            ..Default::default()
        })
    }
}

fn restore_segment_state(
    sregs: &mut kvm_bindings::kvm_sregs,
    layout: BringupLayout,
    s: &X86VcpuSnapshot,
    fault_slot: u64,
) -> Result<(), TrapError> {
    use carrick_hal::guest_arch::GuestArch as _;
    use carrick_hal::x8664_arch::X8664GuestArch;

    let boot = X8664GuestArch::bootstrap_sysregs();
    let segs = carrick_x86::long_mode_segment_state();
    let kernel_cs = ((boot.star >> 32) & 0xFFFF) as u16;
    let kernel_ss = kernel_cs.wrapping_add(8);
    let user_base = ((boot.star >> 48) & 0xFFFF) as u16;
    let user_ss = user_base.wrapping_add(8);
    let user_cs = user_base.wrapping_add(16);
    let at_sysret = s.rip == layout.trampoline_base + 2;
    // A worker may restore a task stopped at a CPL0 physical or forwarded
    // doorbell, not only at the shared SYSRET trampoline. Re-enter its actual
    // privilege level; entering the retained supervisor image with user CS
    // triple-faults and resets the CPU before the next typed exit.
    let in_supervisor_image = s.rip
        >= carrick_hal::guest_arch::UserVaCeiling::for_abi(carrick_abi::LinuxGuestAbi::X86_64)
            .exclusive_end();
    use carrick_x86::{SegmentDescriptor as D, SegmentDpl as P};
    let (privilege, cs_selector, ss_selector) = if at_sysret || in_supervisor_image {
        (P::Kernel, kernel_cs, kernel_ss)
    } else {
        (P::User, user_cs, user_ss)
    };
    sregs.cr0 = s.cr0;
    sregs.cr2 = 0;
    sregs.cr3 = s.cr3;
    sregs.cr4 = s.cr4;
    sregs.efer = s.efer;
    sregs.cs = KvmSegment::from(D::code64(privilege).with_selector(cs_selector)).0;
    sregs.ss = KvmSegment::from(D::flat_data(privilege, 0).with_selector(ss_selector)).0;
    sregs.ds = KvmSegment::from(D::flat_data(P::User, 0).with_selector(user_ss)).0;
    sregs.es = sregs.ds;
    sregs.fs = KvmSegment::from(D::flat_data(P::User, s.fs_base).with_selector(0)).0;
    sregs.gs = KvmSegment::from(D::flat_data(P::User, s.gs_base).with_selector(0)).0;
    sregs.tr = KvmSegment::from(D::tss64_busy(carrick_x86::fault_slot_gpa(
        carrick_x86::fault_tss_base(layout),
        fault_slot,
    )?))
    .0;
    sregs.ldt = KvmSegment::from(D::unusable_ldt()).0;
    sregs.gdt = kvm_dtable {
        base: layout.gdt_base,
        limit: segs.gdt_limit as u16,
        ..Default::default()
    };
    sregs.idt = kvm_dtable {
        base: carrick_x86::fault_slot_gpa(carrick_x86::fault_idt_base(layout), fault_slot)?,
        limit: (carrick_x86::fault::X86_IDT_BYTES - 1) as u16,
        ..Default::default()
    };
    Ok(())
}

/// `reg`'s value in a `KVM_GET_REGS` frame; `reg` is a GPR, RIP or RFLAGS.
fn kvm_gpr(r: &kvm_bindings::kvm_regs, reg: X86Reg) -> u64 {
    match reg {
        X86Reg::Rax => r.rax,
        X86Reg::Rbx => r.rbx,
        X86Reg::Rcx => r.rcx,
        X86Reg::Rdx => r.rdx,
        X86Reg::Rsi => r.rsi,
        X86Reg::Rdi => r.rdi,
        X86Reg::Rbp => r.rbp,
        X86Reg::Rsp => r.rsp,
        X86Reg::R8 => r.r8,
        X86Reg::R9 => r.r9,
        X86Reg::R10 => r.r10,
        X86Reg::R11 => r.r11,
        X86Reg::R12 => r.r12,
        X86Reg::R13 => r.r13,
        X86Reg::R14 => r.r14,
        X86Reg::R15 => r.r15,
        X86Reg::Rip => r.rip,
        X86Reg::Rflags => r.rflags,
        _ => unreachable!(),
    }
}

pub(crate) fn restore_kvm_vcpu(
    vcpu: &mut KvmVcpu,
    layout: BringupLayout,
    s: &X86VcpuSnapshot,
    rcx_walk: [u64; 4],
    rdx_walk: [u64; 4],
    rsp_walk: [u64; 4],
    fs_walk: [u64; 4],
) -> Result<(), TrapError> {
    let mut sregs = vcpu
        .fd()
        .get_sregs()
        .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(restore): {e}")))?;
    restore_segment_state(&mut sregs, layout, s, vcpu.x86_fault_slot())?;
    vcpu.fd()
        .set_sregs(&sregs)
        .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_SREGS(restore): {e}")))?;

    let mut regs = vcpu
        .fd()
        .get_regs()
        .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_REGS(restore): {e}")))?;
    regs.rax = s.gprs[0];
    regs.rbx = s.gprs[1];
    regs.rcx = s.gprs[2];
    regs.rdx = s.gprs[3];
    regs.rsi = s.gprs[4];
    regs.rdi = s.gprs[5];
    regs.rbp = s.gprs[6];
    regs.rsp = s.rsp;
    regs.r8 = s.gprs[8];
    regs.r9 = s.gprs[9];
    regs.r10 = s.gprs[10];
    regs.r11 = s.gprs[11];
    regs.r12 = s.gprs[12];
    regs.r13 = s.gprs[13];
    regs.r14 = s.gprs[14];
    regs.r15 = s.gprs[15];
    regs.rip = s.rip;
    regs.rflags = s.rflags;
    vcpu.fd()
        .set_regs(&regs)
        .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_REGS(restore): {e}")))?;

    if let Some(xs) = &s.xsave {
        let _ = vcpu.set_xsave(xs)?;
    }
    use carrick_hal::guest_arch::GuestArch as _;
    let boot = carrick_hal::x8664_arch::X8664GuestArch::bootstrap_sysregs();
    vcpu.set_syscall_msrs(layout.trampoline_base, boot.star, boot.sfmask)?;
    vcpu.record_x86_restore_state(crate::kvm::KvmX86RestoreState {
        rip: s.rip,
        rsp: s.rsp,
        rflags: s.rflags,
        rax: s.gprs[0],
        rcx: s.gprs[2],
        rdx: s.gprs[3],
        rdi: s.gprs[5],
        r8: s.gprs[8],
        r11: s.gprs[11],
        fs_base: s.fs_base,
        gs_base: s.gs_base,
        cr0: s.cr0,
        cr3: s.cr3,
        cr4: s.cr4,
        efer: s.efer,
        rcx_walk,
        rdx_walk,
        rsp_walk,
        fs_walk,
    });
    Ok(())
}

impl KvmVcpu {
    fn collect_x86_fault_record(&mut self, first_data: &[u8]) -> Result<X86Exit, TrapError> {
        use carrick_hal::{HvVcpu, VcpuExit};

        let mut words = Vec::with_capacity(X86_FAULT_RECORD_U32_WORDS);
        words.push(fault_out_word(first_data)?);
        while words.len() < X86_FAULT_RECORD_U32_WORDS {
            match <Self as HvVcpu>::run(self).map_err(|e| TrapError::Hypervisor(e.to_string()))? {
                VcpuExit::IoOut { port, data } if port == FAULT_DOORBELL_PORT => {
                    words.push(fault_out_word(&data)?);
                }
                VcpuExit::Kicked => continue,
                other => {
                    return Err(TrapError::Hypervisor(format!(
                        "kvm-x86: fault doorbell record interrupted by {}",
                        vcpu_exit_name(&other)
                    )));
                }
            }
        }

        let record = FaultDoorbellRecord::from_u32_words(&words)?;
        if std::env::var_os("CARRICK_TRACE_X86_FAULTS").is_some() {
            eprintln!("[KVM-X86-FAULT] {record:?}");
        }
        fault_exit_from_record(self, record, "kvm-x86")
    }
}

fn fault_out_word(data: &[u8]) -> Result<u32, TrapError> {
    let bytes: [u8; 4] = data.try_into().map_err(|_| {
        TrapError::Hypervisor(format!(
            "kvm-x86: fault doorbell OUT expected 4 bytes, got {}",
            data.len()
        ))
    })?;
    Ok(u32::from_le_bytes(bytes))
}

fn vcpu_exit_name(exit: &carrick_hal::VcpuExit) -> &'static str {
    match exit {
        carrick_hal::VcpuExit::MmioWrite { .. } => "MMIO write",
        carrick_hal::VcpuExit::Exception { .. } => "exception",
        carrick_hal::VcpuExit::Kicked => "kick",
        carrick_hal::VcpuExit::Halt => "halt",
        carrick_hal::VcpuExit::IoOut { .. } => "I/O out",
    }
}

impl X86Vcpu for KvmVcpu {
    fn read_msr(&self, index: u32) -> Result<u64, TrapError> {
        let mut msrs = Msrs::from_entries(&[kvm_msr_entry {
            index,
            ..Default::default()
        }])
        .map_err(|e| TrapError::Hypervisor(format!("Msrs::from_entries({index:#x}): {e}")))?;
        if self
            .fd()
            .get_msrs(&mut msrs)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_MSRS({index:#x}): {e}")))?
            != 1
        {
            return Err(TrapError::Hypervisor(format!(
                "KVM_GET_MSRS({index:#x}) returned no entry"
            )));
        }
        msrs.as_slice()
            .first()
            .map(|entry| entry.data)
            .ok_or_else(|| TrapError::Hypervisor(format!("KVM_GET_MSRS({index:#x}) empty")))
    }

    fn get_gpr(&self, reg: X86Reg) -> Result<u64, TrapError> {
        // GPRs/RIP/RSP/RFLAGS via KVM_GET_REGS; control regs/EFER via KVM_GET_SREGS.
        Ok(match reg {
            X86Reg::Cr0 | X86Reg::Cr2 | X86Reg::Cr3 | X86Reg::Cr4 | X86Reg::Efer => {
                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
                let s = self
                    .fd()
                    .get_sregs()
                    .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS: {e}")))?;
                match reg {
                    X86Reg::Cr0 => s.cr0,
                    X86Reg::Cr2 => s.cr2,
                    X86Reg::Cr3 => s.cr3,
                    X86Reg::Cr4 => s.cr4,
                    X86Reg::Efer => s.efer,
                    _ => unreachable!(),
                }
            }
            _ => {
                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetRegs);
                let r = self
                    .fd()
                    .get_regs()
                    .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_REGS: {e}")))?;
                kvm_gpr(&r, reg)
            }
        })
    }

    fn prepare_sysret_resume(&mut self, _layout: BringupLayout) -> Result<(), TrapError> {
        use carrick_hal::guest_arch::GuestArch as _;
        use carrick_hal::x8664_arch::X8664GuestArch;

        let boot = X8664GuestArch::bootstrap_sysregs();
        let kernel_cs = ((boot.star >> 32) & 0xFFFF) as u16;
        let kernel_ss = kernel_cs.wrapping_add(8);
        let want_cs = KvmSegment::from(
            carrick_x86::SegmentDescriptor::code64(carrick_x86::SegmentDpl::Kernel)
                .with_selector(kernel_cs),
        )
        .0;
        let want_ss = KvmSegment::from(
            carrick_x86::SegmentDescriptor::flat_data(carrick_x86::SegmentDpl::Kernel, 0)
                .with_selector(kernel_ss),
        )
        .0;

        // Read sregs from the mmap'd kvm_run.s.regs (the kernel synced it out on
        // the doorbell exit; kvm_valid_regs requests SREGS too) instead of a
        // KVM_GET_SREGS ioctl. Read-only mirror — kernel sregs stay authoritative.
        let mut sregs = if self.sync_regs_usable() {
            self.run_map().synced_regs().sregs
        } else {
            crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
            self.fd()
                .get_sregs()
                .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(sysret): {e}")))?
        };
        // A guest SYSCALL already loaded kernel CS/SS — selector AND the fixed
        // hidden descriptor (base 0, 4 GiB limit, kernel AR) — from STAR, so the
        // reprogram is normally a no-op. Skip the KVM_SET_SREGS when CS/SS already
        // match; only the first sysret after a fresh/forked vCPU needs the write.
        if sregs.cs == want_cs && sregs.ss == want_ss {
            return Ok(());
        }
        sregs.cs = want_cs;
        sregs.ss = want_ss;
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetSregs);
        self.fd()
            .set_sregs(&sregs)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_SREGS(sysret): {e}")))
    }

    fn get_gprs(&self, regs: &[X86Reg], out: &mut [u64]) -> Result<(), TrapError> {
        // At most one KVM_GET_REGS and one KVM_GET_SREGS for the whole slice
        // (a stop's snapshot reads 23 registers, #4250), each read only when
        // the slice names a register it holds. Both are the authoritative
        // ioctls, never the sync-out mirror, so a write earlier in this stop
        // is seen.
        let mut gprs = None;
        let mut sregs = None;
        for (slot, reg) in out.iter_mut().zip(regs) {
            *slot = match reg {
                X86Reg::Cr0 | X86Reg::Cr2 | X86Reg::Cr3 | X86Reg::Cr4 | X86Reg::Efer => {
                    let s = match &sregs {
                        Some(s) => s,
                        None => {
                            crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
                            sregs.insert(self.fd().get_sregs().map_err(|e| {
                                TrapError::Hypervisor(format!("KVM_GET_SREGS: {e}"))
                            })?)
                        }
                    };
                    match reg {
                        X86Reg::Cr0 => s.cr0,
                        X86Reg::Cr2 => s.cr2,
                        X86Reg::Cr3 => s.cr3,
                        X86Reg::Cr4 => s.cr4,
                        _ => s.efer,
                    }
                }
                _ => {
                    let r =
                        match &gprs {
                            Some(r) => r,
                            None => {
                                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetRegs);
                                gprs.insert(self.fd().get_regs().map_err(|e| {
                                    TrapError::Hypervisor(format!("KVM_GET_REGS: {e}"))
                                })?)
                            }
                        };
                    kvm_gpr(r, *reg)
                }
            };
        }
        Ok(())
    }

    fn set_gpr(&mut self, reg: X86Reg, v: u64) -> Result<(), TrapError> {
        match reg {
            X86Reg::Cr0 | X86Reg::Cr2 | X86Reg::Cr3 | X86Reg::Cr4 | X86Reg::Efer => {
                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
                let mut s = self
                    .fd()
                    .get_sregs()
                    .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS: {e}")))?;
                match reg {
                    X86Reg::Cr0 => s.cr0 = v,
                    X86Reg::Cr2 => s.cr2 = v,
                    X86Reg::Cr3 => s.cr3 = v,
                    X86Reg::Cr4 => s.cr4 = v,
                    X86Reg::Efer => s.efer = v,
                    _ => unreachable!(),
                }
                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetSregs);
                self.fd()
                    .set_sregs(&s)
                    .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_SREGS: {e}")))
            }
            _ => {
                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetRegs);
                let mut r = self
                    .fd()
                    .get_regs()
                    .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_REGS: {e}")))?;
                match reg {
                    X86Reg::Rax => r.rax = v,
                    X86Reg::Rbx => r.rbx = v,
                    X86Reg::Rcx => r.rcx = v,
                    X86Reg::Rdx => r.rdx = v,
                    X86Reg::Rsi => r.rsi = v,
                    X86Reg::Rdi => r.rdi = v,
                    X86Reg::Rbp => r.rbp = v,
                    X86Reg::Rsp => r.rsp = v,
                    X86Reg::R8 => r.r8 = v,
                    X86Reg::R9 => r.r9 = v,
                    X86Reg::R10 => r.r10 = v,
                    X86Reg::R11 => r.r11 = v,
                    X86Reg::R12 => r.r12 = v,
                    X86Reg::R13 => r.r13 = v,
                    X86Reg::R14 => r.r14 = v,
                    X86Reg::R15 => r.r15 = v,
                    X86Reg::Rip => r.rip = v,
                    X86Reg::Rflags => r.rflags = v,
                    _ => unreachable!(),
                }
                crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetRegs);
                self.fd()
                    .set_regs(&r)
                    .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_REGS: {e}")))
            }
        }
    }

    fn complete_sysret(
        &mut self,
        layout: BringupLayout,
        return_value: i64,
        resume_pc: u64,
    ) -> Result<(u64, u64), TrapError> {
        // Read the whole GPR snapshot ONCE (RCX/R11 for the parked user PC/RFLAGS,
        // and as the base for the RAX/RIP writes), then flush it in ONE
        // KVM_SET_REGS. With KVM_CAP_SYNC_REGS the snapshot is the mmap'd
        // kvm_run.s.regs the kernel synced out on the doorbell exit — no
        // KVM_GET_REGS at all. The snapshot is a READ-ONLY mirror (we never set
        // kvm_dirty_regs), so the kernel registers stay authoritative and every
        // other accessor (get_gpr/set_gpr) is unaffected. RAX/RIP are independent
        // of RCX/R11, so reading first preserves their values.
        let mut regs = if self.sync_regs_usable() {
            self.run_map().synced_regs().regs
        } else {
            crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetRegs);
            self.fd()
                .get_regs()
                .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_REGS(sysret): {e}")))?
        };
        let user_pc = regs.rcx;
        let user_rflags = regs.r11 | 0x2;
        self.prepare_sysret_resume(layout)?;
        regs.rax = return_value as u64;
        // RIP fix-up for the M:N reclaim resume:
        //
        // The syscall trampoline is `out %al,$0xC5 ; sysretq`; `resume_pc` is the
        // OUT address (trampoline_base). On the NORMAL path the vCPU is still
        // parked at that KVM_EXIT_IO with a pending PIO completion, so the NEXT
        // KVM_RUN advances RIP past the 2-byte OUT (to the sysretq) before
        // executing — landing the guest on the SYSRET. The reclaim path swaps in a
        // freshly-installed vCPU whose pending PIO was FLUSHED at acquisition
        // (`create_vcpu_on_shared_vm`), so KVM has NOTHING to auto-advance: setting
        // RIP=resume_pc would re-execute the OUT, re-trap the doorbell with RAX
        // clobbered to the syscall's return value, and the guest would re-issue the
        // SAME syscall with a bogus number (read/EBADF) — glibc's "futex facility
        // returned an unexpected error code". `sync_regs_usable()` is false exactly
        // for that un-run installed vCPU, so step the RIP past the OUT ourselves.
        let stale_reclaim = !self.sync_regs_usable();
        regs.rip = if stale_reclaim && resume_pc == layout.trampoline_base {
            const SYSCALL_DOORBELL_OUT_LEN: u64 = 2; // `E6 C5` = out %al,$0xC5
            resume_pc + SYSCALL_DOORBELL_OUT_LEN
        } else {
            resume_pc
        };
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetRegs);
        self.fd()
            .set_regs(&regs)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_REGS(sysret): {e}")))?;
        Ok((user_pc, user_rflags))
    }

    fn set_segment(
        &mut self,
        seg: X86Seg,
        descriptor: carrick_x86::SegmentDescriptor,
    ) -> Result<(), TrapError> {
        let base = descriptor.base();
        let limit = descriptor.limit();
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
        let mut s = self
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(seg): {e}")))?;
        match seg {
            X86Seg::Gdtr => {
                s.gdt = kvm_dtable {
                    base,
                    limit: limit as u16,
                    ..Default::default()
                };
            }
            X86Seg::Idtr => {
                s.idt = kvm_dtable {
                    base,
                    limit: limit as u16,
                    ..Default::default()
                };
            }
            _ => {
                let kseg = KvmSegment::from(descriptor).0;
                match seg {
                    X86Seg::Cs => s.cs = kseg,
                    X86Seg::Ds => s.ds = kseg,
                    X86Seg::Es => s.es = kseg,
                    X86Seg::Fs => s.fs = kseg,
                    X86Seg::Gs => s.gs = kseg,
                    X86Seg::Ss => s.ss = kseg,
                    X86Seg::Tr => s.tr = kseg,
                    X86Seg::Ldtr => s.ldt = kseg,
                    X86Seg::Gdtr | X86Seg::Idtr => unreachable!(),
                }
            }
        }
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetSregs);
        self.fd()
            .set_sregs(&s)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_SREGS(seg): {e}")))
    }

    fn get_fs_base(&self) -> Result<u64, TrapError> {
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
        let s = self
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(fs): {e}")))?;
        Ok(s.fs.base)
    }

    fn set_fs_base(&mut self, v: u64) -> Result<(), TrapError> {
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
        let mut s = self
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(fs): {e}")))?;
        s.fs.base = v;
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetSregs);
        self.fd()
            .set_sregs(&s)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_SREGS(fs.base): {e}")))
    }

    fn get_gs_base(&self) -> Result<u64, TrapError> {
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
        let s = self
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(gs): {e}")))?;
        Ok(s.gs.base)
    }

    fn set_gs_base(&mut self, v: u64) -> Result<(), TrapError> {
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetSregs);
        let mut s = self
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_SREGS(gs): {e}")))?;
        s.gs.base = v;
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetSregs);
        self.fd()
            .set_sregs(&s)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_SREGS(gs.base): {e}")))
    }

    fn set_syscall_msrs(
        &mut self,
        lstar: u64,
        star: u64,
        sfmask: u64,
    ) -> Result<MsrInstall, TrapError> {
        // KVM exposes the SYSCALL MSRs directly via KVM_SET_MSRS — Direct.
        let msrs = Msrs::from_entries(&[
            kvm_msr_entry {
                index: 0xc000_0081,
                data: star,
                ..Default::default()
            }, // STAR
            kvm_msr_entry {
                index: 0xc000_0082,
                data: lstar,
                ..Default::default()
            }, // LSTAR
            kvm_msr_entry {
                index: 0xc000_0084,
                data: sfmask,
                ..Default::default()
            }, // SFMASK
        ])
        .map_err(|e| TrapError::Hypervisor(format!("kvm-x86: Msrs::from_entries: {e}")))?;
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetMsrs);
        let n = self
            .fd()
            .set_msrs(&msrs)
            .map_err(|e| TrapError::Hypervisor(format!("kvm-x86: KVM_SET_MSRS: {e}")))?;
        if n != 3 {
            return Err(TrapError::Hypervisor(format!(
                "kvm-x86: KVM_SET_MSRS wrote {n}/3 (partial)"
            )));
        }
        Ok(MsrInstall::Direct)
    }

    fn get_fp(&self) -> Result<Option<[u8; 512]>, TrapError> {
        // KVM_GET_FPU yields the native 512-byte fxsave area. The `kvm_fpu`
        // struct's first 512 bytes ARE the legacy fxsave region (fpr/xmm/mxcsr/
        // control words at the architectural offsets), so we serialize it.
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetFpu);
        let fpu = self
            .fd()
            .get_fpu()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_FPU: {e}")))?;
        Ok(Some(kvm_fpu_to_fxsave(&fpu)))
    }

    fn set_fp(&mut self, fx: &[u8; 512]) -> Result<bool, TrapError> {
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetFpu);
        let mut fpu = self
            .fd()
            .get_fpu()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_FPU(set): {e}")))?;
        fxsave_into_kvm_fpu(fx, &mut fpu);
        crate::kvm::record_kvm_stat(crate::kvm::KvmStat::SetFpu);
        self.fd()
            .set_fpu(&fpu)
            .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_FPU: {e}")))?;
        Ok(true)
    }

    fn get_xsave(&self) -> Result<Option<[u8; carrick_x86::XSAVE_LEN]>, TrapError> {
        // KVM_GET_XSAVE yields the standard-format XSAVE area (legacy FXSAVE +
        // 64-byte header + AVX YMM_Hi at offset 576). Copy our XSAVE_LEN-byte
        // prefix out of the 4 KiB `kvm_xsave` region — this is what preserves a
        // guest's AVX upper halves across fork/clone/execve and signals (the
        // FXSAVE-only get_fp drops them, corrupting AVX state).
        let xsave = self
            .fd()
            .get_xsave()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_XSAVE: {e}")))?;
        let mut out = [0u8; carrick_x86::XSAVE_LEN];
        for (i, chunk) in out.chunks_mut(4).enumerate() {
            chunk.copy_from_slice(&xsave.region[i].to_ne_bytes());
        }
        Ok(Some(out))
    }

    fn set_xsave(&mut self, xs: &[u8; carrick_x86::XSAVE_LEN]) -> Result<bool, TrapError> {
        // Read-modify-write: preserve any `kvm_xsave` bytes beyond our window
        // (none with XCR0 = x87|SSE|AVX), overwrite the standard prefix.
        let mut xsave = self
            .fd()
            .get_xsave()
            .map_err(|e| TrapError::Hypervisor(format!("KVM_GET_XSAVE(set): {e}")))?;
        for (i, chunk) in xs.chunks(4).enumerate() {
            xsave.region[i] = u32::from_ne_bytes(chunk.try_into().unwrap_or([0u8; 4]));
        }
        // SAFETY: `xsave` is a fully-initialized kvm_xsave whose standard-format
        // region we populated from a valid XSAVE image; KVM validates xstate_bv.
        unsafe {
            self.fd()
                .set_xsave(&xsave)
                .map_err(|e| TrapError::Hypervisor(format!("KVM_SET_XSAVE: {e}")))?;
        }
        Ok(true)
    }

    fn run(&mut self) -> Result<X86Exit, TrapError> {
        use carrick_hal::{HvVcpu, VcpuExit};

        match <Self as HvVcpu>::run(self).map_err(|e| TrapError::Hypervisor(e.to_string()))? {
            // SYSCALL doorbell: OUT 0xC5 → KVM_EXIT_IO. KVM reports the native
            // current RIP (observed as the OUT address on Linux/KVM); it
            // completes the PIO step when userspace re-enters. The shared x86
            // engine treats either trampoline address as syscall-return state.
            VcpuExit::IoOut { port, .. } if port == carrick_hal::SYSCALL_DOORBELL_PORT => {
                // With KVM_CAP_SYNC_REGS the kernel already mirrored the GPRs into
                // kvm_run.s.regs on this exit (kvm_valid_regs was set before the
                // run), so read the frame from the mmap page — no KVM_GET_REGS.
                let regs = if self.sync_regs_usable() {
                    self.run_map().synced_regs().regs
                } else {
                    crate::kvm::record_kvm_stat(crate::kvm::KvmStat::GetRegs);
                    self.fd().get_regs().map_err(|e| {
                        TrapError::Hypervisor(format!("KVM_GET_REGS(doorbell): {e}"))
                    })?
                };
                let frame = carrick_guest_mem::X8664SyscallFrame {
                    rax: regs.rax,
                    rdi: regs.rdi,
                    rsi: regs.rsi,
                    rdx: regs.rdx,
                    r10: regs.r10,
                    r8: regs.r8,
                    r9: regs.r9,
                };
                Ok(X86Exit::Syscall {
                    frame,
                    resume_pc: regs.rip,
                })
            }
            VcpuExit::IoOut { port, data } if port == FAULT_DOORBELL_PORT => {
                self.collect_x86_fault_record(&data)
            }
            VcpuExit::IoOut { port, .. } => {
                let mut msg = format!("kvm-x86: unexpected OUT to port 0x{port:04X}");
                self.append_debug_state(&mut msg);
                Err(TrapError::Hypervisor(msg))
            }
            VcpuExit::Halt => Ok(X86Exit::Halt),
            VcpuExit::Kicked => Ok(X86Exit::Kicked),
            VcpuExit::MmioWrite { gpa, .. } => Err(TrapError::Hypervisor(format!(
                "kvm-x86: unexpected MMIO write to gpa=0x{gpa:x} (ring-3 fault / PML4 gap)"
            ))),
            VcpuExit::Exception { syndrome, far } => Err(TrapError::Hypervisor(format!(
                "kvm-x86: unexpected Exception syndrome=0x{syndrome:x} far=0x{far:x}"
            ))),
        }
    }

    fn enable_halt_exit(&mut self) -> Result<(), TrapError> {
        // KVM exits on HLT by default (KVM_EXIT_HLT); no capability to enable.
        Ok(())
    }
}

// ─── FP image (de)serialization ──────────────────────────────────────────────

/// Serialize a `kvm_fpu` into the 512-byte legacy fxsave layout (Intel SDM
/// vol. 1 §10.5.1): control words +0, st_space (x87) +32, xmm_space +160,
/// mxcsr +24.
fn kvm_fpu_to_fxsave(fpu: &kvm_bindings::kvm_fpu) -> [u8; 512] {
    use zerocopy::IntoBytes;
    let mut fx = [0u8; 512];
    let header = carrick_abi::LinuxFxsaveHeader {
        fcw: fpu.fcw,
        fsw: fpu.fsw,
        ftwx: fpu.ftwx,
        _reserved1: 0,
        last_opcode: fpu.last_opcode,
        last_ip: fpu.last_ip,
        last_dp: fpu.last_dp,
        mxcsr: fpu.mxcsr,
        mxcsr_mask: 0,
    };
    fx[0..32].copy_from_slice(header.as_bytes());
    // st_space: 8 × 16 bytes at +32 (KVM stores [u32; 32] = 128 bytes).
    for (i, w) in fpu.fpr.iter().enumerate() {
        let off = 32 + i * 16;
        fx[off..off + 16].copy_from_slice(&w[..16.min(w.len())]);
    }
    // xmm_space: 16 × 16 bytes at +160.
    for (i, w) in fpu.xmm.iter().enumerate() {
        let off = 160 + i * 16;
        fx[off..off + 16].copy_from_slice(&w[..16.min(w.len())]);
    }
    fx
}

/// Inverse of [`kvm_fpu_to_fxsave`]: load a 512-byte fxsave image into `fpu`.
fn fxsave_into_kvm_fpu(fx: &[u8; 512], fpu: &mut kvm_bindings::kvm_fpu) {
    fpu.fcw = u16::from_le_bytes([fx[0], fx[1]]);
    fpu.fsw = u16::from_le_bytes([fx[2], fx[3]]);
    fpu.ftwx = fx[4];
    fpu.last_opcode = u16::from_le_bytes([fx[6], fx[7]]);
    fpu.last_ip = u64::from_le_bytes(fx[8..16].try_into().unwrap_or_default());
    fpu.last_dp = u64::from_le_bytes(fx[16..24].try_into().unwrap_or_default());
    fpu.mxcsr = u32::from_le_bytes(fx[24..28].try_into().unwrap_or_default());
    for (i, w) in fpu.fpr.iter_mut().enumerate() {
        let off = 32 + i * 16;
        let n = w.len().min(16);
        w[..n].copy_from_slice(&fx[off..off + n]);
    }
    for (i, w) in fpu.xmm.iter_mut().enumerate() {
        let off = 160 + i * 16;
        let n = w.len().min(16);
        w[..n].copy_from_slice(&fx[off..off + n]);
    }
}

/// Adapt the actual hidden KVM descriptors, without repairing diagnostic inputs.
#[cfg(test)]
fn vmx_segments(s: &kvm_bindings::kvm_sregs, rflags: u64) -> carrick_x86::LongModeSegments {
    let segment = |v: kvm_segment| carrick_x86::GuestSegment {
        base: v.base,
        limit: v.limit,
        selector: v.selector,
        ar: u32::from(v.type_)
            | (u32::from(v.s) << 4)
            | (u32::from(v.dpl) << 5)
            | (u32::from(v.present) << 7)
            | (u32::from(v.avl) << 12)
            | (u32::from(v.l) << 13)
            | (u32::from(v.db) << 14)
            | (u32::from(v.g) << 15)
            | (u32::from(v.unusable) << 16),
    };
    carrick_x86::LongModeSegments {
        cs: segment(s.cs),
        ss: segment(s.ss),
        ds: segment(s.ds),
        es: segment(s.es),
        fs: segment(s.fs),
        gs: segment(s.gs),
        tr: segment(s.tr),
        ldtr: segment(s.ldt),
        cr0: s.cr0,
        cr4: s.cr4,
        efer: s.efer,
        rflags,
    }
}

#[cfg(test)]
mod vmx_segment_tests {
    use super::*;

    /// A stopped vCPU's image is read once per host crossing (`read_image`
    /// snapshots it at every stop), so its register file must cost one
    /// `KVM_GET_REGS` and one `KVM_GET_SREGS` for the whole frame, not one
    /// ioctl per register (#4250). The fs/gs bases are read from the
    /// segment state on their own.
    #[test]
    fn snapshot_reads_the_register_file_once() {
        carrick_test_support::require_kvm!();
        let mut vm = crate::KvmVm::create_empty().expect("create kvm vm");
        let mut vcpu = carrick_hal::HvVm::add_vcpu(&mut vm).expect("add vcpu");
        let layout = crate::cpl0_boot::LAYOUT;
        carrick_x86::program_longmode_entry(&mut vcpu, layout, 0x1000, 0x2000).expect("long mode");
        vcpu.set_gpr(X86Reg::R13, 0x1313).expect("r13");
        let regs = vcpu.fd().get_regs().expect("get_regs");
        let sregs = vcpu.fd().get_sregs().expect("get_sregs");

        let (regs_before, sregs_before) = crate::kvm::test_register_reads();
        let snapshot = carrick_x86::snapshot(&vcpu).expect("snapshot");
        let (regs_after, sregs_after) = crate::kvm::test_register_reads();

        assert_eq!(snapshot.gprs[13], 0x1313);
        assert_eq!(snapshot.rip, regs.rip);
        assert_eq!(snapshot.rsp, regs.rsp);
        assert_eq!(snapshot.rflags, regs.rflags);
        assert_eq!(
            (snapshot.cr0, snapshot.cr3, snapshot.cr4, snapshot.efer),
            (sregs.cr0, sregs.cr3, sregs.cr4, sregs.efer)
        );
        assert_eq!(
            (snapshot.fs_base, snapshot.gs_base),
            (sregs.fs.base, sregs.gs.base)
        );
        assert_eq!(
            regs_after - regs_before,
            1,
            "one KVM_GET_REGS for the 16 GPRs, RIP, RSP and RFLAGS"
        );
        assert!(
            sregs_after - sregs_before <= 3,
            "one KVM_GET_SREGS for CR0, CR3, CR4 and EFER, plus the fs and gs \
             bases: {} reads",
            sregs_after - sregs_before
        );
    }
    #[test]
    fn vmx_restore_user_and_cpl0_segments_are_valid() {
        let layout = BringupLayout {
            trampoline_base: 0x1000,
            gdt_base: 0x2000,
            pml4_base: 0x3000,
        };
        for rip in [0x400000, layout.trampoline_base + 2, 0xffff_ffff_8000_0000] {
            let snapshot = X86VcpuSnapshot {
                gprs: [0; 16],
                rip,
                rsp: 0x400000,
                rflags: 2,
                cr0: 0x80010033,
                cr3: layout.pml4_base,
                cr4: 0x340620,
                efer: 0xd01,
                fs_base: 0,
                gs_base: 0,
                xsave: None,
            };
            let mut s = kvm_bindings::kvm_sregs::default();
            restore_segment_state(&mut s, layout, &snapshot, 0).expect("restore builder");
            assert_eq!(
                carrick_x86::check_vmx_guest_segments(&vmx_segments(&s, 2), false),
                Ok(()),
                "rip={rip:#x}"
            );
        }
    }
}
