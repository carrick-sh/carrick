//! `X86EngineCore<V>` — the generic x86 trap engine (design §2.2).
//!
//! Implements the five `carrick-hal` engine traits ONCE over the thin
//! [`X86Vmm`]/[`X86Vcpu`] trait pair, replacing each per-VMM copy of the trap
//! loop, the register walk, the guest-memory access, the sigframe glue, and the
//! threaded lifecycle. A backend that implements the pair gets
//! `SyscallTrap + RegAccess + GuestMemory + SegmentBaseRegs + ThreadedEngine`
//! for free.
//!
//! ## The pending-syscall state lives HERE (§2.1)
//!
//! Collapsing each backend's `PendingInout {rip, inst_length}` into the single
//! `X86Exit::Syscall { resume_pc }` moves the "which doorbell is pending"
//! bookkeeping into the engine: `next_syscall` stashes `resume_pc`,
//! `complete_syscall` writes RAX and resumes at it. The backend's `run()` is
//! stateless w.r.t. the pending syscall.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Once, OnceLock};

use carrick_guest_mem::{
    CurrentMmMemory, Gpa, GuestMemory, GuestVa, MappingSharing, MemoryError, RepointPrivateError,
    SharedFutexLocation,
};
use carrick_hal::guest_arch::GuestArch as _;
use carrick_hal::threaded::{
    GuestCpuState, X86_TASK_RESUME_MAGIC, X86_TASK_RESUME_PAYLOAD_LEN, X86TaskCpuStateV1,
};
use carrick_hal::x8664_arch::{SegmentBaseRegs, SyscallNorm, X8664GuestArch};
use carrick_hal::{
    GuestEntryRegs, HostAliasBacking, OsError, RawSyscall, Reg, SysReg, SyscallTrap,
    ThreadedEngine, TrapError, X86SignalXstate, X86XstateCapabilities,
};
use carrick_mem::memory::{AddressSpace, LINUX_NULL_GUARD_END};
use carrick_personality_linux::arch_prctl::service_arch_prctl;

use crate::bringup_fns::{self, BringupLayout, X86VcpuSnapshot};
use crate::vmm::{X86_PML4_CAPACITY, X86Exit, X86FaultKind, X86Reg, X86Vcpu, X86Vmm};

/// fxsave-area byte offsets (Intel SDM vol. 1 §10.5.1 "FXSAVE Area"):
///   MXCSR at +24, XMM0 at +160 (16 bytes each).
const FXSAVE_MXCSR_OFF: usize = 24;
const FXSAVE_XMM0_OFF: usize = 160;
const X86_PFEC_PRESENT: u64 = 1 << 0;
const X86_TRAMPOLINE_SYSRET_OFFSET: u64 = 2;
const X86_SYSCALL_STAT_SLOTS: usize = 512;
const X86_SYSCALL_STAT_PRINT_LIMIT: usize = 32;

static X86_SYSCALL_STATS_PRINTED: AtomicBool = AtomicBool::new(false);
static X86_SYSCALL_STATS: [AtomicU64; X86_SYSCALL_STAT_SLOTS] =
    [const { AtomicU64::new(0) }; X86_SYSCALL_STAT_SLOTS];
static X86_SYSCALL_STATS_OVERFLOW: AtomicU64 = AtomicU64::new(0);

fn x86_syscall_stats_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CARRICK_X86_SYSCALL_STATS").is_some())
}

fn x86_efault_trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("CARRICK_X86_EFAULT_TRACE").is_some())
}

fn trace_x86_efault(op: &str, address: u64, length: usize) {
    if x86_efault_trace_enabled() {
        eprintln!("[X86-EFAULT] op={op} va=0x{address:x} len=0x{length:x}");
    }
}

fn install_x86_syscall_stats_atexit() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        // SAFETY: register a process-exit diagnostic printer. The function
        // captures no stack state and remains valid until process exit.
        unsafe {
            let _ = libc::atexit(print_x86_syscall_stats_at_exit);
        }
    });
}

extern "C" fn print_x86_syscall_stats_at_exit() {
    print_x86_syscall_stats_once("atexit");
}

#[inline]
fn record_x86_syscall_stat(number: u64) {
    if !x86_syscall_stats_enabled() {
        return;
    }
    install_x86_syscall_stats_atexit();
    match usize::try_from(number) {
        Ok(idx) if idx < X86_SYSCALL_STAT_SLOTS => {
            X86_SYSCALL_STATS[idx].fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            X86_SYSCALL_STATS_OVERFLOW.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn print_x86_syscall_stats_once(reason: &str) {
    if !x86_syscall_stats_enabled() || X86_SYSCALL_STATS_PRINTED.swap(true, Ordering::Relaxed) {
        return;
    }
    let mut total = X86_SYSCALL_STATS_OVERFLOW.load(Ordering::Relaxed);
    let mut entries = Vec::new();
    for (number, counter) in X86_SYSCALL_STATS.iter().enumerate() {
        let count = counter.load(Ordering::Relaxed);
        total = total.saturating_add(count);
        if count != 0 {
            entries.push((number, count));
        }
    }
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    eprintln!(
        "[carrick-x86-syscall-stats pid={} reason={reason}] total={} overflow={} unique={} top={}",
        std::process::id(),
        total,
        X86_SYSCALL_STATS_OVERFLOW.load(Ordering::Relaxed),
        entries.len(),
        X86_SYSCALL_STAT_PRINT_LIMIT,
    );
    for (number, count) in entries.into_iter().take(X86_SYSCALL_STAT_PRINT_LIMIT) {
        let name =
            <<X8664GuestArch as carrick_hal::GuestArch>::Table as carrick_hal::SyscallTable>::name(
                number as u64,
            )
            .unwrap_or("<unknown>");
        eprintln!(
            "[carrick-x86-syscall-stat pid={} nr={} name={} count={}]",
            std::process::id(),
            number,
            name,
            count,
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SysretResume {
    user_pc: u64,
    user_rflags: u64,
}

pub(crate) fn x86_fault_signal(kind: X86FaultKind, error_code: u64) -> Option<(i32, i32)> {
    const SIGSEGV: i32 = libc::SIGSEGV;
    const SIGBUS: i32 = libc::SIGBUS;
    const SIGFPE: i32 = libc::SIGFPE;
    const SIGILL: i32 = libc::SIGILL;
    const SEGV_MAPERR: i32 = 1;
    const SEGV_ACCERR: i32 = 2;
    const SI_KERNEL: i32 = 128;
    const BUS_ADRALN: i32 = 1;
    const FPE_INTDIV: i32 = 1;
    const ILL_ILLOPN: i32 = 2;
    match kind {
        X86FaultKind::PageFault => {
            let si_code = if error_code & X86_PFEC_PRESENT != 0 {
                SEGV_ACCERR
            } else {
                SEGV_MAPERR
            };
            Some((SIGSEGV, si_code))
        }
        X86FaultKind::DivideError => Some((SIGFPE, FPE_INTDIV)),
        X86FaultKind::InvalidOpcode => Some((SIGILL, ILL_ILLOPN)),
        X86FaultKind::GeneralProtection => Some((SIGSEGV, SI_KERNEL)),
        X86FaultKind::AlignmentCheck => Some((SIGBUS, BUS_ADRALN)),
        X86FaultKind::Other => None,
    }
}

/// The generic x86 trap engine. Owns the VM, the (one) vCPU, the pending-syscall
/// resume PC, and the SA_RESTART syscall-number stash. Per-backend behaviour is
/// reached only through the [`X86Vmm`]/[`X86Vcpu`] trait pair.
pub struct X86EngineCore<V: X86Vmm> {
    vm: V,
    vcpu: V::Vcpu,
    /// The kernel-window GPA layout this engine was brought up with (trampoline /
    /// GDT / PML4). Carried so fork/clone re-seed and re-apply MSRs with the same
    /// LSTAR/CR3.
    layout: BringupLayout,
    /// The RIP to resume at after the pending syscall completes (the `SYSRETQ`
    /// after the LSTAR doorbell). `Some` between `next_syscall` and
    /// `complete_syscall`.
    pending_resume_pc: Option<u64>,
    /// RAX (the syscall NUMBER) captured at the trap, before `complete_syscall`
    /// overwrites RAX with the retval. SA_RESTART restores it so a restarted
    /// syscall re-executes with its number intact.
    last_orig_rax: u64,
    /// CANONICAL syscall number of the most recent trapped `syscall`, tracked so
    /// `SyscallTrap::last_syscall_nr` can feed the run loop's SA_RESTART decision
    /// (`is_restartable_syscall` matches CANONICAL numbers like waitid=95/wait4=260,
    /// NOT the raw x86 rax — wait4=61/waitid=247). Without this override the engine
    /// inherited the `None` default and SA_RESTART was dead on the whole x86 lane.
    last_syscall_canonical: Option<u64>,
    /// User-mode state saved by SYSCALL while the live RIP is parked on the
    /// trampoline SYSRET.
    sysret_resume: Option<SysretResume>,
    /// `true` on the child side of a guest `fork(2)`.
    is_forked_child: bool,
    /// Exact Kernel MM identity generation authorizing task snapshots.
    mm_generation: u64,
    /// Exact ASID allocation generation authorizing the task's CR3.
    asid_generation: u64,
    /// Non-aliasing guest-run time awaiting the exact logical-thread charge.
    pending_guest_run_receipt_ns: u64,
    /// Process-wide PROT_NONE set: the SHARED host-side EFAULT gate every x86
    /// backend (KVM/bhyve/NVMM) inherits via `GuestMemory::read_bytes`/
    /// `write_bytes`. Held as `Arc` so `clone(CLONE_THREAD)` siblings share ONE
    /// set (a sibling's `mprotect` is seen by all); `fork(2)` gets an independent
    /// COW copy; `execve` starts fresh. bhyve/NVMM need zero code for this — the
    /// engine owns it.
    protections: std::sync::Arc<carrick_guest_mem::protections::MemoryProtections>,
}

impl<V: X86Vmm> X86EngineCore<V> {
    fn record_guest_run_receipt_ns(&mut self, elapsed_ns: u64) {
        self.pending_guest_run_receipt_ns =
            self.pending_guest_run_receipt_ns.saturating_add(elapsed_ns);
    }

    /// Build an engine around an already-constructed VM + vCPU (the backend's
    /// bring-up produces these). `layout` is the GPA layout the bring-up used.
    pub fn from_parts(vm: V, vcpu: V::Vcpu, layout: BringupLayout) -> Self {
        // A freshly brought-up (or execve'd, or fork-child) engine starts with no
        // PROT_NONE ranges. Siblings instead SHARE the spawning thread's set via
        // `from_parts_with_protections` (see `materialize_sibling`).
        Self::from_parts_with_protections(
            vm,
            vcpu,
            layout,
            std::sync::Arc::new(carrick_guest_mem::protections::MemoryProtections::default()),
        )
    }

    /// Like [`from_parts`](Self::from_parts) but adopts an existing PROT_NONE set
    /// — used to make a `clone(CLONE_THREAD)` sibling SHARE its parent's gate.
    pub fn from_parts_with_protections(
        vm: V,
        vcpu: V::Vcpu,
        layout: BringupLayout,
        protections: std::sync::Arc<carrick_guest_mem::protections::MemoryProtections>,
    ) -> Self {
        // Calibrate the x86 vDSO clock page once, here in the shared construction
        // path, so EVERY backend gets the userspace clock fast path with no
        // per-backend bring-up code. Best-effort: a no-op until the vvar page is
        // mapped (so unit-test backends and pre-memory construction are safe).
        let _ = crate::vdso::populate_vdso_vvar(&vm, &vcpu);
        Self {
            vm,
            vcpu,
            layout,
            pending_resume_pc: None,
            last_orig_rax: 0,
            last_syscall_canonical: None,
            sysret_resume: None,
            is_forked_child: false,
            mm_generation: 1,
            asid_generation: 1,
            pending_guest_run_receipt_ns: 0,
            protections,
        }
    }

    fn sysret_pc(&self) -> u64 {
        self.layout.trampoline_base + X86_TRAMPOLINE_SYSRET_OFFSET
    }

    fn is_syscall_trampoline_pc(&self, pc: u64) -> bool {
        pc == self.layout.trampoline_base || pc == self.sysret_pc()
    }

    /// Whether `pc` lies inside carrick's supervisor-only kernel window (LSTAR
    /// trampoline, GDT, PML4 tables, fault IDT/stubs/TSS/stacks/records). A
    /// signal context must NEVER capture such a PC: the pages are supervisor-only,
    /// so a `rt_sigreturn` resuming there at ring 3 takes an instruction-fetch
    /// #PF (SEGV_ACCERR).
    fn is_kernel_window_pc(&self, pc: u64) -> bool {
        fn contains(pc: u64, start: u64, len: u64) -> bool {
            pc >= start && pc < start.saturating_add(len)
        }

        let fault_start = crate::fault::fault_idt_base(self.layout);
        let fault_end =
            crate::fault::fault_record_base(self.layout) + crate::fault::X86_FAULT_SLOTS * 4096;
        contains(pc, self.layout.trampoline_base, 0x1000)
            || contains(pc, self.layout.gdt_base, 0x1000)
            || contains(pc, self.layout.pml4_base, X86_PML4_CAPACITY)
            || (pc >= fault_start && pc < fault_end)
    }

    fn sysret_resume_at(&self, live_rip: u64) -> Option<SysretResume> {
        self.is_syscall_trampoline_pc(live_rip)
            .then_some(self.sysret_resume)
            .flatten()
    }

    fn interrupted_rflags(&self) -> Result<u64, TrapError> {
        let live_rip = self.vcpu.get_gpr(X86Reg::Rip)?;
        if let Some(resume) = self.sysret_resume_at(live_rip) {
            return Ok(resume.user_rflags);
        }
        self.vcpu.get_gpr(X86Reg::Rflags)
    }

    /// The GPA a syscall buffer at guest VA `address` resolves to. Identity
    /// (`address`) for every ordinary pointer — NO page-table walk on the hot
    /// path. Only a `repoint_private` overlay over a shared-aperture VA
    /// ([`carrick_mem::memory::needs_stage1_translation`]) walks the live page
    /// tables to find the per-process overlay GPA whose backing the guest's OWN
    /// accesses hit (the identity GPA still resolves to the STALE shared
    /// aperture). High VAs (the alias arena) are EXCLUDED by
    /// `needs_stage1_translation`: their window is keyed at the VA, so identity
    /// is correct there. A shared-aperture walk miss is an unmapped guest buffer,
    /// never permission to fall back to the stale identity backing. Mirrors the
    /// aarch64 engine's `syscall_buffer_ipa`.
    fn syscall_buffer_gpa(&self, address: GuestVa, len: usize) -> Option<Gpa> {
        let raw = address.raw();
        if !carrick_mem::memory::needs_stage1_translation(raw, len as u64) {
            return Some(Gpa::new(raw));
        }
        self.vm.translate_va(raw).map(Gpa::new)
    }

    /// Return one 4 KiB-bounded VA→GPA segment. A private overlay can repoint a
    /// prefix/middle/suffix independently, so translating only the first VA and
    /// adding the total offset is never valid across a page boundary.
    fn syscall_buffer_chunk(
        &self,
        address: u64,
        offset: usize,
        total_len: usize,
    ) -> Result<(u64, Gpa, usize), MemoryError> {
        let offset_u64 = u64::try_from(offset).map_err(|_| MemoryError::OutOfBounds {
            address,
            length: total_len,
        })?;
        let va = address
            .checked_add(offset_u64)
            .ok_or(MemoryError::OutOfBounds {
                address,
                length: total_len,
            })?;
        let page_left = (0x1000 - (va & 0xfff)) as usize;
        let len = (total_len - offset).min(page_left);
        let gpa =
            self.syscall_buffer_gpa(GuestVa::new(va), len)
                .ok_or(MemoryError::OutOfBounds {
                    address,
                    length: total_len,
                })?;
        Ok((va, gpa, len))
    }

    fn flush_current_tlb(&mut self) -> Result<(), MemoryError> {
        let cr3 = self
            .vcpu
            .get_gpr(X86Reg::Cr3)
            .map_err(|e| MemoryError::HostMap(format!("x86: read CR3 for TLB flush: {e}")))?;
        self.vcpu
            .set_gpr(X86Reg::Cr3, cr3)
            .map_err(|e| MemoryError::HostMap(format!("x86: reload CR3 for TLB flush: {e}")))
    }

    /// Immutable access to the underlying VM (sibling-spec construction, fork).
    pub fn vm(&self) -> &V {
        &self.vm
    }

    /// Mutable access to the underlying vCPU (rarely needed; the traits cover the
    /// hot paths).
    pub fn vcpu_mut(&mut self) -> &mut V::Vcpu {
        &mut self.vcpu
    }
}

// ─── SegmentBaseRegs (arch_prctl FS/GS base) ─────────────────────────────────

impl<V: X86Vmm> SegmentBaseRegs for X86EngineCore<V> {
    type Error = TrapError;

    fn seg_set_fs_base(&mut self, addr: u64) -> Result<(), TrapError> {
        self.vcpu.set_fs_base(addr)
    }
    fn seg_get_fs_base(&self) -> Result<u64, TrapError> {
        self.vcpu.get_fs_base()
    }
    fn seg_set_gs_base(&mut self, addr: u64) -> Result<(), TrapError> {
        self.vcpu.set_gs_base(addr)
    }
    fn seg_get_gs_base(&self) -> Result<u64, TrapError> {
        self.vcpu.get_gs_base()
    }
}

impl<V: X86Vmm> carrick_guest_arch::CurrentMmMemory for X86EngineCore<V> {
    fn write_bytes(
        &mut self,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), carrick_guest_arch::UserMemoryFault> {
        carrick_guest_mem::GuestMemory::write_bytes(self, address, bytes)
            .map_err(|_| carrick_guest_arch::UserMemoryFault)
    }
}

// ─── GuestMemory ─────────────────────────────────────────────────────────────

/// Largest `n` in `1..=max` such that `[addr, addr+n)` lies within a single host
/// window (so one `host_ptr` copy is valid); `0` if even the first byte is
/// unmapped. Probes with `host_ptr` and binary-searches the run.
///
/// A syscall buffer can straddle two ADJACENT but NON-contiguous guest windows:
/// the Go amd64 runtime commits its `0xc0..` heap arena in separate `mmap`
/// pieces, each backed by an independent host alias window, so a bulk syscall
/// copy (e.g. a 40 MiB `getrandom`) crossing a window boundary cannot be served
/// by one `host_ptr`. Callers copy window-by-window using this run length.
fn host_run_len<V: X86Vmm>(vm: &V, va: GuestVa, gpa: Gpa, max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    if vm.syscall_buffer_host_ptr(va, gpa, max).is_some() {
        return max; // fast path: whole span in one window
    }
    if vm.syscall_buffer_host_ptr(va, gpa, 1).is_none() {
        return 0; // first byte unmapped
    }
    let (mut lo, mut hi) = (1usize, max); // lo maps, hi does not
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if vm.syscall_buffer_host_ptr(va, gpa, mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

impl<V: X86Vmm> GuestMemory for X86EngineCore<V> {
    fn atomic_load_user_u32(&self, address: u64) -> Result<u32, MemoryError> {
        if !address.is_multiple_of(4)
            || address < LINUX_NULL_GUARD_END
            || self.protections.range_no_access(address, 4)
        {
            return Err(MemoryError::OutOfBounds { address, length: 4 });
        }
        let (va, gpa, len) = self.syscall_buffer_chunk(address, 0, 4)?;
        if len != 4 {
            return Err(MemoryError::OutOfBounds { address, length: 4 });
        }
        let pointer = self
            .vm
            .syscall_buffer_host_ptr(GuestVa::new(va), gpa, 4)
            .ok_or(MemoryError::OutOfBounds { address, length: 4 })?;
        // SAFETY: the VMM retained one aligned live word for this engine call.
        let word = unsafe { &*(pointer.cast::<std::sync::atomic::AtomicU32>()) };
        Ok(word.load(std::sync::atomic::Ordering::Acquire))
    }

    fn atomic_compare_exchange_user_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<u32, MemoryError> {
        if !address.is_multiple_of(4)
            || address < LINUX_NULL_GUARD_END
            || self.protections.range_write_denied(address, 4)
        {
            return Err(MemoryError::OutOfBounds { address, length: 4 });
        }
        let (va, gpa, len) = self.syscall_buffer_chunk(address, 0, 4)?;
        if len != 4 {
            return Err(MemoryError::OutOfBounds { address, length: 4 });
        }
        let pointer = self
            .vm
            .syscall_buffer_host_ptr_mut(GuestVa::new(va), gpa, 4)
            .ok_or(MemoryError::OutOfBounds { address, length: 4 })?;
        // SAFETY: the VMM retained one aligned writable word for this engine call.
        let word = unsafe { &*(pointer.cast::<std::sync::atomic::AtomicU32>()) };
        Ok(
            match word.compare_exchange(
                expected,
                desired,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(value) | Err(value) => value,
            },
        )
    }

    /// The engine-owned PROT_NONE set, shared by every x86 backend (KVM, bhyve,
    /// NVMM) — the default `read_bytes`/`write_bytes` run it before the raw copy
    /// below, so bhyve/NVMM get the EFAULT gate with zero backend code.
    fn protections(&self) -> Option<carrick_guest_mem::LegacyProtectionRead<'_>> {
        Some(carrick_guest_mem::LegacyProtectionRead::borrowed(
            &self.protections,
        ))
    }

    /// Record/clear a guest PROT_NONE range (guest `mprotect(PROT_NONE)`/`munmap`).
    /// Closes the x86 `set_no_access` no-op gap: without this the engine's
    /// `protections()` set stays empty and the gate never fires.
    fn set_no_access(&mut self, address: u64, len: usize, no_access: bool) {
        self.protections.set_no_access(address, len, no_access);
    }

    fn set_no_write(&mut self, address: u64, len: usize, no_write: bool) {
        self.protections.set_no_write(address, len, no_write);
    }

    fn set_unmapped(&mut self, address: u64, len: usize, unmapped: bool) {
        self.protections.set_unmapped(address, len, unmapped);
    }

    fn set_mapping_protection(
        &mut self,
        address: u64,
        len: usize,
        no_access: bool,
        no_write: bool,
    ) {
        self.protections
            .set_mapping_protection(address, len, no_access, no_write);
    }

    fn set_mapping_sharing(&mut self, address: u64, len: usize, sharing: MappingSharing) {
        // Prepare backend identity first. Publishing `Shared` in the protection
        // registry is the point at which sibling dispatch can request a
        // cross-process futex key, so it must never lead the backing metadata.
        self.vm
            .publish_mapping_sharing(GuestVa::new(address), len, sharing);
        self.protections.set_mapping_sharing(address, len, sharing);
    }

    fn set_mapping_protection_and_sharing(
        &mut self,
        address: u64,
        len: usize,
        no_access: bool,
        no_write: bool,
        sharing: MappingSharing,
    ) {
        self.vm
            .publish_mapping_sharing(GuestVa::new(address), len, sharing);
        self.protections
            .set_mapping_protection_and_sharing(address, len, no_access, no_write, sharing);
    }

    /// Resolve a guest futex VA to the host address of its `MAP_SHARED` backing
    /// (the boot aperture OR a runtime file-backed alias), so a cross-process
    /// futex routes through the bare-`SYS_futex` shared path instead of the
    /// per-process parking lot. Translate the VA to the GPA the guest's own
    /// access hits (identity for ordinary pointers, the stage-1 mapping for an
    /// aliased VA at/above the 40-bit IPA cap), then ask the VMM whether that GPA
    /// lies in a fork-coherent shared window. `None` (private/anon word) keeps the
    /// futex in-process. Without this override the engine inherited the default
    /// `None`, so EVERY x86 cross-process futex fell to the per-process parking
    /// lot — a forked child's `FUTEX_WAKE` never reached a parent parked in
    /// `FUTEX_WAIT` on the same `/dev/shm` page (`ltpcheckpoint` reverse direction).
    fn shared_futex_location(&self, guest_addr: u64) -> Option<SharedFutexLocation> {
        // FUTEX_PRIVATE_FLAG is only an optimization hint: an unflagged futex in
        // a MAP_PRIVATE VMA must still use the process/mm key. The process-wide
        // mapping registry is authoritative across fixed overlays and unmap/reuse;
        // physical aperture membership alone is not sharing provenance.
        if !self
            .protections
            .range_mutable_shared_backing(guest_addr, std::mem::size_of::<u32>())
        {
            return None;
        }
        // A futex word is a 4-byte u32. (The `GuestMemory` trait method itself
        // stays raw — stage-9 scope — but the VA→GPA→host chain below is typed.)
        let (_va, gpa, chunk_len) = self.syscall_buffer_chunk(guest_addr, 0, 4).ok()?;
        if chunk_len != 4 {
            return None;
        }
        self.vm.shared_futex_location(gpa, 4)
    }

    /// x86-specific WRITE gate (the analog of HVF's `validate_guest_write_range`):
    /// a syscall write faults if the buffer is PROT_NONE (any access) OR read-only
    /// (`no_write`). Reads from a read-only mapping are fine (handled by the shared
    /// default `read_bytes`, which gates only PROT_NONE). Carrick-internal writes
    /// (`write_bytes_unchecked` -> `write_bytes_raw`) bypass both. `no_write` is
    /// x86-only, so this lives here, not in the shared default.
    fn write_bytes(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        if !bytes.is_empty() && self.protections.range_write_denied(address, bytes.len()) {
            trace_x86_efault("write-denied", address, bytes.len());
            return Err(MemoryError::OutOfBounds {
                address,
                length: bytes.len(),
            });
        }
        self.write_bytes_raw(address, bytes)
    }

    fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        // A guest pointer in the NULL guard region [0, 0x10000) is unmapped on
        // Linux; the aarch64 path faults it (safe_access_translated). The x86
        // host_ptr path has no VA guard — the low identity window backs GPA 0 —
        // so without this a syscall copy of a NULL/low pointer would silently
        // read zeros instead of EFAULT (memfdcreate/iovecedge). Zero-length is
        // exempt (read(fd, NULL, 0) == 0).
        if length > 0 && address < LINUX_NULL_GUARD_END {
            trace_x86_efault("read", address, length);
            return Err(MemoryError::OutOfBounds { address, length });
        }
        // Resolve each page independently: private overlay fragments can make
        // adjacent guest pages physically unrelated.
        let mut out = vec![0u8; length];
        let mut off = 0usize;
        while off < length {
            let (va, gpa, page_len) = self.syscall_buffer_chunk(address, off, length)?;
            let addr = gpa.raw();
            let run = host_run_len(&self.vm, GuestVa::new(va), gpa, page_len);
            if run == 0 {
                // A reserved-but-uncommitted page (a lazily-zeroed anonymous
                // mmap/brk page the guest never touched — e.g. a calloc/
                // alloc_zeroed buffer): the kernel reads it as zeros, so skip it
                // (`out` is already zero-filled) instead of faulting. Only a VA
                // that is NOT a reservation is a genuine EFAULT.
                if self.vm.is_guest_reserved(va) {
                    off += page_len;
                    continue;
                }
                trace_x86_efault("read", addr, length - off);
                return Err(MemoryError::OutOfBounds { address, length });
            }
            let host = self
                .vm
                .syscall_buffer_host_ptr(GuestVa::new(va), gpa, run)
                .ok_or(MemoryError::OutOfBounds { address, length })?;
            // SAFETY: `host_run_len`/`host_ptr` proved [host, host+run) is within
            // a live window; the destination slice is disjoint.
            unsafe { std::ptr::copy_nonoverlapping(host, out.as_mut_ptr().add(off), run) };
            off += run;
        }
        Ok(out)
    }

    fn zero_anonymous_reuse(
        &mut self,
        address: u64,
        len: usize,
        sharing: MappingSharing,
    ) -> Result<(), MemoryError> {
        if sharing != MappingSharing::Shared
            || !carrick_mem::memory::needs_stage1_translation(address, len as u64)
        {
            return self.zero_backing(address, len);
        }
        // A released PrivateReservation still has a non-present leaf whose GPA
        // records private overlay storage. Shared reuse is scrubbed BEFORE that
        // leaf is restored, so following live translation here would zero the
        // retired overlay and later expose stale shared bytes. Address the
        // retained shared window directly; bhyve resolves this VA to its compact
        // GPA and KVM resolves the identity GPA.
        const ZEROES: [u8; 4096] = [0; 4096];
        let mut offset = 0usize;
        while offset < len {
            let chunk_len = (len - offset).min(ZEROES.len());
            let chunk_va = address
                .checked_add(offset as u64)
                .ok_or(MemoryError::OutOfBounds {
                    address,
                    length: len,
                })?;
            let host =
                self.vm
                    .host_ptr_mut(chunk_va, chunk_len)
                    .ok_or(MemoryError::OutOfBounds {
                        address,
                        length: len,
                    })?;
            // SAFETY: the backend proved a complete retained shared-window chunk.
            unsafe { std::ptr::copy_nonoverlapping(ZEROES.as_ptr(), host, chunk_len) };
            offset += chunk_len;
        }
        Ok(())
    }

    fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        let length = bytes.len();
        // NULL-guard, mirroring read_bytes (and the aarch64 path): a write
        // through a NULL/low guest pointer must EFAULT, not silently hit the
        // GPA-0-backed low window.
        if length > 0 && address < LINUX_NULL_GUARD_END {
            trace_x86_efault("write", address, length);
            return Err(MemoryError::OutOfBounds { address, length });
        }
        // Resolve each page independently (see `read_bytes_raw`).
        let mut off = 0usize;
        while off < length {
            let (va, gpa, page_len) = self.syscall_buffer_chunk(address, off, length)?;
            let addr = gpa.raw();
            // Let a lazy/sparse backend materialize the range before we probe
            // run lengths. The typed VA+GPA seam keeps compact-GPA backends from
            // feeding a translated physical address back through their VA window
            // resolver.
            let _ = self
                .vm
                .syscall_buffer_host_ptr_mut(GuestVa::new(va), gpa, page_len);
            let run = host_run_len(&self.vm, GuestVa::new(va), gpa, page_len);
            if run == 0 {
                trace_x86_efault("write", addr, length - off);
                return Err(MemoryError::OutOfBounds { address, length });
            }
            let host = self
                .vm
                .syscall_buffer_host_ptr_mut(GuestVa::new(va), gpa, run)
                .ok_or(MemoryError::OutOfBounds { address, length })?;
            // SAFETY: `host_run_len`/`host_ptr_mut` proved [host, host+run) is
            // within a live window; the source slice is disjoint.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr().add(off), host, run) };
            off += run;
        }
        Ok(())
    }

    fn protect_range(&mut self, address: u64, len: usize, prot: u64) -> Result<(), MemoryError> {
        // Guest mmap/mprotect must fail before a VMM touches backing or PML4.
        // The shared dispatcher also serves AArch64's wider address layout.
        if carrick_mem::pml4::X86UserRange::checked(GuestVa::new(address), len as u64).is_err() {
            return Err(MemoryError::OutOfBounds {
                address,
                length: len,
            });
        }
        // A non-PROT_NONE MAP_FIXED|MAP_PRIVATE|MAP_ANON landing OUTSIDE the eager
        // mmap arena / image regions (a guest placing a mapping at a high identity
        // VA) needs a host backing slot before the guest can touch it. The aarch64
        // backend has a broad 0..1 TiB identity stage-1 + backing, so such a VA is
        // already live; the x86 PML4 only maps the arena/aperture/stack windows.
        // Back it on demand: allocate a fresh identity-GPA slot + install the leaf,
        // so the guest's own access hits real backing instead of a SIGSEGV. The
        // slot can be absent two ways, BOTH caught by `host_ptr(address,1).is_none()`:
        //   (1) no page-table leaf at all (`vm.protect_range` errors — a VA the PML4
        //       never mapped); or
        //   (2) a leaf exists but points at a GPA with no memory slot.
        // An in-arena / aperture VA always resolves (its MAP_NORESERVE slot exists
        // even before the pages are resident), so this only fires for a genuinely
        // unbacked MAP_FIXED. PROT_NONE (prot==0) needs no backing — an unmapped VA
        // must keep faulting, exactly as Linux wants.
        let protect_err = self.vm.protect_range(address, len, prot).err();
        // A demand-paged backend (bhyve) chooses NOT to eagerly back the anon mmap
        // arena: its `protect_range` records a RESERVATION for any unbacked VA and
        // returns Ok, then `demand_commit` backs one page per #PF on first touch.
        // For such a VA `host_ptr(address,1)` is legitimately `None` even though the
        // mapping is fully serviced — so `back_fixed_anon` (whose default errors)
        // must NOT fire, or every arena mmap on bhyve fails with ENOMEM. Only a
        // genuinely-unbacked, NON-reserved MAP_FIXED needs the eager fallback slot.
        // `is_guest_reserved` is `false` by default (KVM/NVMM never reserve — they
        // host-map the arena lazily and `host_ptr` resolves it), so this is a no-op
        // for the eager backends.
        if prot != 0
            && self.vm.host_ptr(address, 1).is_none()
            && !self.vm.is_guest_reserved(address)
        {
            let writable = prot & carrick_abi::LINUX_PROT_WRITE != 0;
            self.vm.back_fixed_anon(address, len, writable)?;
        } else if let Some(e) = protect_err {
            return Err(e);
        }
        // Logical VMA permissions are published atomically by the dispatcher.
        // This hook only edits page tables: internal first-touch setup also uses
        // `prot=0` and must not overwrite the requested RW/RO metadata.
        self.flush_current_tlb()
    }

    fn repoint_private(
        &mut self,
        va: u64,
        overlay_gpa: u64,
        len: usize,
        content: &[u8],
    ) -> Result<(), RepointPrivateError> {
        // Seed the overlay backing + repoint the leaf on the backend (it seeds
        // `host_ptr(overlay_gpa)` FIRST, while `va` still maps to the stale shared
        // aperture, then edits the live PML4 leaf), then flush the current vCPU's
        // TLB so an already-touched overlay VA picks up the new mapping. Mirrors
        // the aarch64 engine's `repoint_private` (pt edit + EL1-maintenance TLBI).
        self.vm.repoint_private(va, overlay_gpa, len, content)?;
        self.flush_current_tlb().map_err(|error| {
            RepointPrivateError::indeterminate(MemoryError::HostMap(format!(
                "x86 TLB flush after private repoint failed: {error}"
            )))
        })?;
        self.vm
            .publish_mapping_sharing(GuestVa::new(va), len, MappingSharing::Private);
        self.protections
            .set_mapping_sharing(va, len, MappingSharing::Private);
        Ok(())
    }

    fn restore_shared_identity(&mut self, va: u64, len: usize) -> Result<(), MemoryError> {
        let result = self.vm.restore_shared_identity(va, len).and_then(|()| {
            self.flush_current_tlb().map_err(|error| {
                RepointPrivateError::indeterminate(MemoryError::HostMap(format!(
                    "x86 TLB flush after shared identity restore failed: {error}"
                )))
            })
        });
        result.map_err(|error| match error {
            RepointPrivateError::Clean(error) | RepointPrivateError::Indeterminate(error) => error,
        })
    }

    fn unmap_range(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        self.vm.unmap_range(address, len)?;
        self.flush_current_tlb()?;
        self.protections.set_unmapped(address, len, true);
        Ok(())
    }

    fn unmap_alias_range(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        self.vm.unmap_alias_range(address, len)?;
        self.flush_current_tlb()?;
        self.protections.set_unmapped(address, len, true);
        Ok(())
    }
}

impl<V: X86Vmm> CurrentMmMemory for X86EngineCore<V> {}

// ─── RegAccess ───────────────────────────────────────────────────────────────
//
// The Reg→X86Reg walk + FP/SIMD access served from the backend's fxsave area
// (`get_fp`/`set_fp`). KVM/NVMM have a native getter (`get_fp() == Some`); a
// no-FP-getter backend (bhyve) drives the ring-3 stub, after which `get_fp`
// returns the captured area, so this path is uniform.

fn reg_to_x86(r: Reg) -> Option<X86Reg> {
    Some(match r {
        Reg::Rax => X86Reg::Rax,
        Reg::Rbx => X86Reg::Rbx,
        Reg::Rcx => X86Reg::Rcx,
        Reg::Rdx => X86Reg::Rdx,
        Reg::Rsi => X86Reg::Rsi,
        Reg::Rdi => X86Reg::Rdi,
        Reg::Rbp => X86Reg::Rbp,
        Reg::Rsp => X86Reg::Rsp,
        Reg::R8 => X86Reg::R8,
        Reg::R9 => X86Reg::R9,
        Reg::R10 => X86Reg::R10,
        Reg::R11 => X86Reg::R11,
        Reg::R12 => X86Reg::R12,
        Reg::R13 => X86Reg::R13,
        Reg::R14 => X86Reg::R14,
        Reg::R15 => X86Reg::R15,
        Reg::Rip => X86Reg::Rip,
        Reg::Rflags => X86Reg::Rflags,
        _ => return None,
    })
}

impl<V: X86Vmm> carrick_hal::RegAccess for X86EngineCore<V> {
    fn get_reg(&self, r: Reg) -> Result<u64, OsError> {
        let xr = reg_to_x86(r).ok_or_else(|| OsError::from_raw(libc::EINVAL))?;
        self.vcpu
            .get_gpr(xr)
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    fn set_reg(&mut self, r: Reg, v: u64) -> Result<(), OsError> {
        let xr = reg_to_x86(r).ok_or_else(|| OsError::from_raw(libc::EINVAL))?;
        self.vcpu
            .set_gpr(xr, v)
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    fn get_sys_reg(&self, r: SysReg) -> Result<u64, OsError> {
        match r {
            SysReg::FsBase => self
                .vcpu
                .get_fs_base()
                .map_err(|_| OsError::from_raw(libc::EIO)),
            SysReg::GsBase => self
                .vcpu
                .get_gs_base()
                .map_err(|_| OsError::from_raw(libc::EIO)),
            _ => Err(OsError::from_raw(libc::EINVAL)),
        }
    }

    fn set_sys_reg(&mut self, r: SysReg, v: u64) -> Result<(), OsError> {
        match r {
            SysReg::FsBase => self
                .vcpu
                .set_fs_base(v)
                .map_err(|_| OsError::from_raw(libc::EIO)),
            SysReg::GsBase => self
                .vcpu
                .set_gs_base(v)
                .map_err(|_| OsError::from_raw(libc::EIO)),
            _ => Err(OsError::from_raw(libc::EINVAL)),
        }
    }

    fn get_vreg(&self, n: u32) -> Result<u128, OsError> {
        if n >= 16 {
            return Err(OsError::from_raw(libc::EINVAL));
        }
        let fx = self
            .vcpu
            .get_fp()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let off = FXSAVE_XMM0_OFF + (n as usize) * 16;
        let mut b = [0u8; 16];
        b.copy_from_slice(&fx[off..off + 16]);
        Ok(u128::from_le_bytes(b))
    }

    fn set_vreg(&mut self, n: u32, v: u128) -> Result<(), OsError> {
        if n >= 16 {
            return Err(OsError::from_raw(libc::EINVAL));
        }
        let mut fx = self
            .vcpu
            .get_fp()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let off = FXSAVE_XMM0_OFF + (n as usize) * 16;
        fx[off..off + 16].copy_from_slice(&v.to_le_bytes());
        self.vcpu
            .set_fp(&fx)
            .map(|_| ())
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    fn get_ymm_hi(&self, n: u32) -> Result<u128, OsError> {
        if n >= 16 {
            return Err(OsError::from_raw(libc::EINVAL));
        }
        // YMM upper halves live in the XSAVE AVX component (offset 576), NOT the
        // FXSAVE area get_vreg reads. A backend whose get_xsave is the FXSAVE-pad
        // default returns 0 here (no AVX) — correct, that guest never set YMM.
        let xs = self
            .vcpu
            .get_xsave()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let off = crate::vmm::XSAVE_AVX_OFFSET + (n as usize) * 16;
        let mut b = [0u8; 16];
        b.copy_from_slice(&xs[off..off + 16]);
        Ok(u128::from_le_bytes(b))
    }

    fn set_ymm_hi(&mut self, n: u32, v: u128) -> Result<(), OsError> {
        if n >= 16 {
            return Err(OsError::from_raw(libc::EINVAL));
        }
        let mut xs = self
            .vcpu
            .get_xsave()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let off = crate::vmm::XSAVE_AVX_OFFSET + (n as usize) * 16;
        xs[off..off + 16].copy_from_slice(&v.to_le_bytes());
        // Advertise AVX in xstate_bv (bit 2) so the setter restores the YMM_Hi
        // component rather than treating it as "in init state" (zeroed).
        xs[512] |= 0x04;
        self.vcpu
            .set_xsave(&xs)
            .map(|_| ())
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    fn x86_xstate_capabilities(&self) -> Result<X86XstateCapabilities, OsError> {
        Ok(X86XstateCapabilities::legacy_avx())
    }

    fn save_x86_signal_xstate(&mut self) -> Result<X86SignalXstate, OsError> {
        let xs = self
            .vcpu
            .get_xsave()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let mut bytes = xs.to_vec();
        // A standard signal frame owns the Linux software descriptor at
        // 464..512 and requires an uncompacted, zero-reserved XSAVE header.
        bytes[464..512].fill(0);
        bytes[520..576].fill(0);
        bytes[28..32].copy_from_slice(&0x0000_ffbfu32.to_le_bytes());
        Ok(X86SignalXstate {
            bytes,
            xfeatures: 0x7,
            virtual_pkru: 0,
            virtual_x87_fcs: carrick_abi::LINUX_X8664_USER_CS,
            virtual_x87_fds: carrick_abi::LINUX_X8664_USER_DS,
        })
    }

    fn restore_x86_signal_xstate(&mut self, state: &X86SignalXstate) -> Result<(), OsError> {
        if state.bytes.len() != crate::vmm::XSAVE_LEN
            || state.xfeatures != 0x7
            || state.virtual_pkru != 0
            || state.virtual_x87_fcs != carrick_abi::LINUX_X8664_USER_CS
            || state.virtual_x87_fds != carrick_abi::LINUX_X8664_USER_DS
        {
            return Err(OsError::from_raw(libc::EINVAL));
        }
        let mut xstate_bv_bytes = [0u8; 8];
        xstate_bv_bytes.copy_from_slice(&state.bytes[512..520]);
        if u64::from_le_bytes(xstate_bv_bytes) & !0x7 != 0
            || state.bytes[520..576].iter().any(|byte| *byte != 0)
        {
            return Err(OsError::from_raw(libc::EINVAL));
        }
        let mut xs = [0u8; crate::vmm::XSAVE_LEN];
        xs[..464].copy_from_slice(&state.bytes[..464]);
        xs[512..520].copy_from_slice(&state.bytes[512..520]);
        xs[576..].copy_from_slice(&state.bytes[576..]);
        self.vcpu
            .set_xsave(&xs)
            .map(|_| ())
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    /// Batched signal-frame FP save: ONE `KVM_GET_XSAVE` yields MXCSR + XMM0–15
    /// (legacy FXSAVE region) AND the AVX `YMM_Hi` (extended region) — replacing
    /// the per-register default's ~33 ioctls per signal delivery (the
    /// `test_stress_delivery_simultaneous` throughput cliff).
    fn save_fpsimd_frame(&mut self) -> Result<(u32, [u32; 64], [u8; 256]), OsError> {
        let xs = self
            .vcpu
            .get_xsave()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let mxcsr = u32::from_le_bytes(
            xs[FXSAVE_MXCSR_OFF..FXSAVE_MXCSR_OFF + 4]
                .try_into()
                .unwrap_or([0u8; 4]),
        );
        let mut xmm = [0u32; 64];
        for (i, word) in xmm.iter_mut().enumerate() {
            let o = FXSAVE_XMM0_OFF + i * 4;
            *word = u32::from_le_bytes(xs[o..o + 4].try_into().unwrap_or([0u8; 4]));
        }
        let mut ymm_hi = [0u8; 256];
        let avx = crate::vmm::XSAVE_AVX_OFFSET;
        ymm_hi.copy_from_slice(&xs[avx..avx + 256]);
        Ok((mxcsr, xmm, ymm_hi))
    }

    /// Batched signal-frame FP restore: ONE `KVM_GET_XSAVE` + ONE `KVM_SET_XSAVE`
    /// for MXCSR + all 16 XMM + all 16 YMM_Hi — replacing the per-register
    /// default's ~80 ioctls per signal return.
    fn restore_fpsimd_frame(
        &mut self,
        mxcsr: u32,
        xmm: &[u32; 64],
        ymm_hi: &[u8; 256],
    ) -> Result<(), OsError> {
        let mut xs = self
            .vcpu
            .get_xsave()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        xs[FXSAVE_MXCSR_OFF..FXSAVE_MXCSR_OFF + 4].copy_from_slice(&mxcsr.to_le_bytes());
        for (i, word) in xmm.iter().enumerate() {
            let o = FXSAVE_XMM0_OFF + i * 4;
            xs[o..o + 4].copy_from_slice(&word.to_le_bytes());
        }
        let avx = crate::vmm::XSAVE_AVX_OFFSET;
        xs[avx..avx + 256].copy_from_slice(ymm_hi);
        // Advertise SSE (bit 1, for MXCSR+XMM) and AVX (bit 2, for YMM_Hi) so the
        // setter restores those components instead of treating them as init zeros.
        xs[512] |= 0x06;
        self.vcpu
            .set_xsave(&xs)
            .map(|_| ())
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    fn get_fpcr(&self) -> Result<u64, OsError> {
        // x86 has no FPCR; MXCSR is the nearest control word.
        let fx = self
            .vcpu
            .get_fp()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        let mut b = [0u8; 4];
        b.copy_from_slice(&fx[FXSAVE_MXCSR_OFF..FXSAVE_MXCSR_OFF + 4]);
        Ok(u64::from(u32::from_le_bytes(b)))
    }

    fn set_fpcr(&mut self, v: u64) -> Result<(), OsError> {
        let mut fx = self
            .vcpu
            .get_fp()
            .map_err(|_| OsError::from_raw(libc::EIO))?
            .ok_or_else(|| OsError::from_raw(libc::EIO))?;
        fx[FXSAVE_MXCSR_OFF..FXSAVE_MXCSR_OFF + 4].copy_from_slice(&(v as u32).to_le_bytes());
        self.vcpu
            .set_fp(&fx)
            .map(|_| ())
            .map_err(|_| OsError::from_raw(libc::EIO))
    }

    fn get_fpsr(&self) -> Result<u64, OsError> {
        // No distinct x86 status word in this model (unused on the x86 sigframe path).
        Ok(0)
    }

    fn set_fpsr(&mut self, _v: u64) -> Result<(), OsError> {
        Ok(())
    }
}

// ─── SyscallTrap ─────────────────────────────────────────────────────────────

impl<V: X86Vmm> SyscallTrap for X86EngineCore<V> {
    fn next_syscall(&mut self) -> Result<Option<RawSyscall>, TrapError> {
        loop {
            // Account the guest's CPU time (wall time inside the backend's guest
            // run) into this thread's guest_cpu slot so getrusage(RUSAGE_SELF) /
            // times / `/proc` see it — the bhyve/NVMM backends' `run()` does not
            // add to the host thread's rusage. Mirrors the KVM (KvmTrapEngine) and
            // HVF trap loops, but lives HERE so every backend on this shared engine
            // gets it for free.
            let run = carrick_host::guest_cpu::timed_run(|| self.vcpu.run());
            self.record_guest_run_receipt_ns(run.elapsed_ns);
            match run.value? {
                X86Exit::Syscall { frame, resume_pc } => {
                    self.sysret_resume = None;
                    record_x86_syscall_stat(frame.rax);
                    // The engine — not the backend — owns the pending state.
                    self.pending_resume_pc = Some(resume_pc);
                    self.last_orig_rax = frame.rax;

                    match X8664GuestArch::normalize_syscall(&frame) {
                        SyscallNorm::ArchPrctl { code, addr } => {
                            let ret = service_arch_prctl(self, code, addr)?;
                            self.complete_syscall(ret)?;
                            continue;
                        }
                        SyscallNorm::Plain(raw) => {
                            // Track the CANONICAL number for SA_RESTART (see
                            // `last_syscall_canonical` / `last_syscall_nr`).
                            self.last_syscall_canonical = Some(raw.number.raw());
                            return Ok(Some(raw));
                        }
                    }
                }
                X86Exit::Halt => {
                    self.sysret_resume = None;
                    return Ok(None);
                }
                // A cross-thread kick forced the vCPU out of the guest with no
                // syscall pending. Return `Ok(None)` so the run loop's kick path
                // delivers any pending async signal at the interrupted PC, then
                // re-enters (vcpu_loop.rs `Ok(None)` arm). Returning here (rather
                // than `continue`) is REQUIRED for async host→guest signal
                // delivery to a vCPU spinning in a syscall-free loop — a spurious
                // (un-requested) kick is harmless: the loop finds no pending
                // signal and resumes. (The backend already distinguishes a
                // requested kick from a spurious VT-x re-entry before surfacing
                // `Kicked`.)
                //
                // EXCEPT when the kick lands while the vCPU is INSIDE carrick's
                // supervisor-only kernel window — mid syscall-trampoline (the
                // SYSCALL retired but the OUT doorbell has not trapped yet, or
                // the completed syscall's SYSRETQ has not retired) or mid
                // fault-stub. Reporting that as a deliverable kick makes the run
                // loop capture the window PC into the sigframe; `rt_sigreturn`
                // then resumes ring 3 on a supervisor page → instruction-fetch
                // #PF, SEGV_ACCERR at 0x10000002 (the go-preempt SIGURG crash in
                // go-debug_gosym / go-net_http on the KVM lane) — or, with a
                // stale `sysret_resume`, silently LOSES the in-flight syscall.
                // This is the x86 mirror of the aarch64 engine's EL1-vector kick
                // guard (`Aarch64Exit::Kicked` + `is_carrick_el1_vector_va`).
                X86Exit::Kicked => {
                    let live_rip = self.vcpu.get_gpr(X86Reg::Rip)?;
                    if live_rip == self.sysret_pc() {
                        if self.sysret_resume.is_none() {
                            // Parked at the trampoline SYSRETQ with no stashed
                            // user context. The SYSRET semantics are fully
                            // determined by the register file — RIP ← RCX,
                            // RFLAGS ← R11 (bit 1 forced) — so synthesize the
                            // stash; `current_pc()`/`interrupted_rflags()` then
                            // report USER state and the delivered sigframe
                            // resumes at the user PC. (One batched read, as in
                            // `complete_sysret`.)
                            let mut vals = [0u64; 2];
                            self.vcpu.get_gprs(&[X86Reg::Rcx, X86Reg::R11], &mut vals)?;
                            self.sysret_resume = Some(SysretResume {
                                user_pc: vals[0],
                                user_rflags: vals[1] | 0x2, // RFLAGS bit 1 is reserved-1
                            });
                        }
                        return Ok(None);
                    }
                    if self.is_kernel_window_pc(live_rip) {
                        // Mid-trampoline at the OUT doorbell (a guest SYSCALL is
                        // in flight — any parked `sysret_resume` describes the
                        // PREVIOUS syscall, so drop it) or mid fault-stub.
                        // Swallow the kick and re-enter: the in-flight doorbell
                        // traps within a couple of instructions and the pending
                        // signal is delivered cleanly at the syscall/fault
                        // boundary instead.
                        self.sysret_resume = None;
                        continue;
                    }
                    return Ok(None);
                }
                X86Exit::FpDoorbell => {
                    self.sysret_resume = None;
                    // The FP doorbell is only meaningful while `run_fp_stub` is
                    // driving the stub (it consumes the exit itself); reaching it
                    // here is a spurious re-entry — re-run the guest.
                    continue;
                }
                X86Exit::Memory { gpa } => {
                    self.sysret_resume = None;
                    if self.vm.handle_memory_exit(gpa)? {
                        continue;
                    }
                    return Err(TrapError::Hypervisor(format!(
                        "x86 backend did not handle memory exit for gpa=0x{gpa:x}"
                    )));
                }
                X86Exit::Fault {
                    kind,
                    fault_addr,
                    error_code,
                } => {
                    self.sysret_resume = None;
                    // Demand-paging: a NOT-PRESENT (#PF MAPERR) fault at a VA the
                    // backend lazily reserved (e.g. Go's PROT_NONE page-summary
                    // arena, which bhyve does not back eagerly) is committed on
                    // first touch — the backend allocates a page + maps the leaf,
                    // we flush the TLB, and `continue` re-runs the faulting
                    // instruction (the #PF did NOT advance RIP). Eager backends
                    // (KVM/NVMM/HVF) keep the `Ok(false)` default → genuine fault.
                    if kind == X86FaultKind::PageFault
                        && error_code & X86_PFEC_PRESENT == 0
                        && self
                            .vm
                            .demand_commit(fault_addr)
                            .map_err(|e| TrapError::Hypervisor(format!("demand_commit: {e:?}")))?
                    {
                        self.flush_current_tlb().map_err(|e| {
                            TrapError::Hypervisor(format!("demand-page TLB flush: {e:?}"))
                        })?;
                        continue;
                    }
                    // Deliver as an ISA-neutral guest fault. For #PF, PFEC.P
                    // selects MAPERR vs ACCERR exactly like Linux; other x86
                    // vectors use the backend-resolved Linux si_addr.
                    let (signum, si_code) =
                        x86_fault_signal(kind, error_code).ok_or_else(|| {
                            TrapError::Hypervisor(format!("unsupported x86 fault kind {kind:?}"))
                        })?;
                    return Err(TrapError::GuestFault {
                        signum,
                        si_code,
                        fault_addr,
                    });
                }
            }
        }
    }

    fn current_pc(&self) -> Result<u64, TrapError> {
        let live_rip = self.vcpu.get_gpr(X86Reg::Rip)?;
        Ok(self
            .sysret_resume_at(live_rip)
            .map_or(live_rip, |resume| resume.user_pc))
    }

    /// The CANONICAL number of the most recent trapped syscall, tracked in
    /// `next_syscall`. Without this override X86EngineCore inherited the `None`
    /// default, so the run loop's `last_syscall_nr().is_some_and(is_restartable…)`
    /// gate was always false and SA_RESTART never fired on the x86 lane.
    fn last_syscall_nr(&self) -> Option<u64> {
        self.last_syscall_canonical
    }

    fn process_exit_cleanup(&mut self) -> Result<(), TrapError> {
        // Delegate to the backend (§2.5c): a HOOK, not Drop — the forked child
        // `_exit`s skipping Drops. Default is a no-op (KVM/NVMM RAM is released by
        // the OS on `_exit`); bhyve overrides it to tear down its `/dev/vmm` node
        // (and skip a vfork-shared/borrowed VM).
        print_x86_syscall_stats_once("process-exit");
        self.vm.process_exit_cleanup()
    }

    fn complete_syscall(&mut self, return_value: i64) -> Result<(), TrapError> {
        // A `wait4`/`waitid` that reaped a child is a process-exit happens-before
        // barrier: the child's stores to a shared `MAP_SHARED` mapping are now
        // final. Backends that can't share guest physical RAM across the fork
        // (bhyve) use the backing file as the cross-process medium and must
        // re-read it into the parent's sysmem here so the parent SEES those
        // stores. No-op on KVM/HVF (their alias IS a fork-coherent host
        // `MAP_SHARED` of the file). Canonical wait4=260, waitid=95.
        if matches!(self.last_syscall_canonical, Some(260) | Some(95)) && return_value >= 0 {
            self.vm.refresh_shared_after_wait()?;
        }
        // Write RAX = return value and resume inside the stashed syscall
        // trampoline. KVM reports the native current RIP (observed as the OUT
        // address); bhyve reports `rip + inst_length` (the SYSRETQ). Either way
        // the engine owns the user PC/RFLAGS to expose if a kick lands before
        // SYSRET gets back to ring 3.
        self.sysret_resume = None;
        if let Some(pc) = self.pending_resume_pc.take() {
            if self.is_syscall_trampoline_pc(pc) {
                let (user_pc, user_rflags) =
                    self.vcpu.complete_sysret(self.layout, return_value, pc)?;
                self.sysret_resume = Some(SysretResume {
                    user_pc,
                    user_rflags,
                });
            } else {
                self.vcpu.set_gpr(X86Reg::Rax, return_value as u64)?;
                self.vcpu.set_gpr(X86Reg::Rip, pc)?;
            }
        } else {
            self.vcpu.set_gpr(X86Reg::Rax, return_value as u64)?;
        }
        Ok(())
    }

    fn is_forked_child(&self) -> bool {
        self.is_forked_child
    }

    fn execve_into(&mut self, new_image: &AddressSpace) -> Result<(), TrapError> {
        // Delegate the image replacement to the backend (it rebuilds a fresh VM
        // from `new_image` and re-points the live vCPU). The default
        // `X86Vmm::execve_rebuild` is NYI (KVM/NVMM Phase-2 hello do not execve);
        // bhyve overrides it. Clear the pending-syscall state — the fresh image
        // resumes at its own entry, not the old doorbell resume.
        self.vm.execve_rebuild(&mut self.vcpu, new_image)?;
        // The fresh image has its own RAM; re-calibrate the vDSO clock page
        // (shared, so no backend re-implements it).
        let _ = crate::vdso::populate_vdso_vvar(&self.vm, &self.vcpu);
        self.pending_resume_pc = None;
        self.last_syscall_canonical = None;
        self.sysret_resume = None;
        // execve replaces the whole address space — the old image's PROT_NONE
        // ranges are gone, so the gate must start fresh (else a new mapping at an
        // old PROT_NONE VA would wrongly EFAULT).
        self.protections =
            std::sync::Arc::new(carrick_guest_mem::protections::MemoryProtections::default());
        Ok(())
    }

    fn map_host_alias(
        &mut self,
        va: GuestVa,
        ipa: Gpa,
        len: u64,
        payload: &[u8],
        backing: HostAliasBacking,
    ) -> Result<carrick_hal::HostAliasLeafAccess, TrapError> {
        carrick_mem::pml4::X86UserRange::checked(va, len).map_err(|error| {
            TrapError::Hypervisor(format!(
                "carrick-x86: alias outside lower-half user range: {error:?}"
            ))
        })?;
        // Mapping provenance is published by the runtime only after this
        // backend install and every requested leaf protection succeed. Do not
        // infer it from `backing` here: the dispatch outcome is the
        // authoritative source of protection + sharing.
        self.vm.map_host_alias(va, ipa, len, payload, backing)
    }

    fn inject_signal(&mut self, signal: carrick_hal::SignalInjection) -> Result<(), TrapError> {
        let carrick_hal::SignalInjection {
            signum,
            handler,
            sa_restorer,
            pending_syscall_retval,
            interrupted_pc,
            altstack,
            saved_sigmask,
            fault_siginfo,
            queued_siginfo,
            restart_syscall,
        } = signal;
        // The interrupted RFLAGS, saved into the frame's eflags and restored
        // verbatim by rt_sigreturn (x86 has no privilege-latched SPSR analogue).
        let pstate_source = self
            .interrupted_rflags()
            .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
        let params = carrick_hal::sigframe::InjectParams {
            signum,
            handler,
            sa_restorer,
            pending_syscall_retval,
            interrupted_pc,
            altstack,
            saved_sigmask,
            fault_siginfo,
            queued_siginfo,
            restart_syscall,
            pstate_source,
            // x86 reinterpretation: `orig_x0` carries the original RAX (the
            // syscall NUMBER) so SA_RESTART can restore it.
            orig_x0: self.last_orig_rax,
            // x86 has no ESR; the faulting address rides in sigcontext.cr2/si_addr.
            fault_esr: 0,
            fpsimd_enabled: true,
            // x86-64 MANDATES sa_restorer (no kernel vDSO sigreturn trampoline).
            sigreturn_trampoline_base: 0,
        };
        <Self as ThreadedEngine>::Arch::build_sigframe(self, params)?;
        self.sysret_resume = None;
        // Re-enter ring-3 for the handler: a SYNCHRONOUS-fault signal arrives with
        // the live CS possibly latched to ring-0 (the fault came through the guest
        // IDT gate, or the Rust handler's own syscalls left the trampoline's kernel
        // CS live). The backend hook restores DPL-3 CS/SS/DS/ES — a no-op-eliding
        // `set_segment` (bhyve) overrides it to write the descriptors directly, so
        // the handler does not run supervisor.
        self.vcpu.restore_user_segments()?;
        Ok(())
    }

    fn restore_from_sigframe(&mut self) -> Result<u64, TrapError> {
        let restored = <Self as ThreadedEngine>::Arch::restore_sigframe(self, true)?;
        self.sysret_resume = None;
        // `rt_sigreturn` resumes the INTERRUPTED user instruction; the handler that
        // is returning ran its own syscalls, which (on bhyve) leave the live CS at
        // the ring-0 syscall-trampoline selector. Restore ring-3 segments so the
        // resumed instruction runs at DPL 3 — otherwise re-running a still-faulting
        // instruction (a Rust handler returning to a genuine SIGSEGV site) faults
        // with saved CS=ring-0 and trips the ring-0 fault guard → fatal engine error
        // instead of the SIGSEGV the default disposition would deliver.
        self.vcpu.restore_user_segments()?;
        Ok(restored.sigmask)
    }
}

// ─── ThreadedEngine ──────────────────────────────────────────────────────────

/// The `Send` payload `build_sibling_spec` hands to a freshly spawned host thread,
/// which `materialize_sibling` turns into a sibling engine. Backend-parameterized:
/// the backend supplies how to build a sibling VM/vCPU from this.
pub struct X86SiblingSpec<V: X86Vmm> {
    pub builder: V::SiblingBuilder,
    pub snapshot: X86VcpuSnapshot,
    pub layout: BringupLayout,
    /// The spawning thread's PROT_NONE set — the sibling SHARES it (same VM /
    /// address space), so an `mprotect` by any thread is seen by all.
    pub protections: std::sync::Arc<carrick_guest_mem::protections::MemoryProtections>,
}

// SAFETY: the snapshot is POD and the layout is `Copy`; the builder is the
// backend's own `Send` payload (bounded `Send` on the trait); the protections
// `Arc<MemoryProtections>` is `Send + Sync`.
unsafe impl<V: X86Vmm> Send for X86SiblingSpec<V> where V::SiblingBuilder: Send {}

const X86_RESUME_PENDING_PC: u64 = 1 << 0;
const X86_RESUME_LAST_SYSCALL: u64 = 1 << 1;
const X86_RESUME_SYSRET: u64 = 1 << 2;
const X86_RESUME_FORKED_CHILD: u64 = 1 << 3;
const X86_RESUME_VALID_FLAGS: u64 =
    X86_RESUME_PENDING_PC | X86_RESUME_LAST_SYSCALL | X86_RESUME_SYSRET | X86_RESUME_FORKED_CHILD;

fn write_resume_u64(payload: &mut [u8; X86_TASK_RESUME_PAYLOAD_LEN], offset: usize, value: u64) {
    payload[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn read_resume_u64(payload: &[u8; X86_TASK_RESUME_PAYLOAD_LEN], offset: usize) -> u64 {
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&payload[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn encode_x86_resume_metadata<V: X86Vmm>(
    engine: &X86EngineCore<V>,
) -> [u8; X86_TASK_RESUME_PAYLOAD_LEN] {
    let mut payload = [0_u8; X86_TASK_RESUME_PAYLOAD_LEN];
    let mut flags = 0_u64;
    if engine.pending_resume_pc.is_some() {
        flags |= X86_RESUME_PENDING_PC;
    }
    if engine.last_syscall_canonical.is_some() {
        flags |= X86_RESUME_LAST_SYSCALL;
    }
    if engine.sysret_resume.is_some() {
        flags |= X86_RESUME_SYSRET;
    }
    if engine.is_forked_child {
        flags |= X86_RESUME_FORKED_CHILD;
    }
    write_resume_u64(&mut payload, 0, flags);
    write_resume_u64(&mut payload, 8, engine.pending_resume_pc.unwrap_or(0));
    write_resume_u64(&mut payload, 16, engine.last_orig_rax);
    write_resume_u64(&mut payload, 24, engine.last_syscall_canonical.unwrap_or(0));
    write_resume_u64(
        &mut payload,
        32,
        engine.sysret_resume.map_or(0, |resume| resume.user_pc),
    );
    write_resume_u64(
        &mut payload,
        40,
        engine.sysret_resume.map_or(0, |resume| resume.user_rflags),
    );
    write_resume_u64(&mut payload, 56, X86_TASK_RESUME_MAGIC);
    payload
}

/// The engine-resume fields carried in a V1 task-resume payload.
///
/// These were a five-field positional tuple whose members were read back as
/// `metadata.0 .. metadata.4`. Every one of them is a distinct domain — a
/// resume PC, a raw syscall number, a canonical syscall number, a sysret frame
/// and a fork-child flag — so naming them is the same discipline the typed
/// interfaces audit applies elsewhere.
struct X86ResumeMetadata {
    pending_resume_pc: Option<u64>,
    last_orig_rax: u64,
    last_syscall_canonical: Option<u64>,
    sysret_resume: Option<SysretResume>,
    is_forked_child: bool,
}

fn decode_x86_resume_metadata(
    payload: &[u8; X86_TASK_RESUME_PAYLOAD_LEN],
) -> Result<X86ResumeMetadata, TrapError> {
    let flags = read_resume_u64(payload, 0);
    if flags & !X86_RESUME_VALID_FLAGS != 0 || read_resume_u64(payload, 56) != X86_TASK_RESUME_MAGIC
    {
        return Err(TrapError::Hypervisor(
            "x86 V1 resume payload is corrupt or uses an unsupported flag".to_owned(),
        ));
    }
    let pending_resume_pc =
        (flags & X86_RESUME_PENDING_PC != 0).then(|| read_resume_u64(payload, 8));
    let last_orig_rax = read_resume_u64(payload, 16);
    let last_syscall = (flags & X86_RESUME_LAST_SYSCALL != 0).then(|| read_resume_u64(payload, 24));
    let sysret_resume = (flags & X86_RESUME_SYSRET != 0).then(|| SysretResume {
        user_pc: read_resume_u64(payload, 32),
        user_rflags: read_resume_u64(payload, 40),
    });
    Ok(X86ResumeMetadata {
        pending_resume_pc,
        last_orig_rax,
        last_syscall_canonical: last_syscall,
        sysret_resume,
        is_forked_child: flags & X86_RESUME_FORKED_CHILD != 0,
    })
}

fn x86_task_state_from_snapshot<V: X86Vmm>(
    engine: &X86EngineCore<V>,
    snapshot: &X86VcpuSnapshot,
) -> Result<X86TaskCpuStateV1, TrapError> {
    if engine.mm_generation == 0 || engine.asid_generation == 0 {
        return Err(TrapError::Hypervisor(
            "x86 snapshot has no exact MM/ASID generation binding".to_owned(),
        ));
    }
    let mm = std::num::NonZeroU64::new(engine.mm_generation)
        .ok_or_else(|| TrapError::Hypervisor("x86 snapshot has no exact MM generation".into()))?;
    let context = std::num::NonZeroU64::new(engine.asid_generation).ok_or_else(|| {
        TrapError::Hypervisor("x86 snapshot has no exact context generation".into())
    })?;
    crate::arch_context::task_state_from_snapshot(
        snapshot,
        carrick_hal::guest_arch_binding::core_arch::MmGeneration::new(mm),
        carrick_hal::guest_arch_binding::core_arch::ContextGeneration::new(context),
        encode_x86_resume_metadata(engine),
    )
}

/// x86-64 mechanics for the ISA-neutral core read policy
/// ([`carrick_hal::core_read`]): the engine's per-page VA -> GPA selection
/// (identity window or live page-table walk) and the VMM's host window.
impl<V: X86Vmm> carrick_hal::core_read::CoreMemorySource for X86EngineCore<V> {
    fn core_memory_mm(&self) -> Option<u64> {
        (self.mm_generation != 0).then_some(self.mm_generation)
    }

    fn core_stage1_output(
        &self,
        va: GuestVa,
    ) -> Result<carrick_guest_arch::LeafRead<Option<Gpa>>, MemoryError> {
        // Read the live guest terminal leaf through `StableLeaf::read` before
        // any identity-window or cached-translation fast path (#3369): a CPL0
        // relink stages a non-present leaf in the live guest tables, including
        // inside windows where `needs_stage1_translation` is false.
        let live_output = match self.vm.stable_leaf(va.raw()) {
            Some(carrick_guest_arch::LeafRead::InFlight) => {
                return Ok(carrick_guest_arch::LeafRead::InFlight);
            }
            Some(carrick_guest_arch::LeafRead::Settled(leaf)) => leaf.present_output(va),
            None => None,
        };
        Ok(carrick_guest_arch::LeafRead::Settled(
            live_output.or_else(|| self.syscall_buffer_gpa(va, 1)),
        ))
    }

    fn read_core_backing(
        &self,
        _excluded: &carrick_sched_core::ExcludedEditor<'_>,
        va: GuestVa,
        output: Gpa,
        length: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        let host = self.vm.syscall_buffer_host_ptr(va, output, length).ok_or(
            MemoryError::OutOfBounds {
                address: va.raw(),
                length,
            },
        )?;
        let mut bytes = vec![0; length];
        // SAFETY: the VMM resolved the complete fragment to one live host
        // window; the caller's exclusion keeps the MM's translations still and
        // the destination is disjoint storage.
        unsafe { std::ptr::copy_nonoverlapping(host, bytes.as_mut_ptr(), length) };
        Ok(bytes)
    }

    fn core_untouched_zero(&self, page: GuestVa) -> bool {
        // A reserved, never-committed page reads as the kernel's lazy zero
        // fill, exactly as the ordinary raw read treats it.
        self.vm.is_guest_reserved(page.raw())
    }
}

impl<V: X86Vmm> ThreadedEngine for X86EngineCore<V> {
    type Arch = X8664GuestArch;
    type KickHandle = V::KickHandle;
    type SiblingSpec = X86SiblingSpec<V>;
    type ProcessSpec = ();

    fn audit_executor_boundary(&mut self) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "x86 threaded backend does not expose executor boundary audit authority".to_owned(),
        ))
    }

    fn bind_task_snapshot_identity(&mut self, mm_generation: u64, asid_generation: u64) {
        self.mm_generation = mm_generation;
        self.asid_generation = asid_generation;
    }

    fn take_guest_run_receipt_ns(&mut self) -> u64 {
        std::mem::take(&mut self.pending_guest_run_receipt_ns)
    }

    fn snapshot_guest_state_for_publication(&mut self) -> Result<GuestCpuState, TrapError> {
        let snapshot = self
            .vm
            .save_guest_state(&self.vcpu)
            .map_err(|error| TrapError::Hypervisor(format!("snapshot x86 exec state: {error}")))?;
        GuestCpuState::from_x86_64_v1(x86_task_state_from_snapshot(self, &snapshot)?)
    }

    fn discard_terminal_syscall_continuation(&mut self) -> Result<(), TrapError> {
        self.pending_resume_pc = None;
        self.last_syscall_canonical = None;
        self.sysret_resume = None;
        Ok(())
    }

    fn diagnostic_wait_registers(&self) -> Option<carrick_hal::GuestWaitRegisters> {
        Some(carrick_hal::GuestWaitRegisters {
            pc: self.current_pc().ok()?,
            sp: self.vcpu.get_gpr(X86Reg::Rsp).ok()?,
            lr: 0,
        })
    }

    fn kick_handle(&self) -> Self::KickHandle {
        self.vm.kick_handle()
    }

    fn wait_for_vcpu_slot() {
        V::wait_for_vcpu_slot();
    }

    fn vcpu_budget() -> usize {
        V::vcpu_budget()
    }

    fn reclaims(&self) -> bool {
        self.vm.reclaims()
    }

    fn save_guest_state(&mut self) -> Result<GuestCpuState, TrapError> {
        let snapshot = self
            .vm
            .save_guest_state(&self.vcpu)
            .map_err(|error| TrapError::Hypervisor(format!("save x86 guest state: {error}")))?;
        GuestCpuState::from_x86_64_v1(x86_task_state_from_snapshot(self, &snapshot)?)
    }

    fn rebind_to_slot(
        &mut self,
        slot: carrick_hal::SlotId,
        state: &GuestCpuState,
    ) -> Result<(), TrapError> {
        let GuestCpuState::X86_64V1(state) = state else {
            return Err(TrapError::Hypervisor(format!(
                "x86 restore rejected {:?} snapshot version {}",
                state.guest_abi(),
                state.version()
            )));
        };
        if state.mm_generation() != self.mm_generation
            || state.asid_generation() != self.asid_generation
        {
            return Err(TrapError::Hypervisor(format!(
                "x86 restore generation mismatch: snapshot mm/asid={}/{} destination={}/{}",
                state.mm_generation(),
                state.asid_generation(),
                self.mm_generation,
                self.asid_generation
            )));
        }
        let metadata = decode_x86_resume_metadata(state.resume_payload())?;
        let snapshot = crate::arch_context::snapshot_from_task(state);
        self.vm
            .rebind_to_slot(&mut self.vcpu, slot, self.layout, &snapshot)?;
        self.pending_resume_pc = metadata.pending_resume_pc;
        self.last_orig_rax = metadata.last_orig_rax;
        self.last_syscall_canonical = metadata.last_syscall_canonical;
        self.sysret_resume = metadata.sysret_resume;
        self.is_forked_child = metadata.is_forked_child;
        Ok(())
    }

    fn needs_shared_file_alias_sync(&self) -> bool {
        self.vm.needs_shared_file_alias_sync()
    }

    fn sync_shared_file_aliases(&mut self) -> Result<(), TrapError> {
        self.vm.sync_shared_file_aliases()
    }

    fn build_sibling_spec(&self, entry: GuestEntryRegs) -> Result<Self::SiblingSpec, TrapError> {
        let parent = bringup_fns::snapshot(&self.vcpu)?;
        let snapshot = bringup_fns::seed_entry(&parent, entry);
        let builder = self.vm.build_sibling_builder()?;
        Ok(X86SiblingSpec {
            builder,
            snapshot,
            layout: self.layout,
            protections: std::sync::Arc::clone(&self.protections),
        })
    }

    fn materialize_sibling(spec: Self::SiblingSpec) -> Result<Self, TrapError> {
        let (vm, mut vcpu) = V::materialize_sibling(spec.builder)?;
        vm.restore_vcpu(&mut vcpu, spec.layout, &spec.snapshot)?;
        // SHARE the spawning thread's PROT_NONE set (same address space).
        Ok(Self::from_parts_with_protections(
            vm,
            vcpu,
            spec.layout,
            spec.protections,
        ))
    }

    fn program_counter(&self) -> Result<u64, TrapError> {
        self.current_pc()
    }

    fn set_guest_sp_el0(&self, sp: u64) -> Result<(), TrapError> {
        self.vm.set_guest_sp(&self.vcpu, sp)
    }

    fn set_guest_thread_id(&self, _tid: u64) -> Result<(), TrapError> {
        // No in-guest gettid fast path on the x86 backends (no syscall shim);
        // the dispatcher services gettid. Mirrors the aarch64 no-shim path.
        Ok(())
    }

    fn fresh_fork_kicker(&self) -> std::sync::Arc<dyn carrick_hal::VcpuRegistry> {
        self.vm.fresh_fork_kicker()
    }
}

/// `X86EngineCore` is `Send` when the backend pair is: the VM/vCPU hold the host
/// VMM fds (Send) and raw window pointers valid in every thread.
//
// SAFETY: `V`/`V::Vcpu` carry only host VMM fds + raw window pointers that are
// valid in every thread of the process (threads share the address space). The
// engine is moved to its owning sibling/vCPU thread before use.
unsafe impl<V: X86Vmm> Send for X86EngineCore<V> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use carrick_hal::GuestVmBackend;
    use carrick_hal::threaded::{GenericVcpuRegistry, VcpuKick, VcpuRegistry};

    use crate::vmm::{ForkRamStrategy, MsrInstall, WindowPlan, X86Seg};

    #[derive(Clone)]
    struct TestKick;

    impl VcpuKick for TestKick {
        fn kick(&self) {}
    }

    #[test]
    fn native_fault_entry_has_no_venue_without_register_changes() {
        let vcpu = TestVcpu {
            gprs: [0x1234; 16],
            rip: 0x40_1000,
            rsp: 0x70_0000,
            rflags: 0x202,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, test_layout());
        let before = (
            engine.vcpu.gprs,
            engine.vcpu.rip,
            engine.vcpu.rsp,
            engine.vcpu.rflags,
        );
        assert_eq!(
            engine.enter_native_fault_signal().unwrap(),
            carrick_hal::NativeFaultSignalEntry::NoVenue
        );
        assert_eq!(
            (
                engine.vcpu.gprs,
                engine.vcpu.rip,
                engine.vcpu.rsp,
                engine.vcpu.rflags
            ),
            before
        );
    }

    #[derive(Default)]
    struct TestVmm;

    #[derive(Default)]
    struct TestVcpu {
        gprs: [u64; 16],
        rcx: u64,
        r11: u64,
        rip: u64,
        rsp: u64,
        rflags: u64,
        cr0: u64,
        cr3: u64,
        cr4: u64,
        efer: u64,
        fs_base: u64,
        gs_base: u64,
        xsave: Option<[u8; crate::vmm::XSAVE_LEN]>,
        prepared_sysret: bool,
        get_gprs_calls: std::cell::Cell<u32>,
        set_gprs_calls: u32,
        fail_cr3_write: bool,
        /// Scripted `run()` exits, consumed front-to-back; empty ⇒ `Halt`.
        exits: std::collections::VecDeque<X86Exit>,
    }

    impl GuestVmBackend for TestVmm {
        fn write_gpa(&self, _gpa: u64, _bytes: &[u8]) -> Result<(), TrapError> {
            Ok(())
        }

        fn host_ptr(&self, _gpa: u64, _len: usize) -> Option<*mut u8> {
            None
        }

        fn fork_ram_strategy(&self) -> ForkRamStrategy {
            ForkRamStrategy::Cow
        }
    }

    impl X86Vmm for TestVmm {
        type KickHandle = TestKick;
        type SiblingBuilder = ();
        type Vcpu = TestVcpu;

        fn setup_memory(&mut self, _plan: &WindowPlan) -> Result<(), TrapError> {
            Ok(())
        }

        fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
            Ok(TestVcpu::default())
        }

        fn kick_handle(&self) -> Self::KickHandle {
            TestKick
        }

        fn build_sibling_builder(&self) -> Result<Self::SiblingBuilder, TrapError> {
            Ok(())
        }

        fn materialize_sibling(
            _builder: Self::SiblingBuilder,
        ) -> Result<(Self, Self::Vcpu), TrapError> {
            Ok((Self, TestVcpu::default()))
        }

        fn set_guest_sp(&self, _vcpu: &Self::Vcpu, _sp: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
            Arc::new(GenericVcpuRegistry::default())
        }

        fn repoint_private(
            &mut self,
            _va: u64,
            _overlay_gpa: u64,
            _len: usize,
            _content: &[u8],
        ) -> Result<(), RepointPrivateError> {
            Ok(())
        }
    }

    struct FragmentVmm {
        pages: std::collections::BTreeMap<u64, Box<[u8; 0x1000]>>,
        translations: std::collections::BTreeMap<u64, u64>,
    }

    impl FragmentVmm {
        fn new(shared_base: u64, overlay_gpa: u64) -> Self {
            let mut pages = std::collections::BTreeMap::new();
            pages.insert(shared_base, Box::new([0x11; 0x1000]));
            pages.insert(overlay_gpa, Box::new([0x22; 0x1000]));
            pages.insert(shared_base + 0x2000, Box::new([0x33; 0x1000]));
            let translations = [
                (shared_base, shared_base),
                (shared_base + 0x1000, overlay_gpa),
                (shared_base + 0x2000, shared_base + 0x2000),
            ]
            .into_iter()
            .collect();
            Self {
                pages,
                translations,
            }
        }

        fn page(&self, gpa: u64) -> &[u8; 0x1000] {
            self.pages.get(&gpa).expect("test page")
        }
    }

    impl GuestVmBackend for FragmentVmm {
        fn write_gpa(&self, _gpa: u64, _bytes: &[u8]) -> Result<(), TrapError> {
            Ok(())
        }

        fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
            let base = gpa & !0xfff;
            let offset = usize::try_from(gpa - base).ok()?;
            (offset.checked_add(len)? <= 0x1000).then(|| {
                let page = self.pages.get(&base)?;
                Some(unsafe { page.as_ptr().add(offset) as *mut u8 })
            })?
        }

        fn fork_ram_strategy(&self) -> ForkRamStrategy {
            ForkRamStrategy::Cow
        }
    }

    impl X86Vmm for FragmentVmm {
        type KickHandle = TestKick;
        type SiblingBuilder = ();
        type Vcpu = TestVcpu;

        fn setup_memory(&mut self, _plan: &WindowPlan) -> Result<(), TrapError> {
            Ok(())
        }

        fn translate_va(&self, va: u64) -> Option<u64> {
            let page = va & !0xfff;
            self.translations
                .get(&page)
                .and_then(|gpa| gpa.checked_add(va - page))
        }

        fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
            Ok(TestVcpu::default())
        }

        fn kick_handle(&self) -> Self::KickHandle {
            TestKick
        }

        fn build_sibling_builder(&self) -> Result<Self::SiblingBuilder, TrapError> {
            Ok(())
        }

        fn materialize_sibling(
            _builder: Self::SiblingBuilder,
        ) -> Result<(Self, Self::Vcpu), TrapError> {
            Err(TrapError::Hypervisor("unused fragment sibling".into()))
        }

        fn set_guest_sp(&self, _vcpu: &Self::Vcpu, _sp: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
            Arc::new(GenericVcpuRegistry::default())
        }

        fn shared_futex_location(&self, gpa: Gpa, len: usize) -> Option<SharedFutexLocation> {
            let word = self.host_ptr(gpa.raw(), len)?;
            Some(SharedFutexLocation::Direct {
                word: carrick_guest_mem::HostVa::new(word as usize),
                waiter_key: word as usize,
            })
        }
    }

    impl X86Vcpu for TestVcpu {
        fn get_gpr(&self, reg: X86Reg) -> Result<u64, TrapError> {
            Ok(match reg {
                X86Reg::Rax => self.gprs[0],
                X86Reg::Rbx => self.gprs[1],
                X86Reg::Rcx => self.rcx,
                X86Reg::Rdx => self.gprs[3],
                X86Reg::Rsi => self.gprs[4],
                X86Reg::Rdi => self.gprs[5],
                X86Reg::Rbp => self.gprs[6],
                X86Reg::Rsp => self.rsp,
                X86Reg::R8 => self.gprs[8],
                X86Reg::R9 => self.gprs[9],
                X86Reg::R10 => self.gprs[10],
                X86Reg::R11 => self.r11,
                X86Reg::R12 => self.gprs[12],
                X86Reg::R13 => self.gprs[13],
                X86Reg::R14 => self.gprs[14],
                X86Reg::R15 => self.gprs[15],
                X86Reg::Rip => self.rip,
                X86Reg::Rflags => self.rflags,
                X86Reg::Cr0 => self.cr0,
                X86Reg::Cr3 => self.cr3,
                X86Reg::Cr4 => self.cr4,
                X86Reg::Efer => self.efer,
                _ => 0,
            })
        }

        fn set_gpr(&mut self, reg: X86Reg, v: u64) -> Result<(), TrapError> {
            if reg == X86Reg::Cr3 && self.fail_cr3_write {
                return Err(TrapError::Hypervisor(
                    "injected post-publication CR3 write failure".into(),
                ));
            }
            match reg {
                X86Reg::Rax => self.gprs[0] = v,
                X86Reg::Rbx => self.gprs[1] = v,
                X86Reg::Rcx => {
                    self.gprs[2] = v;
                    self.rcx = v;
                }
                X86Reg::Rdx => self.gprs[3] = v,
                X86Reg::Rsi => self.gprs[4] = v,
                X86Reg::Rdi => self.gprs[5] = v,
                X86Reg::Rbp => self.gprs[6] = v,
                X86Reg::Rsp => {
                    self.gprs[7] = v;
                    self.rsp = v;
                }
                X86Reg::R8 => self.gprs[8] = v,
                X86Reg::R9 => self.gprs[9] = v,
                X86Reg::R10 => self.gprs[10] = v,
                X86Reg::R11 => {
                    self.gprs[11] = v;
                    self.r11 = v;
                }
                X86Reg::R12 => self.gprs[12] = v,
                X86Reg::R13 => self.gprs[13] = v,
                X86Reg::R14 => self.gprs[14] = v,
                X86Reg::R15 => self.gprs[15] = v,
                X86Reg::Rip => self.rip = v,
                X86Reg::Rflags => self.rflags = v,
                X86Reg::Cr0 => self.cr0 = v,
                X86Reg::Cr3 => self.cr3 = v,
                X86Reg::Cr4 => self.cr4 = v,
                X86Reg::Efer => self.efer = v,
                _ => {}
            }
            Ok(())
        }

        fn get_gprs(&self, regs: &[X86Reg], out: &mut [u64]) -> Result<(), TrapError> {
            self.get_gprs_calls.set(self.get_gprs_calls.get() + 1);
            for (slot, reg) in out.iter_mut().zip(regs) {
                *slot = self.get_gpr(*reg)?;
            }
            Ok(())
        }

        fn set_gprs(&mut self, writes: &[(X86Reg, u64)]) -> Result<(), TrapError> {
            self.set_gprs_calls += 1;
            for (reg, v) in writes {
                self.set_gpr(*reg, *v)?;
            }
            Ok(())
        }

        fn prepare_sysret_resume(&mut self, _layout: BringupLayout) -> Result<(), TrapError> {
            self.prepared_sysret = true;
            Ok(())
        }

        fn set_segment(
            &mut self,
            _seg: X86Seg,
            _descriptor: crate::SegmentDescriptor,
        ) -> Result<(), TrapError> {
            Ok(())
        }

        fn get_fs_base(&self) -> Result<u64, TrapError> {
            Ok(self.fs_base)
        }

        fn set_fs_base(&mut self, v: u64) -> Result<(), TrapError> {
            self.fs_base = v;
            Ok(())
        }

        fn get_gs_base(&self) -> Result<u64, TrapError> {
            Ok(self.gs_base)
        }

        fn set_gs_base(&mut self, v: u64) -> Result<(), TrapError> {
            self.gs_base = v;
            Ok(())
        }

        fn set_syscall_msrs(
            &mut self,
            _lstar: u64,
            _star: u64,
            _sfmask: u64,
        ) -> Result<MsrInstall, TrapError> {
            Ok(MsrInstall::Direct)
        }

        fn get_fp(&self) -> Result<Option<[u8; 512]>, TrapError> {
            Ok(Some([0; 512]))
        }

        fn set_fp(&mut self, _fx: &[u8; 512]) -> Result<bool, TrapError> {
            Ok(true)
        }

        fn get_xsave(&self) -> Result<Option<[u8; crate::vmm::XSAVE_LEN]>, TrapError> {
            Ok(self.xsave)
        }

        fn set_xsave(&mut self, xs: &[u8; crate::vmm::XSAVE_LEN]) -> Result<bool, TrapError> {
            self.xsave = Some(*xs);
            Ok(true)
        }

        fn run(&mut self) -> Result<X86Exit, TrapError> {
            Ok(self.exits.pop_front().unwrap_or(X86Exit::Halt))
        }

        fn enable_halt_exit(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
    }

    fn test_layout() -> BringupLayout {
        BringupLayout {
            trampoline_base: 0x1000_0000,
            gdt_base: 0x1000_1000,
            pml4_base: 0x1000_2000,
        }
    }

    #[test]
    fn concurrent_guest_run_receipts_do_not_alias_past_512_host_threads() {
        const THREADS: usize = 520;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|index| {
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let mut engine =
                        X86EngineCore::from_parts(TestVmm, TestVcpu::default(), test_layout());
                    barrier.wait();
                    let expected = index as u64 + 1;
                    engine.record_guest_run_receipt_ns(expected);
                    let receipt = engine.take_guest_run_receipt_ns();
                    assert_eq!(engine.take_guest_run_receipt_ns(), 0);
                    (receipt, expected)
                })
            })
            .collect();
        let receipts: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("receipt worker"))
            .collect();
        assert_eq!(receipts.len(), THREADS);
        assert!(
            receipts
                .iter()
                .all(|(receipt, expected)| receipt == expected)
        );
    }

    #[test]
    fn x86_page_fault_present_bit_selects_accerr() {
        assert_eq!(
            x86_fault_signal(X86FaultKind::PageFault, 0),
            Some((libc::SIGSEGV, 1)),
            "non-present #PF is SEGV_MAPERR"
        );
        assert_eq!(
            x86_fault_signal(X86FaultKind::PageFault, X86_PFEC_PRESENT),
            Some((libc::SIGSEGV, 2)),
            "present-page protection #PF is SEGV_ACCERR"
        );
    }

    #[test]
    fn x86_non_page_fault_vectors_match_linux_oracle() {
        assert_eq!(
            x86_fault_signal(X86FaultKind::InvalidOpcode, 0),
            Some((libc::SIGILL, 2)),
            "UD2 is SIGILL/ILL_ILLOPN on Docker linux/amd64"
        );
        assert_eq!(
            x86_fault_signal(X86FaultKind::DivideError, 0),
            Some((libc::SIGFPE, 1)),
            "integer divide error is SIGFPE/FPE_INTDIV on Docker linux/amd64"
        );
        assert_eq!(
            x86_fault_signal(X86FaultKind::GeneralProtection, 0),
            Some((libc::SIGSEGV, 128)),
            "user CLI #GP is SIGSEGV/SI_KERNEL on Docker linux/amd64"
        );
    }

    #[test]
    fn snapshot_boundary_is_typed_and_rejects_corrupt_payloads() {
        let layout = test_layout();
        let expected_gprs = std::array::from_fn(|index| 0x100 + index as u64);
        let expected_xsave = std::array::from_fn(|index| (index % 251) as u8);
        let vcpu = TestVcpu {
            gprs: expected_gprs,
            rcx: expected_gprs[2],
            r11: expected_gprs[11],
            rip: 0x200,
            rsp: expected_gprs[7],
            rflags: 0x246,
            cr0: 0x8000_0011,
            cr3: 0x4000,
            cr4: 0x40620,
            efer: 0xd01,
            fs_base: 0x5000,
            gs_base: 0x6000,
            xsave: Some(expected_xsave),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.bind_task_snapshot_identity(7, 11);
        engine.pending_resume_pc = Some(0x0040_1234);
        engine.last_orig_rax = 0x55;
        engine.last_syscall_canonical = Some(202);
        engine.sysret_resume = Some(SysretResume {
            user_pc: 0x0040_5678,
            user_rflags: 0x246,
        });

        engine.is_forked_child = true;

        let saved = engine.save_guest_state().expect("complete typed save");
        let GuestCpuState::X86_64V1(saved_x86) = &saved else {
            panic!("x86 engine returned the wrong typed variant");
        };
        assert_eq!(saved_x86.gprs(), &expected_gprs);
        assert_eq!(saved_x86.rip(), 0x200);
        assert_eq!(saved_x86.rflags(), 0x246);
        assert_eq!(saved_x86.rsp(), expected_gprs[7]);
        assert_eq!(saved_x86.cr0(), 0x8000_0011);
        assert_eq!(saved_x86.cr3(), 0x4000);
        assert_eq!(saved_x86.cr4(), 0x40620);
        assert_eq!(saved_x86.efer(), 0xd01);
        assert_eq!(saved_x86.fs_base(), 0x5000);
        assert_eq!(saved_x86.gs_base(), 0x6000);
        assert_eq!(saved_x86.xsave(), &expected_xsave);
        assert_eq!(saved_x86.mm_generation(), 7);
        assert_eq!(saved_x86.asid_generation(), 11);

        let mut destination = X86EngineCore::from_parts(TestVmm, TestVcpu::default(), layout);
        destination.bind_task_snapshot_identity(7, 11);
        destination
            .rebind_to_slot(3, &saved)
            .expect("typed restore");
        assert_eq!(destination.vcpu.gprs, expected_gprs);
        assert_eq!(destination.vcpu.rcx, expected_gprs[2]);
        assert_eq!(destination.vcpu.r11, expected_gprs[11]);
        assert_eq!(destination.vcpu.rip, 0x200);
        assert_eq!(destination.vcpu.rsp, expected_gprs[7]);
        assert_eq!(destination.vcpu.rflags, 0x246);
        assert_eq!(destination.vcpu.cr0, 0x8000_0011);
        assert_eq!(destination.vcpu.cr3, 0x4000);
        assert_eq!(destination.vcpu.cr4, 0x40620);
        assert_eq!(destination.vcpu.efer, 0xd01);
        assert_eq!(destination.vcpu.fs_base, 0x5000);
        assert_eq!(destination.vcpu.gs_base, 0x6000);
        assert_eq!(destination.vcpu.xsave, Some(expected_xsave));
        assert_eq!(destination.pending_resume_pc, Some(0x0040_1234));
        assert_eq!(destination.last_orig_rax, 0x55);
        assert_eq!(destination.last_syscall_canonical, Some(202));
        assert_eq!(
            destination.sysret_resume,
            Some(SysretResume {
                user_pc: 0x0040_5678,
                user_rflags: 0x246,
            })
        );
        assert!(destination.is_forked_child);

        let mut valid_resume = vec![0; carrick_hal::threaded::X86_TASK_RESUME_PAYLOAD_LEN];
        valid_resume[56..64]
            .copy_from_slice(&carrick_hal::threaded::X86_TASK_RESUME_MAGIC.to_le_bytes());
        assert!(
            carrick_hal::threaded::X86TaskCpuStateV1::new(
                std::array::from_fn(|index| 0x100 + index as u64),
                0x200,
                0x246,
                0x300,
                0x400,
                0x500,
                0x600,
                0x700,
                0x800,
                0x900,
                7,
                11,
                vec![0xa5; carrick_hal::threaded::X86_TASK_XSAVE_LEN - 1],
                valid_resume.clone(),
            )
            .is_err(),
            "truncated XSAVE must fail closed"
        );
        assert!(
            carrick_hal::threaded::X86TaskCpuStateV1::new(
                std::array::from_fn(|index| 0x100 + index as u64),
                0x200,
                0x246,
                0x300,
                0x400,
                0x500,
                0x600,
                0x700,
                0x800,
                0x900,
                7,
                11,
                vec![0xa5; carrick_hal::threaded::X86_TASK_XSAVE_LEN],
                vec![0x5a; carrick_hal::threaded::X86_TASK_RESUME_PAYLOAD_LEN - 1],
            )
            .is_err(),
            "truncated resume payload must fail closed"
        );
        let mut corrupt_resume = valid_resume;
        corrupt_resume[56] ^= 0xff;
        assert!(
            carrick_hal::threaded::X86TaskCpuStateV1::new(
                expected_gprs,
                0x200,
                0x246,
                0x300,
                0x400,
                0x500,
                0x600,
                0x700,
                0x800,
                0x900,
                7,
                11,
                vec![0xa5; carrick_hal::threaded::X86_TASK_XSAVE_LEN],
                corrupt_resume,
            )
            .is_err(),
            "corrupt resume payload must fail closed"
        );
    }

    #[test]
    fn current_pc_reports_user_rcx_while_parked_at_sysret() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x246,
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.pending_resume_pc = Some(layout.trampoline_base + 2);

        engine.complete_syscall(0).expect("complete syscall");

        assert_eq!(engine.current_pc().expect("current pc"), 0x0040_1234);
        assert!(
            engine.vcpu.prepared_sysret,
            "backend must prepare hidden segment state for SYSRET"
        );
    }

    #[test]
    fn x86_set_no_access_records_and_default_gate_efaults() {
        // Regression for the x86 PROT_NONE gap (Review-P1): the engine OWNS the
        // PROT_NONE set, `set_no_access` records into it (closing the old no-op),
        // and the shared default `read_bytes`/`write_bytes` EFAULT a buffer in a
        // protected range BEFORE touching backing — so KVM/bhyve/NVMM inherit the
        // gate with no backend code. The end-to-end proof is the `protnonesyscall`
        // reducer (OK on KVM+bhyve, was READ-NOT-GATED).
        let layout = test_layout();
        let mut engine = X86EngineCore::from_parts(TestVmm, TestVcpu::default(), layout);
        let addr = 0x4000_0000u64;

        // mprotect(PROT_NONE) -> set_no_access records the range.
        engine.set_no_access(addr, 0x1000, true);
        let prot = engine
            .protections()
            .expect("x86 engine surfaces its PROT_NONE set");
        assert!(prot.range_no_access(addr, 0x10), "the range is recorded");
        assert!(
            !prot.range_no_access(addr + 0x2000, 0x10),
            "outside the range stays clear"
        );
        drop(prot);

        // The default gate faults syscall buffers in the range (TestVmm's None
        // host_ptr is never reached — the gate returns first).
        assert!(matches!(
            engine.read_bytes(addr, 8),
            Err(MemoryError::OutOfBounds { .. })
        ));
        assert!(matches!(
            engine.write_bytes(addr, &[0u8; 8]),
            Err(MemoryError::OutOfBounds { .. })
        ));

        // Clearing (mprotect back to accessible) removes the gate.
        engine.set_no_access(addr, 0x1000, false);
        assert!(
            !engine.protections().unwrap().range_no_access(addr, 0x10),
            "set_no_access(false) clears the range"
        );
    }

    #[test]
    fn x86_guest_mmap_and_mprotect_reject_high_half_before_vmm() {
        let mut engine = X86EngineCore::from_parts(TestVmm, TestVcpu::default(), test_layout());
        assert!(engine.protect_range(0x40_0000, 0x1000, 0).is_ok());
        for (address, len) in [
            ((1 << 47) - 0x1000, 0x2000),
            (1 << 47, 0x1000),
            (0xffff_ffff_8000_0000, 0x1000),
        ] {
            assert!(matches!(
                engine.protect_range(address, len, 0),
                Err(MemoryError::OutOfBounds { address: denied, length })
                    if denied == address && length == len
            ));
            let error = engine
                .map_host_alias(
                    GuestVa::new(address),
                    Gpa::new(0x10_0000),
                    len as u64,
                    &[],
                    HostAliasBacking::Anonymous {
                        sharing: carrick_hal::HostAliasSharing::Private,
                    },
                )
                .expect_err("high user alias must be rejected before VMM install");
            assert!(format!("{error:?}").contains("outside lower-half user range"));
        }
    }

    /// #1733 (c), x86 mechanics: core capture's read goes through the
    /// ISA-neutral policy (`carrick_hal::core_read`) while capture holds the
    /// MM's gate, translating every page fragment on its own (identity,
    /// private overlay, identity) and copying the VMM's host backing. A proof
    /// for another MM reads nothing; an untranslated page that is not an
    /// untouched reservation fails rather than reading as zero.
    #[test]
    fn core_read_under_capture_exclusion_uses_x86_translation_and_backing() {
        let shared = carrick_mem::memory::LINUX_SHARED_FILE_BASE;
        let overlay = carrick_mem::memory::LINUX_PRIVATE_OVERLAY_BASE;
        let vm = FragmentVmm::new(shared, overlay);
        let engine = X86EngineCore::from_parts(vm, TestVcpu::default(), test_layout());
        let mm = carrick_hal::core_read::CoreMemorySource::core_memory_mm(&engine)
            .expect("an x86 engine reads its exact MM directly");
        let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
        let index = spaces.publish_closed(mm, 0x1000, 0).unwrap();
        let other = spaces.publish_closed(mm + 1, 0x2000, 0).unwrap();
        {
            let excluded = spaces.raise_and_wait_for_editor(index, || {});
            assert_ne!(spaces.gate(index), 0, "capture holds the MM's gate");
            let bytes =
                carrick_hal::core_read::read_core_bytes(&engine, &excluded, shared + 0xff0, 0x1020)
                    .expect("read under capture's own exclusion");
            assert_eq!(bytes.len(), 0x1020);
            assert!(bytes[..0x10].iter().all(|byte| *byte == 0x11));
            assert!(bytes[0x10..0x1010].iter().all(|byte| *byte == 0x22));
            assert!(bytes[0x1010..].iter().all(|byte| *byte == 0x33));
            assert!(matches!(
                carrick_hal::core_read::read_core_bytes(&engine, &excluded, shared + 0x3000, 0x10),
                Err(carrick_hal::core_read::CoreReadError::Memory(
                    MemoryError::OutOfBounds { .. }
                ))
            ));
            let wrong = spaces.raise_and_wait_for_editor(other, || {});
            assert!(matches!(
                carrick_hal::core_read::read_core_bytes(&engine, &wrong, shared, 1),
                Err(carrick_hal::core_read::CoreReadError::Memory(
                    MemoryError::HostMap(_)
                ))
            ));
        }
        spaces.lower(other);
        spaces.lower(index);
    }

    #[test]
    fn syscall_copies_cross_shared_private_shared_fragments_page_by_page() {
        let shared = carrick_mem::memory::LINUX_SHARED_FILE_BASE;
        let overlay = carrick_mem::memory::LINUX_PRIVATE_OVERLAY_BASE;
        let vm = FragmentVmm::new(shared, overlay);
        let mut engine = X86EngineCore::from_parts(vm, TestVcpu::default(), test_layout());
        let address = shared + 0xff0;
        let length = 0x1020;

        let bytes = engine.read_bytes(address, length).expect("fragmented read");
        assert!(bytes[..0x10].iter().all(|byte| *byte == 0x11));
        assert!(bytes[0x10..0x1010].iter().all(|byte| *byte == 0x22));
        assert!(bytes[0x1010..].iter().all(|byte| *byte == 0x33));

        let replacement: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        engine
            .write_bytes(address, &replacement)
            .expect("fragmented write");
        assert_eq!(&engine.vm.page(shared)[0xff0..], &replacement[..0x10]);
        assert_eq!(&engine.vm.page(overlay)[..], &replacement[0x10..0x1010]);
        assert_eq!(
            &engine.vm.page(shared + 0x2000)[..0x10],
            &replacement[0x1010..]
        );
    }

    #[test]
    fn current_pc_reports_user_rcx_after_kvm_trampoline_base_resume() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_5678,
            r11: 0x246,
            rip: layout.trampoline_base,
            rflags: 0x2,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.pending_resume_pc = Some(layout.trampoline_base);

        engine.complete_syscall(0).expect("complete syscall");
        engine.vcpu.rip = layout.trampoline_base + 2;

        assert_eq!(engine.current_pc().expect("current pc"), 0x0040_5678);
    }

    #[test]
    fn current_pc_does_not_rewrite_plain_user_rip_at_trampoline_address() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x246,
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            ..Default::default()
        };
        let engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);

        assert_eq!(
            engine.current_pc().expect("current pc"),
            layout.trampoline_base + 2
        );
    }

    #[test]
    fn complete_sysret_batches_rcx_r11_into_one_get_gprs() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x246,
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.pending_resume_pc = Some(layout.trampoline_base + 2);

        engine.complete_syscall(0).expect("complete syscall");

        // The user RCX/R11 must be fetched via a SINGLE batched get_gprs so a
        // whole-register-file backend issues one ioctl, not two.
        assert_eq!(
            engine.vcpu.get_gprs_calls.get(),
            1,
            "complete_sysret must batch the RCX/R11 read into one get_gprs"
        );
        // Behavior preserved: parked user PC = RCX, user RFLAGS = R11 | 0x2.
        assert_eq!(engine.current_pc().expect("pc"), 0x0040_1234);
        assert_eq!(engine.interrupted_rflags().expect("rflags"), 0x246);
    }

    #[test]
    fn complete_sysret_batches_rax_rip_into_one_set_gprs() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x246,
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.pending_resume_pc = Some(layout.trampoline_base + 2);

        engine.complete_syscall(0).expect("complete syscall");

        // RAX (return value) and RIP (resume) must be written via a SINGLE
        // batched set_gprs so a whole-register-file backend issues one ioctl.
        assert_eq!(
            engine.vcpu.set_gprs_calls, 1,
            "complete_sysret must batch the RAX+RIP write into one set_gprs"
        );
        // Behavior preserved.
        assert_eq!(engine.current_pc().expect("pc"), 0x0040_1234);
        assert_eq!(engine.interrupted_rflags().expect("rflags"), 0x246);
    }

    /// A syscall frame whose rax is a plain (non-arch_prctl) x86 number, so
    /// `next_syscall` surfaces it as `Ok(Some(_))`.
    fn plain_syscall_exit(resume_pc: u64) -> X86Exit {
        X86Exit::Syscall {
            frame: carrick_guest_mem::X8664SyscallFrame {
                rax: 39, // x86_64 getpid — normalizes to Plain
                rdi: 0,
                rsi: 0,
                rdx: 0,
                r10: 0,
                r8: 0,
                r9: 0,
            },
            resume_pc,
        }
    }

    /// Regression (go-preempt 0x10000002 SEGV_ACCERR): a kick landing while the
    /// vCPU is mid-trampoline at the OUT doorbell (a guest SYSCALL is in
    /// flight) must be SWALLOWED — re-enter so the doorbell traps — never
    /// reported as a deliverable kick at the supervisor-window PC. Any parked
    /// `sysret_resume` at that point describes the PREVIOUS syscall and must be
    /// dropped, or the signal frame captures a stale user PC and the in-flight
    /// syscall is silently lost.
    #[test]
    fn kick_at_doorbell_out_is_swallowed_and_syscall_traps() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_9999, // the NEW syscall's user return
            r11: 0x246,
            rip: layout.trampoline_base, // at the OUT, pre-trap
            rflags: 0x2,
            exits: [X86Exit::Kicked, plain_syscall_exit(layout.trampoline_base)].into(),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        // Stale stash from the PREVIOUS syscall.
        engine.sysret_resume = Some(SysretResume {
            user_pc: 0x0040_1111,
            user_rflags: 0x246,
        });

        let trapped = engine.next_syscall().expect("next_syscall");
        assert!(
            trapped.is_some(),
            "the kick must be swallowed so the in-flight doorbell traps"
        );
        assert!(
            engine.vcpu.exits.is_empty(),
            "both scripted exits consumed (kick swallowed, syscall trapped)"
        );
    }

    /// Bhyve keeps the LSTAR trampoline high while the PML4/fault-table window is
    /// low. The kernel-window guard must still catch the trampoline page instead
    /// of assuming one contiguous range from `trampoline_base` through the low
    /// fault tables.
    #[test]
    fn kick_at_split_layout_doorbell_out_is_swallowed() {
        let layout = BringupLayout {
            trampoline_base: 0x002d_0000_0000,
            gdt_base: 0x0050_0000,
            pml4_base: 0x0060_0000,
        };
        let vcpu = TestVcpu {
            rcx: 0x0040_9999,
            r11: 0x246,
            rip: layout.trampoline_base,
            rflags: 0x2,
            exits: [X86Exit::Kicked, plain_syscall_exit(layout.trampoline_base)].into(),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.sysret_resume = Some(SysretResume {
            user_pc: 0x0040_1111,
            user_rflags: 0x246,
        });

        let trapped = engine.next_syscall().expect("next_syscall");
        assert!(
            trapped.is_some(),
            "split-layout trampoline kicks must be swallowed until the doorbell traps"
        );
        assert!(
            engine.vcpu.exits.is_empty(),
            "the kick was swallowed and the following syscall trapped"
        );
    }

    /// Regression (go-preempt 0x10000002 SEGV_ACCERR): a kick landing while the
    /// vCPU is parked at the trampoline SYSRETQ with NO stashed user context
    /// must synthesize it from RCX/R11 (the architected SYSRET sources) so the
    /// delivered signal frame resumes at the USER pc, never at the
    /// supervisor-only trampoline page.
    #[test]
    fn kick_at_sysret_with_no_stash_synthesizes_user_context() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x244, // bit 1 clear — the synthesis must force it
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            exits: [X86Exit::Kicked].into(),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);

        let trapped = engine.next_syscall().expect("next_syscall");
        assert!(trapped.is_none(), "the kick is reported to the run loop");
        assert_eq!(
            engine.current_pc().expect("pc"),
            0x0040_1234,
            "current_pc must report the SYSRET target (RCX), not the trampoline"
        );
        assert_eq!(
            engine.interrupted_rflags().expect("rflags"),
            0x246,
            "interrupted rflags = R11 with the reserved bit forced"
        );
    }

    /// A kick parked at the SYSRETQ with a FRESH stash keeps it (no rewrite).
    #[test]
    fn kick_at_sysret_with_fresh_stash_keeps_it() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x246,
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            exits: [X86Exit::Kicked].into(),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.pending_resume_pc = Some(layout.trampoline_base + 2);
        engine.complete_syscall(7).expect("complete");

        let trapped = engine.next_syscall().expect("next_syscall");
        assert!(trapped.is_none());
        assert_eq!(engine.current_pc().expect("pc"), 0x0040_1234);
    }

    /// A kick inside the fault-stub region of the kernel window is swallowed
    /// (the in-flight fault record completes; delivery happens at the
    /// boundary), same guard as the OUT doorbell.
    #[test]
    fn kick_at_fault_stub_pc_is_swallowed() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rip: crate::fault::fault_stub_base(layout) + 0x10,
            exits: [X86Exit::Kicked, X86Exit::Halt].into(),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);

        let trapped = engine.next_syscall().expect("next_syscall");
        assert!(trapped.is_none(), "Halt after the swallowed kick");
        assert!(
            engine.vcpu.exits.is_empty(),
            "the kick was swallowed (re-entered) rather than reported"
        );
    }

    /// A kick at an ordinary user PC is reported unchanged (the plain
    /// async-delivery path a syscall-free spinning guest depends on).
    #[test]
    fn kick_at_user_pc_is_reported() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rip: 0x0040_5000,
            exits: [X86Exit::Kicked].into(),
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);

        let trapped = engine.next_syscall().expect("next_syscall");
        assert!(trapped.is_none());
        assert_eq!(engine.current_pc().expect("pc"), 0x0040_5000);
        assert!(engine.vcpu.exits.is_empty());
    }

    #[test]
    fn private_repoint_cr3_flush_failure_is_indeterminate() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            fail_cr3_write: true,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);

        let result = engine.repoint_private(0x4000, 0x8000, 0x1000, &[0; 0x1000]);

        assert!(matches!(
            result,
            Err(RepointPrivateError::Indeterminate(MemoryError::HostMap(_)))
        ));
    }

    #[test]
    fn interrupted_rflags_reports_user_r11_while_parked_at_sysret() {
        let layout = test_layout();
        let vcpu = TestVcpu {
            rcx: 0x0040_1234,
            r11: 0x646,
            rip: layout.trampoline_base + 2,
            rflags: 0x2,
            ..Default::default()
        };
        let mut engine = X86EngineCore::from_parts(TestVmm, vcpu, layout);
        engine.pending_resume_pc = Some(layout.trampoline_base + 2);

        engine.complete_syscall(0).expect("complete syscall");

        assert_eq!(engine.interrupted_rflags().expect("rflags"), 0x646);
    }

    const CORE_BACKING_BYTE: u8 = 0x5a;

    /// Live guest page-table words backed by page-aligned host buffers, used to
    /// drive the production x86 descriptor executor (`execute_descriptor_txn`)
    /// on live words and expose those same live words to `X86Vmm::stable_leaf`.
    struct LiveRelinkTables {
        root: u64,
        pages: std::sync::Mutex<std::collections::BTreeMap<u64, Box<[u8; 0x1000]>>>,
    }

    impl LiveRelinkTables {
        fn new(root: u64) -> Self {
            let mut pages = std::collections::BTreeMap::new();
            pages.insert(root, Box::new([0u8; 0x1000]));
            Self {
                root,
                pages: std::sync::Mutex::new(pages),
            }
        }

        fn ensure_table_path(&self, va: u64, next_table_gpa: &mut u64) {
            use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, PRESENT, USER, WRITE};
            let mut pages = self.pages.lock().unwrap();
            let mut table = self.root;
            for level in 0..3 {
                let idx = ((va >> (39 - level * 9)) & 511) as usize;
                let off = idx * 8;
                let entry = {
                    let page = pages.get(&table).expect("table page");
                    u64::from_le_bytes(page[off..off + 8].try_into().unwrap())
                };
                if entry & PRESENT != 0 {
                    table = entry & ADDRESS;
                } else {
                    let child = *next_table_gpa;
                    *next_table_gpa += 0x1000;
                    pages.insert(child, Box::new([0u8; 0x1000]));
                    let new_entry = child | PRESENT | WRITE | USER;
                    let page = pages.get_mut(&table).expect("table page");
                    page[off..off + 8].copy_from_slice(&new_entry.to_le_bytes());
                    table = child;
                }
            }
        }

        fn load_word(&self, pa: u64) -> Option<u64> {
            let base = pa & !0xfff;
            let off = usize::try_from(pa - base).ok()?;
            if off + 8 > 0x1000 || (off & 7) != 0 {
                return None;
            }
            let pages = self.pages.lock().ok()?;
            let page = pages.get(&base)?;
            // SAFETY: `page` is an aligned 4 KiB heap allocation and `off + 8 <= 0x1000`.
            Some(unsafe { crate::load_live_descriptor_word(page.as_ptr().add(off)) })
        }

        fn execute(
            &self,
            txn_id: u64,
            op: carrick_mmu_core::x86::descriptor_txn::DescriptorOp,
        ) -> carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome {
            use carrick_mmu_core::x86::descriptor_txn::{
                DescriptorTxn, DescriptorTxnId, InlineJournal, execute_descriptor_txn,
            };
            let root = carrick_guest_arch::RootGpa::page_aligned(
                carrick_guest_arch::FrameGpa::new(self.root),
            )
            .unwrap();
            let txn = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: std::num::NonZeroU64::new(88).unwrap(),
                    generation: std::num::NonZeroU64::new(txn_id).unwrap(),
                },
                root,
                op,
                tables: &[],
            };
            let mut journal = InlineJournal::new();
            execute_descriptor_txn(self, &txn, root, &mut journal).outcome
        }
    }

    impl carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords for LiveRelinkTables {
        fn load(
            &self,
            pa: u64,
        ) -> Result<u64, carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal> {
            self.load_word(pa)
                .ok_or(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::MissingTable)
        }

        fn compare_exchange(
            &self,
            pa: u64,
            current: u64,
            new: u64,
        ) -> Result<bool, carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal> {
            let base = pa & !0xfff;
            let off = usize::try_from(pa - base)
                .map_err(|_| carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange)?;
            if off + 8 > 0x1000 || (off & 7) != 0 {
                return Err(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange);
            }
            let mut pages = self.pages.lock().unwrap();
            let page = pages
                .get_mut(&base)
                .ok_or(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::MissingTable)?;
            let existing = u64::from_le_bytes(page[off..off + 8].try_into().unwrap());
            if existing != current {
                return Ok(false);
            }
            page[off..off + 8].copy_from_slice(&new.to_le_bytes());
            Ok(true)
        }

        fn store_unlinked(
            &self,
            pa: u64,
            value: u64,
        ) -> Result<(), carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal> {
            let base = pa & !0xfff;
            let off = usize::try_from(pa - base)
                .map_err(|_| carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange)?;
            if off + 8 > 0x1000 || (off & 7) != 0 {
                return Err(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange);
            }
            let mut pages = self.pages.lock().unwrap();
            let page = pages
                .get_mut(&base)
                .ok_or(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::MissingTable)?;
            page[off..off + 8].copy_from_slice(&value.to_le_bytes());
            Ok(())
        }

        fn publish_barrier(&self) {}

        fn invalidate_range(&self, _va: u64, _len: u64) {}
    }

    struct LiveRelinkVmm {
        tables: std::sync::Arc<LiveRelinkTables>,
        backing_pages: std::collections::BTreeMap<u64, Box<[u8; 0x1000]>>,
        reserved_pages: std::collections::BTreeSet<u64>,
        translated_reads: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    impl LiveRelinkVmm {
        fn new(tables: std::sync::Arc<LiveRelinkTables>, frame_gpa: u64) -> Self {
            let mut backing_pages = std::collections::BTreeMap::new();
            backing_pages.insert(frame_gpa, Box::new([CORE_BACKING_BYTE; 0x1000]));
            Self {
                tables,
                backing_pages,
                reserved_pages: std::collections::BTreeSet::new(),
                translated_reads: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl GuestVmBackend for LiveRelinkVmm {
        fn write_gpa(&self, _gpa: u64, _bytes: &[u8]) -> Result<(), TrapError> {
            Ok(())
        }

        fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
            let base = gpa & !0xfff;
            let offset = usize::try_from(gpa - base).ok()?;
            (offset.checked_add(len)? <= 0x1000).then(|| {
                let page = self.backing_pages.get(&base)?;
                Some(unsafe { page.as_ptr().add(offset) as *mut u8 })
            })?
        }

        fn fork_ram_strategy(&self) -> ForkRamStrategy {
            ForkRamStrategy::Cow
        }
    }

    impl X86Vmm for LiveRelinkVmm {
        type KickHandle = TestKick;
        type SiblingBuilder = ();
        type Vcpu = TestVcpu;

        fn setup_memory(&mut self, _plan: &WindowPlan) -> Result<(), TrapError> {
            Ok(())
        }

        fn translate_va(&self, va: u64) -> Option<u64> {
            // Mirror KVM/bhyve `translate_va`: present leaves only.
            let leaf = match self.stable_leaf(va)? {
                carrick_guest_arch::LeafRead::Settled(leaf) => leaf,
                carrick_guest_arch::LeafRead::InFlight => return None,
            };
            leaf.present_output(GuestVa::new(va)).map(Gpa::raw)
        }

        fn stable_leaf(
            &self,
            va: u64,
        ) -> Option<carrick_guest_arch::LeafRead<crate::SettledX86Leaf>> {
            crate::read_live_stable_leaf(Gpa::new(self.tables.root), GuestVa::new(va), |pa| {
                self.tables.load_word(pa)
            })
        }

        fn syscall_buffer_host_ptr(&self, va: GuestVa, gpa: Gpa, len: usize) -> Option<*mut u8> {
            let ptr = self.host_ptr(gpa.raw(), len)?;
            self.translated_reads
                .lock()
                .unwrap()
                .push((va.raw(), gpa.raw()));
            Some(ptr)
        }

        fn is_guest_reserved(&self, va: u64) -> bool {
            self.reserved_pages.contains(&(va & !0xfff))
        }

        fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
            Ok(TestVcpu::default())
        }

        fn kick_handle(&self) -> Self::KickHandle {
            TestKick
        }

        fn build_sibling_builder(&self) -> Result<Self::SiblingBuilder, TrapError> {
            Ok(())
        }

        fn materialize_sibling(
            _builder: Self::SiblingBuilder,
        ) -> Result<(Self, Self::Vcpu), TrapError> {
            Err(TrapError::Hypervisor("unused live-relink sibling".into()))
        }

        fn set_guest_sp(&self, _vcpu: &Self::Vcpu, _sp: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
            Arc::new(GenericVcpuRegistry::default())
        }

        fn shared_futex_location(&self, _gpa: Gpa, _len: usize) -> Option<SharedFutexLocation> {
            None
        }
    }

    /// #3369: x86 twin of aarch64's `core_read_refuses_a_staged_relink_leaf_under_capture_exclusion`.
    /// Stages a relink with the production x86 descriptor executor on live table words
    /// (both in an identity window and in the shared aperture, and with/without
    /// `is_guest_reserved` as on bhyve), then enters `read_core_bytes` with the MM
    /// excluded. Every staged case must return `StagedUnderExclusion { va }` with zero
    /// backing reads; after `ExposeRelink`, the same page reads the moved frame.
    #[test]
    fn core_read_refuses_a_staged_relink_leaf_under_capture_exclusion() {
        use carrick_mmu_core::x86::descriptor_txn::{
            BackingIdentity, DescriptorOp, DescriptorOutcome, PageSpan, Permissions,
        };
        use std::num::NonZeroU64;

        let nz = |v| NonZeroU64::new(v).unwrap();
        let layout = test_layout();
        let tables = std::sync::Arc::new(LiveRelinkTables::new(layout.pml4_base));
        let mut next_table_gpa = layout.pml4_base + 0x1000;

        let identity_src = carrick_mem::memory::LINUX_MMAP_BASE + 0x80_0000;
        let identity_dst = identity_src + 16 * 0x1000;
        let shared_src = carrick_mem::memory::LINUX_SHARED_FILE_BASE + 0x80_0000;
        let shared_dst = shared_src + 16 * 0x1000;
        let frame_gpa = 0x0002_0000_0000u64;

        for va in [identity_src, identity_dst, shared_src, shared_dst] {
            tables.ensure_table_path(va, &mut next_table_gpa);
        }

        let backing = BackingIdentity {
            frame_id: nz(3),
            mapping_id: nz(4),
            owner_generation: nz(5),
            inventory_revision: nz(6),
        };
        let perms = Permissions {
            writable: true,
            executable: false,
            user: true,
        };

        for (txn_base, (src, dst)) in [
            (10u64, (identity_src, identity_dst)),
            (20u64, (shared_src, shared_dst)),
        ] {
            let prep = tables.execute(
                txn_base,
                DescriptorOp::Prepare {
                    span: PageSpan::new(src, 0x1000),
                    output: carrick_guest_arch::FrameGpa::new(frame_gpa),
                    permissions: perms,
                    resident: PageSpan::new(src, 0x1000),
                    backing,
                },
            );
            assert!(
                matches!(prep, DescriptorOutcome::Applied { .. }),
                "prepare failed: {prep:?}"
            );
            let relink = tables.execute(
                txn_base + 1,
                DescriptorOp::Relink {
                    src: PageSpan::new(src, 0x1000),
                    dst,
                },
            );
            assert!(
                matches!(relink, DescriptorOutcome::Applied { .. }),
                "relink failed: {relink:?}"
            );
        }

        let mut vm = LiveRelinkVmm::new(std::sync::Arc::clone(&tables), frame_gpa);
        // Also map an unrelated page at `identity_dst` GPA so a broken identity fallback
        // would read bogus bytes instead of refusing.
        vm.backing_pages
            .insert(identity_dst, Box::new([0xee; 0x1000]));
        let mut engine = X86EngineCore::from_parts(vm, TestVcpu::default(), layout);
        const MM: u64 = 88;
        engine.mm_generation = MM;

        let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
        let index = spaces.publish_closed(MM, 0x1000, 0).unwrap();

        // Check both KVM (not reserved) and bhyve (reserved -> would zero-fill on None).
        for reserve in [false, true] {
            engine.vm.reserved_pages.clear();
            if reserve {
                engine.vm.reserved_pages.insert(identity_dst);
                engine.vm.reserved_pages.insert(shared_dst);
            }
            for dst in [identity_dst, shared_dst] {
                {
                    let excluded = spaces.raise_and_wait_for_editor(index, || {});
                    let read = carrick_hal::core_read::read_core_bytes(&engine, &excluded, dst, 16);
                    assert!(
                        matches!(
                            read,
                            Err(carrick_hal::core_read::CoreReadError::StagedUnderExclusion { va })
                                if va == GuestVa::new(dst)
                        ),
                        "a staged relink leaf (dst=0x{dst:x}, reserved={reserve}) read as settled: {read:?}"
                    );
                    assert_eq!(
                        engine.vm.translated_reads.lock().unwrap().as_slice(),
                        &[],
                        "the core read copied backing for a staged leaf (dst=0x{dst:x}, reserved={reserve})"
                    );
                }
                spaces.lower(index);
            }
        }

        // Expose both staged leaves, then verify core read copies the moved frame.
        for (txn_id, dst) in [(30u64, identity_dst), (31u64, shared_dst)] {
            let expose = tables.execute(
                txn_id,
                DescriptorOp::ExposeRelink(PageSpan::new(dst, 0x1000)),
            );
            assert!(
                matches!(expose, DescriptorOutcome::Applied { .. }),
                "expose failed: {expose:?}"
            );
            engine.vm.translated_reads.lock().unwrap().clear();
            {
                let excluded = spaces.raise_and_wait_for_editor(index, || {});
                let read = carrick_hal::core_read::read_core_bytes(&engine, &excluded, dst, 16)
                    .expect("the exposed page reads");
                assert_eq!(read, vec![CORE_BACKING_BYTE; 16]);
                assert_eq!(
                    engine.vm.translated_reads.lock().unwrap().as_slice(),
                    &[(dst, frame_gpa)],
                    "the exposed page must read the moved frame at 0x{frame_gpa:x}, not identity"
                );
            }
            spaces.lower(index);
        }
    }

    #[test]
    fn read_live_stable_leaf_handles_all_x86_leaf_sizes_and_absent_tables() {
        use carrick_mmu_core::x86::descriptor_txn::{
            HUGE, NO_ACCESS, PRESENT, PRIVATE, RELINK_STAGED, USER, WRITE,
        };

        let root = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        let pt = 0x4000u64;
        let mut words = std::collections::BTreeMap::<u64, u64>::new();

        // PML4[0] -> pdpt
        words.insert(root, pdpt | PRESENT | WRITE | USER);
        // PDPT[0] -> pd (4K / 2M branch)
        words.insert(pdpt, pd | PRESENT | WRITE | USER);
        // PDPT[1] -> 1 GiB huge page at GPA 0x4000_0000
        words.insert(pdpt + 8, 0x4000_0000 | PRESENT | WRITE | USER | HUGE);
        // PD[0] -> pt (4K branch)
        words.insert(pd, pt | PRESENT | WRITE | USER);
        // PD[1] -> 2 MiB huge page at GPA 0x0080_0000
        words.insert(pd + 8, 0x0080_0000 | PRESENT | WRITE | USER | HUGE);
        // PT[0] -> 4 KiB present leaf at GPA 0x0009_0000
        words.insert(pt, 0x0009_0000 | PRESENT | WRITE | USER);
        // PT[1] -> settled non-present NO_ACCESS private leaf
        words.insert(pt + 8, 0x000a_0000 | PRIVATE | NO_ACCESS | USER);
        // PT[2] -> staged relink leaf
        words.insert(pt + 16, 0x000b_0000 | PRIVATE | RELINK_STAGED | USER);

        let load = |pa: u64| Some(*words.get(&pa).unwrap_or(&0));

        // 4 KiB present leaf preserves offset
        let va_4k = GuestVa::new(0x0123);
        let leaf_4k = match crate::read_live_stable_leaf(Gpa::new(root), va_4k, load) {
            Some(crate::LeafRead::Settled(leaf)) => leaf,
            other => panic!("expected settled 4K leaf, got {other:?}"),
        };
        assert_eq!(leaf_4k.span_bytes(), 0x1000);
        assert_eq!(leaf_4k.present_output(va_4k), Some(Gpa::new(0x0009_0123)));

        // 2 MiB huge leaf preserves 21-bit offset
        let va_2m = GuestVa::new(0x0020_0000 + 0x12_3456);
        let leaf_2m = match crate::read_live_stable_leaf(Gpa::new(root), va_2m, load) {
            Some(crate::LeafRead::Settled(leaf)) => leaf,
            other => panic!("expected settled 2M leaf, got {other:?}"),
        };
        assert_eq!(leaf_2m.span_bytes(), 1 << 21);
        assert_eq!(leaf_2m.present_output(va_2m), Some(Gpa::new(0x0092_3456)));

        // 1 GiB huge leaf preserves 30-bit offset
        let va_1g = GuestVa::new(0x4000_0000 + 0x1234_5678);
        let leaf_1g = match crate::read_live_stable_leaf(Gpa::new(root), va_1g, load) {
            Some(crate::LeafRead::Settled(leaf)) => leaf,
            other => panic!("expected settled 1G leaf, got {other:?}"),
        };
        assert_eq!(leaf_1g.span_bytes(), 1 << 30);
        assert_eq!(leaf_1g.present_output(va_1g), Some(Gpa::new(0x5234_5678)));

        // Non-present NO_ACCESS leaf is settled with no present output
        let va_na = GuestVa::new(0x1000);
        let leaf_na = match crate::read_live_stable_leaf(Gpa::new(root), va_na, load) {
            Some(crate::LeafRead::Settled(leaf)) => leaf,
            other => panic!("expected settled NO_ACCESS leaf, got {other:?}"),
        };
        assert_eq!(leaf_na.present_output(va_na), None);

        // Staged relink leaf is InFlight
        assert_eq!(
            crate::read_live_stable_leaf(Gpa::new(root), GuestVa::new(0x2000), load),
            Some(crate::LeafRead::InFlight)
        );

        // Absent intermediate table returns None
        assert_eq!(
            crate::read_live_stable_leaf(Gpa::new(root), GuestVa::new(0x80_0000_0000), load),
            None
        );

        // Unaligned root returns None
        assert_eq!(
            crate::read_live_stable_leaf(Gpa::new(root + 8), va_4k, load),
            None
        );
    }
}
